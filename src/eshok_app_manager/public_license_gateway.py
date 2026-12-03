from __future__ import annotations

import ctypes
import os
import sys
from dataclasses import replace
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException

from .api import (
    EnterpriseInvitationRequest,
    EnterpriseJoinRequest,
    EnterprisePrimaryActivationRequest,
    EnterpriseVerifyRequest,
    LicenseChallengeRequest,
    LicenseKeyActivationRequest,
    LicenseValidationRequest,
)
from .config import Settings
from .database import initialize
from .enterprise_licensing import EnterpriseLicenseService
from .key_store import Ed25519KeyStore
from .licensing import LicenseAuthority, LicenseAuthorityError

PUBLIC_GATEWAY_HOST = "127.0.0.1"
PUBLIC_GATEWAY_PORT = 8788


def _service_data_directory() -> Path | None:
    """Read the same data folder used by the Windows service."""
    if sys.platform != "win32" or "ESHOK_APP_MANAGER_DATA" in os.environ:
        return None
    try:
        from .windows_service import read_service_data_directory

        return read_service_data_directory()
    except (ImportError, OSError, RuntimeError):
        return None


def create_public_license_app(
    settings: Settings | None = None,
    key_store: Ed25519KeyStore | None = None,
) -> FastAPI:
    """A deliberately narrow HTTP surface for temporary/remote license traffic.

    This gateway does not expose account login, sessions, products, issuance,
    renewal, revocation, database status, or desktop administration. The gateway
    additionally exposes the constrained customer-side enterprise activation,
    one-time branch invitation, join and validation endpoints.
    """
    config = settings or Settings.from_env()
    service_data_dir = _service_data_directory()
    if service_data_dir is not None:
        config = replace(config, data_dir=service_data_dir)

    # This gateway is a secondary public surface over the already-running
    # local authority. It must never bootstrap a new SQLite database when the
    # configured path is wrong or unavailable.
    if not config.database_path.is_file():
        raise FileNotFoundError(
            "No existe la base de datos de la autoridad local: "
            f"{config.database_path}. El gateway remoto no creará una base alternativa."
        )

    initialize(config.database_path)
    authority = LicenseAuthority(
        config.database_path,
        key_store or Ed25519KeyStore(config.data_dir / "keys"),
    )
    enterprise = EnterpriseLicenseService(config.database_path, authority)

    app = FastAPI(
        title="eShok Public License Gateway",
        version="1",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    def raise_authority_error(exc: LicenseAuthorityError) -> HTTPException:
        return HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
        )

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "eshok-public-license-gateway"}

    @app.get("/api/v1/licensing/public-key")
    def public_key() -> dict[str, str]:
        try:
            return authority.public_key()
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licensing/challenge")
    def challenge(payload: LicenseChallengeRequest) -> dict[str, object]:
        try:
            return authority.sign_server_challenge(payload.nonce)
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/activate")
    def activate(payload: LicenseKeyActivationRequest) -> dict[str, object]:
        try:
            return authority.activate_by_license_key(
                payload.product_code,
                payload.license_key,
                payload.installation_id,
                payload.device_label,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/activate-primary")
    def activate_enterprise_primary(
        payload: EnterprisePrimaryActivationRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.activate_primary(
                payload.product_code,
                payload.license_key,
                payload.installation_id,
                payload.device_label,
                payload.branch_name,
                payload.recover_existing,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/invitations")
    def create_enterprise_invitation(
        payload: EnterpriseInvitationRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.create_invitation(
                payload.activation_token,
                payload.branch_name,
                payload.expires_hours,
                payload.branch_id,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/join")
    def join_enterprise_branch(
        payload: EnterpriseJoinRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.join_branch(
                payload.invitation_code,
                payload.installation_id,
                payload.device_label,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/verify")
    def verify_enterprise_device(
        payload: EnterpriseVerifyRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.verify(
                payload.activation_token,
                payload.installation_id,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/{license_id}/validate")
    def validate(
        license_id: str,
        payload: LicenseValidationRequest,
    ) -> dict[str, object]:
        try:
            return authority.validate_activation(license_id, payload.activation_token)
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    return app


def _require_elevated_windows() -> None:
    if sys.platform != "win32":
        return
    try:
        elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        elevated = False
    if not elevated:
        raise PermissionError(
            "Abre esta consola como administrador para que el gateway pueda leer "
            "la clave Ed25519 protegida por ACL/DPAPI."
        )


def main() -> None:
    _require_elevated_windows()
    settings = Settings.from_env()
    data_dir = _service_data_directory()
    if data_dir is not None:
        settings = replace(settings, data_dir=data_dir)
    port = int(os.environ.get("ESHOK_APP_MANAGER_PUBLIC_PORT", str(PUBLIC_GATEWAY_PORT)))
    if not 1 <= port <= 65535 or port == settings.port:
        raise ValueError("El puerto del gateway público debe ser válido y distinto al puerto local.")
    uvicorn.run(
        create_public_license_app(settings),
        host=PUBLIC_GATEWAY_HOST,
        port=port,
        log_level="warning",
        access_log=False,
    )


if __name__ == "__main__":
    main()
