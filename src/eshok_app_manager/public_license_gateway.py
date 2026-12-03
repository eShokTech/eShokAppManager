from __future__ import annotations

import asyncio
import ctypes
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect

from .api import (
    EnterpriseAccessDecisionRequest,
    EnterpriseAccessStatusRequest,
    EnterpriseDeviceAccessRequest,
    EnterpriseDeviceChallengeRequest,
    EnterprisePendingRequestsRequest,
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
    """Resolve the Windows service data directory without a user-profile fallback.

    An explicit ESHOK_APP_MANAGER_DATA value is an intentional operator choice.
    Otherwise, Windows must have a valid service registry value. Missing or
    malformed service configuration is fatal rather than selecting LocalSystem's
    or an elevated administrator's default profile.
    """
    if sys.platform != "win32" or "ESHOK_APP_MANAGER_DATA" in os.environ:
        return None

    import winreg

    registry_path = r"SYSTEM\CurrentControlSet\Services\eShokAppManager\Parameters"
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            registry_path,
            0,
            winreg.KEY_QUERY_VALUE,
        ) as key:
            value, value_type = winreg.QueryValueEx(key, "DataDirectory")
    except OSError as exc:
        raise RuntimeError(
            "No se pudo leer DataDirectory del servicio eShokAppManager. "
            "No se utilizará una carpeta de datos alternativa."
        ) from exc

    if value_type != winreg.REG_SZ or not isinstance(value, str) or not value.strip():
        raise RuntimeError(
            "DataDirectory del servicio eShokAppManager está vacío o no es REG_SZ."
        )

    data_directory = Path(value)
    if not data_directory.is_absolute():
        raise RuntimeError("DataDirectory del servicio debe ser una ruta absoluta.")
    return data_directory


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
    # Explicit Settings are used by tests/embedded callers and must remain
    # authoritative. The executable entry point resolves the service registry
    # before passing Settings here.
    config = settings if settings is not None else Settings.from_env()
    if settings is None:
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

    @app.post("/api/v1/device-identity/challenges")
    def create_device_identity_challenge(
        payload: EnterpriseDeviceChallengeRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.issue_device_challenge(
                payload.installation_id,
                payload.device_public_key,
                payload.purpose,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/activate-primary")
    def activate_enterprise_primary(
        payload: EnterprisePrimaryActivationRequest,
    ) -> dict[str, object]:
        if not all((
            payload.device_public_key,
            payload.device_challenge_id,
            payload.device_signature,
        )):
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "DEVICE_PROOF_REQUIRED",
                    "message": "El alta principal requiere identidad del dispositivo y PIN de aprobación.",
                },
            )
        if payload.recover_existing:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "ADMIN_RECOVERY_REQUIRED",
                    "message": "El reemplazo del equipo principal requiere autorización administrativa.",
                },
            )
        try:
            return enterprise.activate_primary(
                payload.product_code,
                payload.license_key,
                payload.installation_id,
                payload.device_label,
                payload.branch_name,
                payload.recover_existing,
                payload.device_public_key,
                payload.device_challenge_id,
                payload.device_signature,
                payload.device_metadata,
                payload.approval_pin,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests")
    def request_enterprise_device_access(
        payload: EnterpriseDeviceAccessRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.request_device_access(
                payload.product_code,
                payload.license_key,
                payload.installation_id,
                payload.device_label,
                payload.branch_name,
                payload.device_public_key,
                payload.device_challenge_id,
                payload.device_signature,
                payload.device_metadata,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests/pending")
    def list_enterprise_access_requests(
        payload: EnterprisePendingRequestsRequest,
    ) -> dict[str, object]:
        try:
            return {
                "requests": enterprise.list_pending_access_requests(payload.activation_token),
                "branches": enterprise.list_approvable_branches(payload.activation_token),
            }
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests/{request_id}/approve")
    def approve_enterprise_access_request(
        request_id: str,
        payload: EnterpriseAccessDecisionRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.approve_device_access(
                payload.activation_token,
                request_id,
                payload.approval_pin,
                payload.target_branch_id,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests/{request_id}/reject")
    def reject_enterprise_access_request(
        request_id: str,
        payload: EnterpriseAccessDecisionRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.reject_device_access(
                payload.activation_token, request_id, payload.approval_pin
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests/{request_id}/status")
    def check_enterprise_access_request(
        request_id: str,
        payload: EnterpriseAccessStatusRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.check_device_access_request(
                request_id, payload.request_secret
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.post("/api/v1/licenses/verify")
    def verify_enterprise_device(
        payload: EnterpriseVerifyRequest,
    ) -> dict[str, object]:
        if not all((
            payload.device_public_key,
            payload.device_challenge_id,
            payload.device_signature,
        )):
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "DEVICE_PROOF_REQUIRED",
                    "message": "La validación remota requiere demostrar la identidad del equipo.",
                },
            )
        try:
            return enterprise.verify(
                payload.activation_token,
                payload.installation_id,
                payload.device_public_key,
                payload.device_challenge_id,
                payload.device_signature,
                payload.device_metadata,
                require_device_proof=True,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.websocket("/api/v1/live/primary")
    async def primary_live_notifications(websocket: WebSocket) -> None:
        """Push pending primary-device access requests over the existing HTTPS tunnel."""
        await websocket.accept()
        try:
            authentication = await asyncio.wait_for(
                websocket.receive_json(),
                timeout=10,
            )
            activation_token = (
                authentication.get("activation_token")
                if isinstance(authentication, dict)
                else None
            )
            if not isinstance(activation_token, str) or len(activation_token) < 32:
                await websocket.close(code=4401, reason="Autenticación requerida")
                return

            pending = enterprise.list_pending_access_requests(activation_token)
            branches = enterprise.list_approvable_branches(activation_token)
            snapshot = json.dumps(
                {"requests": pending, "branches": branches},
                ensure_ascii=False,
                sort_keys=True,
            )
            await websocket.send_json({
                "type": "ready",
                "requests": pending,
                "branches": branches,
            })

            while True:
                await asyncio.sleep(2)
                pending = enterprise.list_pending_access_requests(activation_token)
                branches = enterprise.list_approvable_branches(activation_token)
                current_snapshot = json.dumps(
                    {"requests": pending, "branches": branches},
                    ensure_ascii=False,
                    sort_keys=True,
                )
                if current_snapshot != snapshot:
                    snapshot = current_snapshot
                    await websocket.send_json({
                        "type": "access_requests_changed",
                        "requests": pending,
                        "branches": branches,
                    })
        except WebSocketDisconnect:
            return
        except asyncio.TimeoutError:
            await websocket.close(code=4408, reason="Tiempo de autenticación agotado")
        except LicenseAuthorityError:
            await websocket.close(code=4401, reason="Sesión de dispositivo no autorizada")
        except (RuntimeError, ValueError):
            # A disconnected client may close while the server is sending an event.
            return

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
