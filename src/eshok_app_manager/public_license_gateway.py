from __future__ import annotations

import ctypes
import os
import sys
from dataclasses import replace
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

from .api import (
    EnterpriseInvitationRequest,
    EnterpriseJoinRequest,
    EnterprisePrimaryActivationRequest,
    EnterpriseVerifyRequest,
    LicenseChallengeRequest,
    LicenseKeyActivationRequest,
    LicenseValidationRequest,
)
from .app_updates import AppUpdateError, download_latest_mobile_apk, latest_mobile_release
from .config import Settings
from .database import initialize
from .enterprise_licensing import EnterpriseLicenseService
from .key_store import Ed25519KeyStore
from .lectura import LecturaService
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

    initialize(config.database_path)
    authority = LicenseAuthority(
        config.database_path,
        key_store or Ed25519KeyStore(config.data_dir / "keys"),
    )
    enterprise = EnterpriseLicenseService(config.database_path, authority)
    lectura = LecturaService(config.database_path, authority)

    app = FastAPI(
        title="eShok Public License Gateway",
        version="1",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    app.state.lectura_listeners = {}

    async def notify_lectura(license_id: str, sequence: int, origin_device_id: str) -> None:
        listeners = list(app.state.lectura_listeners.get(license_id, set()))
        stale = []
        for listener in listeners:
            try:
                await listener.send_json({
                    "type": "noise", "sequence": sequence,
                    "origin_device_id": origin_device_id,
                })
            except (RuntimeError, OSError, WebSocketDisconnect):
                stale.append(listener)
        for listener in stale:
            app.state.lectura_listeners.get(license_id, set()).discard(listener)

    def raise_authority_error(exc: LicenseAuthorityError) -> HTTPException:
        return HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
        )

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "eshok-public-license-gateway"}


    @app.get("/api/v1/apps/eshokfix/updates/latest")
    def latest_eshokfix_update() -> dict[str, object]:
        if not config.github_token:
            raise HTTPException(
                status_code=503,
                detail="App Manager no tiene configurado el token de lectura de GitHub.",
            )
        try:
            return latest_mobile_release(config.github_token)
        except AppUpdateError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.get("/api/v1/apps/eshokfix/updates/latest/apk")
    def download_eshokfix_update() -> FileResponse:
        if not config.github_token:
            raise HTTPException(
                status_code=503,
                detail="App Manager no tiene configurado el token de lectura de GitHub.",
            )
        apk_path = config.data_dir / "updates" / "eShokFix-Mobile-release.apk"
        try:
            download_latest_mobile_apk(config.github_token, apk_path)
        except AppUpdateError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return FileResponse(
            apk_path,
            media_type="application/vnd.android.package-archive",
            filename="eShokFix-Mobile-release.apk",
            headers={"Cache-Control": "no-store"},
        )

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

    @app.post("/api/v1/lectura/operations")
    async def lectura_push(payload: dict[str, object]) -> dict[str, object]:
        try:
            operation = payload.get("operation")
            result = lectura.push_operation(
                activation_token=str(payload.get("activation_token", "")),
                installation_id=str(payload.get("installation_id", "")),
                operation=operation if isinstance(operation, dict) else {},
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc
        if not result["duplicate"]:
            await notify_lectura(
                str(result["license_id"]), int(result["sequence"]),
                str(result["device_id"]),
            )
        return {key: value for key, value in result.items() if key not in {"license_id", "device_id"}}

    @app.post("/api/v1/lectura/changes")
    def lectura_pull(payload: dict[str, object]) -> dict[str, object]:
        try:
            after = int(payload.get("after", 0))
            limit = int(payload.get("limit", 200))
            return lectura.pull_changes(
                str(payload.get("activation_token", "")),
                str(payload.get("installation_id", "")),
                after=after,
                limit=limit,
            )
        except (ValueError, TypeError) as exc:
            raise HTTPException(
                status_code=422,
                detail={"code": "INVALID_CURSOR", "message": "El cursor y el límite deben ser enteros."},
            ) from exc
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

    @app.websocket("/api/v1/lectura/listen")
    async def lectura_listen(websocket: WebSocket) -> None:
        await websocket.accept()
        registered_license = None
        try:
            credentials = await websocket.receive_json()
            if not isinstance(credentials, dict):
                raise LicenseAuthorityError(
                    401, "INVALID_ACTIVATION", "El primer mensaje debe contener las credenciales."
                )
            device = lectura.authorize_device(
                str(credentials.get("activation_token", "")),
                str(credentials.get("installation_id", "")),
            )
            registered_license = str(device["license_id"])
            listeners = app.state.lectura_listeners.setdefault(registered_license, set())
            listeners.add(websocket)
            await websocket.send_json({"type": "ready", "service": "lectura-eshok"})
            while True:
                message = await websocket.receive_text()
                if message == "ping":
                    await websocket.send_text("pong")
        except WebSocketDisconnect:
            pass
        except LicenseAuthorityError as exc:
            await websocket.send_json({
                "type": "error", "code": exc.code, "message": exc.message,
            })
            await websocket.close(code=4401)
        except (ValueError, TypeError):
            await websocket.send_json({
                "type": "error", "code": "INVALID_MESSAGE",
                "message": "El primer mensaje debe ser JSON con credenciales válidas.",
            })
            await websocket.close(code=4400)
        finally:
            if registered_license is not None:
                app.state.lectura_listeners.get(registered_license, set()).discard(websocket)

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
