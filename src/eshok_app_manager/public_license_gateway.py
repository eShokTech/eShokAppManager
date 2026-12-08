from __future__ import annotations

import asyncio
import ctypes
import json
import os
import re
import sqlite3
import sys
from dataclasses import replace
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request as URLRequest
from urllib.request import urlopen

import uvicorn
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response

from .api import (
    DeviceRegistrationCreateRequest,
    EnterpriseAccessApprovalDocumentRequest,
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
from .app_updates import AppUpdateError, download_latest_mobile_apk, latest_mobile_release
from .config import Settings
from .database import database, initialize
from .enterprise_identity import EnterpriseIdentityService, register_identity_routes
from .enterprise_licensing import EnterpriseLicenseService
from .key_store import Ed25519KeyStore
from .lectura import MAX_ATTACHMENT_BYTES, LecturaService
from .licensing import LicenseAuthority, LicenseAuthorityError

PUBLIC_GATEWAY_HOST = "127.0.0.1"
PUBLIC_GATEWAY_PORT = 8788


def _service_data_directory() -> Path | None:
    """Resolve the Windows service data directory without a user-profile fallback."""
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

    This gateway does not expose the local administrative API directly. A separate
    allowlisted mobile proxy forwards authenticated operator requests to loopback;
    the local API remains responsible for sessions, roles, validation and auditing.
    The gateway additionally exposes constrained customer-side enterprise activation,
    one-time branch invitation, join and validation endpoints.
    """
    # Explicit Settings remain authoritative for tests and embedded callers.
    config = settings if settings is not None else Settings.from_env()
    if settings is None:
        service_data_dir = _service_data_directory()
        if service_data_dir is not None:
            config = replace(config, data_dir=service_data_dir)

    # Never bootstrap a second authority database when the service path is wrong.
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
    lectura = LecturaService(config.database_path, authority)
    identity = EnterpriseIdentityService(config.database_path, lectura)

    app = FastAPI(
        title="eShok Public License Gateway",
        version="1",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    app.state.lectura_listeners = {}
    register_identity_routes(app, identity)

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
    def health() -> dict[str, object]:
        try:
            with database(config.database_path) as connection:
                connection.execute("SELECT 1 FROM lectura_operations LIMIT 1")
                connection.execute("SELECT 1 FROM lectura_device_cursors LIMIT 1")
        except sqlite3.Error:
            return {
                "status": "degraded",
                "service": "eshok-public-license-gateway",
                "lectura": {"status": "unavailable"},
            }
        return {
            "status": "ok",
            "service": "eshok-public-license-gateway",
            "lectura": {"status": "ready"},
        }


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

    @app.post(
        "/api/v1/device-registrations",
        status_code=201,
    )
    def register_pending_device(
        payload: DeviceRegistrationCreateRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.register_pending_device(
                payload.installation_id,
                payload.device_label,
                payload.device_public_key,
                payload.device_challenge_id,
                payload.device_signature,
                payload.device_metadata,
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
                status_code=409,
                detail={
                    "code": "PRIMARY_DEVICE_RELEASE_REQUIRED",
                    "message": (
                        "El principal solo puede cambiarse mediante la liberación "
                        "administrativa con pago confirmado y auditoría."
                    ),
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

    @app.post("/api/v1/licenses/access-requests/{request_id}/approval-document")
    def get_enterprise_access_approval_document(
        request_id: str,
        payload: EnterpriseAccessApprovalDocumentRequest,
    ) -> dict[str, object]:
        try:
            return enterprise.device_approval_document(
                payload.activation_token, request_id, payload.decision
            )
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
                payload.approval_signature,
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
                payload.activation_token, request_id, payload.approval_pin,
                payload.approval_signature,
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
        except TimeoutError:
            await websocket.close(code=4408, reason="Tiempo de autenticación agotado")
        except LicenseAuthorityError:
            await websocket.close(code=4401, reason="Sesión de dispositivo no autorizada")
        except (RuntimeError, ValueError):
            # A disconnected client may close while the server is sending an event.
            return


    @app.post("/api/v1/lectura/status")
    def lectura_status(payload: dict[str, object]) -> dict[str, object]:
        try:
            return lectura.device_status(
                str(payload.get("activation_token", "")),
                str(payload.get("installation_id", "")),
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
        has_pending_attachment = (
            operation.get("entity_type") == "service.evidence"
            and isinstance(operation.get("payload"), dict)
            and operation["payload"].get("has_file") is True
        ) if isinstance(operation, dict) else False
        if not result["duplicate"] and not has_pending_attachment:
            await notify_lectura(
                str(result["license_id"]), int(result["sequence"]),
                str(result["device_id"]),
            )
        return {key: value for key, value in result.items() if key not in {"license_id", "device_id"}}

    @app.put("/api/v1/lectura/attachments/{operation_id}")
    async def lectura_upload_attachment(operation_id: str, request: Request) -> dict[str, object]:
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_ATTACHMENT_BYTES:
                    raise HTTPException(status_code=413, detail={
                        "code": "ATTACHMENT_TOO_LARGE",
                        "message": "El archivo supera el límite de 20 MB.",
                    })
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Content-Length inválido.") from exc

        chunks: list[bytes] = []
        received = 0
        async for chunk in request.stream():
            received += len(chunk)
            if received > MAX_ATTACHMENT_BYTES:
                raise HTTPException(status_code=413, detail={
                    "code": "ATTACHMENT_TOO_LARGE",
                    "message": "El archivo supera el límite de 20 MB.",
                })
            chunks.append(chunk)

        try:
            result = lectura.store_attachment(
                activation_token=request.headers.get("x-activation-token", ""),
                installation_id=request.headers.get("x-installation-id", ""),
                operation_id=operation_id,
                content=b"".join(chunks),
                mime_type=request.headers.get("content-type", "application/octet-stream").split(";", 1)[0].strip().lower(),
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc

        # Notify again on an idempotent retry too. The first upload may
        # have completed while the HTTP response was lost.
        await notify_lectura(
            str(result["license_id"]),
            int(result["sequence"]),
            str(result["device_id"]),
        )
        return {
            key: value for key, value in result.items()
            if key not in {"license_id", "device_id"}
        }

    @app.get("/api/v1/lectura/attachments/{operation_id}")
    def lectura_download_attachment(operation_id: str, request: Request) -> Response:
        try:
            content, metadata = lectura.read_attachment(
                activation_token=request.headers.get("x-activation-token", ""),
                installation_id=request.headers.get("x-installation-id", ""),
                operation_id=operation_id,
            )
        except LicenseAuthorityError as exc:
            raise raise_authority_error(exc) from exc
        from urllib.parse import quote

        return Response(
            content=content,
            media_type=metadata["mime_type"],
            headers={
                "Cache-Control": "no-store",
                "X-Content-SHA256": str(metadata["sha256"]),
                "X-File-Size": str(metadata["file_size"]),
                "X-File-Name": quote(str(metadata["file_name"]), safe=""),
                "Content-Disposition": "attachment",
            },
        )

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


    # Remote operator API: a narrow authenticated proxy to the existing local API.
    # The local API remains bound to loopback; all authorization and audit checks
    # continue to be enforced by its existing session/role dependencies.
    _ADMIN_PATHS = (
        re.compile(r"auth/(session|me|change-pin)\Z"),
        re.compile(r"server/status\Z"),
        re.compile(r"products\Z"),
        re.compile(r"license-profiles\Z"),
        re.compile(r"license-profiles/[A-Za-z0-9_-]+\Z"),
        re.compile(r"device-registrations\Z"),
        re.compile(r"device-registrations/[A-Za-z0-9_-]+/reject\Z"),
        re.compile(r"licenses\Z"),
        re.compile(r"licenses/invitations\Z"),
        re.compile(r"licenses/[A-Za-z0-9_-]+(?:/(?:renew|revoke|release|reissue-key|reveal-key))?\Z"),
        re.compile(r"licenses/[A-Za-z0-9_-]+/branches/[A-Za-z0-9_-]+/revoke\Z"),
        re.compile(r"licenses/[A-Za-z0-9_-]+/devices/[A-Za-z0-9_-]+/(?:revoke|release-primary)\Z"),
        re.compile(r"admin/(?:dashboard|events)\Z"),
    )

    @app.api_route(
        "/api/v1/mobile/admin/{admin_path:path}",
        methods=["GET", "POST", "DELETE"],
    )
    async def mobile_admin_proxy(admin_path: str, request: Request) -> Response:
        normalized = admin_path.strip("/")
        if not normalized or not any(pattern.fullmatch(normalized) for pattern in _ADMIN_PATHS):
            raise HTTPException(status_code=404, detail="Operación administrativa no disponible.")
        if request.method not in {"GET", "POST", "DELETE"}:
            raise HTTPException(status_code=405, detail="Método no permitido.")
        # The mobile console may select a desktop-managed profile when issuing
        # a license, but must never create or edit commercial profile policy.
        if (
            (normalized == "license-profiles" or normalized.startswith("license-profiles/"))
            and request.method != "GET"
        ):
            raise HTTPException(
                status_code=405,
                detail="Los perfiles solo se pueden administrar desde App Manager de escritorio.",
            )
        # Never accept absolute URLs, encoded separators, or caller-controlled hosts.
        if "%" in normalized or ".." in normalized or "\\" in normalized:
            raise HTTPException(status_code=400, detail="Ruta administrativa inválida.")
        query = urlencode(list(request.query_params.multi_items()))
        target = f"http://127.0.0.1:{config.port}/api/v1/{normalized}"
        if query:
            target = f"{target}?{query}"
        headers = {"Accept": "application/json"}
        authorization = request.headers.get("authorization")
        if authorization:
            headers["Authorization"] = authorization
        content_type = request.headers.get("content-type")
        if content_type:
            headers["Content-Type"] = content_type
        body = await request.body()
        outgoing = URLRequest(target, data=body or None, headers=headers, method=request.method)
        if len(body) > 1_048_576:
            raise HTTPException(status_code=413, detail="Solicitud administrativa demasiado grande.")

        def forward() -> tuple[int, str, bytes]:
            try:
                with urlopen(outgoing, timeout=12) as upstream:
                    return (
                        upstream.status,
                        upstream.headers.get("Content-Type", "application/json"),
                        upstream.read(),
                    )
            except HTTPError as exc:
                return (
                    exc.code,
                    exc.headers.get("Content-Type", "application/json"),
                    exc.read(),
                )

        try:
            upstream_status, response_type, payload = await asyncio.to_thread(forward)
            return Response(
                content=payload,
                status_code=upstream_status,
                media_type=response_type.split(";")[0],
            )
        except (URLError, TimeoutError, OSError) as exc:
            raise HTTPException(
                status_code=503,
                detail="El servicio administrativo local no está disponible.",
            ) from exc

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
