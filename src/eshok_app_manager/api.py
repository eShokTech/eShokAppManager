from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import __version__
from .app_updates import (
    AppUpdateError,
    download_latest_mobile_apk,
    download_mobile_release_apk,
    latest_mobile_release,
    list_mobile_releases,
)
from .config import Settings
from .database import database, initialize
from .enterprise_licensing import EnterpriseLicenseService, public_gateway_url
from .key_store import Ed25519KeyStore
from .licensing import LicenseAuthority, LicenseAuthorityError, iso
from .security import hash_pin, hash_token, issue_token, verify_pin

MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_MINUTES = 15


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    pin: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class AccountView(BaseModel):
    id: str
    username: str
    role: str


class ProductCreateRequest(BaseModel):
    code: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]+$")
    name: str = Field(min_length=1, max_length=120)
    offline_grace_days: int = Field(default=7, ge=0, le=30)


class LicenseProfileCreateRequest(BaseModel):
    product_code: str = Field(min_length=2, max_length=64)
    code: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    license_mode: str = Field(pattern=r"^(single_device|multi_device|multi_branch|custom|standard)$")
    max_branches: int = Field(default=1, ge=1, le=100)
    max_devices_total: int = Field(default=1, ge=1, le=100)
    max_devices_per_branch: int = Field(default=1, ge=1, le=100)
    permissions: list[str] = Field(default_factory=lambda: ["use", "updates"], max_length=50)
    features: list[str] = Field(default_factory=list, max_length=50)


class LicenseProfileUpdateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    license_mode: str = Field(pattern=r"^(single_device|multi_device|multi_branch|custom|standard)$")
    max_branches: int = Field(default=1, ge=1, le=100)
    max_devices_total: int = Field(default=1, ge=1, le=100)
    max_devices_per_branch: int = Field(default=1, ge=1, le=100)
    permissions: list[str] = Field(default_factory=lambda: ["use", "updates"], max_length=50)
    features: list[str] = Field(default_factory=list, max_length=50)
    status: str = Field(default="active", pattern=r"^(active|disabled)$")


class LicenseConfigurationOverride(BaseModel):
    license_mode: str = Field(pattern=r"^(single_device|multi_device|multi_branch|custom|standard)$")
    max_branches: int = Field(ge=1, le=100)
    max_devices_total: int = Field(ge=1, le=100)
    max_devices_per_branch: int = Field(ge=1, le=100)
    permissions: list[str] = Field(default_factory=list, max_length=50)
    features: list[str] = Field(default_factory=list, max_length=50)


class OrganizationCreateRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=160)
    responsible_name: str = Field(default="", max_length=160)
    contact: str = Field(default="", max_length=200)


class OrganizationUpdateRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=160)
    responsible_name: str = Field(default="", max_length=160)
    contact: str = Field(default="", max_length=200)
    status: str = Field(default="active", pattern=r"^(active|disabled)$")


class LicenseCreateRequest(BaseModel):
    product_code: str = Field(min_length=2, max_length=64)
    organization_id: str | None = Field(default=None, min_length=36, max_length=36)
    subject: str = Field(default="Sin etiqueta", max_length=160)
    sale_note: str = Field(default="", max_length=2000)
    payment_confirmed: bool = False
    max_activations: int = Field(default=1, ge=1, le=100)
    permissions: list[str] = Field(default_factory=lambda: ["use", "updates"], max_length=50)
    not_before: datetime | None = None
    expires_at: datetime | None = None
    branch_limit: int = Field(default=1, ge=1, le=100)
    devices_per_branch: int = Field(default=1, ge=1, le=100)
    device_code: str | None = Field(
        default=None,
        min_length=24,
        max_length=24,
        pattern=r"^EQ-[A-Fa-f0-9]{10}-[A-Fa-f0-9]{10}$",
    )
    license_profile_id: str | None = Field(default=None, min_length=1, max_length=64)
    profile_configuration: LicenseConfigurationOverride | None = None


class LicenseActivationRequest(BaseModel):
    activation_code: str = Field(min_length=16, max_length=128)
    installation_id: str = Field(min_length=1, max_length=128)
    device_label: str | None = Field(default=None, max_length=120)


class LicenseKeyActivationRequest(BaseModel):
    product_code: str = Field(min_length=2, max_length=64)
    license_key: str = Field(min_length=16, max_length=64)
    installation_id: str = Field(min_length=1, max_length=128)
    device_label: str | None = Field(default=None, max_length=120)


class LicenseChallengeRequest(BaseModel):
    nonce: str = Field(min_length=32, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")


class LicenseValidationRequest(BaseModel):
    activation_token: str = Field(min_length=20, max_length=256)


class EnterpriseDeviceChallengeRequest(BaseModel):
    installation_id: str = Field(min_length=1, max_length=128)
    device_public_key: str = Field(min_length=80, max_length=4096)
    purpose: str = Field(
        pattern=r"^(primary_activation|access_request|device_validation|device_pre_registration)$"
    )


class DeviceRegistrationCreateRequest(BaseModel):
    installation_id: str = Field(min_length=1, max_length=128)
    device_label: str = Field(min_length=1, max_length=120)
    device_public_key: str = Field(min_length=80, max_length=4096)
    device_challenge_id: str = Field(min_length=1, max_length=64)
    device_signature: str = Field(min_length=80, max_length=256)
    device_metadata: dict[str, Any] = Field(default_factory=dict)


class DeviceRegistrationRejectRequest(BaseModel):
    reason: str = Field(min_length=5, max_length=500)


class EnterprisePrimaryActivationRequest(BaseModel):
    product_code: str = Field(default="eshokfix", min_length=2, max_length=64)
    license_key: str = Field(min_length=16, max_length=64)
    installation_id: str = Field(min_length=1, max_length=128)
    device_label: str = Field(default="Dispositivo principal", max_length=120)
    branch_name: str = Field(default="Sucursal principal", min_length=1, max_length=120)
    recover_existing: bool = False
    device_public_key: str | None = Field(default=None, min_length=80, max_length=4096)
    device_challenge_id: str | None = Field(default=None, max_length=64)
    device_signature: str | None = Field(default=None, min_length=80, max_length=256)
    device_metadata: dict[str, Any] = Field(default_factory=dict)
    approval_pin: str | None = Field(default=None, min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class EnterpriseDeviceAccessRequest(BaseModel):
    product_code: str = Field(default="eshokfix", min_length=2, max_length=64)
    license_key: str = Field(min_length=16, max_length=64)
    installation_id: str = Field(min_length=1, max_length=128)
    device_label: str = Field(default="Dispositivo", max_length=120)
    branch_name: str = Field(default="Sucursal secundaria", min_length=1, max_length=120)
    device_public_key: str = Field(min_length=80, max_length=4096)
    device_challenge_id: str = Field(min_length=1, max_length=64)
    device_signature: str = Field(min_length=80, max_length=256)
    device_metadata: dict[str, Any] = Field(default_factory=dict)


class EnterprisePendingRequestsRequest(BaseModel):
    activation_token: str = Field(min_length=32, max_length=256)


class EnterpriseAccessApprovalDocumentRequest(BaseModel):
    activation_token: str = Field(min_length=32, max_length=256)
    decision: str = Field(pattern=r"^(approve|reject)$")


class EnterpriseAccessDecisionRequest(BaseModel):
    activation_token: str = Field(min_length=32, max_length=256)
    approval_pin: str | None = Field(default=None, min_length=6, max_length=6, pattern=r"^[0-9]{6}$")
    approval_signature: str | None = Field(default=None, min_length=80, max_length=256)
    target_branch_id: str | None = Field(default=None, max_length=64)


class EnterpriseAccessStatusRequest(BaseModel):
    request_secret: str = Field(min_length=32, max_length=256)


class EnterpriseInvitationRequest(BaseModel):
    activation_token: str = Field(min_length=32, max_length=256)
    branch_name: str = Field(default="Sucursal secundaria", max_length=120)
    branch_id: str | None = Field(default=None, max_length=64)
    expires_hours: int = Field(default=24, ge=1, le=72)


class EnterpriseJoinRequest(BaseModel):
    invitation_code: str = Field(min_length=20, max_length=64)
    installation_id: str = Field(min_length=1, max_length=128)
    device_label: str = Field(default="Dispositivo", max_length=120)


class EnterpriseVerifyRequest(BaseModel):
    activation_token: str = Field(min_length=32, max_length=256)
    installation_id: str = Field(min_length=1, max_length=128)
    device_public_key: str | None = Field(default=None, min_length=80, max_length=4096)
    device_challenge_id: str | None = Field(default=None, max_length=64)
    device_signature: str | None = Field(default=None, min_length=80, max_length=256)
    device_metadata: dict[str, Any] = Field(default_factory=dict)


class EnterpriseRevokeRequest(BaseModel):
    reason: str = Field(default="", max_length=500)


class EnterprisePrimaryDeviceReleaseRequest(BaseModel):
    payment_confirmed: bool
    payment_reference: str = Field(min_length=3, max_length=160)
    reason: str = Field(min_length=5, max_length=500)
    pin: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class LicenseRenewRequest(BaseModel):
    expires_at: datetime

class RevealLicenseKeyRequest(BaseModel):
    pin: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class PinChangeRequest(BaseModel):
    current_pin: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")
    new_pin: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class LicenseReleaseRequest(BaseModel):
    reason: str = Field(min_length=5, max_length=500)


class LicenseDeleteRequest(BaseModel):
    confirm: bool
    reason: str = Field(min_length=5, max_length=500)


class LicenseRevokeRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso_datetime(value: datetime) -> str:
    return value.isoformat()


def create_app(
    settings: Settings | None = None,
    key_store: Ed25519KeyStore | None = None,
) -> FastAPI:
    config = settings or Settings.from_env()
    initialize(config.database_path)
    app = FastAPI(
        title="eShok App Manager",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = config
    app.state.license_authority = LicenseAuthority(
        config.database_path,
        key_store or Ed25519KeyStore(config.data_dir / "keys"),
    )
    app.state.enterprise_licenses = EnterpriseLicenseService(
        config.database_path,
        app.state.license_authority,
    )

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "eshok-app-manager"}

    @app.get("/api/v1/apps/eshokfix/updates/latest")
    def latest_eshokfix_update() -> dict[str, Any]:
        if not config.github_token:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Falta configurar el acceso de solo lectura a las publicaciones privadas.",
            )
        try:
            return latest_mobile_release(config.github_token)
        except AppUpdateError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.get("/api/v1/apps/eshokfix/updates/latest/apk")
    def download_eshokfix_update() -> FileResponse:
        if not config.github_token:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Falta configurar el acceso de solo lectura a las publicaciones privadas.",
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

    def current_account(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Autenticación requerida",
            )
        token = authorization.removeprefix("Bearer ").strip()
        if not token or len(token) > 512:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sesión inválida",
            )
        now = iso_datetime(utc_now())
        with database(config.database_path) as connection:
            row = connection.execute(
                """SELECT a.id, a.username, a.role
                   FROM sessions s JOIN accounts a ON a.id = s.account_id
                   WHERE s.token_hash = ? AND s.expires_at > ?""",
                (hash_token(token), now),
            ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sesión inválida o vencida",
            )
        return dict(row)

    def administrator(
        account: dict[str, Any] = Depends(current_account),  # noqa: B008
    ) -> dict[str, Any]:
        if account["role"] not in {"owner", "admin"}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Se requiere una cuenta administradora.",
            )
        return account


    def _import_mobile_release(release: dict[str, Any], account: dict[str, Any]) -> dict[str, Any]:
        tag_name = str(release["tag_name"])
        release_id = str(uuid.uuid4())
        apk_path = config.data_dir / "updates" / "releases" / f"{release_id}.apk"
        try:
            download_mobile_release_apk(
                config.github_token or "",
                str(release["asset_api_url"]),
                int(release["asset_size"]),
                apk_path,
            )
        except AppUpdateError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()
        imported_at = iso_datetime(utc_now())
        with database(config.database_path) as connection:
            existing = connection.execute(
                "SELECT * FROM app_update_releases WHERE tag_name = ?",
                (tag_name,),
            ).fetchone()
            if existing is not None:
                apk_path.unlink(missing_ok=True)
                return dict(existing)
            connection.execute(
                """INSERT INTO app_update_releases
                   (id, tag_name, version, version_code, asset_size, asset_api_url,
                    release_notes, sha256, status, imported_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)""",
                (
                    release_id,
                    tag_name,
                    str(release["version"]),
                    int(release["version_code"]),
                    int(release["asset_size"]),
                    str(release["asset_api_url"]),
                    str(release.get("release_notes") or ""),
                    digest,
                    imported_at,
                ),
            )
            connection.execute(
                """INSERT INTO license_events
                   (id, license_id, event_type, actor, details_json, created_at)
                   VALUES (?, NULL, 'app.update.imported', ?, ?, ?)""",
                (
                    str(uuid.uuid4()),
                    account["username"],
                    json.dumps(
                        {"release_id": release_id, "tag_name": tag_name,
                         "version": release["version"], "sha256": digest},
                        ensure_ascii=False,
                    ),
                    imported_at,
                ),
            )
            row = connection.execute(
                "SELECT * FROM app_update_releases WHERE id = ?",
                (release_id,),
            ).fetchone()
        return dict(row)

    @app.get("/api/v1/apps/eshokfix/updates/releases/sources")
    def list_eshokfix_update_sources(
        _account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> list[dict[str, Any]]:
        if not config.github_token:
            raise HTTPException(
                status_code=503,
                detail="Falta configurar el token de lectura de GitHub en App Manager.",
            )
        try:
            return list_mobile_releases(config.github_token)
        except AppUpdateError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.get("/api/v1/apps/eshokfix/updates/releases")
    def list_eshokfix_update_releases(
        _account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> list[dict[str, Any]]:
        with database(config.database_path) as connection:
            rows = connection.execute(
                """SELECT r.*,
                          (SELECT COUNT(*) FROM app_update_assignments a
                           WHERE a.release_id = r.id AND a.is_active = 1) AS active_assignments
                   FROM app_update_releases r
                   ORDER BY r.version_code DESC"""
            ).fetchall()
        return [dict(row) for row in rows]

    @app.post("/api/v1/apps/eshokfix/updates/releases/import-latest")
    def import_latest_eshokfix_release(
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        if not config.github_token:
            raise HTTPException(
                status_code=503,
                detail="Falta configurar el token de lectura de GitHub en App Manager.",
            )
        try:
            releases = list_mobile_releases(config.github_token)
        except AppUpdateError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        if not releases:
            raise HTTPException(status_code=404, detail="No hay APKs válidos publicados en GitHub.")
        return _import_mobile_release(releases[0], account)

    @app.post("/api/v1/apps/eshokfix/updates/releases/import")
    def import_selected_eshokfix_release(
        payload: dict[str, Any],
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        if not config.github_token:
            raise HTTPException(status_code=503, detail="Falta configurar el token de lectura de GitHub.")
        tag_name = str(payload.get("tag_name") or "").strip()
        try:
            releases = list_mobile_releases(config.github_token)
        except AppUpdateError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        selected = next((item for item in releases if item["tag_name"] == tag_name), None)
        if selected is None:
            raise HTTPException(status_code=404, detail="No se encontró una publicación válida con esa etiqueta.")
        return _import_mobile_release(selected, account)

    @app.post("/api/v1/apps/eshokfix/updates/releases/{release_id}/archive")
    def archive_eshokfix_release(
        release_id: str,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        now = iso_datetime(utc_now())
        with database(config.database_path) as connection:
            row = connection.execute(
                "SELECT id, tag_name, status FROM app_update_releases WHERE id = ?",
                (release_id,),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Versión no encontrada.")
            connection.execute(
                "UPDATE app_update_releases SET status = 'archived', archived_at = ? WHERE id = ?",
                (now, release_id),
            )
            connection.execute(
                """UPDATE app_update_assignments
                   SET is_active = 0, ended_at = ?
                   WHERE release_id = ? AND is_active = 1""",
                (now, release_id),
            )
            connection.execute(
                """INSERT INTO license_events
                   (id, license_id, event_type, actor, details_json, created_at)
                   VALUES (?, NULL, 'app.update.archived', ?, ?, ?)""",
                (str(uuid.uuid4()), account["username"],
                 json.dumps({"release_id": release_id, "tag_name": row["tag_name"]}),
                 now),
            )
        return {"id": release_id, "status": "archived"}

    @app.post("/api/v1/apps/eshokfix/updates/releases/{release_id}/restore")
    def restore_eshokfix_release(
        release_id: str,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        now = iso_datetime(utc_now())
        with database(config.database_path) as connection:
            row = connection.execute(
                "SELECT id, tag_name FROM app_update_releases WHERE id = ?",
                (release_id,),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Versión no encontrada.")
            connection.execute(
                """UPDATE app_update_releases
                   SET status = 'active', archived_at = NULL
                   WHERE id = ?""",
                (release_id,),
            )
            connection.execute(
                """INSERT INTO license_events
                   (id, license_id, event_type, actor, details_json, created_at)
                   VALUES (?, NULL, 'app.update.restored', ?, ?, ?)""",
                (
                    str(uuid.uuid4()),
                    account["username"],
                    json.dumps({"release_id": release_id, "tag_name": row["tag_name"]}),
                    now,
                ),
            )
        return {"id": release_id, "status": "active"}

    @app.get("/api/v1/apps/eshokfix/updates/targets")
    def list_eshokfix_update_targets(
        _account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        with database(config.database_path) as connection:
            licenses = connection.execute(
                """SELECT id, subject FROM licenses
                   WHERE revoked_at IS NULL ORDER BY subject COLLATE NOCASE"""
            ).fetchall()
            devices = connection.execute(
                """SELECT d.id, d.device_label, d.license_id, b.name AS branch_name,
                          l.subject
                   FROM license_devices d
                   JOIN license_branches b ON b.id = d.branch_id
                   JOIN licenses l ON l.id = d.license_id
                   JOIN products p ON p.id = l.product_id
                   WHERE d.revoked_at IS NULL AND b.status = 'active'
                     AND l.revoked_at IS NULL AND p.status = 'active'
                   ORDER BY l.subject COLLATE NOCASE, b.name COLLATE NOCASE, d.device_label"""
            ).fetchall()
            groups = connection.execute(
                "SELECT id, name FROM app_update_groups WHERE archived_at IS NULL ORDER BY name COLLATE NOCASE"
            ).fetchall()
        return {
            "licenses": [dict(row) for row in licenses],
            "devices": [dict(row) for row in devices],
            "groups": [dict(row) for row in groups],
        }

    @app.get("/api/v1/apps/eshokfix/updates/assignments")
    def list_eshokfix_update_assignments(
        _account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> list[dict[str, Any]]:
        with database(config.database_path) as connection:
            rows = connection.execute(
                """SELECT a.*, r.tag_name, r.version, r.version_code,
                          CASE a.target_type
                            WHEN 'global' THEN 'Todos los dispositivos'
                            WHEN 'license' THEN COALESCE((SELECT l.subject FROM licenses l WHERE l.id = a.target_id), a.target_id)
                            WHEN 'device' THEN COALESCE((SELECT d.device_label FROM license_devices d WHERE d.id = a.target_id), a.target_id)
                            WHEN 'group' THEN COALESCE((SELECT g.name FROM app_update_groups g WHERE g.id = a.target_id), a.target_id)
                          END AS target_label
                   FROM app_update_assignments a
                   JOIN app_update_releases r ON r.id = a.release_id
                   ORDER BY a.is_active DESC, a.created_at DESC"""
            ).fetchall()
        return [dict(row) for row in rows]

    @app.post("/api/v1/apps/eshokfix/updates/assignments")
    def create_eshokfix_update_assignment(
        payload: dict[str, Any],
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        release_id = str(payload.get("release_id") or "").strip()
        target_type = str(payload.get("target_type") or "").strip().lower()
        target_id = str(payload.get("target_id") or "").strip()
        if target_type not in {"global", "license", "device", "group"}:
            raise HTTPException(status_code=422, detail="El destino de la asignación no es válido.")
        if target_type == "global":
            target_id = ""
        elif not target_id:
            raise HTTPException(status_code=422, detail="Selecciona el destino de la asignación.")
        now = iso_datetime(utc_now())
        assignment_id = str(uuid.uuid4())
        with database(config.database_path) as connection:
            release = connection.execute(
                "SELECT id, status FROM app_update_releases WHERE id = ?",
                (release_id,),
            ).fetchone()
            if release is None:
                raise HTTPException(status_code=404, detail="Versión no encontrada.")
            if release["status"] != "active":
                raise HTTPException(status_code=409, detail="No puedes asignar una versión archivada.")
            if target_type == "license":
                exists = connection.execute(
                    "SELECT 1 FROM licenses WHERE id = ? AND revoked_at IS NULL",
                    (target_id,),
                ).fetchone()
            elif target_type == "device":
                exists = connection.execute(
                    """SELECT 1 FROM license_devices d
                       JOIN license_branches b ON b.id = d.branch_id
                       JOIN licenses l ON l.id = d.license_id
                       WHERE d.id = ? AND d.revoked_at IS NULL
                         AND b.status = 'active' AND l.revoked_at IS NULL""",
                    (target_id,),
                ).fetchone()
            elif target_type == "group":
                exists = connection.execute("SELECT 1 FROM app_update_groups WHERE id = ? AND archived_at IS NULL", (target_id,)).fetchone()
            else:
                exists = True
            if not exists:
                raise HTTPException(status_code=404, detail="El destino seleccionado no existe o está desactivado.")
            connection.execute(
                """UPDATE app_update_assignments
                   SET is_active = 0, ended_at = ?
                   WHERE target_type = ? AND target_id = ? AND is_active = 1""",
                (now, target_type, target_id),
            )
            connection.execute(
                """INSERT INTO app_update_assignments
                   (id, release_id, target_type, target_id, is_active, created_at, created_by)
                   VALUES (?, ?, ?, ?, 1, ?, ?)""",
                (assignment_id, release_id, target_type, target_id, now, account["username"]),
            )
            connection.execute(
                """INSERT INTO license_events
                   (id, license_id, event_type, actor, details_json, created_at)
                   VALUES (?, NULL, 'app.update.assigned', ?, ?, ?)""",
                (str(uuid.uuid4()), account["username"],
                 json.dumps({"assignment_id": assignment_id, "release_id": release_id,
                             "target_type": target_type, "target_id": target_id}),
                 now),
            )
        return {"id": assignment_id, "release_id": release_id, "target_type": target_type,
                "target_id": target_id, "is_active": True}

    @app.delete("/api/v1/apps/eshokfix/updates/assignments/{assignment_id}")
    def retire_eshokfix_update_assignment(
        assignment_id: str,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        now = iso_datetime(utc_now())
        with database(config.database_path) as connection:
            row = connection.execute(
                "SELECT id, release_id, target_type, target_id FROM app_update_assignments WHERE id = ? AND is_active = 1",
                (assignment_id,),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Asignación activa no encontrada.")
            connection.execute(
                "UPDATE app_update_assignments SET is_active = 0, ended_at = ? WHERE id = ?",
                (now, assignment_id),
            )
            connection.execute(
                """INSERT INTO license_events
                   (id, license_id, event_type, actor, details_json, created_at)
                   VALUES (?, NULL, 'app.update.assignment_retired', ?, ?, ?)""",
                (str(uuid.uuid4()), account["username"],
                 json.dumps({"assignment_id": assignment_id, "release_id": row["release_id"],
                             "target_type": row["target_type"], "target_id": row["target_id"]}),
                 now),
            )
        return {"id": assignment_id, "is_active": False}

    @app.post("/api/v1/apps/eshokfix/updates/groups")
    def create_eshokfix_update_group(
        payload: dict[str, Any],
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        name = str(payload.get("name") or "").strip()
        if not name or len(name) > 100:
            raise HTTPException(status_code=422, detail="El nombre del grupo debe tener entre 1 y 100 caracteres.")
        group_id = str(uuid.uuid4())
        now = iso_datetime(utc_now())
        try:
            with database(config.database_path) as connection:
                connection.execute(
                    "INSERT INTO app_update_groups(id, name, created_at) VALUES (?, ?, ?)",
                    (group_id, name, now),
                )
                connection.execute(
                    """INSERT INTO license_events
                       (id, license_id, event_type, actor, details_json, created_at)
                       VALUES (?, NULL, 'app.update.group_created', ?, ?, ?)""",
                    (str(uuid.uuid4()), account["username"],
                     json.dumps({"group_id": group_id, "name": name}, ensure_ascii=False), now),
                )
        except Exception as exc:
            raise HTTPException(status_code=409, detail="Ya existe un grupo con ese nombre.") from exc
        return {"id": group_id, "name": name, "created_at": now}

    @app.post("/api/v1/apps/eshokfix/updates/groups/{group_id}/devices")
    def add_eshokfix_update_group_device(
        group_id: str,
        payload: dict[str, Any],
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        device_id = str(payload.get("device_id") or "").strip()
        if not device_id:
            raise HTTPException(status_code=422, detail="Selecciona un dispositivo.")
        now = iso_datetime(utc_now())
        with database(config.database_path) as connection:
            group = connection.execute(
                "SELECT id FROM app_update_groups WHERE id = ? AND archived_at IS NULL",
                (group_id,),
            ).fetchone()
            device = connection.execute(
                "SELECT id FROM license_devices WHERE id = ? AND revoked_at IS NULL",
                (device_id,),
            ).fetchone()
            if group is None or device is None:
                raise HTTPException(status_code=404, detail="Grupo o dispositivo no encontrado.")
            connection.execute(
                "INSERT OR IGNORE INTO app_update_group_devices(group_id, device_id, added_at) VALUES (?, ?, ?)",
                (group_id, device_id, now),
            )
            connection.execute(
                """INSERT INTO license_events
                   (id, license_id, event_type, actor, details_json, created_at)
                   VALUES (?, NULL, 'app.update.group_device_added', ?, ?, ?)""",
                (str(uuid.uuid4()), account["username"],
                 json.dumps({"group_id": group_id, "device_id": device_id}), now),
            )
        return {"group_id": group_id, "device_id": device_id, "added": True}

    def authority_error(exc: LicenseAuthorityError) -> HTTPException:
        return HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
        )

    @app.post("/api/v1/auth/session")
    def login(payload: LoginRequest) -> dict[str, Any]:
        username = payload.username.strip()
        if not username:
            raise HTTPException(status_code=401, detail="Credenciales incorrectas")
        now = utc_now()
        now_iso = iso_datetime(now)
        retry_after: int | None = None
        invalid_credentials = False
        response: dict[str, Any] | None = None

        with database(config.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            attempts = connection.execute(
                "SELECT failed_attempts, locked_until FROM login_attempts "
                "WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
            if attempts and attempts["locked_until"]:
                locked_until = datetime.fromisoformat(attempts["locked_until"])
                if locked_until > now:
                    retry_after = max(1, int((locked_until - now).total_seconds()))

            if retry_after is None:
                account = connection.execute(
                    "SELECT id, username, pin_hash, role FROM accounts "
                    "WHERE username = ? COLLATE NOCASE",
                    (username,),
                ).fetchone()
                if account is None or not verify_pin(account["pin_hash"], payload.pin):
                    previous = attempts["failed_attempts"] if attempts else 0
                    failures = previous + 1
                    locked_until_value = (
                        iso_datetime(now + timedelta(minutes=LOGIN_LOCKOUT_MINUTES))
                        if failures >= MAX_LOGIN_ATTEMPTS
                        else None
                    )
                    connection.execute(
                        """INSERT INTO login_attempts(username, failed_attempts, locked_until)
                           VALUES (?, ?, ?)
                           ON CONFLICT(username) DO UPDATE SET
                               failed_attempts = excluded.failed_attempts,
                               locked_until = excluded.locked_until""",
                        (username, failures, locked_until_value),
                    )
                    invalid_credentials = True
                else:
                    connection.execute(
                        "DELETE FROM login_attempts WHERE username = ? COLLATE NOCASE",
                        (username,),
                    )
                    token = issue_token()
                    expires = now + timedelta(hours=config.token_ttl_hours)
                    connection.execute(
                        "INSERT INTO sessions(token_hash, account_id, created_at, expires_at) "
                        "VALUES (?, ?, ?, ?)",
                        (hash_token(token), account["id"], now_iso, iso_datetime(expires)),
                    )
                    response = {
                        "access_token": token,
                        "token_type": "bearer",
                        "expires_at": iso_datetime(expires),
                        "account": {
                            "id": account["id"],
                            "username": account["username"],
                            "role": account["role"],
                        },
                    }

        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail="Acceso temporalmente bloqueado. Intenta más tarde.",
                headers={"Retry-After": str(retry_after)},
            )
        if invalid_credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Credenciales incorrectas",
            )
        assert response is not None
        return response

    @app.get("/api/v1/auth/me", response_model=AccountView)
    def me(account: dict[str, Any] = Depends(current_account)) -> dict[str, Any]:  # noqa: B008
        return account

    @app.delete("/api/v1/auth/session", status_code=status.HTTP_204_NO_CONTENT)
    def logout(
        authorization: Annotated[str | None, Header()] = None,
        account: dict[str, Any] = Depends(current_account),  # noqa: B008
    ) -> None:
        token = authorization.removeprefix("Bearer ").strip()
        with database(config.database_path) as connection:
            connection.execute(
                "DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),)
            )

    @app.post("/api/v1/auth/change-pin", status_code=status.HTTP_204_NO_CONTENT)
    def change_pin(
        payload: PinChangeRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> None:
        with database(config.database_path) as connection:
            row = connection.execute(
                "SELECT pin_hash FROM accounts WHERE id = ?",
                (account["id"],),
            ).fetchone()
            if row is None or not verify_pin(row["pin_hash"], payload.current_pin):
                raise HTTPException(status_code=401, detail="El PIN actual es incorrecto.")
            if payload.current_pin == payload.new_pin:
                raise HTTPException(status_code=422, detail="El nuevo PIN debe ser diferente al actual.")
            connection.execute(
                "UPDATE accounts SET pin_hash = ? WHERE id = ?",
                (hash_pin(payload.new_pin), account["id"]),
            )
            connection.execute(
                "DELETE FROM sessions WHERE account_id = ?",
                (account["id"],),
            )

    @app.get("/api/v1/server/status")
    def server_status(account: dict[str, Any] = Depends(current_account)) -> dict[str, Any]:  # noqa: B008
        with database(config.database_path) as connection:
            account_count = connection.execute(
                "SELECT COUNT(*) FROM accounts"
            ).fetchone()[0]
            session_count = connection.execute(
                "SELECT COUNT(*) FROM sessions WHERE expires_at > ?",
                (iso_datetime(utc_now()),),
            ).fetchone()[0]
        return {
            "service": "eShok App Manager",
            "version": __version__,
            "status": "running",
            "database": "connected",
            "accounts": account_count,
            "active_sessions": session_count,
            "remote_gateway": {
                "url": public_gateway_url(config.data_dir),
                "managed_by_service": True,
                "status": (
                    "connected"
                    if public_gateway_url(config.data_dir)
                    else "starting_or_unavailable"
                ),
            },
            "server_time": iso_datetime(utc_now()),
            "authenticated_as": account["username"],
        }

    @app.get("/api/v1/licensing/public-key")
    def licensing_public_key() -> dict[str, str]:
        try:
            return app.state.license_authority.public_key()
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licensing/challenge")
    def licensing_challenge(payload: LicenseChallengeRequest) -> dict[str, Any]:
        try:
            return app.state.license_authority.sign_server_challenge(payload.nonce)
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.get("/api/v1/device-registrations")
    def list_device_registrations(
        status_filter: str = "pending",
        limit: int = 200,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> list[dict[str, Any]]:
        try:
            return app.state.enterprise_licenses.list_device_registrations(
                status_filter=status_filter,
                limit=limit,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post(
        "/api/v1/device-registrations/{registration_id}/reject",
        status_code=status.HTTP_204_NO_CONTENT,
    )
    def reject_device_registration(
        registration_id: str,
        payload: DeviceRegistrationRejectRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> None:
        try:
            app.state.enterprise_licenses.reject_device_registration(
                registration_id,
                payload.reason,
                account["username"],
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.get("/api/v1/products")
    def products(
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return app.state.license_authority.list_products()

    @app.post("/api/v1/products", status_code=status.HTTP_201_CREATED)
    def create_product(
        payload: ProductCreateRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return app.state.license_authority.create_product(
                payload.code,
                payload.name,
                payload.offline_grace_days,
                account["username"],
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    def attach_enterprise_primary_summary(
        license_data: dict[str, Any],
        branches: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Expose the registered primary device consistently in list and detail views."""
        product_code = str(
            license_data.get("product_code") or license_data.get("product") or ""
        ).strip().lower()
        if product_code != "eshokfix":
            return license_data
        topology = branches if branches is not None else app.state.enterprise_licenses.topology(
            str(license_data.get("id") or "")
        )
        license_data["enterprise_branches"] = topology
        primary_branch = next(
            (item for item in topology if item.get("role") == "primary"),
            None,
        )
        primary_device = next(
            (
                device for device in (primary_branch or {}).get("devices", [])
                if device.get("revoked_at") is None
                and device.get("is_primary_device")
            ),
            None,
        )
        license_data["device_label"] = (
            str(primary_device.get("device_label") or "Equipo principal")
            if primary_device else "Pendiente de vinculación"
        )
        license_data["installation_id"] = (
            str(primary_device.get("installation_id") or "")
            if primary_device else None
        )
        license_data["device_fingerprint"] = (
            str(primary_device.get("device_fingerprint") or "")
            if primary_device else None
        )
        license_data["device_metadata"] = (
            primary_device.get("device_metadata", {})
            if primary_device else {}
        )
        license_data["activated_at"] = (
            primary_device.get("activated_at") if primary_device else None
        )
        license_data["last_validated_at"] = (
            primary_device.get("last_validated_at") if primary_device else None
        )
        return license_data

    @app.get("/api/v1/organizations")
    def organizations(
        query: str | None = Query(default=None, max_length=160),
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> list[dict[str, Any]]:
        with database(app.state.settings.database_path) as connection:
            if query and query.strip():
                term = f"%{query.strip()}%"
                rows = connection.execute(
                    """SELECT o.*, COUNT(l.id) AS license_count,
                              MAX(l.issued_at) AS last_license_issued_at
                       FROM organizations o
                       LEFT JOIN licenses l ON l.organization_id = o.id
                       WHERE o.display_name LIKE ? COLLATE NOCASE
                          OR o.responsible_name LIKE ? COLLATE NOCASE
                          OR o.contact LIKE ? COLLATE NOCASE
                       GROUP BY o.id ORDER BY o.updated_at DESC""",
                    (term, term, term),
                ).fetchall()
            else:
                rows = connection.execute(
                    """SELECT o.*, COUNT(l.id) AS license_count,
                              MAX(l.issued_at) AS last_license_issued_at
                       FROM organizations o
                       LEFT JOIN licenses l ON l.organization_id = o.id
                       GROUP BY o.id ORDER BY o.updated_at DESC"""
                ).fetchall()
        return [dict(row) for row in rows]

    @app.post("/api/v1/organizations", status_code=status.HTTP_201_CREATED)
    def create_organization(
        payload: OrganizationCreateRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        organization_id = str(uuid.uuid4())
        with database(app.state.settings.database_path) as connection:
            connection.execute(
                """INSERT INTO organizations(
                       id, display_name, responsible_name, contact, status,
                       created_at, updated_at
                   ) VALUES (?, ?, ?, ?, 'active', ?, ?)""",
                (organization_id, payload.display_name.strip(),
                 payload.responsible_name.strip(), payload.contact.strip(), now, now),
            )
        return {
            "id": organization_id, "organization_id": organization_id,
            "display_name": payload.display_name.strip(),
            "responsible_name": payload.responsible_name.strip(),
            "contact": payload.contact.strip(), "status": "active",
            "created_at": now, "updated_at": now, "created_by": account["username"],
        }

    @app.put("/api/v1/organizations/{organization_id}")
    def update_organization(
        organization_id: str,
        payload: OrganizationUpdateRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            normalized_id = str(uuid.UUID(organization_id))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Organization ID inválido.") from exc
        now = datetime.now(UTC).isoformat()
        with database(app.state.settings.database_path) as connection:
            cursor = connection.execute(
                """UPDATE organizations
                   SET display_name=?, responsible_name=?, contact=?,
                       status=?, updated_at=? WHERE id=?""",
                (payload.display_name.strip(), payload.responsible_name.strip(),
                 payload.contact.strip(), payload.status, now, normalized_id),
            )
            if cursor.rowcount != 1:
                raise HTTPException(status_code=404, detail="No se encontró la organización.")
            row = connection.execute(
                "SELECT * FROM organizations WHERE id=?", (normalized_id,)
            ).fetchone()
        return dict(row)

    @app.get("/api/v1/licenses")
    def licenses(
        limit: int = 500,
        offset: int = 0,
        status_filter: str | None = None,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> list[dict[str, Any]]:
        rows = app.state.license_authority.list_licenses()
        rows = [
            attach_enterprise_primary_summary(dict(row))
            for row in rows
        ]
        if status_filter:
            if status_filter == "blocked":
                status_filter = "revoked"
            if status_filter not in {"available", "activated", "revoked", "expired", "pending", "suspended"}:
                raise HTTPException(status_code=400, detail="Filtro de estado inválido.")
            if status_filter == "available":
                rows = [
                    row for row in rows
                    if row["status"] == "active"
                    and row.get("active_devices", 0) + row.get("active_activations", 0) == 0
                ]
            elif status_filter == "activated":
                rows = [
                    row for row in rows
                    if row["status"] == "active"
                    and row.get("active_devices", 0) + row.get("active_activations", 0) > 0
                ]
            else:
                rows = [row for row in rows if row["status"] == status_filter]
        safe_limit = min(max(limit, 1), 500)
        safe_offset = max(offset, 0)
        return rows[safe_offset:safe_offset + safe_limit]

    @app.get("/api/v1/license-profiles")
    def list_license_profiles(
        product_code: str | None = Query(default=None, max_length=64),
        include_disabled: bool = True,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return app.state.license_authority.list_license_profiles(
            product_code,
            include_disabled=include_disabled,
        )

    @app.post("/api/v1/license-profiles", status_code=status.HTTP_201_CREATED)
    def create_license_profile(
        payload: LicenseProfileCreateRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return app.state.license_authority.create_license_profile(
                payload.product_code,
                payload.code,
                payload.name,
                payload.description,
                payload.license_mode,
                payload.max_branches,
                payload.max_devices_total,
                payload.max_devices_per_branch,
                payload.permissions,
                payload.features,
                account["username"],
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.put("/api/v1/license-profiles/{profile_id}")
    def update_license_profile(
        profile_id: str,
        payload: LicenseProfileUpdateRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return app.state.license_authority.update_license_profile(
                profile_id,
                name=payload.name,
                description=payload.description,
                license_mode=payload.license_mode,
                max_branches=payload.max_branches,
                max_devices_total=payload.max_devices_total,
                max_devices_per_branch=payload.max_devices_per_branch,
                permissions=payload.permissions,
                features=payload.features,
                status=payload.status,
                actor=account["username"],
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/licenses", status_code=status.HTTP_201_CREATED)
    def issue_license(
        payload: LicenseCreateRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            if not payload.payment_confirmed:
                raise HTTPException(
                    status_code=422,
                    detail="Debes confirmar que recibiste el pago antes de emitir la licencia.",
                )
            if payload.not_before is not None:
                iso(payload.not_before)
            if payload.expires_at is not None:
                iso(payload.expires_at)
            return app.state.license_authority.issue_license(
                payload.product_code,
                payload.subject,
                payload.max_activations,
                payload.permissions,
                payload.not_before,
                payload.expires_at,
                account["username"],
                payload.branch_limit,
                payload.devices_per_branch,
                payload.sale_note,
                payload.payment_confirmed,
                payload.device_code,
                payload.license_profile_id,
                (
                    payload.profile_configuration.model_dump()
                    if payload.profile_configuration is not None else None
                ),
                payload.organization_id,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/v1/licenses/{license_id}")
    def get_license(
        license_id: str,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            details = app.state.license_authority.get_license(license_id)
            branches = app.state.enterprise_licenses.topology(license_id)
            attach_enterprise_primary_summary(details, branches)
            details["active_branches"] = sum(1 for branch in branches if branch["status"] == "active")
            details["active_devices"] = sum(
                1 for branch in branches
                for device in branch["devices"] if device["revoked_at"] is None
            )
            details["events"] = app.state.license_authority.list_events(
                limit=100,
                license_id=license_id,
            )
            return details
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/device-identity/challenges")
    def create_device_identity_challenge(
        payload: EnterpriseDeviceChallengeRequest,
    ) -> dict[str, Any]:
        try:
            return app.state.enterprise_licenses.issue_device_challenge(
                payload.installation_id,
                payload.device_public_key,
                payload.purpose,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/activate-primary")
    def activate_enterprise_primary(
        payload: EnterprisePrimaryActivationRequest,
    ) -> dict[str, Any]:
        try:
            return app.state.enterprise_licenses.activate_primary(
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
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests")
    def request_enterprise_device_access(
        payload: EnterpriseDeviceAccessRequest,
    ) -> dict[str, Any]:
        try:
            result = app.state.enterprise_licenses.request_device_access(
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
            connection_url = public_gateway_url(config.data_dir)
            if connection_url:
                result["connection_url"] = connection_url
            return result
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests/pending")
    def list_enterprise_access_requests(
        payload: EnterprisePendingRequestsRequest,
    ) -> dict[str, Any]:
        try:
            return {
                "requests": app.state.enterprise_licenses.list_pending_access_requests(
                    payload.activation_token
                ),
                "branches": app.state.enterprise_licenses.list_approvable_branches(
                    payload.activation_token
                ),
            }
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests/{request_id}/approval-document")
    def get_enterprise_access_approval_document(
        request_id: str,
        payload: EnterpriseAccessApprovalDocumentRequest,
    ) -> dict[str, Any]:
        try:
            return app.state.enterprise_licenses.device_approval_document(
                payload.activation_token, request_id, payload.decision
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests/{request_id}/approve")
    def approve_enterprise_access_request(
        request_id: str,
        payload: EnterpriseAccessDecisionRequest,
    ) -> dict[str, Any]:
        try:
            return app.state.enterprise_licenses.approve_device_access(
                payload.activation_token,
                request_id,
                payload.approval_pin,
                payload.target_branch_id,
                payload.approval_signature,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests/{request_id}/reject")
    def reject_enterprise_access_request(
        request_id: str,
        payload: EnterpriseAccessDecisionRequest,
    ) -> dict[str, Any]:
        try:
            return app.state.enterprise_licenses.reject_device_access(
                payload.activation_token,
                request_id,
                payload.approval_pin,
                payload.approval_signature,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/access-requests/{request_id}/status")
    def check_enterprise_access_request(
        request_id: str,
        payload: EnterpriseAccessStatusRequest,
    ) -> dict[str, Any]:
        try:
            return app.state.enterprise_licenses.check_device_access_request(
                request_id,
                payload.request_secret,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/invitations")
    def create_enterprise_invitation(
        payload: EnterpriseInvitationRequest,
    ) -> dict[str, Any]:
        try:
            invitation = app.state.enterprise_licenses.create_invitation(
                payload.activation_token,
                payload.branch_name,
                payload.expires_hours,
                payload.branch_id,
            )
            connection_url = public_gateway_url(config.data_dir)
            if connection_url:
                invitation["connection_url"] = connection_url
            return invitation
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/join")
    def join_enterprise_branch(
        payload: EnterpriseJoinRequest,
    ) -> dict[str, Any]:
        try:
            return app.state.enterprise_licenses.join_branch(
                payload.invitation_code,
                payload.installation_id,
                payload.device_label,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/verify")
    def verify_enterprise_device(
        payload: EnterpriseVerifyRequest,
    ) -> dict[str, Any]:
        try:
            return app.state.enterprise_licenses.verify(
                payload.activation_token,
                payload.installation_id,
                payload.device_public_key,
                payload.device_challenge_id,
                payload.device_signature,
                payload.device_metadata,
                require_device_proof=True,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/{license_id}/branches/{branch_id}/revoke", status_code=204)
    def revoke_enterprise_branch(
        license_id: str,
        branch_id: str,
        payload: EnterpriseRevokeRequest | None = None,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> None:
        try:
            app.state.enterprise_licenses.revoke_branch(
                license_id, branch_id, account["username"],
                payload.reason if payload else None,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/{license_id}/devices/{device_id}/revoke", status_code=204)
    def revoke_enterprise_device(
        license_id: str,
        device_id: str,
        payload: EnterpriseRevokeRequest | None = None,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> None:
        try:
            app.state.enterprise_licenses.revoke_device(
                license_id, device_id, account["username"],
                payload.reason if payload else None,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post(
        "/api/v1/licenses/{license_id}/devices/{device_id}/release-primary"
    )
    def release_enterprise_primary_device(
        license_id: str,
        device_id: str,
        payload: EnterprisePrimaryDeviceReleaseRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        if not payload.payment_confirmed:
            raise HTTPException(
                status_code=422,
                detail="Debes confirmar que el pago de liberación fue recibido.",
            )
        pin_valid = False
        with database(config.database_path) as connection:
            row = connection.execute(
                "SELECT pin_hash FROM accounts WHERE id = ?",
                (account["id"],),
            ).fetchone()
            pin_valid = row is not None and verify_pin(row["pin_hash"], payload.pin)
            if not pin_valid:
                app.state.license_authority._event(
                    connection,
                    license_id,
                    "enterprise.primary_device.release_denied",
                    account["username"],
                    {
                        "device_id": device_id,
                        "reason": "incorrect_admin_pin",
                        "payment_reference": payload.payment_reference,
                    },
                )
        if not pin_valid:
            raise HTTPException(
                status_code=401,
                detail="El PIN de administrador es incorrecto.",
            )
        try:
            return app.state.enterprise_licenses.release_primary_device(
                license_id,
                device_id,
                account["username"],
                payload.reason,
                payload.payment_reference,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/activate")
    def activate_with_license_key(
        payload: LicenseKeyActivationRequest,
    ) -> dict[str, Any]:
        """Activate using the customer-facing key; UUIDs stay internal."""
        try:
            return app.state.license_authority.activate_by_license_key(
                payload.product_code,
                payload.license_key,
                payload.installation_id,
                payload.device_label,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/{license_id}/activate")
    def activate_license(
        license_id: str,
        payload: LicenseActivationRequest,
    ) -> dict[str, Any]:
        try:
            return app.state.license_authority.activate(
                license_id,
                payload.activation_code,
                payload.installation_id,
                payload.device_label,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/{license_id}/validate")
    def validate_license(
        license_id: str,
        payload: LicenseValidationRequest,
    ) -> dict[str, Any]:
        try:
            return app.state.license_authority.validate_activation(
                license_id,
                payload.activation_token,
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/{license_id}/reissue-key")
    def reissue_license_key(
        license_id: str,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return app.state.license_authority.reissue_license_key(
                license_id,
                account["username"],
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/{license_id}/renew")
    def renew_license(
        license_id: str,
        payload: LicenseRenewRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            iso(payload.expires_at)
            return app.state.license_authority.renew_license(
                license_id,
                payload.expires_at,
                account["username"],
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/v1/licenses/{license_id}/reveal-key")
    def reveal_license_key(
        license_id: str,
        payload: RevealLicenseKeyRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        pin_valid = False
        with database(config.database_path) as connection:
            row = connection.execute(
                "SELECT pin_hash FROM accounts WHERE id = ?",
                (account["id"],),
            ).fetchone()
            pin_valid = row is not None and verify_pin(row["pin_hash"], payload.pin)
            if not pin_valid:
                app.state.license_authority._event(
                    connection,
                    license_id,
                    "license.key_reveal_denied",
                    account["username"],
                    {"reason": "incorrect_pin"},
                )
        if not pin_valid:
            raise HTTPException(status_code=401, detail="El PIN administrativo es incorrecto.")
        try:
            return app.state.license_authority.reveal_license_key(
                license_id,
                account["username"],
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc

    @app.post("/api/v1/licenses/{license_id}/release")
    def release_license(
        license_id: str,
        payload: LicenseReleaseRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return app.state.license_authority.release_license(
                license_id,
                payload.reason,
                account["username"],
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.delete("/api/v1/licenses/{license_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_revoked_license(
        license_id: str,
        payload: LicenseDeleteRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> None:
        if not payload.confirm:
            raise HTTPException(status_code=400, detail="La eliminación requiere confirmación explícita.")
        try:
            app.state.license_authority.delete_revoked_license(
                license_id,
                payload.reason,
                account["username"],
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/v1/admin/dashboard")
    def admin_dashboard(
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        licenses = app.state.license_authority.list_licenses()
        products = app.state.license_authority.list_products()
        counts = {
            "total": len(licenses),
            "available": sum(
                1 for item in licenses
                if item["status"] == "active"
                and item.get("active_devices", 0) + item.get("active_activations", 0) == 0
            ),
            "activated": sum(
                1 for item in licenses
                if item["status"] == "active"
                and item.get("active_devices", 0) + item.get("active_activations", 0) > 0
            ),
            "revoked": sum(1 for item in licenses if item["status"] == "revoked"),
            "expired": sum(1 for item in licenses if item["status"] == "expired"),
            "pending": sum(1 for item in licenses if item["status"] == "pending"),
        }
        return {
            "licenses": counts,
            "active_products": sum(1 for product in products if product["status"] == "active"),
            "admin": account["username"],
            "server_time": iso_datetime(utc_now()),
            "recent_events": app.state.license_authority.list_events(limit=8),
        }

    @app.get("/api/v1/admin/events")
    def admin_events(
        limit: int = 200,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return app.state.license_authority.list_events(limit=limit)

    @app.get("/api/v1/lectura/overview")
    def lectura_overview(
        license_id: str | None = Query(default=None, max_length=64),
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        now = utc_now()
        with database(config.database_path) as connection:
            totals = connection.execute(
                """SELECT
                       COUNT(*) AS total_operations,
                       COALESCE(MAX(sequence), 0) AS server_cursor,
                       COUNT(DISTINCT license_id) AS active_licenses,
                       SUM(CASE WHEN conflict_with_sequence IS NOT NULL THEN 1 ELSE 0 END)
                           AS conflicts
                   FROM lectura_operations"""
            ).fetchone()
            licenses = connection.execute(
                """SELECT
                       l.id AS license_id,
                       l.organization_id,
                       l.subject,
                       l.expires_at,
                       l.not_before,
                       l.revoked_at,
                       l.branch_limit,
                       l.devices_per_branch,
                       p.code AS product_code,
                       p.name AS product_name,
                       p.status AS product_status,
                       COALESCE(o.operation_count, 0) AS operation_count,
                       COALESCE(o.server_cursor, 0) AS server_cursor,
                       o.last_operation_at,
                       COALESCE(o.conflict_count, 0) AS conflict_count,
                       (SELECT COUNT(*) FROM license_branches b
                        WHERE b.license_id = l.id AND b.status = 'active') AS active_branches,
                       (SELECT COUNT(*) FROM license_devices d
                        JOIN license_branches b ON b.id = d.branch_id
                        WHERE d.license_id = l.id AND d.revoked_at IS NULL
                          AND b.status = 'active') AS active_devices
                   FROM licenses l
                   JOIN products p ON p.id = l.product_id
                   LEFT JOIN (
                       SELECT license_id, COUNT(*) AS operation_count,
                              MAX(sequence) AS server_cursor,
                              MAX(created_at) AS last_operation_at,
                              SUM(CASE WHEN conflict_with_sequence IS NOT NULL THEN 1 ELSE 0 END)
                                  AS conflict_count
                       FROM lectura_operations GROUP BY license_id
                   ) o ON o.license_id = l.id
                    ORDER BY o.last_operation_at DESC
                   LIMIT 500"""
            ).fetchall()
            device_limit = 10000 if license_id else 300
            devices = connection.execute(
                """SELECT
                       d.id AS device_id,
                       d.license_id,
                       l.subject,
                       d.branch_id,
                       b.name AS branch_name,
                       b.role AS branch_role,
                       b.status AS branch_status,
                       d.device_label,
                       d.revoked_at,
                       d.last_validated_at,
                       COALESCE(c.acknowledged_sequence, 0) AS acknowledged_cursor,
                       c.last_push_at,
                       c.last_pull_at,
                       COALESCE((SELECT MAX(o.sequence) FROM lectura_operations o
                                 WHERE o.license_id = d.license_id), 0) AS server_cursor,
                       (SELECT COUNT(*) FROM lectura_operations o
                        WHERE o.license_id = d.license_id
                          AND o.sequence > COALESCE(c.acknowledged_sequence, 0)
                          AND o.device_id <> d.id) AS pending_changes
                   FROM license_devices d
                   JOIN licenses l ON l.id = d.license_id
                   JOIN license_branches b ON b.id = d.branch_id
                   LEFT JOIN lectura_device_cursors c
                     ON c.license_id = d.license_id AND c.device_id = d.id
                   WHERE (? IS NULL OR d.license_id = ?)
                   ORDER BY COALESCE(c.last_pull_at, c.last_push_at, d.last_validated_at) DESC
                   LIMIT ?""",
                (license_id, license_id, device_limit),
            ).fetchall()
            last_operation = connection.execute(
                "SELECT MAX(created_at) FROM lectura_operations"
            ).fetchone()[0]

        license_rows = []
        for row in licenses:
            value = dict(row)
            value["license_status"] = app.state.license_authority._status(
                value,
                str(value.get("product_status") or "active"),
                iso_datetime(now),
            )
            license_rows.append(value)

        device_rows = []
        for row in devices:
            value = dict(row)
            activities = [
                str(value[key])
                for key in ("last_pull_at", "last_push_at")
                if value.get(key)
            ]
            last_activity = max(activities) if activities else None
            if value.get("revoked_at"):
                connection_state = "revoked"
            elif value.get("branch_status") != "active":
                connection_state = "disabled"
            else:
                online = False
                if last_activity:
                    try:
                        activity_time = datetime.fromisoformat(last_activity)
                        if activity_time.tzinfo is None:
                            activity_time = activity_time.replace(tzinfo=UTC)
                        online = 0 <= (now - activity_time).total_seconds() <= 90
                    except ValueError:
                        online = False
                connection_state = "online" if online else "idle"
            value["connection_state"] = connection_state
            device_rows.append(value)
        return {
            "total_operations": int(totals["total_operations"] or 0),
            "server_cursor": int(totals["server_cursor"] or 0),
            "active_licenses": int(totals["active_licenses"] or 0),
            "conflicts": int(totals["conflicts"] or 0),
            "last_operation_at": last_operation,
            "licenses": license_rows,
            "devices": device_rows,
            "server_time": iso_datetime(now),
        }

    @app.get("/api/v1/lectura/operations")
    def lectura_operations(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        license_id: str | None = Query(default=None, max_length=64),
        branch_id: str | None = Query(default=None, max_length=64),
        device_id: str | None = Query(default=None, max_length=64),
        entity_type: str | None = Query(default=None, max_length=64),
        include_payload: bool = False,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> list[dict[str, Any]]:
        conditions: list[str] = []
        parameters: list[Any] = []
        for column, value in (
            ("o.license_id", license_id),
            ("o.branch_id", branch_id),
            ("o.device_id", device_id),
            ("o.entity_type", entity_type),
        ):
            if value is not None and value.strip():
                conditions.append(f"{column} = ?")
                parameters.append(value.strip())
        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        with database(config.database_path) as connection:
            rows = connection.execute(
                f"""SELECT
                       o.sequence, o.license_id, l.subject,
                       o.branch_id, b.name AS branch_name,
                       o.device_id, d.device_label,
                       o.operation_id, o.entity_type, o.entity_id,
                       o.action, o.base_sequence, o.conflict_with_sequence,
                       o.created_at, o.payload_json
                   FROM lectura_operations o
                   JOIN licenses l ON l.id = o.license_id
                   JOIN license_branches b ON b.id = o.branch_id
                   JOIN license_devices d ON d.id = o.device_id
                   {where_clause}
                   ORDER BY o.sequence DESC
                   LIMIT ? OFFSET ?""",
                (*parameters, limit, offset),
            ).fetchall()
        result = []
        for row in rows:
            value = dict(row)
            payload_json = value.pop("payload_json")
            if include_payload:
                try:
                    value["payload"] = json.loads(payload_json)
                except (TypeError, json.JSONDecodeError):
                    value["payload"] = {}
            result.append(value)
        return result

    @app.post("/api/v1/licenses/{license_id}/revoke")
    def revoke_license(
        license_id: str,
        payload: LicenseRevokeRequest,
        account: dict[str, Any] = Depends(administrator),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return app.state.license_authority.revoke_license(
                license_id,
                payload.reason,
                account["username"],
            )
        except LicenseAuthorityError as exc:
            raise authority_error(exc) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    return app


def create_owner(path: Path, username: str, pin_hash: str) -> None:
    normalized_username = username.strip()
    if not normalized_username:
        raise ValueError("El nombre de usuario no puede estar vacío.")
    initialize(path)
    with database(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        count = connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
        if count:
            raise RuntimeError(
                "Ya existe una cuenta. El alta inicial solo se permite en una base vacía."
            )
        connection.execute(
            "INSERT INTO accounts(id, username, pin_hash, role, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                str(uuid.uuid4()),
                normalized_username,
                pin_hash,
                "owner",
                iso_datetime(utc_now()),
            ),
        )


def reset_owner_pin(path: Path, username: str, pin_hash: str) -> None:
    normalized_username = username.strip()
    if not normalized_username:
        raise ValueError("El nombre de usuario no puede estar vacío.")
    initialize(path)
    with database(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        owner = connection.execute(
            "SELECT id FROM accounts WHERE username = ? COLLATE NOCASE AND role = 'owner'",
            (normalized_username,),
        ).fetchone()
        if owner is None:
            raise RuntimeError("No se encontró una cuenta propietaria con ese usuario.")
        connection.execute(
            "UPDATE accounts SET pin_hash = ? WHERE id = ?",
            (pin_hash, owner["id"]),
        )
        connection.execute("DELETE FROM sessions")
        connection.execute("DELETE FROM login_attempts")
