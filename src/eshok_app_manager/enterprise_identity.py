from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, FastAPI, HTTPException
from pydantic import BaseModel, Field

from .database import database
from .lectura import LecturaService
from .licensing import LicenseAuthorityError

PIN_ITERATIONS = 120_000
PIN_SALT_BYTES = 16
PIN_HASH_BYTES = 32
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_MINUTES = 15
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,39}$")
MOBILE_ROLES = {"ENCARGADO", "TECNICO", "CAJA"}


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _decode_material(value: str, expected_length: int, label: str) -> bytes:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise LicenseAuthorityError(
            422, "INVALID_PIN_MATERIAL", f"El material de PIN ({label}) no es válido."
        ) from exc
    if len(decoded) != expected_length:
        raise LicenseAuthorityError(
            422, "INVALID_PIN_MATERIAL", f"El material de PIN ({label}) tiene longitud incorrecta."
        )
    return decoded


def _safe_user(row: sqlite3.Row, include_credentials: bool = True) -> dict[str, Any]:
    user = {
        "user_id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "role": row["role"],
        "active": bool(row["active"]),
        "revision": int(row["revision"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "deleted_at": row["deleted_at"],
        "last_login_at": row["last_login_at"],
    }
    if include_credentials and bool(row["active"]) and row["deleted_at"] is None:
        user.update({
            "pin_algorithm": "PBKDF2-HMAC-SHA256",
            "pin_iterations": PIN_ITERATIONS,
            "pin_salt": row["pin_salt"],
            "pin_hash": row["pin_hash"],
        })
    return user


class EnterpriseIdentityService:
    """Company-wide mobile users, synchronized through the licensed primary device."""

    def __init__(self, database_path, lectura: LecturaService) -> None:
        self.database_path = database_path
        self.lectura = lectura

    def authorize(self, activation_token: str, installation_id: str) -> dict[str, Any]:
        return self.lectura.authorize_device(activation_token, installation_id)

    @staticmethod
    def _require_primary(device: dict[str, Any]) -> None:
        if int(device.get("is_primary_device") or 0) != 1:
            raise LicenseAuthorityError(
                403,
                "PRIMARY_DEVICE_REQUIRED",
                "Solo el dispositivo principal puede administrar los usuarios de la empresa.",
            )

    @staticmethod
    def _validate_username(username: str) -> str:
        value = username.strip()
        if not USERNAME_PATTERN.fullmatch(value):
            raise LicenseAuthorityError(
                422,
                "INVALID_USERNAME",
                "El usuario debe tener entre 3 y 40 caracteres y usar letras, números, punto, guion o guion bajo.",
            )
        return value

    @staticmethod
    def _validate_display_name(display_name: str) -> str:
        value = display_name.strip()
        if not value or len(value) > 120:
            raise LicenseAuthorityError(
                422, "INVALID_DISPLAY_NAME", "El nombre debe tener entre 1 y 120 caracteres."
            )
        return value

    @staticmethod
    def _validate_role(role: str, *, allow_admin: bool = False) -> str:
        value = role.strip().upper()
        allowed = MOBILE_ROLES | ({"ADMIN"} if allow_admin else set())
        if value not in allowed:
            raise LicenseAuthorityError(
                422,
                "INVALID_ROLE",
                "El rol debe ser ADMIN, ENCARGADO, TECNICO o CAJA."
                if allow_admin
                else "No se permite crear otro administrador. Usa ENCARGADO, TECNICO o CAJA.",
            )
        return value

    @staticmethod
    def _validate_pin_material(pin_salt: str, pin_hash: str) -> tuple[bytes, bytes]:
        salt = _decode_material(pin_salt, PIN_SALT_BYTES, "salt")
        digest = _decode_material(pin_hash, PIN_HASH_BYTES, "hash")
        return salt, digest

    @staticmethod
    def _record_event(
        connection: sqlite3.Connection,
        license_id: str,
        user_id: str,
        device_id: str,
        action: str,
        details: dict[str, Any],
    ) -> int:
        cursor = connection.execute(
            """INSERT INTO enterprise_user_events
               (license_id, user_id, actor_device_id, action, details_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                license_id,
                user_id,
                device_id,
                action,
                json.dumps(details, ensure_ascii=False, sort_keys=True),
                _now(),
            ),
        )
        return int(cursor.lastrowid)

    def _user_row(
        self, connection: sqlite3.Connection, license_id: str, user_id: str
    ) -> sqlite3.Row:
        row = connection.execute(
            """SELECT * FROM enterprise_users
               WHERE license_id = ? AND id = ?""",
            (license_id, user_id),
        ).fetchone()
        if row is None:
            raise LicenseAuthorityError(404, "USER_NOT_FOUND", "No se encontró el usuario.")
        return row

    def bootstrap(
        self,
        device: dict[str, Any],
        *,
        username: str,
        display_name: str,
        pin_salt: str,
        pin_hash: str,
    ) -> dict[str, Any]:
        self._require_primary(device)
        username = self._validate_username(username)
        display_name = self._validate_display_name(display_name)
        self._validate_pin_material(pin_salt, pin_hash)
        license_id = str(device["license_id"])
        now = _now()
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """SELECT * FROM enterprise_users
                   WHERE license_id = ? AND role = 'ADMIN' AND deleted_at IS NULL
                   LIMIT 1""",
                (license_id,),
            ).fetchone()
            if existing is not None:
                if (
                    existing["username"].casefold() == username.casefold()
                    and existing["pin_salt"] == pin_salt
                    and hmac.compare_digest(existing["pin_hash"], pin_hash)
                ):
                    return {"created": False, "user": _safe_user(existing, False)}
                raise LicenseAuthorityError(
                    409,
                    "IDENTITY_ALREADY_BOOTSTRAPPED",
                    "La empresa ya tiene un administrador principal configurado.",
                )
            user_id = str(uuid.uuid4())
            try:
                connection.execute(
                    """INSERT INTO enterprise_users
                       (id, license_id, username, display_name, role, active,
                        pin_salt, pin_hash, revision, created_at, updated_at)
                       VALUES (?, ?, ?, ?, 'ADMIN', 1, ?, ?, 1, ?, ?)""",
                    (user_id, license_id, username, display_name, pin_salt, pin_hash, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise LicenseAuthorityError(
                    409, "USERNAME_ALREADY_EXISTS", "Ese nombre de usuario ya existe."
                ) from exc
            revision = self._record_event(
                connection, license_id, user_id, str(device["id"]), "created",
                {"username": username, "role": "ADMIN", "active": True},
            )
            row = self._user_row(connection, license_id, user_id)
        return {
            "created": True,
            "server_revision": revision,
            "user": _safe_user(row, False),
        }

    def create_user(
        self,
        device: dict[str, Any],
        *,
        username: str,
        display_name: str,
        role: str,
        pin_salt: str,
        pin_hash: str,
    ) -> dict[str, Any]:
        self._require_primary(device)
        username = self._validate_username(username)
        display_name = self._validate_display_name(display_name)
        role = self._validate_role(role)
        self._validate_pin_material(pin_salt, pin_hash)
        license_id = str(device["license_id"])
        user_id = str(uuid.uuid4())
        now = _now()
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """INSERT INTO enterprise_users
                       (id, license_id, username, display_name, role, active,
                        pin_salt, pin_hash, revision, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, 1, ?, ?, 1, ?, ?)""",
                    (user_id, license_id, username, display_name, role,
                     pin_salt, pin_hash, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise LicenseAuthorityError(
                    409, "USERNAME_ALREADY_EXISTS", "Ese nombre de usuario ya existe."
                ) from exc
            revision = self._record_event(
                connection, license_id, user_id, str(device["id"]), "created",
                {"username": username, "role": role, "active": True},
            )
            row = self._user_row(connection, license_id, user_id)
        return {"created": True, "server_revision": revision, "user": _safe_user(row, False)}

    def update_user(
        self,
        device: dict[str, Any],
        user_id: str,
        *,
        display_name: str,
        role: str,
        active: bool,
        pin_salt: str | None = None,
        pin_hash: str | None = None,
    ) -> dict[str, Any]:
        self._require_primary(device)
        display_name = self._validate_display_name(display_name)
        role = self._validate_role(role, allow_admin=True)
        if (pin_salt is None) != (pin_hash is None):
            raise LicenseAuthorityError(
                422, "INCOMPLETE_PIN_MATERIAL", "Para cambiar el PIN se requieren salt y hash."
            )
        if pin_salt is not None and pin_hash is not None:
            self._validate_pin_material(pin_salt, pin_hash)
        license_id = str(device["license_id"])
        now = _now()
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = self._user_row(connection, license_id, user_id)
            if row["deleted_at"] is not None:
                raise LicenseAuthorityError(409, "USER_DELETED", "El usuario ya fue eliminado.")
            if row["role"] == "ADMIN" and (role != "ADMIN" or not active):
                raise LicenseAuthorityError(
                    409,
                    "PRIMARY_ADMIN_PROTECTED",
                    "El administrador principal no puede desactivarse ni cambiarse de rol desde una sucursal.",
                )
            if row["role"] != "ADMIN" and role == "ADMIN":
                raise LicenseAuthorityError(
                    409,
                    "ADDITIONAL_ADMIN_FORBIDDEN",
                    "La empresa ya tiene un administrador principal. No se pueden promover otras cuentas a ADMIN.",
                )
            revision = int(row["revision"]) + 1
            if pin_salt is None:
                connection.execute(
                    """UPDATE enterprise_users SET display_name = ?, role = ?,
                       active = ?, revision = ?, updated_at = ?
                       WHERE license_id = ? AND id = ?""",
                    (display_name, role, int(active), revision, now, license_id, user_id),
                )
            else:
                connection.execute(
                    """UPDATE enterprise_users SET display_name = ?, role = ?,
                       active = ?, pin_salt = ?, pin_hash = ?, revision = ?, updated_at = ?
                       WHERE license_id = ? AND id = ?""",
                    (display_name, role, int(active), pin_salt, pin_hash,
                     revision, now, license_id, user_id),
                )
            event_revision = self._record_event(
                connection, license_id, user_id, str(device["id"]), "updated",
                {"display_name": display_name, "role": role, "active": bool(active),
                 "pin_changed": pin_salt is not None},
            )
            updated = self._user_row(connection, license_id, user_id)
        return {
            "server_revision": event_revision,
            "user": _safe_user(updated, False),
        }

    def delete_user(
        self, device: dict[str, Any], user_id: str
    ) -> dict[str, Any]:
        self._require_primary(device)
        license_id = str(device["license_id"])
        now = _now()
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = self._user_row(connection, license_id, user_id)
            if row["role"] == "ADMIN":
                raise LicenseAuthorityError(
                    409, "PRIMARY_ADMIN_PROTECTED",
                    "El administrador principal no se puede eliminar.",
                )
            if row["deleted_at"] is not None:
                return {"deleted": True, "server_revision": self._current_revision(connection, license_id)}
            revision = int(row["revision"]) + 1
            connection.execute(
                """UPDATE enterprise_users SET active = 0, deleted_at = ?,
                   revision = ?, updated_at = ? WHERE license_id = ? AND id = ?""",
                (now, revision, now, license_id, user_id),
            )
            event_revision = self._record_event(
                connection, license_id, user_id, str(device["id"]), "deleted",
                {"username": row["username"], "role": row["role"]},
            )
        return {"deleted": True, "server_revision": event_revision}

    @staticmethod
    def _current_revision(connection: sqlite3.Connection, license_id: str) -> int:
        row = connection.execute(
            """SELECT COALESCE(MAX(sequence), 0) AS revision
               FROM enterprise_user_events WHERE license_id = ?""",
            (license_id,),
        ).fetchone()
        return int(row["revision"])

    def pull_users(
        self,
        device: dict[str, Any],
        *,
        since_revision: int = 0,
    ) -> dict[str, Any]:
        if since_revision < 0:
            raise LicenseAuthorityError(422, "INVALID_REVISION", "La revisión no puede ser negativa.")
        license_id = str(device["license_id"])
        with database(self.database_path) as connection:
            revision = self._current_revision(connection, license_id)
            if since_revision == revision:
                return {
                    "service": "eshok-enterprise-identity",
                    "unchanged": True,
                    "server_revision": revision,
                    "users": [],
                }
            rows = connection.execute(
                """SELECT * FROM enterprise_users
                   WHERE license_id = ?
                   ORDER BY created_at ASC, username COLLATE NOCASE ASC""",
                (license_id,),
            ).fetchall()
        return {
            "service": "eshok-enterprise-identity",
            "unchanged": False,
            "server_revision": revision,
            "pin_algorithm": "PBKDF2-HMAC-SHA256",
            "pin_iterations": PIN_ITERATIONS,
            "users": [_safe_user(row, True) for row in rows],
        }

    def authenticate(
        self,
        device: dict[str, Any],
        *,
        username: str,
        pin: str,
    ) -> dict[str, Any]:
        username = username.strip()
        if not username or len(username) > 40:
            raise LicenseAuthorityError(401, "INVALID_CREDENTIALS", "Usuario o PIN incorrectos.")
        if len(pin) != 6 or not pin.isascii() or not pin.isdigit():
            raise LicenseAuthorityError(422, "INVALID_PIN", "El PIN debe tener exactamente 6 dígitos.")
        license_id = str(device["license_id"])
        now_dt = datetime.now(UTC)
        now = now_dt.isoformat()
        blocked_seconds: int | None = None
        authenticated_user: dict[str, Any] | None = None
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            attempt = connection.execute(
                """SELECT failed_attempts, locked_until
                   FROM enterprise_identity_login_attempts
                   WHERE license_id = ? AND username = ? COLLATE NOCASE""",
                (license_id, username),
            ).fetchone()
            if attempt and attempt["locked_until"]:
                locked_until = datetime.fromisoformat(attempt["locked_until"])
                if locked_until > now_dt:
                    blocked_seconds = max(1, int((locked_until - now_dt).total_seconds()))
            if blocked_seconds is None:
                row = connection.execute(
                    """SELECT * FROM enterprise_users
                       WHERE license_id = ? AND username = ? COLLATE NOCASE
                         AND active = 1 AND deleted_at IS NULL""",
                    (license_id, username),
                ).fetchone()
                valid = False
                if row is not None:
                    salt = _decode_material(row["pin_salt"], PIN_SALT_BYTES, "salt")
                    expected = _decode_material(row["pin_hash"], PIN_HASH_BYTES, "hash")
                    actual = hashlib.pbkdf2_hmac(
                        "sha256", pin.encode("ascii"), salt, PIN_ITERATIONS,
                        dklen=PIN_HASH_BYTES,
                    )
                    valid = hmac.compare_digest(actual, expected)
                if not valid:
                    previous = int(attempt["failed_attempts"]) if attempt else 0
                    failures = previous + 1
                    locked_until = (
                        (now_dt + timedelta(minutes=LOGIN_LOCKOUT_MINUTES)).isoformat()
                        if failures >= MAX_LOGIN_ATTEMPTS else None
                    )
                    connection.execute(
                        """INSERT INTO enterprise_identity_login_attempts
                           (license_id, username, failed_attempts, locked_until)
                           VALUES (?, ?, ?, ?)
                           ON CONFLICT(license_id, username) DO UPDATE SET
                             failed_attempts = excluded.failed_attempts,
                             locked_until = excluded.locked_until""",
                        (license_id, username, failures, locked_until),
                    )
                else:
                    connection.execute(
                        """DELETE FROM enterprise_identity_login_attempts
                           WHERE license_id = ? AND username = ? COLLATE NOCASE""",
                        (license_id, username),
                    )
                    connection.execute(
                        "UPDATE enterprise_users SET last_login_at = ? WHERE id = ?",
                        (now, row["id"]),
                    )
                    authenticated_user = _safe_user(row, False)
        if blocked_seconds is not None:
            raise LicenseAuthorityError(
                429, "USER_LOGIN_LOCKED",
                f"Acceso temporalmente bloqueado. Intenta en {blocked_seconds} segundos.",
            )
        if authenticated_user is None:
            raise LicenseAuthorityError(
                401, "INVALID_CREDENTIALS", "Usuario o PIN incorrectos."
            )
        return {
            "authenticated": True,
            "user": authenticated_user,
            "permissions_source": "mobile_role_policy",
        }


class DeviceIdentityRequest(BaseModel):
    activation_token: str = Field(min_length=32, max_length=256)
    installation_id: str = Field(min_length=1, max_length=128)


class IdentityBootstrapRequest(DeviceIdentityRequest):
    username: str = Field(min_length=3, max_length=40)
    display_name: str = Field(min_length=1, max_length=120)
    pin_salt: str = Field(min_length=20, max_length=64)
    pin_hash: str = Field(min_length=40, max_length=64)


class IdentityCreateUserRequest(IdentityBootstrapRequest):
    role: str = Field(min_length=3, max_length=20)


class IdentityUpdateUserRequest(DeviceIdentityRequest):
    display_name: str = Field(min_length=1, max_length=120)
    role: str = Field(min_length=3, max_length=20)
    active: bool
    pin_salt: str | None = Field(default=None, min_length=20, max_length=64)
    pin_hash: str | None = Field(default=None, min_length=40, max_length=64)


class IdentityDeleteUserRequest(DeviceIdentityRequest):
    pass


class IdentityPullRequest(DeviceIdentityRequest):
    since_revision: int = Field(default=0, ge=0)


class IdentityAuthenticateRequest(DeviceIdentityRequest):
    username: str = Field(min_length=1, max_length=40)
    pin: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


def register_identity_routes(
    app: FastAPI,
    identity: EnterpriseIdentityService,
) -> None:
    router = APIRouter(prefix="/api/v1/identity", tags=["enterprise-identity"])

    def _device(payload: DeviceIdentityRequest) -> dict[str, Any]:
        try:
            return identity.authorize(payload.activation_token, payload.installation_id)
        except LicenseAuthorityError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail={"code": exc.code, "message": exc.message},
            ) from exc

    def _call(operation):
        try:
            return operation()
        except LicenseAuthorityError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail={"code": exc.code, "message": exc.message},
            ) from exc

    @router.post("/users/pull")
    def pull_users(payload: IdentityPullRequest) -> dict[str, Any]:
        device = _device(payload)
        return _call(lambda: identity.pull_users(device, since_revision=payload.since_revision))

    @router.post("/users/bootstrap")
    def bootstrap_user(payload: IdentityBootstrapRequest) -> dict[str, Any]:
        device = _device(payload)
        return _call(lambda: identity.bootstrap(
            device,
            username=payload.username,
            display_name=payload.display_name,
            pin_salt=payload.pin_salt,
            pin_hash=payload.pin_hash,
        ))

    @router.post("/users")
    def create_user(payload: IdentityCreateUserRequest) -> dict[str, Any]:
        device = _device(payload)
        return _call(lambda: identity.create_user(
            device,
            username=payload.username,
            display_name=payload.display_name,
            role=payload.role,
            pin_salt=payload.pin_salt,
            pin_hash=payload.pin_hash,
        ))

    @router.put("/users/{user_id}")
    def update_user(user_id: str, payload: IdentityUpdateUserRequest) -> dict[str, Any]:
        device = _device(payload)
        return _call(lambda: identity.update_user(
            device,
            user_id,
            display_name=payload.display_name,
            role=payload.role,
            active=payload.active,
            pin_salt=payload.pin_salt,
            pin_hash=payload.pin_hash,
        ))

    @router.delete("/users/{user_id}")
    def delete_user(user_id: str, payload: IdentityDeleteUserRequest) -> dict[str, Any]:
        device = _device(payload)
        return _call(lambda: identity.delete_user(device, user_id))

    @router.post("/authenticate")
    def authenticate(payload: IdentityAuthenticateRequest) -> dict[str, Any]:
        device = _device(payload)
        return _call(lambda: identity.authenticate(
            device, username=payload.username, pin=payload.pin
        ))

    app.include_router(router)
