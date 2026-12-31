from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .database import database
from .key_store import Ed25519KeyStore, SigningKeyPair
from .serial_vault import LicenseSerialVault, SerialVaultError


class LicenseAuthorityError(RuntimeError):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Las fechas deben incluir zona horaria.")
    return value.astimezone(UTC).isoformat()


LICENSE_KEY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
LICENSE_KEY_LENGTH = 16
_LICENSE_KEY_PATTERN = re.compile(
    r"^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{16}$"
)


def generate_license_key() -> str:
    """Generate the canonical customer key for every eShok product."""
    compact = "".join(
        secrets.choice(LICENSE_KEY_ALPHABET)
        for _ in range(LICENSE_KEY_LENGTH)
    )
    return format_license_key(compact)


def format_license_key(value: str) -> str:
    """Return the canonical ESHK-XXXX-XXXX-XXXX-XXXX display format."""
    compact = "".join(value.strip().upper().split()).replace("-", "")
    if compact.startswith("ESHK") and len(compact) == LICENSE_KEY_LENGTH + 4:
        compact = compact[4:]
    if not _LICENSE_KEY_PATTERN.fullmatch(compact):
        return value.strip()
    grouped = "-".join(
        compact[index:index + 4] for index in range(0, LICENSE_KEY_LENGTH, 4)
    )
    return f"ESHK-{grouped}"


def activation_code_hashes(value: str) -> tuple[str, ...]:
    """Accept canonical keys and hashes produced by older unprefixed issuers."""
    raw = value.strip()
    if not raw:
        return ()

    compact = "".join(raw.upper().split()).replace("-", "")
    if compact.startswith("ESHK") and len(compact) == LICENSE_KEY_LENGTH + 4:
        compact = compact[4:]

    candidates: list[str] = []
    if _LICENSE_KEY_PATTERN.fullmatch(compact):
        grouped = "-".join(
            compact[index:index + 4]
            for index in range(0, LICENSE_KEY_LENGTH, 4)
        )
        candidates.extend(
            (
                hashlib.sha256(compact.encode("ascii")).hexdigest(),
                hashlib.sha256(grouped.encode("ascii")).hexdigest(),
            )
        )
    # Older issuers stored the exact four-group value without the ESHK prefix.
    # Include the original hash so prefixing an existing key never invalidates it.
    candidates.append(hashlib.sha256(raw.encode("utf-8")).hexdigest())
    return tuple(dict.fromkeys(candidates))


def canonical_document(document: dict[str, Any]) -> bytes:
    return json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def verify_signed_document(
    document: dict[str, Any],
    signature: str,
    public_key: str,
) -> bool:
    """Verify any version-1 Ed25519-signed document with its public key."""
    if not isinstance(document, dict):
        return False
    try:
        public_bytes = base64.b64decode(public_key, validate=True)
        signature_bytes = base64.b64decode(signature, validate=True)
        if len(public_bytes) != 32 or len(signature_bytes) != 64:
            return False
        expected_key_id = hashlib.sha256(public_bytes).hexdigest()[:16]
        if document.get("key_id") != expected_key_id or document.get("schema_version") != 1:
            return False
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(
            signature_bytes,
            canonical_document(document),
        )
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def verify_license_document(
    document: dict[str, Any],
    signature: str,
    public_key: str,
) -> bool:
    """Verify an offline license document using only its public Ed25519 key."""
    required_fields = {
        "license_id",
        "product_code",
        "subject",
        "permissions",
        "max_activations",
        "issued_at",
        "not_before",
        "offline_grace_days",
    }
    return required_fields.issubset(document) and verify_signed_document(
        document,
        signature,
        public_key,
    )


class LicenseAuthority:
    """Local SQLite-backed license issuer and Ed25519 signing authority."""

    def __init__(self, database_path: Path, key_store: Ed25519KeyStore) -> None:
        self.database_path = database_path
        self.key_store = key_store
        self.serial_vault = LicenseSerialVault(
            database_path.parent.parent / "keys" / "license-recovery.key",
            key_store.data_protector,
        )

    def _key_pair(self) -> SigningKeyPair:
        with database(self.database_path) as connection:
            known_keys = connection.execute(
                "SELECT key_id FROM license_signing_keys"
            ).fetchall()

        if not self.key_store.exists and known_keys:
            raise LicenseAuthorityError(
                503,
                "SIGNING_KEY_MISSING",
                "La clave privada registrada no está disponible. "
                "No se creará una clave sustituta automáticamente.",
            )

        try:
            pair = self.key_store.load_or_create()
        except (OSError, RuntimeError, ValueError) as exc:
            raise LicenseAuthorityError(
                503,
                "SIGNING_KEY_UNAVAILABLE",
                "No fue posible abrir la clave privada de firma.",
            ) from exc

        public_b64 = base64.b64encode(pair.public_key).decode("ascii")
        with database(self.database_path) as connection:
            existing = connection.execute(
                "SELECT public_key FROM license_signing_keys WHERE key_id = ?",
                (pair.key_id,),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(existing["public_key"], public_b64):
                    raise LicenseAuthorityError(
                        503,
                        "SIGNING_KEY_MISMATCH",
                        "La clave privada no coincide con la clave pública registrada.",
                    )
            elif known_keys:
                raise LicenseAuthorityError(
                    503,
                    "SIGNING_KEY_MISMATCH",
                    "La clave privada actual no coincide con el historial de firma. "
                    "Se requiere recuperación controlada.",
                )
            else:
                connection.execute(
                    """INSERT INTO license_signing_keys(key_id, public_key, created_at)
                       VALUES (?, ?, ?)""",
                    (pair.key_id, public_b64, iso(utc_now())),
                )
        return pair

    def public_key(self) -> dict[str, str]:
        pair = self._key_pair()
        return {
            "algorithm": "Ed25519",
            "key_id": pair.key_id,
            "public_key": base64.b64encode(pair.public_key).decode("ascii"),
        }

    def sign_server_challenge(self, nonce: str) -> dict[str, Any]:
        """Prove possession of the pinned signing key before a client sends a license key."""
        normalized_nonce = nonce.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", normalized_nonce):
            raise LicenseAuthorityError(
                422, "INVALID_CHALLENGE", "El desafío del cliente no es válido."
            )
        pair = self._key_pair()
        challenge = {
            "schema_version": 1,
            "document_type": "license_server_challenge",
            "nonce": normalized_nonce,
            "issued_at": iso(utc_now()),
            "key_id": pair.key_id,
        }
        signature = base64.b64encode(
            pair.private_key.sign(canonical_document(challenge))
        ).decode("ascii")
        return {
            "challenge": challenge,
            "signature": signature,
            "public_key": base64.b64encode(pair.public_key).decode("ascii"),
        }

    @staticmethod
    def _validation_receipt(
        pair: SigningKeyPair,
        license_id: str,
        activation_id: str,
        installation_id: str,
        validated_at: datetime,
        offline_grace_days: int,
    ) -> tuple[dict[str, Any], str]:
        receipt = {
            "schema_version": 1,
            "document_type": "license_validation_receipt",
            "license_id": license_id,
            "activation_id": activation_id,
            "installation_id": installation_id,
            "validated_at": iso(validated_at),
            "offline_valid_until": iso(
                validated_at + timedelta(days=offline_grace_days)
            ),
            "key_id": pair.key_id,
        }
        signature = base64.b64encode(
            pair.private_key.sign(canonical_document(receipt))
        ).decode("ascii")
        return receipt, signature

    def create_product(
        self,
        code: str,
        name: str,
        offline_grace_days: int,
        actor: str,
    ) -> dict[str, Any]:
        normalized_code = code.strip().lower()
        normalized_name = name.strip()
        if not normalized_code or not normalized_name:
            raise ValueError("El código y el nombre del producto son obligatorios.")
        product_id = str(uuid.uuid4())
        now = iso(utc_now())
        try:
            with database(self.database_path) as connection:
                connection.execute(
                    """INSERT INTO products(
                           id, code, name, status, offline_grace_days, created_at, updated_at
                       ) VALUES (?, ?, ?, 'active', ?, ?, ?)""",
                    (
                        product_id,
                        normalized_code,
                        normalized_name,
                        offline_grace_days,
                        now,
                        now,
                    ),
                )
                self._seed_default_license_profiles(
                    connection, product_id, normalized_code, now
                )
                self._event(
                    connection,
                    None,
                    "product.created",
                    actor,
                    {"product_id": product_id, "product_code": normalized_code},
                )
        except sqlite3.IntegrityError as exc:
            if "UNIQUE constraint failed: products.code" in str(exc):
                raise LicenseAuthorityError(
                    409,
                    "PRODUCT_CODE_EXISTS",
                    "Ya existe un producto con ese código.",
                ) from exc
            raise
        return self.get_product(normalized_code)

    def get_product(self, code: str) -> dict[str, Any]:
        with database(self.database_path) as connection:
            row = connection.execute(
                """SELECT id, code, name, status, offline_grace_days, created_at, updated_at
                   FROM products WHERE code = ? COLLATE NOCASE""",
                (code,),
            ).fetchone()
        if row is None:
            raise LicenseAuthorityError(404, "PRODUCT_NOT_FOUND", "No se encontró el producto.")
        return dict(row)

    def list_products(self) -> list[dict[str, Any]]:
        with database(self.database_path) as connection:
            rows = connection.execute(
                """SELECT id, code, name, status, offline_grace_days, created_at, updated_at
                   FROM products ORDER BY code COLLATE NOCASE"""
            ).fetchall()
        return [dict(row) for row in rows]


    @staticmethod
    def _profile_values(
        row: sqlite3.Row | dict[str, Any],
    ) -> dict[str, Any]:
        value = dict(row)
        for source, target in (
            ("permissions_json", "permissions"),
            ("features_json", "features"),
        ):
            try:
                decoded = json.loads(value.get(source) or "[]")
            except (TypeError, json.JSONDecodeError):
                decoded = []
            value[target] = decoded if isinstance(decoded, list) else []
        return value

    @staticmethod
    def _seed_default_license_profiles(
        connection: sqlite3.Connection,
        product_id: str,
        product_code: str,
        now: str,
    ) -> None:
        if product_code.strip().lower() != "eshokfix":
            return
        connection.execute(
            """UPDATE license_profiles
               SET status = 'disabled', updated_at = ?
               WHERE product_id = ? AND profile_kind = 'template'
                 AND code IN ('individual', 'multidispositivo-4', 'multisucursal-4x2')""",
            (now, product_id),
        )
        defaults = (
            (
                "eshok", "Licencia eShok",
                "Uso completo en local para una empresa y un dispositivo servidor. App Manager valida la vigencia.",
                "single_device", 1, 1, 1, ["use", "updates"], [],
            ),
            (
                "eshok-empresarial", "Licencia eShok Empresarial",
                "Dos dispositivos: servidor principal y una sucursal, con interconexión y sincronización en vivo.",
                "multi_branch", 2, 2, 1, ["use", "updates"], ["lectura.sync"],
            ),
            (
                "eshok-experience", "eShok Experience",
                "Dos dispositivos, interconexión en vivo y nivel Experience para módulos adicionales aprobados a futuro.",
                "multi_branch", 2, 2, 1, ["use", "updates"], ["lectura.sync", "experience"],
            ),
        )
        for (
            code, name, description, mode, branches, total_devices,
            devices_per_branch, permissions, features,
        ) in defaults:
            profile_id = str(uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"eshok-license-profile:{product_id}:{code}",
            ))
            connection.execute(
                """INSERT OR IGNORE INTO license_profiles(
                       id, product_id, code, name, description, license_mode,
                       max_branches, max_devices_total, max_devices_per_branch,
                       permissions_json, features_json, profile_kind, status,
                       created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'template', 'active', ?, ?)""",
                (
                    profile_id, product_id, code, name, description, mode,
                    branches, total_devices, devices_per_branch,
                    json.dumps(permissions, ensure_ascii=False),
                    json.dumps(features, ensure_ascii=False), now, now,
                ),
            )

    def list_license_profiles(
        self,
        product_code: str | None = None,
        *,
        include_disabled: bool = True,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        parameters: list[Any] = []
        if product_code and product_code.strip():
            clauses.append("p.code = ? COLLATE NOCASE")
            parameters.append(product_code.strip())
        if not include_disabled:
            clauses.append("lp.status = 'active'")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with database(self.database_path) as connection:
            rows = connection.execute(
                f"""SELECT lp.*, p.code AS product_code, p.name AS product_name
                    FROM license_profiles lp
                    JOIN products p ON p.id = lp.product_id
                    {where}
                    ORDER BY p.code COLLATE NOCASE, lp.profile_kind, lp.name COLLATE NOCASE""",
                parameters,
            ).fetchall()
        return [self._profile_values(row) for row in rows]

    def get_license_profile(self, profile_id: str) -> dict[str, Any]:
        with database(self.database_path) as connection:
            row = connection.execute(
                """SELECT lp.*, p.code AS product_code, p.name AS product_name
                   FROM license_profiles lp
                   JOIN products p ON p.id = lp.product_id
                   WHERE lp.id = ?""",
                (profile_id,),
            ).fetchone()
        if row is None:
            raise LicenseAuthorityError(
                404, "LICENSE_PROFILE_NOT_FOUND", "No se encontró el perfil de licencia."
            )
        return self._profile_values(row)

    @staticmethod
    def _validate_profile_configuration(
        product_code: str,
        code: str,
        name: str,
        license_mode: str,
        max_branches: int,
        max_devices_total: int,
        max_devices_per_branch: int,
        permissions: list[str],
        features: list[str],
    ) -> tuple[str, str, str, list[str], list[str]]:
        normalized_code = code.strip().lower()
        normalized_name = name.strip()
        normalized_mode = license_mode.strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,63}", normalized_code):
            raise ValueError("El código del perfil debe tener entre 2 y 64 caracteres y usar letras, números, punto, guion o guion bajo.")
        if not normalized_name or len(normalized_name) > 120:
            raise ValueError("El nombre del perfil debe tener entre 1 y 120 caracteres.")
        allowed_modes = {
            "standard", "single_device", "multi_device", "multi_branch", "custom",
        }
        if normalized_mode not in allowed_modes:
            raise ValueError("La modalidad de licencia no es válida.")
        if not all(
            1 <= int(value) <= 100
            for value in (max_branches, max_devices_total, max_devices_per_branch)
        ):
            raise ValueError("Los límites de sucursales y dispositivos deben estar entre 1 y 100.")
        normalized_product = product_code.strip().lower()
        if normalized_product == "eshokfix":
            if max_devices_total > max_branches * max_devices_per_branch:
                raise ValueError("El total de dispositivos no puede superar la capacidad combinada de sucursales.")
            if normalized_mode == "standard":
                raise ValueError("eShokFix requiere una modalidad individual, multidispositivo, multisucursal o personalizada.")
            if normalized_mode == "single_device" and (
                max_branches != 1 or max_devices_total != 1 or max_devices_per_branch != 1
            ):
                raise ValueError("La modalidad individual debe permitir una sucursal y un dispositivo.")
            if normalized_mode == "multi_device" and (
                max_branches != 1 or max_devices_total < 2
            ):
                raise ValueError("La modalidad multidispositivo requiere una sucursal y al menos dos dispositivos.")
            if normalized_mode == "multi_branch":
                if max_branches < 2:
                    raise ValueError("La modalidad multisucursal requiere al menos dos sucursales.")
                if max_devices_total < max_branches:
                    raise ValueError("La licencia multisucursal debe permitir al menos un dispositivo por sucursal.")
        elif normalized_mode != "standard":
            raise ValueError("Otros productos deben utilizar modalidad estándar.")
        elif max_branches != 1 or max_devices_per_branch != 1:
            raise ValueError("La modalidad estándar utiliza límites de sucursales y dispositivos iguales a uno.")
        normalized_permissions = sorted({
            str(value).strip() for value in permissions if str(value).strip()
        })
        normalized_features = sorted({
            str(value).strip().lower() for value in features if str(value).strip()
        })
        if not normalized_permissions or len(normalized_permissions) > 50:
            raise ValueError("El perfil debe incluir entre 1 y 50 permisos.")
        if len(normalized_features) > 50 or any(
            not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,63}", value)
            for value in normalized_features
        ):
            raise ValueError("Las capacidades del perfil contienen una clave no válida.")
        return (
            normalized_code, normalized_name, normalized_mode,
            normalized_permissions, normalized_features,
        )

    def create_license_profile(
        self,
        product_code: str,
        code: str,
        name: str,
        description: str,
        license_mode: str,
        max_branches: int,
        max_devices_total: int,
        max_devices_per_branch: int,
        permissions: list[str],
        features: list[str],
        actor: str,
    ) -> dict[str, Any]:
        product_code = product_code.strip().lower()
        (
            code, name, license_mode, permissions, features,
        ) = self._validate_profile_configuration(
            product_code, code, name, license_mode,
            max_branches, max_devices_total, max_devices_per_branch,
            permissions, features,
        )
        normalized_description = description.strip()[:1000]
        profile_id = str(uuid.uuid4())
        now = iso(utc_now())
        with database(self.database_path) as connection:
            product = connection.execute(
                "SELECT id, status FROM products WHERE code = ? COLLATE NOCASE",
                (product_code,),
            ).fetchone()
            if product is None:
                raise LicenseAuthorityError(404, "PRODUCT_NOT_FOUND", "No se encontró el producto.")
            if product["status"] != "active":
                raise LicenseAuthorityError(409, "PRODUCT_DISABLED", "El producto está deshabilitado.")
            try:
                connection.execute(
                    """INSERT INTO license_profiles(
                           id, product_id, code, name, description, license_mode,
                           max_branches, max_devices_total, max_devices_per_branch,
                           permissions_json, features_json, profile_kind, status,
                           created_at, updated_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'template', 'active', ?, ?)""",
                    (
                        profile_id, product["id"], code, name, normalized_description,
                        license_mode, max_branches, max_devices_total,
                        max_devices_per_branch,
                        json.dumps(permissions, ensure_ascii=False),
                        json.dumps(features, ensure_ascii=False), now, now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise LicenseAuthorityError(
                    409, "LICENSE_PROFILE_CODE_EXISTS",
                    "Ya existe un perfil con ese código para el producto.",
                ) from exc
            self._event(
                connection, None, "license.profile_created", actor,
                {
                    "profile_id": profile_id, "product_code": product_code,
                    "profile_code": code, "license_mode": license_mode,
                },
            )
        return self.get_license_profile(profile_id)

    def update_license_profile(
        self,
        profile_id: str,
        *,
        name: str,
        description: str,
        license_mode: str,
        max_branches: int,
        max_devices_total: int,
        max_devices_per_branch: int,
        permissions: list[str],
        features: list[str],
        status: str,
        actor: str,
    ) -> dict[str, Any]:
        normalized_status = status.strip().lower()
        if normalized_status not in {"active", "disabled"}:
            raise ValueError("El estado del perfil debe ser active o disabled.")
        with database(self.database_path) as connection:
            current = connection.execute(
                """SELECT lp.*, p.code AS product_code
                   FROM license_profiles lp
                   JOIN products p ON p.id = lp.product_id
                   WHERE lp.id = ?""",
                (profile_id,),
            ).fetchone()
            if current is None:
                raise LicenseAuthorityError(
                    404, "LICENSE_PROFILE_NOT_FOUND", "No se encontró el perfil de licencia."
                )
            (
                _code, name, license_mode, permissions, features,
            ) = self._validate_profile_configuration(
                current["product_code"], current["code"], name, license_mode,
                max_branches, max_devices_total, max_devices_per_branch,
                permissions, features,
            )
            connection.execute(
                """UPDATE license_profiles
                   SET name = ?, description = ?, license_mode = ?,
                       max_branches = ?, max_devices_total = ?,
                       max_devices_per_branch = ?, permissions_json = ?,
                       features_json = ?, status = ?, updated_at = ?
                   WHERE id = ?""",
                (
                    name, description.strip()[:1000], license_mode,
                    max_branches, max_devices_total, max_devices_per_branch,
                    json.dumps(permissions, ensure_ascii=False),
                    json.dumps(features, ensure_ascii=False),
                    normalized_status, iso(utc_now()), profile_id,
                ),
            )
            self._event(
                connection, None, "license.profile_updated", actor,
                {"profile_id": profile_id, "status": normalized_status},
            )
        return self.get_license_profile(profile_id)

    def issue_license(
        self,
        product_code: str,
        subject: str,
        max_activations: int,
        permissions: list[str],
        not_before: datetime | None,
        expires_at: datetime | None,
        actor: str,
        branch_limit: int = 1,
        devices_per_branch: int = 1,
        sale_note: str = "",
        payment_confirmed: bool = True,
        device_code: str | None = None,
        license_profile_id: str | None = None,
        profile_configuration: dict[str, Any] | None = None,
        organization_id: str | None = None,
    ) -> dict[str, Any]:
        pair = self._key_pair()
        selected_profile: dict[str, Any] | None = None
        if license_profile_id:
            with database(self.database_path) as connection:
                profile_row = connection.execute(
                    """SELECT lp.*, p.code AS product_code, p.status AS product_status
                       FROM license_profiles lp
                       JOIN products p ON p.id = lp.product_id
                       WHERE lp.id = ?""",
                    (license_profile_id,),
                ).fetchone()
            if profile_row is None:
                raise LicenseAuthorityError(
                    404, "LICENSE_PROFILE_NOT_FOUND", "No se encontró el perfil seleccionado."
                )
            selected_profile = self._profile_values(profile_row)
            if selected_profile["product_code"].strip().lower() != product_code.strip().lower():
                raise LicenseAuthorityError(
                    422, "LICENSE_PROFILE_PRODUCT_MISMATCH",
                    "El perfil seleccionado pertenece a otro producto.",
                )
            if selected_profile["status"] != "active" or selected_profile["product_status"] != "active":
                raise LicenseAuthorityError(
                    409, "LICENSE_PROFILE_DISABLED", "El perfil seleccionado está deshabilitado."
                )
            branch_limit = int(selected_profile["max_branches"])
            devices_per_branch = int(selected_profile["max_devices_per_branch"])
            max_activations = int(selected_profile["max_devices_total"])
            permissions = list(selected_profile["permissions"])
        now = utc_now()
        start = not_before or now
        start_iso = iso(start)
        expires_iso = iso(expires_at) if expires_at else None
        if expires_at is not None and expires_at.astimezone(UTC) <= start.astimezone(UTC):
            raise ValueError("La expiración debe ser posterior al inicio de vigencia.")

        normalized_subject = subject.strip()
        normalized_sale_note = sale_note.strip()[:2000]
        normalized_device_code = (device_code or "").strip().upper() or None
        if product_code.strip().lower() == "eshokfix" and normalized_device_code:
            if not re.fullmatch(r"EQ-[A-F0-9]{10}-[A-F0-9]{10}", normalized_device_code):
                raise ValueError("El ID del dispositivo debe tener el formato EQ-XXXXXXXXXX-XXXXXXXXXX.")
        elif product_code.strip().lower() != "eshokfix":
            normalized_device_code = None
        if not payment_confirmed:
            raise ValueError("Debes confirmar que recibiste el pago antes de emitir la licencia.")
        if not normalized_subject:
            normalized_subject = "Sin etiqueta"

        if selected_profile is not None:
            branch_limit = int(selected_profile["max_branches"])
            devices_per_branch = int(selected_profile["max_devices_per_branch"])
            max_devices_total = int(selected_profile["max_devices_total"])
            permissions = list(selected_profile["permissions"])
            features = list(selected_profile["features"])
            license_mode = str(selected_profile["license_mode"])
            profile_code = str(selected_profile["code"])
            profile_name = str(selected_profile["name"])
            profile_snapshot_source = "profile_template"
        else:
            max_devices_total = max_activations
            if product_code.strip().lower() != "eshokfix":
                license_mode = "standard"
            elif branch_limit > 1:
                license_mode = "multi_branch"
            elif devices_per_branch > 1 or max_activations > 1:
                license_mode = "multi_device"
            else:
                license_mode = "single_device"
            features = ["lectura.sync"] if license_mode in {"multi_device", "multi_branch"} else []
            profile_code = None
            profile_name = "Configuración personalizada"
            profile_snapshot_source = "manual_issuance"

        if profile_configuration is not None:
            if product_code.strip().lower() != "eshokfix":
                raise ValueError("La configuración comercial personalizada solo está disponible para eShokFix.")
            if not isinstance(profile_configuration, dict):
                raise ValueError("La configuración de la licencia no es válida.")
            try:
                requested_mode = str(profile_configuration["license_mode"])
                requested_branches = int(profile_configuration["max_branches"])
                requested_total = int(profile_configuration["max_devices_total"])
                requested_per_branch = int(profile_configuration["max_devices_per_branch"])
                requested_permissions = profile_configuration["permissions"]
                requested_features = profile_configuration["features"]
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("La configuración personalizada está incompleta.") from exc
            if not isinstance(requested_permissions, list) or not isinstance(requested_features, list):
                raise ValueError("Los permisos y funciones deben ser listas.")
            validation_code = str(selected_profile["code"]) if selected_profile else "personalizada"
            validation_name = str(selected_profile["name"]) if selected_profile else "Configuración personalizada"
            (
                _validated_code,
                _validated_name,
                license_mode,
                permissions,
                features,
            ) = self._validate_profile_configuration(
                product_code,
                validation_code,
                validation_name,
                requested_mode,
                requested_branches,
                requested_total,
                requested_per_branch,
                requested_permissions,
                requested_features,
            )
            branch_limit = requested_branches
            max_devices_total = requested_total
            devices_per_branch = requested_per_branch
            max_activations = requested_total
            if selected_profile is not None:
                profile_snapshot_source = "profile_customized"

        if not 1 <= branch_limit <= 100 or not 1 <= devices_per_branch <= 100:
            raise ValueError("Los límites de sucursales y dispositivos deben estar entre 1 y 100.")
        if not 1 <= max_devices_total <= 100:
            raise ValueError("El total de dispositivos debe estar entre 1 y 100.")
        if product_code.strip().lower() == "eshokfix":
            capacity = branch_limit * devices_per_branch
            if capacity > 100 or max_devices_total > capacity:
                raise ValueError("El total de dispositivos supera la capacidad configurada.")
            if selected_profile is None and profile_configuration is None:
                max_activations = capacity
                max_devices_total = capacity
        else:
            branch_limit = 1
            devices_per_branch = 1
            max_devices_total = max_activations
            license_mode = "standard"
            features = []
        normalized_permissions = sorted({
            str(permission).strip() for permission in permissions if str(permission).strip()
        })
        if not normalized_subject:
            raise ValueError("La empresa es obligatoria.")
        if not normalized_permissions:
            raise ValueError("La licencia debe incluir al menos un permiso.")
        features = sorted({
            str(feature).strip().lower() for feature in features if str(feature).strip()
        })

        profile_snapshot = {
            "schema_version": 1,
            "source": profile_snapshot_source,
            "profile_id": selected_profile["id"] if selected_profile else None,
            "profile_code": profile_code,
            "profile_name": profile_name,
            "license_mode": license_mode,
            "max_branches": branch_limit,
            "max_devices_total": max_devices_total,
            "max_devices_per_branch": devices_per_branch,
            "permissions": normalized_permissions,
            "features": features,
            "preserves_legacy_limits": True,
        }

        license_id = str(uuid.uuid4())
        organization_was_selected = bool((organization_id or "").strip())
        organization_id = (organization_id or "").strip() or str(uuid.uuid4())
        try:
            organization_id = str(uuid.UUID(organization_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("El Organization ID debe ser un UUID válido.") from exc
        license_key = format_license_key(generate_license_key())
        code_hash = activation_code_hashes(license_key)[0]
        issued_at = iso(now)

        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            product = connection.execute(
                """SELECT id, code, name, status, offline_grace_days
                   FROM products WHERE code = ? COLLATE NOCASE""",
                (product_code.strip(),),
            ).fetchone()
            if product is None:
                raise LicenseAuthorityError(
                    404,
                    "PRODUCT_NOT_FOUND",
                    "No se encontró el producto solicitado.",
                )
            if product["status"] != "active":
                raise LicenseAuthorityError(
                    409,
                    "PRODUCT_DISABLED",
                    "El producto está deshabilitado y no puede recibir licencias.",
                )

            organization = connection.execute(
                "SELECT id, status FROM organizations WHERE id = ?",
                (organization_id,),
            ).fetchone()
            if organization is None and organization_was_selected:
                raise LicenseAuthorityError(
                    404, "ORGANIZATION_NOT_FOUND",
                    "No se encontró la organización seleccionada. No se creó una organización nueva.",
                )
            if organization is None:
                connection.execute(
                    """INSERT INTO organizations(
                           id, display_name, responsible_name, contact, status,
                           created_at, updated_at
                       ) VALUES (?, ?, '', '', 'active', ?, ?)""",
                    (organization_id, normalized_subject, issued_at, issued_at),
                )
            elif organization["status"] != "active":
                raise LicenseAuthorityError(
                    409, "ORGANIZATION_DISABLED",
                    "La organización está deshabilitada y no puede recibir licencias.",
                )

            document = {
                "schema_version": 1,
                "license_id": license_id,
                "organization_id": organization_id,
                "product_code": product["code"],
                "product_name": product["name"],
                "subject": normalized_subject,
                "permissions": normalized_permissions,
                "max_activations": max_activations,
                "branch_limit": branch_limit,
                "devices_per_branch": devices_per_branch,
                "license_mode": license_mode,
                "max_devices_total": max_devices_total,
                "features": features,
                "license_profile_name": profile_name,
                **({"license_profile_code": profile_code} if profile_code else {}),
                "issued_at": issued_at,
                "not_before": start_iso,
                "expires_at": expires_iso,
                "offline_grace_days": product["offline_grace_days"],
                **({"device_code": normalized_device_code} if normalized_device_code else {}),
                "key_id": pair.key_id,
            }
            signature = base64.b64encode(
                pair.private_key.sign(canonical_document(document))
            ).decode("ascii")
            connection.execute(
                """INSERT INTO licenses(
                       id, organization_id, product_id, license_code_hash, license_code_ciphertext,
                       subject, sale_note, payment_confirmed, payment_confirmed_at,
                       payment_confirmed_by, max_activations, permissions_json,
                       issued_at, not_before, expires_at, document_json, signature,
                       key_id, branch_limit, devices_per_branch,
                       license_profile_id, license_mode, max_devices_total, profile_snapshot_json
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    license_id,
                    organization_id,
                    product["id"],
                    code_hash,
                    self.serial_vault.encrypt(license_key),
                    normalized_subject,
                    normalized_sale_note,
                    1,
                    issued_at,
                    actor,
                    max_activations,
                    json.dumps(normalized_permissions, ensure_ascii=False),
                    issued_at,
                    start_iso,
                    expires_iso,
                    canonical_document(document).decode("utf-8"),
                    signature,
                    pair.key_id,
                    branch_limit,
                    devices_per_branch,
                    selected_profile["id"] if selected_profile else None,
                    license_mode,
                    max_devices_total,
                    json.dumps(profile_snapshot, ensure_ascii=False, sort_keys=True),
                ),
            )
            self._event(
                connection,
                license_id,
                "license.issued",
                actor,
                {
                    "product_code": product["code"],
                    "max_activations": max_activations,
                    "branch_limit": branch_limit,
                    "devices_per_branch": devices_per_branch,
                    "license_mode": license_mode,
                    "max_devices_total": max_devices_total,
                    "license_profile_id": selected_profile["id"] if selected_profile else None,
                    "payment_confirmed": True,
                    "payment_confirmed_by": actor,
                    **({"device_code": normalized_device_code} if normalized_device_code else {}),
                    "license_key_format": "ESHK-XXXX-XXXX-XXXX-XXXX",
                },
            )

        result = self.get_license(license_id)
        # activation_code remains as a temporary response alias for older SDK
        # builds. Both values are the same one-time commercial key.
        result["license_key"] = license_key
        result["activation_code"] = license_key
        return result

    def reissue_license_key(self, license_id: str, actor: str) -> dict[str, Any]:
        """Rotate a license's one-time activation key without disturbing active devices."""
        license_key = format_license_key(generate_license_key())
        code_hash = activation_code_hashes(license_key)[0]
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT l.revoked_at, p.status AS product_status
                   FROM licenses l JOIN products p ON p.id = l.product_id
                   WHERE l.id = ?""",
                (license_id,),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(404, "LICENSE_NOT_FOUND", "No se encontró la licencia.")
            if row["revoked_at"] is not None:
                raise LicenseAuthorityError(
                    409, "LICENSE_REVOKED", "No se puede emitir una clave para una licencia revocada."
                )
            if row["product_status"] != "active":
                raise LicenseAuthorityError(
                    409, "PRODUCT_DISABLED", "El producto está deshabilitado."
                )
            connection.execute(
                """UPDATE licenses
                   SET license_code_hash = ?, license_code_ciphertext = ?
                   WHERE id = ?""",
                (code_hash, self.serial_vault.encrypt(license_key), license_id),
            )
            self._event(
                connection,
                license_id,
                "license.key_reissued",
                actor,
                {"format": "ESHK-XXXX-XXXX-XXXX-XXXX"},
            )
        result = self.get_license(license_id)
        result["license_key"] = license_key
        result["activation_code"] = license_key
        return result

    def reveal_license_key(self, license_id: str, actor: str) -> dict[str, Any]:
        with database(self.database_path) as connection:
            row = connection.execute(
                "SELECT license_code_ciphertext FROM licenses WHERE id = ?",
                (license_id,),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(
                    404, "LICENSE_NOT_FOUND", "No se encontró la licencia."
                )
            ciphertext = row["license_code_ciphertext"]
            if not ciphertext:
                raise LicenseAuthorityError(
                    409,
                    "SERIAL_NOT_RECOVERABLE",
                    "Esta licencia se creó antes del resguardo cifrado. No es posible reconstruir la clave; puedes generar una nueva.",
                )
            try:
                serial_number = self.serial_vault.decrypt(ciphertext)
            except SerialVaultError as exc:
                raise LicenseAuthorityError(
                    500,
                    "SERIAL_RECOVERY_FAILED",
                    "No se pudo recuperar la clave cifrada. Comprueba que la carpeta local de llaves siga disponible.",
                ) from exc
            self._event(
                connection,
                license_id,
                "license.key_revealed",
                actor,
                {"method": "pin_reauthentication"},
            )
        return {"license_id": license_id, "license_key": format_license_key(serial_number)}

    def release_license(self, license_id: str, reason: str, actor: str) -> dict[str, Any]:
        normalized_reason = reason.strip()
        if not normalized_reason:
            raise ValueError("Debes indicar el motivo de liberación.")
        now = iso(utc_now())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT p.code AS product_code, l.revoked_at
                   FROM licenses l JOIN products p ON p.id = l.product_id
                   WHERE l.id = ?""",
                (license_id,),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(
                    404, "LICENSE_NOT_FOUND", "No se encontró la licencia."
                )
            if row["revoked_at"] is not None:
                raise LicenseAuthorityError(
                    409, "LICENSE_REVOKED", "No se puede liberar una licencia revocada."
                )
            if row["product_code"].strip().lower() == "eshokfix":
                raise LicenseAuthorityError(
                    409,
                    "ENTERPRISE_RELEASE_REQUIRED",
                    "eShokFix se administra por sucursal y dispositivo. Libera el equipo o la sucursal desde los detalles empresariales.",
                )
            cursor = connection.execute(
                """UPDATE license_activations SET deactivated_at = ?
                   WHERE license_id = ? AND deactivated_at IS NULL""",
                (now, license_id),
            )
            released_count = cursor.rowcount
            self._event(
                connection,
                license_id,
                "license.released",
                actor,
                {"reason": normalized_reason[:500], "released_activations": released_count},
            )
        result = self.get_license(license_id)
        result["released_activations"] = released_count
        return result

    def delete_revoked_license(self, license_id: str, reason: str, actor: str) -> None:
        normalized_reason = reason.strip()
        if len(normalized_reason) < 5:
            raise ValueError("El motivo de eliminación debe tener al menos cinco caracteres.")

        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT revoked_at FROM licenses WHERE id = ?",
                (license_id,),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(
                    404, "LICENSE_NOT_FOUND", "No se encontró la licencia."
                )
            if row["revoked_at"] is None:
                raise LicenseAuthorityError(
                    409,
                    "LICENSE_NOT_REVOKED",
                    "Solo se pueden eliminar licencias previamente revocadas.",
                )

            # Keep the append-only license_events history. Remove operational
            # children in FK order so enterprise and Lectura records cannot
            # leave dangling references or turn a valid delete into HTTP 500.
            dependent_tables = (
                "license_access_requests",
                "license_invitations",
                "enterprise_primary_device_releases",
                "lectura_operations",
                "license_devices",
                "license_branches",
                "license_activations",
            )
            deleted_counts: dict[str, int] = {}
            for table in dependent_tables:
                count = connection.execute(
                    f"SELECT COUNT(*) FROM {table} WHERE license_id = ?",
                    (license_id,),
                ).fetchone()[0]
                deleted_counts[table] = int(count)

            connection.execute(
                "DELETE FROM license_access_requests WHERE license_id = ?",
                (license_id,),
            )
            connection.execute(
                "DELETE FROM license_invitations WHERE license_id = ?",
                (license_id,),
            )
            connection.execute(
                "DELETE FROM enterprise_primary_device_releases WHERE license_id = ?",
                (license_id,),
            )
            connection.execute(
                "DELETE FROM lectura_operations WHERE license_id = ?",
                (license_id,),
            )
            connection.execute(
                "DELETE FROM license_devices WHERE license_id = ?",
                (license_id,),
            )
            connection.execute(
                "DELETE FROM license_branches WHERE license_id = ?",
                (license_id,),
            )
            connection.execute(
                "DELETE FROM license_activations WHERE license_id = ?",
                (license_id,),
            )
            connection.execute("DELETE FROM licenses WHERE id = ?", (license_id,))
            self._event(
                connection,
                None,
                "license.deleted",
                actor,
                {
                    "deleted_license_id": license_id,
                    "reason": normalized_reason[:500],
                    "deleted_dependents": deleted_counts,
                    "audit_history_preserved": True,
                },
            )

    def list_events(
        self,
        limit: int = 100,
        license_id: str | None = None,
    ) -> list[dict[str, Any]]:
        safe_limit = min(max(int(limit), 1), 500)
        with database(self.database_path) as connection:
            if license_id is None:
                rows = connection.execute(
                    """SELECT e.id, e.license_id, e.event_type, e.actor,
                              e.details_json, e.created_at, l.subject,
                              p.name AS product_name
                       FROM license_events e
                       LEFT JOIN licenses l ON l.id = e.license_id
                       LEFT JOIN products p ON p.id = l.product_id
                       ORDER BY e.created_at DESC LIMIT ?""",
                    (safe_limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """SELECT e.id, e.license_id, e.event_type, e.actor,
                              e.details_json, e.created_at, l.subject,
                              p.name AS product_name
                       FROM license_events e
                       LEFT JOIN licenses l ON l.id = e.license_id
                       LEFT JOIN products p ON p.id = l.product_id
                       WHERE e.license_id = ?
                       ORDER BY e.created_at DESC LIMIT ?""",
                    (license_id, safe_limit),
                ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            try:
                details = json.loads(row["details_json"])
            except (TypeError, json.JSONDecodeError):
                details = {}
            result.append(
                {
                    "id": row["id"],
                    "license_id": row["license_id"],
                    "event_type": row["event_type"],
                    "actor": row["actor"],
                    "details": details,
                    "detail": "; ".join(
                        f"{key}: {value}" for key, value in details.items()
                    ),
                    "subject": row["subject"] or "Licencia eliminada",
                    "product_name": row["product_name"] or "—",
                    "created_at": row["created_at"],
                }
            )
        return result

    def activate_by_license_key(
        self,
        product_code: str,
        license_key: str,
        installation_id: str,
        device_label: str | None,
    ) -> dict[str, Any]:
        """Resolve a human-facing key to its internal UUID and activate it."""
        if product_code.strip().lower() == "eshokfix":
            raise LicenseAuthorityError(
                409,
                "ENTERPRISE_ACTIVATION_REQUIRED",
                "eShokFix debe activarse mediante el flujo empresarial de App Manager.",
            )
        hashes = activation_code_hashes(license_key)
        if not hashes:
            raise LicenseAuthorityError(
                401, "INVALID_LICENSE_KEY", "La clave de licencia no es válida."
            )
        placeholders = ",".join("?" for _ in hashes)
        with database(self.database_path) as connection:
            row = connection.execute(
                f"""SELECT l.id
                    FROM licenses l JOIN products p ON p.id = l.product_id
                    WHERE p.code = ? COLLATE NOCASE
                      AND l.license_code_hash IN ({placeholders})""",
                (product_code.strip(), *hashes),
            ).fetchone()
        if row is None:
            raise LicenseAuthorityError(
                401,
                "INVALID_LICENSE_KEY",
                "La clave no existe para este producto o ya fue sustituida.",
            )
        return self.activate(row["id"], license_key, installation_id, device_label)

    def list_licenses(self) -> list[dict[str, Any]]:
        with database(self.database_path) as connection:
            rows = connection.execute(
                """SELECT l.id, l.organization_id, l.subject, l.max_activations, l.branch_limit,
                          l.devices_per_branch, l.license_profile_id, l.license_mode,
                          l.max_devices_total, l.profile_snapshot_json, l.issued_at, l.not_before,
                          l.expires_at, l.revoked_at,
                          p.code AS product_code, p.name AS product_name,
                          p.status AS product_status,
                          COALESCE(
                              (SELECT d.device_label FROM license_devices d
                               JOIN license_branches b ON b.id = d.branch_id
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                                 AND b.role = 'primary' AND b.status = 'active'
                               ORDER BY d.activated_at LIMIT 1),
                              (SELECT a.device_label FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.last_validated_at DESC LIMIT 1)
                          ) AS device_label,
                          COALESCE(
                              (SELECT d.installation_id FROM license_devices d
                               JOIN license_branches b ON b.id = d.branch_id
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                                 AND b.role = 'primary' AND b.status = 'active'
                               ORDER BY d.activated_at LIMIT 1),
                              (SELECT a.installation_id FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.last_validated_at DESC LIMIT 1)
                          ) AS installation_id,
                          COALESCE(
                              (SELECT d.activated_at FROM license_devices d
                               JOIN license_branches b ON b.id = d.branch_id
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                                 AND b.role = 'primary' AND b.status = 'active'
                               ORDER BY d.activated_at LIMIT 1),
                              (SELECT a.activated_at FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.activated_at LIMIT 1)
                          ) AS activated_at,
                          COALESCE(
                              (SELECT d.last_validated_at FROM license_devices d
                               JOIN license_branches b ON b.id = d.branch_id
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                                 AND b.role = 'primary' AND b.status = 'active'
                               ORDER BY d.last_validated_at DESC LIMIT 1),
                              (SELECT a.last_validated_at FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.last_validated_at DESC LIMIT 1)
                          ) AS last_validated_at,
                          (SELECT COUNT(*) FROM license_activations a
                           WHERE a.license_id = l.id AND a.deactivated_at IS NULL)
                              AS active_activations,
                          (SELECT COUNT(*) FROM license_devices d
                           WHERE d.license_id = l.id AND d.revoked_at IS NULL)
                              AS active_devices,
                          (SELECT COUNT(*) FROM license_branches b
                           WHERE b.license_id = l.id AND b.status = 'active')
                              AS active_branches,
                          COALESCE(
                              (SELECT d.device_label FROM license_devices d
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                               ORDER BY d.last_validated_at DESC LIMIT 1),
                              (SELECT a.device_label FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.last_validated_at DESC LIMIT 1)
                          ) AS device_label,
                          COALESCE(
                              (SELECT d.installation_id FROM license_devices d
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                               ORDER BY d.last_validated_at DESC LIMIT 1),
                              (SELECT a.installation_id FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.last_validated_at DESC LIMIT 1)
                          ) AS installation_id,
                          COALESCE(
                              (SELECT d.activated_at FROM license_devices d
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                               ORDER BY d.activated_at LIMIT 1),
                              (SELECT a.activated_at FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.activated_at LIMIT 1)
                          ) AS activated_at,
                          COALESCE(
                              (SELECT d.last_validated_at FROM license_devices d
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                               ORDER BY d.last_validated_at DESC LIMIT 1),
                              (SELECT a.last_validated_at FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.last_validated_at DESC LIMIT 1)
                          ) AS last_validated_at,
                          l.sale_note, l.payment_confirmed, l.payment_confirmed_at,
                          l.payment_confirmed_by
                   FROM licenses l JOIN products p ON p.id = l.product_id
                   ORDER BY l.issued_at DESC"""
            ).fetchall()
        return [self._license_summary(dict(row)) for row in rows]

    def get_license(self, license_id: str) -> dict[str, Any]:
        with database(self.database_path) as connection:
            row = connection.execute(
                """SELECT l.*, p.code AS product_code, p.name AS product_name,
                          p.status AS product_status,
                          COALESCE(
                              (SELECT d.device_label FROM license_devices d
                               JOIN license_branches b ON b.id = d.branch_id
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                                 AND b.role = 'primary' AND b.status = 'active'
                               ORDER BY d.activated_at LIMIT 1),
                              (SELECT a.device_label FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.last_validated_at DESC LIMIT 1)
                          ) AS device_label,
                          COALESCE(
                              (SELECT d.installation_id FROM license_devices d
                               JOIN license_branches b ON b.id = d.branch_id
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                                 AND b.role = 'primary' AND b.status = 'active'
                               ORDER BY d.activated_at LIMIT 1),
                              (SELECT a.installation_id FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.last_validated_at DESC LIMIT 1)
                          ) AS installation_id,
                          COALESCE(
                              (SELECT d.activated_at FROM license_devices d
                               JOIN license_branches b ON b.id = d.branch_id
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                                 AND b.role = 'primary' AND b.status = 'active'
                               ORDER BY d.activated_at LIMIT 1),
                              (SELECT a.activated_at FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.activated_at LIMIT 1)
                          ) AS activated_at,
                          COALESCE(
                              (SELECT d.last_validated_at FROM license_devices d
                               JOIN license_branches b ON b.id = d.branch_id
                               WHERE d.license_id = l.id AND d.revoked_at IS NULL
                                 AND b.role = 'primary' AND b.status = 'active'
                               ORDER BY d.last_validated_at DESC LIMIT 1),
                              (SELECT a.last_validated_at FROM license_activations a
                               WHERE a.license_id = l.id AND a.deactivated_at IS NULL
                               ORDER BY a.last_validated_at DESC LIMIT 1)
                          ) AS last_validated_at
                   FROM licenses l JOIN products p ON p.id = l.product_id
                   WHERE l.id = ?""",
                (license_id,),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(404, "LICENSE_NOT_FOUND", "No se encontró la licencia.")
            active_count = connection.execute(
                """SELECT COUNT(*) FROM license_activations
                   WHERE license_id = ? AND deactivated_at IS NULL""",
                (license_id,),
            ).fetchone()[0]
        result = self._license_summary(dict(row))
        result.update(
            {
                "license_document": json.loads(row["document_json"]),
                "signature": row["signature"],
                "key_id": row["key_id"],
                "active_activations": active_count,
                "revocation_reason": row["revocation_reason"],
            }
        )
        return result

    def activate(
        self,
        license_id: str,
        activation_code: str,
        installation_id: str,
        device_label: str | None,
    ) -> dict[str, Any]:
        pair = self._key_pair()
        validated_at = utc_now()
        now = iso(validated_at)
        candidate_hashes = activation_code_hashes(activation_code)

        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT l.*, p.code AS product_code, p.name AS product_name,
                          p.status AS product_status, p.offline_grace_days
                   FROM licenses l JOIN products p ON p.id = l.product_id
                   WHERE l.id = ?""",
                (license_id,),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(404, "LICENSE_NOT_FOUND", "No se encontró la licencia.")
            if row["product_code"].strip().lower() == "eshokfix":
                raise LicenseAuthorityError(
                    409,
                    "ENTERPRISE_ACTIVATION_REQUIRED",
                    "eShokFix debe activarse mediante el flujo empresarial de App Manager.",
                )
            if not any(
                hmac.compare_digest(row["license_code_hash"], candidate_hash)
                for candidate_hash in candidate_hashes
            ):
                raise LicenseAuthorityError(
                    401,
                    "INVALID_ACTIVATION_CODE",
                    "La clave de licencia no es válida o ya fue sustituida.",
                )
            state = self._status(dict(row), row["product_status"], now)
            if state != "active":
                raise LicenseAuthorityError(
                    409,
                    f"LICENSE_{state.upper()}",
                    f"La licencia no se puede activar porque su estado es {state}.",
                )

            existing = connection.execute(
                """SELECT id FROM license_activations
                   WHERE license_id = ? AND installation_id = ? AND deactivated_at IS NULL""",
                (license_id, installation_id),
            ).fetchone()
            active_count = connection.execute(
                """SELECT COUNT(*) FROM license_activations
                   WHERE license_id = ? AND deactivated_at IS NULL""",
                (license_id,),
            ).fetchone()[0]
            if existing is None and active_count >= row["max_activations"]:
                raise LicenseAuthorityError(
                    409,
                    "ACTIVATION_LIMIT_REACHED",
                    "La licencia alcanzó su límite de activaciones.",
                )

            activation_id = existing["id"] if existing else str(uuid.uuid4())
            activation_token = secrets.token_urlsafe(48)
            token_hash = hashlib.sha256(activation_token.encode("utf-8")).hexdigest()
            label = (device_label or "").strip()[:120] or None
            if existing:
                connection.execute(
                    """UPDATE license_activations
                       SET token_hash = ?, device_label = ?, last_validated_at = ?
                       WHERE id = ?""",
                    (token_hash, label, now, activation_id),
                )
            else:
                connection.execute(
                    """INSERT INTO license_activations(
                           id, license_id, installation_id, device_label,
                           token_hash, activated_at, last_validated_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        activation_id,
                        license_id,
                        installation_id,
                        label,
                        token_hash,
                        now,
                        now,
                    ),
                )
            self._event(
                connection,
                license_id,
                "license.activated",
                "integration",
                {"activation_id": activation_id, "installation_id": installation_id},
            )
            document = json.loads(row["document_json"])
            signature = row["signature"]

        receipt, receipt_signature = self._validation_receipt(
            pair,
            license_id,
            activation_id,
            installation_id,
            validated_at,
            row["offline_grace_days"],
        )
        return {
            "license_id": license_id,
            "activation_id": activation_id,
            "activation_token": activation_token,
            "license_document": document,
            "signature": signature,
            "public_key": base64.b64encode(pair.public_key).decode("ascii"),
            "validation_receipt": receipt,
            "receipt_signature": receipt_signature,
            "server_validated_at": now,
            "offline_valid_until": receipt["offline_valid_until"],
        }

    def validate_activation(
        self,
        license_id: str,
        activation_token: str,
    ) -> dict[str, Any]:
        pair = self._key_pair()
        validated_at = utc_now()
        now = iso(validated_at)
        token_hash = hashlib.sha256(activation_token.strip().encode("utf-8")).hexdigest()
        with database(self.database_path) as connection:
            product = connection.execute(
                """SELECT p.code FROM licenses l
                   JOIN products p ON p.id = l.product_id WHERE l.id = ?""",
                (license_id,),
            ).fetchone()
            if product is None:
                raise LicenseAuthorityError(404, "LICENSE_NOT_FOUND", "No se encontró la licencia.")
            if product["code"].strip().lower() == "eshokfix":
                raise LicenseAuthorityError(
                    409,
                    "ENTERPRISE_VALIDATION_REQUIRED",
                    "eShokFix debe validar sus dispositivos mediante la autorización empresarial de App Manager.",
                )

            row = connection.execute(
                """SELECT l.*, p.code AS product_code, p.name AS product_name,
                          p.status AS product_status, p.offline_grace_days,
                          a.id AS activation_id, a.installation_id
                   FROM license_activations a
                   JOIN licenses l ON l.id = a.license_id
                   JOIN products p ON p.id = l.product_id
                   WHERE l.id = ? AND a.token_hash = ? AND a.deactivated_at IS NULL""",
                (license_id, token_hash),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(
                    401,
                    "INVALID_ACTIVATION",
                    "La activación no existe o fue revocada.",
                )
            state = self._status(dict(row), row["product_status"], now)
            if state != "active":
                return {
                    "valid": False,
                    "status": state,
                    "license_id": license_id,
                    "server_validated_at": now,
                }

            connection.execute(
                "UPDATE license_activations SET last_validated_at = ? WHERE id = ?",
                (now, row["activation_id"]),
            )
            self._event(
                connection,
                license_id,
                "license.validated",
                "integration",
                {"activation_id": row["activation_id"]},
            )
            document = json.loads(row["document_json"])

        receipt, receipt_signature = self._validation_receipt(
            pair,
            license_id,
            row["activation_id"],
            row["installation_id"],
            validated_at,
            row["offline_grace_days"],
        )
        return {
            "valid": True,
            "status": "active",
            "license_id": license_id,
            "license_document": document,
            "signature": row["signature"],
            "public_key": base64.b64encode(pair.public_key).decode("ascii"),
            "validation_receipt": receipt,
            "receipt_signature": receipt_signature,
            "server_validated_at": now,
            "offline_valid_until": receipt["offline_valid_until"],
        }

    def revoke_license(self, license_id: str, reason: str, actor: str) -> dict[str, Any]:
        normalized_reason = reason.strip()
        if not normalized_reason:
            raise ValueError("Debes indicar el motivo de revocación.")
        now = iso(utc_now())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT revoked_at FROM licenses WHERE id = ?",
                (license_id,),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(404, "LICENSE_NOT_FOUND", "No se encontró la licencia.")
            if row["revoked_at"] is None:
                connection.execute(
                    """UPDATE licenses SET revoked_at = ?, revocation_reason = ?
                       WHERE id = ?""",
                    (now, normalized_reason[:500], license_id),
                )
                connection.execute(
                    """UPDATE license_branches
                       SET status = 'disabled', disabled_at = COALESCE(disabled_at, ?)
                       WHERE license_id = ? AND status != 'disabled'""",
                    (now, license_id),
                )
                connection.execute(
                    """UPDATE license_devices SET revoked_at = ?
                       WHERE license_id = ? AND revoked_at IS NULL""",
                    (now, license_id),
                )
                connection.execute(
                    """UPDATE license_invitations SET revoked_at = ?
                       WHERE license_id = ? AND used_at IS NULL AND revoked_at IS NULL""",
                    (now, license_id),
                )
                self._event(
                    connection,
                    license_id,
                    "license.revoked",
                    actor,
                    {"reason": normalized_reason[:500], "enterprise_devices_revoked": True},
                )
        return self.get_license(license_id)

    def renew_license(
        self,
        license_id: str,
        expires_at: datetime,
        actor: str,
    ) -> dict[str, Any]:
        pair = self._key_pair()
        now_dt = utc_now()
        now = iso(now_dt)
        expires_iso = iso(expires_at)
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM licenses WHERE id = ?",
                (license_id,),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(404, "LICENSE_NOT_FOUND", "No se encontró la licencia.")
            if row["revoked_at"] is not None:
                raise LicenseAuthorityError(
                    409,
                    "LICENSE_REVOKED",
                    "Una licencia revocada no se puede renovar.",
                )
            if expires_at.astimezone(UTC) <= now_dt:
                raise ValueError("La nueva expiración debe estar en el futuro.")
            if row["expires_at"]:
                previous = datetime.fromisoformat(row["expires_at"])
                if expires_at.astimezone(UTC) <= previous.astimezone(UTC):
                    raise ValueError("La nueva expiración debe ser posterior a la vigente.")

            document = json.loads(row["document_json"])
            document["expires_at"] = expires_iso
            document["renewed_at"] = now
            signature = base64.b64encode(
                pair.private_key.sign(canonical_document(document))
            ).decode("ascii")
            connection.execute(
                """UPDATE licenses
                   SET expires_at = ?, document_json = ?, signature = ?, key_id = ?
                   WHERE id = ?""",
                (
                    expires_iso,
                    canonical_document(document).decode("utf-8"),
                    signature,
                    pair.key_id,
                    license_id,
                ),
            )
            self._event(
                connection,
                license_id,
                "license.renewed",
                actor,
                {"expires_at": expires_iso},
            )
        return self.get_license(license_id)

    @staticmethod
    def _status(row: dict[str, Any], product_status: str, now_iso: str) -> str:
        if row.get("revoked_at"):
            return "revoked"
        if product_status != "active":
            return "suspended"
        now = datetime.fromisoformat(now_iso)
        not_before = datetime.fromisoformat(row["not_before"])
        if not_before > now:
            return "pending"
        if row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= now:
            return "expired"
        return "active"

    @classmethod
    def _license_summary(cls, row: dict[str, Any]) -> dict[str, Any]:
        now = iso(utc_now())
        status = cls._status(row, row.get("product_status", "active"), now)
        return {
            "id": row["id"],
            "organization_id": row.get("organization_id") or row["id"],
            "product_code": row["product_code"],
            "product_name": row["product_name"],
            "subject": row["subject"],
            "sale_note": row.get("sale_note", ""),
            "payment_confirmed": row.get("payment_confirmed") == 1,
            "payment_confirmed_at": row.get("payment_confirmed_at"),
            "payment_confirmed_by": row.get("payment_confirmed_by"),
            "max_activations": row["max_activations"],
            "branch_limit": row.get("branch_limit", 1),
            "devices_per_branch": row.get("devices_per_branch", 1),
            "license_profile_id": row.get("license_profile_id"),
            "license_mode": row.get("license_mode") or "standard",
            "max_devices_total": row.get("max_devices_total") or row.get("max_activations", 1),
            "profile_snapshot": (
                json.loads(row["profile_snapshot_json"])
                if isinstance(row.get("profile_snapshot_json"), str)
                and row.get("profile_snapshot_json") else {}
            ),
            "license_profile_name": (
                json.loads(row["profile_snapshot_json"]).get("profile_name")
                if isinstance(row.get("profile_snapshot_json"), str)
                and row.get("profile_snapshot_json") else None
            ),
            "features": (
                json.loads(row["profile_snapshot_json"]).get("features", [])
                if isinstance(row.get("profile_snapshot_json"), str)
                and row.get("profile_snapshot_json") else []
            ),
            "active_devices": row.get("active_devices", 0),
            "active_branches": row.get("active_branches", 0),
            "active_activations": row.get("active_activations", 0),
            "device_label": row.get("device_label"),
            "installation_id": row.get("installation_id"),
            "activated_at": row.get("activated_at"),
            "last_validated_at": row.get("last_validated_at"),
            "issued_at": row["issued_at"],
            "not_before": row["not_before"],
            "expires_at": row["expires_at"],
            "revoked_at": row.get("revoked_at"),
            "status": status,
        }

    @staticmethod
    def _event(
        connection,
        license_id: str | None,
        event_type: str,
        actor: str,
        details: dict[str, Any],
    ) -> None:
        connection.execute(
            """INSERT INTO license_events(
                   id, license_id, event_type, actor, details_json, created_at
               ) VALUES (?, ?, ?, ?, ?, ?)""",
            (
                str(uuid.uuid4()),
                license_id,
                event_type,
                actor,
                json.dumps(details, ensure_ascii=False, sort_keys=True),
                iso(utc_now()),
            ),
        )
