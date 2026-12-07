from __future__ import annotations

import base64
import hashlib
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .database import database
from .licensing import (
    LicenseAuthority,
    LicenseAuthorityError,
    activation_code_hashes,
    canonical_document,
    iso,
    utc_now,
)
from .security import hash_pin, verify_pin

CHECK_INTERVAL_DAYS = 8
LEASE_VALIDITY_DAYS = CHECK_INTERVAL_DAYS + 1


def public_gateway_url(data_directory: Path) -> str | None:
    """Return the current HTTPS tunnel URL advertised by the local gateway launcher."""
    url_file = data_directory / "public_license_gateway_url.txt"
    try:
        value = url_file.read_text(encoding="utf-8-sig").strip()
    except FileNotFoundError:
        return None
    if not value:
        return None
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        return None
    return f"https://{parsed.netloc}"


def _token_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _new_invitation_code() -> str:
    alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    raw = "".join(secrets.choice(alphabet) for _ in range(20))
    return "INV-" + "-".join(raw[index:index + 5] for index in range(0, 20, 5))


def _branch_code(role: str) -> str:
    alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    raw = "".join(secrets.choice(alphabet) for _ in range(6))
    return ("PRI-" if role == "primary" else "SUC-") + raw


class EnterpriseLicenseService:
    """Enterprise branches, device seats and one-time invitations owned by App Manager."""

    def __init__(self, database_path, authority: LicenseAuthority) -> None:
        self.database_path = database_path
        self.authority = authority

    @staticmethod
    def _normalize_device_identity(
        device_public_key: str,
        device_metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            encoded = base64.b64decode(device_public_key, validate=True)
            public_key = serialization.load_der_public_key(encoded)
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise LicenseAuthorityError(
                422, "INVALID_DEVICE_PUBLIC_KEY", "La clave pública del dispositivo no es válida."
            ) from exc
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
            public_key.curve, ec.SECP256R1
        ):
            raise LicenseAuthorityError(
                422, "UNSUPPORTED_DEVICE_KEY", "El dispositivo debe usar una clave ECDSA P-256."
            )
        fingerprint = hashlib.sha256(encoded).hexdigest()
        safe_metadata: dict[str, str] = {}
        allowed = {
            "manufacturer": 80,
            "model": 100,
            "device": 80,
            "os_version": 40,
            "sdk_int": 12,
            "app_version": 40,
        }
        for key, limit in allowed.items():
            value = (device_metadata or {}).get(key)
            if isinstance(value, (str, int)):
                normalized = str(value).strip()
                if normalized:
                    safe_metadata[key] = normalized[:limit]
        return {
            "public_key": base64.b64encode(encoded).decode("ascii"),
            "public_key_object": public_key,
            "fingerprint": fingerprint,
            "metadata": safe_metadata,
            "metadata_json": json.dumps(safe_metadata, ensure_ascii=False, sort_keys=True),
        }

    def issue_device_challenge(
        self,
        installation_id: str,
        device_public_key: str,
        purpose: str,
    ) -> dict[str, Any]:
        if purpose not in {
            "primary_activation",
            "access_request",
            "device_validation",
            "device_pre_registration",
        }:
            raise LicenseAuthorityError(422, "INVALID_DEVICE_CHALLENGE", "El propósito del desafío no es válido.")
        installation_id = installation_id.strip()
        if not installation_id or len(installation_id) > 128:
            raise LicenseAuthorityError(422, "INVALID_INSTALLATION", "El identificador del dispositivo no es válido.")
        identity = self._normalize_device_identity(device_public_key)
        challenge_id = str(uuid.uuid4())
        nonce = secrets.token_urlsafe(32)
        now_dt = utc_now()
        now = iso(now_dt)
        expiry = iso(now_dt + timedelta(minutes=2))
        document = {
            "schema_version": 1,
            "document_type": "eshok_device_identity_challenge",
            "challenge_id": challenge_id,
            "nonce": nonce,
            "installation_id": installation_id,
            "device_fingerprint": identity["fingerprint"],
            "purpose": purpose,
            "issued_at": now,
            "expires_at": expiry,
        }
        with database(self.database_path) as connection:
            connection.execute(
                """DELETE FROM license_device_challenges
                   WHERE expires_at <= ? OR used_at IS NOT NULL""",
                (now,),
            )
            connection.execute(
                """INSERT INTO license_device_challenges
                   (id, installation_id, device_public_key, device_fingerprint,
                    purpose, nonce, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    challenge_id,
                    installation_id,
                    identity["public_key"],
                    identity["fingerprint"],
                    purpose,
                    nonce,
                    now,
                    expiry,
                ),
            )
        return {
            "challenge_id": challenge_id,
            "signing_document": document,
            "device_fingerprint": identity["fingerprint"],
            "expires_at": expiry,
            "algorithm": "ECDSA-P256-SHA256",
        }

    def _consume_device_challenge(
        self,
        challenge_id: str,
        installation_id: str,
        device_public_key: str,
        device_signature: str,
        purpose: str,
        device_metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not challenge_id or not device_signature:
            raise LicenseAuthorityError(
                422, "DEVICE_PROOF_REQUIRED", "Falta la prueba criptográfica del dispositivo."
            )
        identity = self._normalize_device_identity(device_public_key, device_metadata)
        now_dt = utc_now()
        now = iso(now_dt)
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            challenge = connection.execute(
                "SELECT * FROM license_device_challenges WHERE id = ?",
                (challenge_id,),
            ).fetchone()
            if (
                challenge is None
                or challenge["used_at"] is not None
                or challenge["expires_at"] <= now
                or challenge["purpose"] != purpose
                or challenge["installation_id"] != installation_id
                or challenge["device_fingerprint"] != identity["fingerprint"]
                or challenge["device_public_key"] != identity["public_key"]
            ):
                raise LicenseAuthorityError(
                    401, "DEVICE_CHALLENGE_INVALID", "El desafío del dispositivo venció o no coincide."
                )
            document = {
                "schema_version": 1,
                "document_type": "eshok_device_identity_challenge",
                "challenge_id": challenge["id"],
                "nonce": challenge["nonce"],
                "installation_id": challenge["installation_id"],
                "device_fingerprint": challenge["device_fingerprint"],
                "purpose": challenge["purpose"],
                "issued_at": challenge["created_at"],
                "expires_at": challenge["expires_at"],
            }
            try:
                signature = base64.b64decode(device_signature, validate=True)
                identity["public_key_object"].verify(
                    signature,
                    canonical_document(document),
                    ec.ECDSA(hashes.SHA256()),
                )
            except (ValueError, InvalidSignature) as exc:
                raise LicenseAuthorityError(
                    401, "DEVICE_SIGNATURE_INVALID", "El dispositivo no pudo demostrar su identidad."
                ) from exc
            updated = connection.execute(
                "UPDATE license_device_challenges SET used_at = ? WHERE id = ? AND used_at IS NULL",
                (now, challenge_id),
            )
            if updated.rowcount != 1:
                raise LicenseAuthorityError(
                    401, "DEVICE_CHALLENGE_REPLAYED",
                    "El desafío del dispositivo ya fue utilizado.",
                )
        return identity

    @staticmethod
    def _device_registration_code(fingerprint: str) -> str:
        # Stable, human-readable ID derived from the public-key hash.
        value = fingerprint[:20].upper()
        return f"EQ-{value[:10]}-{value[10:20]}"

    @staticmethod
    def _device_registration_view(row) -> dict[str, Any]:
        try:
            metadata = json.loads(row["device_metadata_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            metadata = {}
        if not isinstance(metadata, dict):
            metadata = {}
        return {
            "registration_id": row["id"],
            "device_code": row["device_code"],
            "installation_id": row["installation_id"],
            "device_label": row["device_label"],
            "device_fingerprint": row["device_fingerprint"],
            "device_metadata": metadata,
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "last_seen_at": row["last_seen_at"],
            "expires_at": row["expires_at"],
            "reviewed_at": row["reviewed_at"],
            "reviewed_by": row["reviewed_by"],
            "review_reason": row["review_reason"],
        }

    def register_pending_device(
        self,
        installation_id: str,
        device_label: str,
        device_public_key: str,
        device_challenge_id: str,
        device_signature: str,
        device_metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        installation_id = installation_id.strip()
        label = device_label.strip()
        if not installation_id or len(installation_id) > 128:
            raise LicenseAuthorityError(
                422, "INVALID_INSTALLATION", "El identificador de instalación no es válido."
            )
        if not label:
            raise LicenseAuthorityError(
                422, "DEVICE_LABEL_REQUIRED", "Indica un nombre para reconocer el dispositivo."
            )
        label = label[:120]

        identity = self._consume_device_challenge(
            device_challenge_id,
            installation_id,
            device_public_key,
            device_signature,
            "device_pre_registration",
            device_metadata,
        )
        now_dt = utc_now()
        now = iso(now_dt)
        expires_at = iso(now_dt + timedelta(days=30))
        registration_id = str(uuid.uuid4())
        device_code = self._device_registration_code(identity["fingerprint"])

        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            active_device = connection.execute(
                """SELECT d.id
                   FROM license_devices d
                   WHERE d.revoked_at IS NULL
                     AND (d.installation_id = ? OR d.device_fingerprint = ?)
                   LIMIT 1""",
                (installation_id, identity["fingerprint"]),
            ).fetchone()
            legacy_activation = connection.execute(
                """SELECT a.id
                   FROM license_activations a
                   JOIN licenses l ON l.id = a.license_id
                   JOIN products p ON p.id = l.product_id
                   WHERE p.code = 'eshokfix' COLLATE NOCASE
                     AND a.installation_id = ?
                     AND a.deactivated_at IS NULL
                     AND l.revoked_at IS NULL
                   LIMIT 1""",
                (installation_id,),
            ).fetchone()
            if active_device is not None or legacy_activation is not None:
                raise LicenseAuthorityError(
                    409,
                    "DEVICE_ALREADY_LICENSED",
                    "Este dispositivo ya está vinculado a una licencia activa.",
                )

            existing = connection.execute(
                "SELECT * FROM device_registrations WHERE device_fingerprint = ?",
                (identity["fingerprint"],),
            ).fetchone()
            if existing is not None:
                if existing["status"] == "linked":
                    raise LicenseAuthorityError(
                        409,
                        "DEVICE_ALREADY_LINKED",
                        "Este dispositivo ya fue vinculado a una licencia.",
                    )
                if existing["installation_id"] != installation_id:
                    raise LicenseAuthorityError(
                        409,
                        "DEVICE_IDENTITY_CONFLICT",
                        "La identidad criptográfica ya está registrada con otra instalación.",
                    )
                connection.execute(
                    """UPDATE device_registrations
                       SET device_label = ?, device_metadata_json = ?,
                           status = 'pending', updated_at = ?, last_seen_at = ?,
                           expires_at = ?, reviewed_at = NULL, reviewed_by = NULL,
                           review_reason = NULL
                       WHERE id = ?""",
                    (
                        label,
                        identity["metadata_json"],
                        now,
                        now,
                        expires_at,
                        existing["id"],
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM device_registrations WHERE id = ?",
                    (existing["id"],),
                ).fetchone()
                event_type = "device.registration.refreshed"
            else:
                connection.execute(
                    """INSERT INTO device_registrations
                       (id, device_code, installation_id, device_label,
                        device_public_key, device_fingerprint, device_metadata_json,
                        status, created_at, updated_at, last_seen_at, expires_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)""",
                    (
                        registration_id,
                        device_code,
                        installation_id,
                        label,
                        identity["public_key"],
                        identity["fingerprint"],
                        identity["metadata_json"],
                        now,
                        now,
                        now,
                        expires_at,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM device_registrations WHERE id = ?",
                    (registration_id,),
                ).fetchone()
                event_type = "device.registration.created"

            self.authority._event(
                connection,
                None,
                event_type,
                "public_gateway",
                {
                    "registration_id": row["id"],
                    "device_code": row["device_code"],
                    "installation_id": installation_id,
                    "device_fingerprint": identity["fingerprint"],
                    "device_label": label,
                    "status": "pending",
                },
            )

        return self._device_registration_view(row)

    def list_device_registrations(
        self,
        status_filter: str = "pending",
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        if status_filter not in {"pending", "rejected", "expired", "all"}:
            raise LicenseAuthorityError(
                422, "INVALID_REGISTRATION_FILTER", "El filtro de registro no es válido."
            )
        bounded_limit = max(1, min(int(limit), 500))
        now = iso(utc_now())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """UPDATE device_registrations
                   SET status = 'expired', updated_at = ?
                   WHERE status = 'pending' AND expires_at <= ?""",
                (now, now),
            )
            if status_filter == "all":
                rows = connection.execute(
                    """SELECT * FROM device_registrations
                       ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END,
                                created_at DESC
                       LIMIT ?""",
                    (bounded_limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """SELECT * FROM device_registrations
                       WHERE status = ?
                       ORDER BY created_at DESC LIMIT ?""",
                    (status_filter, bounded_limit),
                ).fetchall()
            return [self._device_registration_view(row) for row in rows]

    def reject_device_registration(
        self,
        registration_id: str,
        reason: str,
        actor: str,
    ) -> None:
        normalized_reason = reason.strip()
        if len(normalized_reason) < 5:
            raise LicenseAuthorityError(
                422, "REGISTRATION_REASON_REQUIRED",
                "El motivo debe contener al menos cinco caracteres.",
            )
        now = iso(utc_now())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM device_registrations WHERE id = ?",
                (registration_id,),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(
                    404, "REGISTRATION_NOT_FOUND", "No se encontró el registro del dispositivo."
                )
            if row["status"] != "pending":
                raise LicenseAuthorityError(
                    409, "REGISTRATION_NOT_PENDING",
                    "Solo se pueden rechazar registros que estén pendientes.",
                )
            connection.execute(
                """UPDATE device_registrations
                   SET status = 'rejected', updated_at = ?, reviewed_at = ?,
                       reviewed_by = ?, review_reason = ?
                   WHERE id = ? AND status = 'pending'""",
                (now, now, actor, normalized_reason[:500], registration_id),
            )
            self.authority._event(
                connection,
                None,
                "device.registration.rejected",
                actor,
                {
                    "registration_id": registration_id,
                    "device_code": row["device_code"],
                    "device_fingerprint": row["device_fingerprint"],
                    "reason": normalized_reason[:500],
                },
            )

    def _primary_device_for_token(self, connection, activation_token: str):
        row = connection.execute(
            """SELECT d.*, b.role AS branch_role, b.status AS branch_status,
                      l.subject, l.revoked_at AS license_revoked_at, l.not_before,
                      l.expires_at, p.status AS product_status, p.offline_grace_days,
                      l.branch_limit, l.devices_per_branch, l.max_devices_total,
                      l.max_activations, l.id AS license_id
               FROM license_devices d
               JOIN license_branches b ON b.id = d.branch_id
               JOIN licenses l ON l.id = d.license_id
               JOIN products p ON p.id = l.product_id
               WHERE d.token_hash = ? AND d.revoked_at IS NULL AND d.is_primary_device = 1""",
            (_token_hash(activation_token.strip()),),
        ).fetchone()
        if row is None:
            raise LicenseAuthorityError(401, "INVALID_ACTIVATION", "El dispositivo no tiene autorización.")
        if row["branch_role"] != "primary" or row["branch_status"] != "active":
            raise LicenseAuthorityError(
                403, "PRIMARY_DEVICE_REQUIRED",
                "Solo el dispositivo principal puede aprobar incorporaciones.",
            )
        license_row = dict(row)
        license_row["revoked_at"] = row["license_revoked_at"]
        state = self.authority._status(license_row, row["product_status"], iso(utc_now()))
        if state != "active":
            raise LicenseAuthorityError(403, "LICENSE_NOT_ACTIVE", "La licencia no está activa.")
        return row


    @staticmethod
    def _license_device_usage(
        connection,
        license_id: str,
        now: str,
        *,
        exclude_request_id: str | None = None,
        exclude_invitation_id: str | None = None,
    ) -> dict[str, int]:
        active_devices = int(connection.execute(
            """SELECT COUNT(*) FROM license_devices
               WHERE license_id = ? AND revoked_at IS NULL""",
            (license_id,),
        ).fetchone()[0])
        if exclude_request_id:
            pending_requests = int(connection.execute(
                """SELECT COUNT(*) FROM license_access_requests
                   WHERE license_id = ? AND id != ?
                     AND status = 'pending' AND expires_at > ?""",
                (license_id, exclude_request_id, now),
            ).fetchone()[0])
        else:
            pending_requests = int(connection.execute(
                """SELECT COUNT(*) FROM license_access_requests
                   WHERE license_id = ? AND status = 'pending' AND expires_at > ?""",
                (license_id, now),
            ).fetchone()[0])
        if exclude_invitation_id:
            pending_invitations = int(connection.execute(
                """SELECT COUNT(*) FROM license_invitations
                   WHERE license_id = ? AND id != ?
                     AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?""",
                (license_id, exclude_invitation_id, now),
            ).fetchone()[0])
        else:
            pending_invitations = int(connection.execute(
                """SELECT COUNT(*) FROM license_invitations
                   WHERE license_id = ? AND used_at IS NULL
                     AND revoked_at IS NULL AND expires_at > ?""",
                (license_id, now),
            ).fetchone()[0])
        return {
            "active_devices": active_devices,
            "pending_requests": pending_requests,
            "pending_invitations": pending_invitations,
        }

    @staticmethod
    def _license_device_limit(license_row) -> int:
        row = dict(license_row)
        return max(
            1,
            int(
                row.get("max_devices_total")
                or row.get("max_activations")
                or (
                    int(row.get("branch_limit") or 1)
                    * int(row.get("devices_per_branch") or 1)
                )
            ),
        )

    def _ensure_license_device_capacity(
        self,
        connection,
        license_row,
        now: str,
        *,
        exclude_request_id: str | None = None,
        exclude_invitation_id: str | None = None,
    ) -> dict[str, int]:
        row = dict(license_row)
        license_id = str(row.get("license_id") or row.get("id") or "")
        usage = self._license_device_usage(
            connection,
            license_id,
            now,
            exclude_request_id=exclude_request_id,
            exclude_invitation_id=exclude_invitation_id,
        )
        reserved = (
            usage["active_devices"]
            + usage["pending_requests"]
            + usage["pending_invitations"]
        )
        limit = self._license_device_limit(row)
        if reserved >= limit:
            raise LicenseAuthorityError(
                409,
                "LICENSE_DEVICE_LIMIT_REACHED",
                f"La licencia alcanzó su límite total de {limit} dispositivos autorizados o reservados.",
            )
        usage["device_limit"] = limit
        usage["available_total_seats"] = max(0, limit - reserved)
        return usage

    def _license_by_key(self, product_code: str, license_key: str):
        if product_code.strip().lower() != "eshokfix":
            raise LicenseAuthorityError(
                401, "INVALID_LICENSE_KEY", "La clave no corresponde a eShokFix."
            )
        hashes = activation_code_hashes(license_key)
        if not hashes:
            raise LicenseAuthorityError(
                401, "INVALID_LICENSE_KEY", "La clave empresarial no es válida."
            )
        placeholders = ",".join("?" for _ in hashes)
        with database(self.database_path) as connection:
            row = connection.execute(
                f"""SELECT l.*, p.code AS product_code, p.name AS product_name,
                           p.status AS product_status, p.offline_grace_days
                    FROM licenses l JOIN products p ON p.id = l.product_id
                    WHERE p.code = 'eshokfix' COLLATE NOCASE
                      AND l.license_code_hash IN ({placeholders})""",
                hashes,
            ).fetchone()
        if row is None:
            raise LicenseAuthorityError(
                401, "INVALID_LICENSE_KEY", "La clave empresarial no existe o fue sustituida."
            )
        state = self.authority._status(dict(row), row["product_status"], iso(utc_now()))
        if state != "active":
            raise LicenseAuthorityError(
                403,
                f"LICENSE_{state.upper()}",
                f"La licencia empresarial no está activa: {state}.",
            )
        return dict(row)

    def _lease(self, license_row: dict[str, Any], branch: dict[str, Any],
               device: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
        instant = now or utc_now()
        lease_expiry = instant + timedelta(days=LEASE_VALIDITY_DAYS)
        license_expiry = (
            datetime.fromisoformat(license_row["expires_at"])
            if license_row.get("expires_at") else None
        )
        raw_permissions = license_row.get("permissions_json")
        try:
            permissions = (
                json.loads(raw_permissions)
                if isinstance(raw_permissions, str) else []
            )
        except json.JSONDecodeError:
            permissions = []
        if not isinstance(permissions, list):
            permissions = []
        if license_expiry is not None:
            if license_expiry.tzinfo is None:
                license_expiry = license_expiry.replace(tzinfo=UTC)
            lease_expiry = min(lease_expiry, license_expiry.astimezone(UTC))
        pair = self.authority._key_pair()
        raw_metadata = device.get("device_metadata_json")
        if isinstance(raw_metadata, str):
            try:
                device_metadata = json.loads(raw_metadata)
            except json.JSONDecodeError:
                device_metadata = {}
        else:
            device_metadata = raw_metadata if isinstance(raw_metadata, dict) else {}
        try:
            license_document = json.loads(license_row.get("document_json") or "{}")
        except (TypeError, json.JSONDecodeError):
            license_document = {}
        bound_device_code = (
            str(license_document.get("device_code") or "").strip().upper()
            if isinstance(license_document, dict) else ""
        )
        try:
            profile_snapshot = json.loads(
                license_row.get("profile_snapshot_json") or "{}"
            )
        except (TypeError, json.JSONDecodeError):
            profile_snapshot = {}
        if not isinstance(profile_snapshot, dict):
            profile_snapshot = {}
        profile_features = profile_snapshot.get("features", [])
        if not isinstance(profile_features, list):
            profile_features = []
        payload = {
            "schema_version": 1,
            "document_type": "eshok_enterprise_device_lease",
            "product": "eshokfix",
            "organization_id": license_row.get("organization_id") or license_row["id"],
            "organization_name": license_row["subject"],
            "license_id": license_row["id"],
            "branch_id": branch["id"],
            "branch_code": branch["branch_code"],
            "branch_name": branch["name"],
            "branch_role": branch["role"],
            "device_id": device["id"],
            "device_role": "primary" if device.get("is_primary_device") else "member",
            "device_label": device.get("device_label") or "Dispositivo",
            "device_fingerprint": (
                device.get("device_fingerprint") or device["installation_id"]
            ),
            "installation_id": device["installation_id"],
            **({"device_code": bound_device_code} if bound_device_code else {}),
            "device_metadata": device_metadata,
            "branch_limit": int(license_row["branch_limit"]),
            "devices_per_branch": int(license_row["devices_per_branch"]),
            "license_mode": str(
                license_row.get("license_mode")
                or profile_snapshot.get("license_mode")
                or "multi_branch"
            ),
            "max_devices_total": int(
                license_row.get("max_devices_total")
                or license_row.get("max_activations")
                or int(license_row["branch_limit"]) * int(license_row["devices_per_branch"])
            ),
            "license_profile_id": license_row.get("license_profile_id"),
            "license_profile_name": profile_snapshot.get("profile_name"),
            "features": [
                value for value in profile_features if isinstance(value, str)
            ],
            "license_not_before": license_row.get("not_before") or iso(instant),
            "license_expires_at": license_row.get("expires_at"),
            "offline_grace_days": int(license_row.get("offline_grace_days", 0)),
            "permissions": [value for value in permissions if isinstance(value, str)],
            "issued_at": iso(instant),
            "expires_at": iso(lease_expiry),
            "check_interval_days": CHECK_INTERVAL_DAYS,
        }
        signature = pair.private_key.sign(canonical_document(payload))
        return {
            "algorithm": "Ed25519",
            "key_id": pair.key_id,
            "payload": payload,
            "signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="),
        }

    def _response(self, license_row: dict[str, Any], branch: dict[str, Any],
                  device: dict[str, Any], token: str) -> dict[str, Any]:
        pair = self.authority._key_pair()
        lease = self._lease(license_row, branch, device)
        return {
            "activation_token": token,
            "lease": lease,
            "check_interval_days": CHECK_INTERVAL_DAYS,
            "public_key": base64.b64encode(pair.public_key).decode("ascii"),
            "key_id": pair.key_id,
            "server_validated_at": lease["payload"]["issued_at"],
        }

    def activate_primary(
        self,
        product_code: str,
        license_key: str,
        installation_id: str,
        device_label: str,
        branch_name: str,
        recover_existing: bool = False,
        device_public_key: str | None = None,
        device_challenge_id: str | None = None,
        device_signature: str | None = None,
        device_metadata: dict[str, Any] | None = None,
        approval_pin: str | None = None,
    ) -> dict[str, Any]:
        if recover_existing:
            raise LicenseAuthorityError(
                409,
                "PRIMARY_DEVICE_RELEASE_REQUIRED",
                "El dispositivo principal solo puede cambiarse mediante una liberación administrativa con pago confirmado y auditoría.",
            )
        license_row = self._license_by_key(product_code, license_key)
        installation_id = installation_id.strip()
        if not all((device_public_key, device_challenge_id, device_signature)):
            raise LicenseAuthorityError(
                422, "DEVICE_PROOF_REQUIRED",
                "El alta principal requiere identidad criptográfica del dispositivo.",
            )
        identity = self._consume_device_challenge(
            device_challenge_id,
            installation_id,
            device_public_key,
            device_signature,
            "primary_activation",
            device_metadata,
        )
        try:
            license_document = json.loads(license_row.get("document_json") or "{}")
        except (TypeError, json.JSONDecodeError):
            license_document = {}
        bound_device_code = (
            str(license_document.get("device_code") or "").strip().upper()
            if isinstance(license_document, dict) else ""
        )
        if bound_device_code:
            actual_device_code = self._device_registration_code(identity["fingerprint"])
            if actual_device_code != bound_device_code:
                raise LicenseAuthorityError(
                    409,
                    "LICENSE_DEVICE_MISMATCH",
                    "Esta licencia fue emitida para otro ID de eShokFix. "
                    "Verifica que estés usando el teléfono indicado al generar la licencia.",
                )
        approval_pin_hash = None
        if approval_pin:
            try:
                approval_pin_hash = hash_pin(approval_pin)
            except ValueError as exc:
                raise LicenseAuthorityError(422, "INVALID_APPROVAL_PIN", str(exc)) from exc
        label = device_label.strip()[:120] or "Dispositivo principal"
        name = branch_name.strip()[:120] or "Sucursal principal"
        if not installation_id or len(installation_id) > 128:
            raise LicenseAuthorityError(422, "INVALID_INSTALLATION", "El identificador del dispositivo no es válido.")
        now = iso(utc_now())
        token = secrets.token_urlsafe(48)
        token_digest = _token_hash(token)

        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            branch = connection.execute(
                "SELECT * FROM license_branches WHERE license_id = ? AND role = 'primary'",
                (license_row["id"],),
            ).fetchone()
            if branch is None:
                if identity is not None and approval_pin_hash is None:
                    raise LicenseAuthorityError(
                        422, "APPROVAL_PIN_REQUIRED",
                        "Configura un PIN de seis dígitos para aprobar nuevos dispositivos.",
                    )
                branch_id = str(uuid.uuid4())
                branch_data = {
                    "id": branch_id,
                    "license_id": license_row["id"],
                    "branch_code": _branch_code("primary"),
                    "name": name,
                    "role": "primary",
                    "status": "active",
                    "created_at": now,
                    "disabled_at": None,
                }
                connection.execute(
                    """INSERT INTO license_branches
                       (id, license_id, branch_code, name, role, status, created_at)
                       VALUES (?, ?, ?, ?, 'primary', 'active', ?)""",
                    (branch_id, license_row["id"], branch_data["branch_code"], name, now),
                )
            else:
                branch_data = dict(branch)
                if branch["status"] != "active":
                    raise LicenseAuthorityError(409, "PRIMARY_BRANCH_DISABLED", "La sucursal principal está deshabilitada.")

                active_devices = connection.execute(
                    """SELECT * FROM license_devices
                       WHERE license_id = ? AND branch_id = ? AND revoked_at IS NULL
                       ORDER BY activated_at, id""",
                    (license_row["id"], branch["id"]),
                ).fetchall()
                existing = next(
                    (item for item in active_devices if item["installation_id"] == installation_id),
                    None,
                )
                if existing is not None:
                    device_id = existing["id"]
                    if (
                        identity is not None
                        and existing["device_fingerprint"]
                        and existing["device_fingerprint"] != identity["fingerprint"]
                    ):
                        raise LicenseAuthorityError(
                            409, "DEVICE_IDENTITY_MISMATCH",
                            "La identidad criptográfica no corresponde al equipo principal registrado.",
                        )
                    if identity is not None and not existing["approval_pin_hash"] and approval_pin_hash is None:
                        raise LicenseAuthorityError(
                            422, "APPROVAL_PIN_REQUIRED",
                            "Configura un PIN de seis dígitos para aprobar nuevos dispositivos.",
                        )
                    connection.execute(
                        """UPDATE license_devices SET token_hash = ?, device_label = ?,
                           last_validated_at = ? WHERE id = ?""",
                        (token_digest, label, now, device_id),
                    )
                    device_data = {
                        **dict(existing),
                        "token_hash": token_digest,
                        "device_label": label,
                        "last_validated_at": now,
                    }
                    self.authority._event(
                        connection,
                        license_row["id"],
                        "enterprise.primary.reauthenticated",
                        "mobile",
                        {"branch_id": branch["id"], "device_id": device_id},
                    )
                elif recover_existing and len(active_devices) == 1:
                    if identity is not None and approval_pin_hash is None:
                        raise LicenseAuthorityError(
                            422, "APPROVAL_PIN_REQUIRED",
                            "Configura un PIN de seis dígitos para aprobar nuevos dispositivos.",
                        )
                    # Explicit recovery replaces the one occupied primary seat.
                    # The former installation token stops working; no extra seat is created.
                    previous = dict(active_devices[0])
                    device_id = previous["id"]
                    connection.execute(
                        """UPDATE license_devices
                           SET installation_id = ?, token_hash = ?, device_label = ?,
                               last_validated_at = ?
                           WHERE id = ? AND revoked_at IS NULL""",
                        (installation_id, token_digest, label, now, device_id),
                    )
                    device_data = {
                        **previous,
                        "installation_id": installation_id,
                        "token_hash": token_digest,
                        "device_label": label,
                        "last_validated_at": now,
                    }
                    self.authority._event(
                        connection,
                        license_row["id"],
                        "enterprise.primary.recovered",
                        "mobile",
                        {
                            "branch_id": branch["id"],
                            "device_id": device_id,
                            "previous_installation_id": previous["installation_id"],
                            "replacement_installation_id": installation_id,
                        },
                    )
                elif active_devices:
                    if recover_existing:
                        raise LicenseAuthorityError(
                            409,
                            "PRIMARY_DEVICE_RECOVERY_AMBIGUOUS",
                            "Hay varios dispositivos activos en la sucursal principal. Revoca o selecciona el equipo que se reemplazará desde App Manager.",
                        )
                    raise LicenseAuthorityError(
                        409,
                        "PRIMARY_DEVICE_ALREADY_BOUND",
                        "La licencia ya tiene un dispositivo principal. Usa una invitación para incorporar otro equipo.",
                    )
                else:
                    if identity is not None and approval_pin_hash is None:
                        raise LicenseAuthorityError(
                            422, "APPROVAL_PIN_REQUIRED",
                            "Configura un PIN de seis dígitos para aprobar nuevos dispositivos.",
                        )
                    device_id = str(uuid.uuid4())
                    connection.execute(
                        """INSERT INTO license_devices
                           (id, license_id, branch_id, installation_id, device_label,
                            token_hash, activated_at, last_validated_at, is_primary_device)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                        (device_id, license_row["id"], branch["id"], installation_id,
                         label, token_digest, now, now),
                    )
                    device_data = {
                        "id": device_id,
                        "license_id": license_row["id"],
                        "branch_id": branch["id"],
                        "installation_id": installation_id,
                        "device_label": label,
                        "token_hash": token_digest,
                        "activated_at": now,
                        "last_validated_at": now,
                        "revoked_at": None,
                        "is_primary_device": 1,
                    }
                    self.authority._event(
                        connection,
                        license_row["id"],
                        "enterprise.primary.rebound",
                        "mobile",
                        {"branch_id": branch["id"], "device_id": device_id},
                    )

            if branch is None:
                device_id = str(uuid.uuid4())
                connection.execute(
                    """INSERT INTO license_devices
                       (id, license_id, branch_id, installation_id, device_label,
                        token_hash, activated_at, last_validated_at, is_primary_device)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                    (device_id, license_row["id"], branch_data["id"], installation_id,
                     label, token_digest, now, now),
                )
                device_data = {
                    "id": device_id,
                    "license_id": license_row["id"],
                    "branch_id": branch_data["id"],
                    "installation_id": installation_id,
                    "device_label": label,
                    "token_hash": token_digest,
                    "activated_at": now,
                    "last_validated_at": now,
                    "revoked_at": None,
                    "is_primary_device": 1,
                }
                self.authority._event(
                    connection,
                    license_row["id"],
                    "enterprise.primary.activated",
                    "mobile",
                    {"branch_id": branch_data["id"], "device_id": device_id},
                )

            if identity is not None:
                stored = connection.execute(
                    "SELECT device_fingerprint FROM license_devices WHERE id = ?",
                    (device_id,),
                ).fetchone()
                if (
                    stored is not None
                    and stored["device_fingerprint"]
                    and stored["device_fingerprint"] != identity["fingerprint"]
                ):
                    raise LicenseAuthorityError(
                        409, "DEVICE_IDENTITY_MISMATCH",
                        "La licencia principal ya está ligada a otra identidad criptográfica.",
                    )
                connection.execute(
                    """UPDATE license_devices
                       SET device_public_key = ?, device_fingerprint = ?,
                           device_metadata_json = ?,
                           approval_pin_hash = COALESCE(?, approval_pin_hash)
                       WHERE id = ?""",
                    (
                        identity["public_key"],
                        identity["fingerprint"],
                        identity["metadata_json"],
                        approval_pin_hash,
                        device_id,
                    ),
                )
                device_data = {
                    **device_data,
                    "device_public_key": identity["public_key"],
                    "device_fingerprint": identity["fingerprint"],
                    "device_metadata_json": identity["metadata_json"],
                }
            elif approval_pin_hash is not None:
                connection.execute(
                    "UPDATE license_devices SET approval_pin_hash = ? WHERE id = ?",
                    (approval_pin_hash, device_id),
                )

        return self._response(license_row, branch_data, device_data, token)

    def request_device_access(
        self,
        product_code: str,
        license_key: str,
        installation_id: str,
        device_label: str,
        branch_name: str,
        device_public_key: str,
        device_challenge_id: str,
        device_signature: str,
        device_metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create an access request; the primary device chooses the final branch."""
        license_row = self._license_by_key(product_code, license_key)
        installation_id = installation_id.strip()
        label = device_label.strip()[:120] or "Dispositivo"
        name = branch_name.strip()[:120] or "Sucursal secundaria"
        if not installation_id or len(installation_id) > 128:
            raise LicenseAuthorityError(422, "INVALID_INSTALLATION", "El identificador del dispositivo no es válido.")
        identity = self._consume_device_challenge(
            device_challenge_id,
            installation_id,
            device_public_key,
            device_signature,
            "access_request",
            device_metadata,
        )
        now_dt = utc_now()
        now = iso(now_dt)
        expiry = iso(now_dt + timedelta(minutes=30))
        request_secret = secrets.token_urlsafe(48)
        request_secret_digest = _token_hash(request_secret)

        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            primary = connection.execute(
                """SELECT d.id, d.approval_pin_hash, b.id AS primary_branch_id,
                          b.branch_code AS primary_branch_code,
                          b.name AS primary_branch_name
                   FROM license_devices d
                   JOIN license_branches b ON b.id = d.branch_id
                   WHERE d.license_id = ? AND d.revoked_at IS NULL
                     AND d.is_primary_device = 1
                     AND b.role = 'primary' AND b.status = 'active'
                   ORDER BY d.activated_at LIMIT 1""",
                (license_row["id"],),
            ).fetchone()
            if primary is None:
                raise LicenseAuthorityError(
                    409, "PRIMARY_DEVICE_REQUIRED",
                    "La licencia todavía no tiene un dispositivo principal activo.",
                )
            if not primary["approval_pin_hash"]:
                raise LicenseAuthorityError(
                    409, "APPROVAL_PIN_NOT_CONFIGURED",
                    "El dispositivo principal debe configurar su PIN antes de aceptar nuevos equipos.",
                )

            duplicate = connection.execute(
                """SELECT id FROM license_devices
                   WHERE license_id = ? AND revoked_at IS NULL
                     AND (installation_id = ? OR device_fingerprint = ?)""",
                (license_row["id"], installation_id, identity["fingerprint"]),
            ).fetchone()
            if duplicate is not None:
                raise LicenseAuthorityError(
                    409, "DEVICE_ALREADY_REGISTERED",
                    "Este equipo ya está registrado en la licencia.",
                )
            pending_duplicate = connection.execute(
                """SELECT id FROM license_access_requests
                   WHERE license_id = ? AND device_fingerprint = ?
                     AND status = 'pending' AND expires_at > ?""",
                (license_row["id"], identity["fingerprint"], now),
            ).fetchone()
            if pending_duplicate is not None:
                raise LicenseAuthorityError(
                    409, "DEVICE_REQUEST_ALREADY_PENDING",
                    "Este equipo ya tiene una solicitud de acceso pendiente.",
                )
            self._ensure_license_device_capacity(connection, license_row, now)

            connection.execute(
                """UPDATE license_branches SET status = 'expired'
                   WHERE license_id = ? AND role = 'secondary' AND status = 'pending'
                     AND id NOT IN (
                         SELECT branch_id FROM license_access_requests
                         WHERE status = 'pending' AND expires_at > ?
                     )
                     AND id NOT IN (
                         SELECT branch_id FROM license_invitations
                         WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
                     )""",
                (license_row["id"], now, now),
            )
            branch_count = connection.execute(
                """SELECT COUNT(*) FROM license_branches
                   WHERE license_id = ? AND status IN ('active', 'pending')""",
                (license_row["id"],),
            ).fetchone()[0]

            # When another branch can still be created, keep the proposed
            # branch pending. If the branch quota is full, attach the request
            # temporarily to the primary branch; the owner can select any
            # existing branch with capacity during approval.
            if branch_count < int(license_row["branch_limit"]):
                branch_id = str(uuid.uuid4())
                branch_code = _branch_code("secondary")
                branch_data = {
                    "id": branch_id,
                    "branch_code": branch_code,
                    "name": name,
                    "role": "secondary",
                    "status": "pending",
                }
                connection.execute(
                    """INSERT INTO license_branches
                       (id, license_id, branch_code, name, role, status, created_at)
                       VALUES (?, ?, ?, ?, 'secondary', 'pending', ?)""",
                    (branch_id, license_row["id"], branch_code, name, now),
                )
            else:
                branch_data = {
                    "id": primary["primary_branch_id"],
                    "branch_code": primary["primary_branch_code"],
                    "name": primary["primary_branch_name"],
                    "role": "primary",
                    "status": "active",
                }
                branch_id = primary["primary_branch_id"]

            request_id = str(uuid.uuid4())
            connection.execute(
                """INSERT INTO license_access_requests
                   (id, license_id, branch_id, installation_id, device_label,
                    device_public_key, device_fingerprint, device_metadata_json,
                    request_token_hash, status, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)""",
                (
                    request_id,
                    license_row["id"],
                    branch_id,
                    installation_id,
                    label,
                    identity["public_key"],
                    identity["fingerprint"],
                    identity["metadata_json"],
                    request_secret_digest,
                    now,
                    expiry,
                ),
            )
            self.authority._event(
                connection,
                license_row["id"],
                "enterprise.device.access_requested",
                "mobile",
                {
                    "request_id": request_id,
                    "branch_id": branch_id,
                    "primary_device_id": primary["id"],
                    "device_fingerprint": identity["fingerprint"],
                    "device_label": label,
                },
            )

        return {
            "request_id": request_id,
            "request_secret": request_secret,
            "status": "pending",
            "branch_id": branch_data["id"],
            "branch_code": branch_data["branch_code"],
            "branch_name": branch_data["name"],
            "device_label": label,
            "device_fingerprint": identity["fingerprint"],
            "created_at": now,
            "expires_at": expiry,
        }

    def list_pending_access_requests(self, activation_token: str) -> list[dict[str, Any]]:
        now = iso(utc_now())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            primary = self._primary_device_for_token(connection, activation_token)
            expired = connection.execute(
                """SELECT id, branch_id FROM license_access_requests
                   WHERE license_id = ? AND status = 'pending' AND expires_at <= ?""",
                (primary["license_id"], now),
            ).fetchall()
            for request in expired:
                connection.execute(
                    "UPDATE license_access_requests SET status = 'expired' WHERE id = ?",
                    (request["id"],),
                )
                connection.execute(
                    "UPDATE license_branches SET status = 'expired' WHERE id = ? AND status = 'pending'",
                    (request["branch_id"],),
                )
            rows = connection.execute(
                """SELECT r.id, r.branch_id, r.installation_id, r.device_label,
                          r.device_fingerprint, r.device_metadata_json,
                          r.created_at, r.expires_at, b.name AS branch_name,
                          b.branch_code
                   FROM license_access_requests r
                   JOIN license_branches b ON b.id = r.branch_id
                   WHERE r.license_id = ? AND r.status = 'pending'
                     AND r.expires_at > ?
                   ORDER BY r.created_at""",
                (primary["license_id"], now),
            ).fetchall()
        result = []
        for row in rows:
            try:
                metadata = json.loads(row["device_metadata_json"])
            except json.JSONDecodeError:
                metadata = {}
            result.append({
                **dict(row),
                "device_metadata": metadata,
            })
        return result

    def list_approvable_branches(self, activation_token: str) -> list[dict[str, Any]]:
        """Return active branches and live capacity to the root primary device."""
        now = iso(utc_now())
        with database(self.database_path) as connection:
            primary = self._primary_device_for_token(connection, activation_token)
            rows = connection.execute(
                """SELECT b.id, b.branch_code, b.name, b.role, b.status,
                          (SELECT COUNT(*) FROM license_devices d
                           WHERE d.branch_id = b.id AND d.revoked_at IS NULL)
                              AS active_devices,
                          (SELECT COUNT(*) FROM license_access_requests r
                           WHERE r.branch_id = b.id AND r.status = 'pending'
                             AND r.expires_at > ?)
                              AS pending_requests,
                          (SELECT COUNT(*) FROM license_invitations i
                           WHERE i.branch_id = b.id AND i.used_at IS NULL
                             AND i.revoked_at IS NULL AND i.expires_at > ?)
                              AS pending_invitations
                   FROM license_branches b
                   WHERE b.license_id = ? AND b.status = 'active'
                   ORDER BY CASE b.role WHEN 'primary' THEN 0 ELSE 1 END,
                            b.created_at""",
                (now, now, primary["license_id"]),
            ).fetchall()
            global_usage = self._license_device_usage(
                connection, str(primary["license_id"]), now
            )
            global_limit = self._license_device_limit(primary)
            global_available = max(
                0,
                global_limit
                - global_usage["active_devices"]
                - global_usage["pending_requests"]
                - global_usage["pending_invitations"],
            )
        return [
            {
                **dict(row),
                "device_limit": int(primary["devices_per_branch"]),
                "global_device_limit": global_limit,
                "global_available_seats": global_available,
                "available_seats": min(
                    global_available,
                    max(
                        0,
                        int(primary["devices_per_branch"])
                        - int(row["active_devices"])
                        - int(row["pending_requests"])
                        - int(row["pending_invitations"]),
                    ),
                ),
            }
            for row in rows
        ]

    @staticmethod
    def _access_approval_document(primary, request, decision: str) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "document_type": "eshok_device_access_approval",
            "license_id": primary["license_id"],
            "request_id": request["id"],
            "decision": decision,
            "primary_device_id": primary["id"],
            "device_fingerprint": primary["device_fingerprint"],
            "request_created_at": request["created_at"],
            "request_expires_at": request["expires_at"],
        }

    def device_approval_document(
        self,
        activation_token: str,
        request_id: str,
        decision: str,
    ) -> dict[str, Any]:
        if decision not in {"approve", "reject"}:
            raise LicenseAuthorityError(
                422, "INVALID_APPROVAL_DECISION", "La decisión de aprobación no es válida."
            )
        now = iso(utc_now())
        with database(self.database_path) as connection:
            primary = self._primary_device_for_token(connection, activation_token)
            request = connection.execute(
                """SELECT * FROM license_access_requests
                   WHERE id = ? AND license_id = ?""",
                (request_id, primary["license_id"]),
            ).fetchone()
            if request is None:
                raise LicenseAuthorityError(404, "ACCESS_REQUEST_NOT_FOUND", "No se encontró la solicitud.")
            if request["status"] != "pending" or request["expires_at"] <= now:
                raise LicenseAuthorityError(
                    409, "ACCESS_REQUEST_NOT_PENDING",
                    "La solicitud ya no está pendiente o venció.",
                )
            if not primary["device_public_key"] or not primary["device_fingerprint"]:
                raise LicenseAuthorityError(
                    409, "DEVICE_BIOMETRIC_APPROVAL_UNAVAILABLE",
                    "El equipo principal no tiene una identidad criptográfica compatible.",
                )
            document = self._access_approval_document(primary, request, decision)
        return {
            "algorithm": "ECDSA-P256-SHA256",
            "device_fingerprint": primary["device_fingerprint"],
            "signing_document": document,
        }

    def _verify_primary_approval_proof(
        self,
        connection,
        primary,
        request,
        approval_pin: str | None,
        approval_signature: str | None,
        decision: str,
    ) -> None:
        if approval_pin and approval_signature:
            raise LicenseAuthorityError(
                422, "AMBIGUOUS_APPROVAL_PROOF",
                "Utiliza PIN o firma biométrica, no ambos.",
            )
        if approval_pin:
            self._verify_primary_approval_pin(connection, primary, request, approval_pin)
            return
        if not approval_signature:
            raise LicenseAuthorityError(
                422, "APPROVAL_PROOF_REQUIRED",
                "La aprobación requiere PIN o firma biométrica del dispositivo principal.",
            )
        if not primary["device_public_key"] or not primary["device_fingerprint"]:
            raise LicenseAuthorityError(
                409, "DEVICE_BIOMETRIC_APPROVAL_UNAVAILABLE",
                "El equipo principal no tiene una identidad criptográfica compatible.",
            )
        document = self._access_approval_document(primary, request, decision)
        try:
            signature = base64.b64decode(approval_signature, validate=True)
            identity = self._normalize_device_identity(primary["device_public_key"])
            identity["public_key_object"].verify(
                signature,
                canonical_document(document),
                ec.ECDSA(hashes.SHA256()),
            )
        except (ValueError, InvalidSignature) as exc:
            raise LicenseAuthorityError(
                401, "INVALID_BIOMETRIC_APPROVAL",
                "La firma biométrica no corresponde a esta solicitud y decisión.",
            ) from exc

    def _verify_primary_approval_pin(
        self,
        connection,
        primary,
        request,
        approval_pin: str,
    ) -> None:
        pin_hash = primary["approval_pin_hash"]
        if not pin_hash:
            raise LicenseAuthorityError(
                409, "APPROVAL_PIN_NOT_CONFIGURED",
                "El dispositivo principal todavía no configuró su PIN de aprobación.",
            )

        now_dt = utc_now()
        locked_until_value = primary["approval_pin_locked_until"]
        if locked_until_value:
            locked_until = datetime.fromisoformat(locked_until_value)
            if locked_until > now_dt:
                raise LicenseAuthorityError(
                    429, "APPROVAL_PIN_LOCKED",
                    "El PIN de aprobación está bloqueado temporalmente por intentos fallidos.",
                )
            connection.execute(
                """UPDATE license_devices
                   SET approval_pin_failed_attempts = 0,
                       approval_pin_locked_until = NULL
                   WHERE id = ?""",
                (primary["id"],),
            )

        if verify_pin(pin_hash, approval_pin):
            connection.execute(
                """UPDATE license_devices
                   SET approval_pin_failed_attempts = 0,
                       approval_pin_locked_until = NULL
                   WHERE id = ?""",
                (primary["id"],),
            )
            return

        attempts = int(primary["approval_pin_failed_attempts"] or 0) + 1
        locked_until = (
            iso(now_dt + timedelta(minutes=15)) if attempts >= 5 else None
        )
        connection.execute(
            """UPDATE license_devices
               SET approval_pin_failed_attempts = ?,
                   approval_pin_locked_until = ?
               WHERE id = ?""",
            (attempts, locked_until, primary["id"]),
        )
        request_attempts = int(
            connection.execute(
                "SELECT failed_approval_attempts FROM license_access_requests WHERE id = ?",
                (request["id"],),
            ).fetchone()[0]
        ) + 1
        if request_attempts >= 5:
            connection.execute(
                """UPDATE license_access_requests
                   SET failed_approval_attempts = ?, status = 'rejected', reviewed_at = ?
                   WHERE id = ?""",
                (request_attempts, iso(now_dt), request["id"]),
            )
            connection.execute(
                "UPDATE license_branches SET status = 'expired' WHERE id = ? AND status = 'pending'",
                (request["branch_id"],),
            )
        else:
            connection.execute(
                "UPDATE license_access_requests SET failed_approval_attempts = ? WHERE id = ?",
                (request_attempts, request["id"]),
            )
        # Persist failed attempts before returning an authentication error.
        connection.commit()
        if locked_until is not None:
            raise LicenseAuthorityError(
                429, "APPROVAL_PIN_LOCKED",
                "Se bloqueó temporalmente el PIN tras cinco intentos incorrectos.",
            )
        raise LicenseAuthorityError(
            401, "INVALID_APPROVAL_PIN",
            "El PIN de aprobación es incorrecto.",
        )

    def approve_device_access(
        self,
        activation_token: str,
        request_id: str,
        approval_pin: str | None = None,
        target_branch_id: str | None = None,
        approval_signature: str | None = None,
    ) -> dict[str, Any]:
        now = iso(utc_now())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            primary = self._primary_device_for_token(connection, activation_token)
            request = connection.execute(
                """SELECT * FROM license_access_requests
                   WHERE id = ? AND license_id = ?""",
                (request_id, primary["license_id"]),
            ).fetchone()
            if request is None:
                raise LicenseAuthorityError(404, "ACCESS_REQUEST_NOT_FOUND", "No se encontró la solicitud.")
            if request["status"] != "pending" or request["expires_at"] <= now:
                if request["status"] == "pending":
                    connection.execute(
                        "UPDATE license_access_requests SET status = 'expired' WHERE id = ?",
                        (request_id,),
                    )
                    connection.execute(
                        "UPDATE license_branches SET status = 'expired' WHERE id = ? AND status = 'pending'",
                        (request["branch_id"],),
                    )
                raise LicenseAuthorityError(
                    409, "ACCESS_REQUEST_NOT_PENDING",
                    "La solicitud ya no está pendiente o venció.",
                )
            self._verify_primary_approval_proof(
                connection, primary, request, approval_pin, approval_signature, "approve"
            )

            proposed_branch = connection.execute(
                """SELECT * FROM license_branches
                   WHERE id = ? AND license_id = ? AND status IN ('active', 'pending')""",
                (request["branch_id"], primary["license_id"]),
            ).fetchone()
            if proposed_branch is None:
                raise LicenseAuthorityError(
                    409, "ACCESS_BRANCH_NOT_AVAILABLE",
                    "La sucursal propuesta ya no está disponible.",
                )

            if target_branch_id and target_branch_id != proposed_branch["id"]:
                branch = connection.execute(
                    """SELECT * FROM license_branches
                       WHERE id = ? AND license_id = ? AND status = 'active'""",
                    (target_branch_id, primary["license_id"]),
                ).fetchone()
                if branch is None:
                    raise LicenseAuthorityError(
                        404, "TARGET_BRANCH_NOT_FOUND",
                        "La sucursal elegida ya no está activa en esta licencia.",
                    )
                if proposed_branch["status"] == "pending":
                    connection.execute(
                        "UPDATE license_branches SET status = 'expired' WHERE id = ?",
                        (proposed_branch["id"],),
                    )
                connection.execute(
                    "UPDATE license_access_requests SET branch_id = ? WHERE id = ?",
                    (branch["id"], request_id),
                )
            else:
                branch = proposed_branch

            active_devices = connection.execute(
                """SELECT COUNT(*) FROM license_devices
                   WHERE branch_id = ? AND revoked_at IS NULL""",
                (branch["id"],),
            ).fetchone()[0]
            other_pending = connection.execute(
                """SELECT COUNT(*) FROM license_access_requests
                   WHERE branch_id = ? AND id != ? AND status = 'pending'
                     AND expires_at > ?""",
                (branch["id"], request_id, now),
            ).fetchone()[0]
            pending_invites = connection.execute(
                """SELECT COUNT(*) FROM license_invitations
                   WHERE branch_id = ? AND used_at IS NULL AND revoked_at IS NULL
                     AND expires_at > ?""",
                (branch["id"], now),
            ).fetchone()[0]
            if (
                active_devices + other_pending + pending_invites
                >= int(primary["devices_per_branch"])
            ):
                raise LicenseAuthorityError(
                    409, "DEVICE_LIMIT_REACHED",
                    "La sucursal elegida alcanzó su límite de dispositivos.",
                )
            self._ensure_license_device_capacity(
                connection,
                primary,
                now,
                exclude_request_id=request_id,
            )

            device_id = str(uuid.uuid4())
            connection.execute(
                """INSERT INTO license_devices
                   (id, license_id, branch_id, installation_id, device_label,
                    token_hash, activated_at, last_validated_at,
                    device_public_key, device_fingerprint, device_metadata_json,
                    is_primary_device)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""",
                (
                    device_id,
                    primary["license_id"],
                    branch["id"],
                    request["installation_id"],
                    request["device_label"],
                    request["request_token_hash"],
                    now,
                    now,
                    request["device_public_key"],
                    request["device_fingerprint"],
                    request["device_metadata_json"],
                ),
            )
            if branch["status"] == "pending":
                connection.execute(
                    "UPDATE license_branches SET status = 'active' WHERE id = ?",
                    (branch["id"],),
                )
            connection.execute(
                """UPDATE license_access_requests
                   SET status = 'approved', reviewed_at = ?,
                       branch_id = ?, reviewed_by_device_id = ?, device_id = ?
                   WHERE id = ?""",
                (now, branch["id"], primary["id"], device_id, request_id),
            )
            self.authority._event(
                connection,
                primary["license_id"],
                "enterprise.device.access_approved",
                "primary_device",
                {
                    "request_id": request_id,
                    "branch_id": branch["id"],
                    "device_id": device_id,
                    "reviewed_by_device_id": primary["id"],
                },
            )
        return {
            "request_id": request_id,
            "status": "approved",
            "branch_id": branch["id"],
            "branch_code": branch["branch_code"],
            "branch_name": branch["name"],
            "device_id": device_id,
            "approved_at": now,
        }

    def reject_device_access(
        self,
        activation_token: str,
        request_id: str,
        approval_pin: str | None = None,
        approval_signature: str | None = None,
    ) -> dict[str, Any]:
        now = iso(utc_now())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            primary = self._primary_device_for_token(connection, activation_token)
            request = connection.execute(
                """SELECT * FROM license_access_requests
                   WHERE id = ? AND license_id = ?""",
                (request_id, primary["license_id"]),
            ).fetchone()
            if request is None:
                raise LicenseAuthorityError(404, "ACCESS_REQUEST_NOT_FOUND", "No se encontró la solicitud.")
            if request["status"] != "pending" or request["expires_at"] <= now:
                raise LicenseAuthorityError(
                    409, "ACCESS_REQUEST_NOT_PENDING",
                    "La solicitud ya no está pendiente o venció.",
                )
            self._verify_primary_approval_proof(
                connection, primary, request, approval_pin, approval_signature, "reject"
            )
            connection.execute(
                """UPDATE license_access_requests SET status = 'rejected',
                   reviewed_at = ?, reviewed_by_device_id = ? WHERE id = ?""",
                (now, primary["id"], request_id),
            )
            connection.execute(
                "UPDATE license_branches SET status = 'expired' WHERE id = ? AND status = 'pending'",
                (request["branch_id"],),
            )
            self.authority._event(
                connection,
                primary["license_id"],
                "enterprise.device.access_rejected",
                "primary_device",
                {
                    "request_id": request_id,
                    "branch_id": request["branch_id"],
                    "reviewed_by_device_id": primary["id"],
                },
            )
        return {"request_id": request_id, "status": "rejected", "reviewed_at": now}

    def check_device_access_request(
        self,
        request_id: str,
        request_secret: str,
    ) -> dict[str, Any]:
        now = iso(utc_now())
        secret_digest = _token_hash(request_secret.strip())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT r.*, b.name AS branch_name, b.branch_code,
                          b.role AS branch_role, b.status AS branch_status,
                          l.subject, l.organization_id,
                          l.revoked_at AS license_revoked_at,
                          l.not_before AS license_not_before,
                          l.expires_at AS license_expires_at,
                          l.permissions_json, l.branch_limit, l.devices_per_branch,
                          l.max_devices_total, l.max_activations,
                          l.license_profile_id, l.license_mode, l.profile_snapshot_json,
                          p.offline_grace_days, p.status AS product_status
                   FROM license_access_requests r
                   JOIN license_branches b ON b.id = r.branch_id
                   JOIN licenses l ON l.id = r.license_id
                   JOIN products p ON p.id = l.product_id
                   WHERE r.id = ? AND r.request_token_hash = ?""",
                (request_id, secret_digest),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(401, "INVALID_ACCESS_REQUEST_SECRET", "La solicitud no existe o su secreto no es válido.")
            if row["status"] == "pending" and row["expires_at"] <= now:
                connection.execute(
                    "UPDATE license_access_requests SET status = 'expired' WHERE id = ?",
                    (request_id,),
                )
                connection.execute(
                    "UPDATE license_branches SET status = 'expired' WHERE id = ? AND status = 'pending'",
                    (row["branch_id"],),
                )
                return {"request_id": request_id, "status": "expired"}
            if row["status"] != "approved":
                return {
                    "request_id": request_id,
                    "status": row["status"],
                    "expires_at": row["expires_at"],
                }

            device = connection.execute(
                """SELECT * FROM license_devices
                   WHERE id = ? AND revoked_at IS NULL""",
                (row["device_id"],),
            ).fetchone()
            if device is None or row["branch_status"] != "active":
                raise LicenseAuthorityError(
                    403, "DEVICE_ACCESS_REVOKED",
                    "La autorización del dispositivo ya no está activa.",
                )
            license_row = dict(row)
            license_row["id"] = row["license_id"]
            license_row["organization_id"] = row["organization_id"] or row["license_id"]
            license_row["revoked_at"] = row["license_revoked_at"]
            license_row["not_before"] = row["license_not_before"]
            license_row["expires_at"] = row["license_expires_at"]
            license_row["product_code"] = "eshokfix"
            license_row["product_name"] = "eShokFix"
            license_row["product_status"] = row["product_status"]
            branch_data = {
                "id": row["branch_id"],
                "license_id": row["license_id"],
                "branch_code": row["branch_code"],
                "name": row["branch_name"],
                "role": row["branch_role"],
                "status": row["branch_status"],
            }
            device_data = dict(device)
        response = self._response(license_row, branch_data, device_data, request_secret)
        response["request_id"] = request_id
        response["status"] = "approved"
        return response

    def create_invitation(self, activation_token: str, branch_name: str,
                          expires_hours: int = 24, branch_id: str | None = None) -> dict[str, Any]:
        if not 1 <= expires_hours <= 72:
            raise LicenseAuthorityError(422, "INVALID_INVITATION_EXPIRY", "La invitación debe vencer entre 1 y 72 horas.")
        now_dt = utc_now()
        now = iso(now_dt)
        expiry = iso(now_dt + timedelta(hours=expires_hours))
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            creator = connection.execute(
                """SELECT d.*, l.subject, l.revoked_at, l.expires_at, l.not_before,
                          p.status AS product_status, p.offline_grace_days,
                          l.revoked_at AS license_revoked_at,
                          l.branch_limit, l.devices_per_branch, l.max_devices_total,
                          l.max_activations, l.id AS license_id,
                          b.role AS creator_branch_role, b.status AS creator_branch_status
                   FROM license_devices d
                   JOIN license_branches b ON b.id = d.branch_id
                   JOIN licenses l ON l.id = d.license_id
                   JOIN products p ON p.id = l.product_id
                   WHERE d.token_hash = ? AND d.revoked_at IS NULL""",
                (_token_hash(activation_token.strip()),),
            ).fetchone()
            if creator is None:
                raise LicenseAuthorityError(401, "INVALID_ACTIVATION", "El dispositivo no tiene autorización para generar invitaciones.")
            license_row = dict(creator)
            license_row["revoked_at"] = creator["license_revoked_at"]
            state = self.authority._status(license_row, creator["product_status"], now)
            if state != "active":
                raise LicenseAuthorityError(403, f"LICENSE_{state.upper()}", "La licencia no permite generar invitaciones.")
            if creator["creator_branch_role"] != "primary" or creator["creator_branch_status"] != "active":
                raise LicenseAuthorityError(
                    403, "PRIMARY_DEVICE_REQUIRED",
                    "Las invitaciones empresariales solo se generan desde un dispositivo principal activo.",
                )
            self._ensure_license_device_capacity(connection, creator, now)
            if branch_id:
                branch = connection.execute(
                    "SELECT * FROM license_branches WHERE id = ? AND license_id = ?",
                    (branch_id, creator["license_id"]),
                ).fetchone()
                if branch is None or branch["status"] != "active":
                    raise LicenseAuthorityError(404, "BRANCH_NOT_FOUND", "No se encontró una sucursal activa de esta empresa.")
                active_devices = connection.execute(
                    """SELECT COUNT(*) FROM license_devices
                       WHERE branch_id = ? AND revoked_at IS NULL""",
                    (branch_id,),
                ).fetchone()[0]
                pending_invites = connection.execute(
                    """SELECT COUNT(*) FROM license_invitations
                       WHERE branch_id = ? AND used_at IS NULL AND revoked_at IS NULL
                         AND expires_at > ?""",
                    (branch_id, now),
                ).fetchone()[0]
                pending_requests = connection.execute(
                    """SELECT COUNT(*) FROM license_access_requests
                       WHERE branch_id = ? AND status = 'pending' AND expires_at > ?""",
                    (branch_id, now),
                ).fetchone()[0]
                if (
                    active_devices + pending_invites + pending_requests
                    >= creator["devices_per_branch"]
                ):
                    raise LicenseAuthorityError(409, "DEVICE_LIMIT_REACHED", "La sucursal ya alcanzó el límite de dispositivos.")
                branch_data = dict(branch)
            else:
                connection.execute(
                    """UPDATE license_branches SET status = 'expired'
                       WHERE license_id = ? AND status = 'pending'
                         AND id NOT IN (
                             SELECT branch_id FROM license_invitations
                             WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
                         )""",
                    (creator["license_id"], now),
                )
                active_branches = connection.execute(
                    """SELECT COUNT(*) FROM license_branches
                       WHERE license_id = ? AND status IN ('active', 'pending')""",
                    (creator["license_id"],),
                ).fetchone()[0]
                if active_branches >= creator["branch_limit"]:
                    raise LicenseAuthorityError(409, "BRANCH_LIMIT_REACHED", "La licencia alcanzó el límite de sucursales.")
                name = branch_name.strip()[:120]
                if not name:
                    raise LicenseAuthorityError(422, "INVALID_BRANCH_NAME", "Escribe el nombre de la sucursal.")
                branch_id = str(uuid.uuid4())
                branch_data = {
                    "id": branch_id, "license_id": creator["license_id"],
                    "branch_code": _branch_code("secondary"), "name": name,
                    "role": "secondary", "status": "pending", "created_at": now,
                    "disabled_at": None,
                }
                connection.execute(
                    """INSERT INTO license_branches
                       (id, license_id, branch_code, name, role, status, created_at)
                       VALUES (?, ?, ?, ?, 'secondary', 'pending', ?)""",
                    (branch_id, creator["license_id"], branch_data["branch_code"], name, now),
                )
            invitation_code = _new_invitation_code()
            invitation_id = str(uuid.uuid4())
            connection.execute(
                """INSERT INTO license_invitations
                   (id, license_id, branch_id, token_hash, created_by_device_id,
                    expires_at, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (invitation_id, creator["license_id"], branch_data["id"],
                 _token_hash(invitation_code), creator["id"], expiry, now),
            )
            self.authority._event(
                connection, creator["license_id"], "enterprise.invitation.created", "mobile",
                {"branch_id": branch_data["id"], "invitation_id": invitation_id, "expires_at": expiry},
            )
        return {
            "invitation_code": invitation_code,
            "branch_id": branch_data["id"],
            "branch_code": branch_data["branch_code"],
            "branch_name": branch_data["name"],
            "expires_at": expiry,
            "expires_hours": expires_hours,
        }

    def join_branch(self, invitation_code: str, installation_id: str,
                    device_label: str) -> dict[str, Any]:
        compact_code = "".join(invitation_code.upper().split()).replace("-", "")
        if not compact_code.startswith("INV") or len(compact_code) != 23:
            raise LicenseAuthorityError(401, "INVALID_INVITATION", "El código de invitación no es válido.")
        normalized_code = "INV-" + "-".join(
            compact_code[index:index + 5] for index in range(3, 23, 5)
        )
        now_dt = utc_now()
        now = iso(now_dt)
        token = secrets.token_urlsafe(48)
        token_digest = _token_hash(token)
        installation_id = installation_id.strip()
        label = device_label.strip()[:120] or "Dispositivo"
        if not installation_id or len(installation_id) > 128:
            raise LicenseAuthorityError(422, "INVALID_INSTALLATION", "El identificador del dispositivo no es válido.")
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            invite = connection.execute(
                """SELECT i.*, b.branch_code, b.name AS branch_name, b.role,
                          b.status AS branch_status, l.subject, l.organization_id,
                          l.revoked_at AS license_revoked_at, l.max_activations,
                          l.branch_limit, l.devices_per_branch, l.max_devices_total,
                          l.license_profile_id, l.license_mode, l.profile_snapshot_json,
                          l.not_before, l.expires_at AS license_expires_at,
                          p.status AS product_status,
                          p.offline_grace_days
                   FROM license_invitations i
                   JOIN license_branches b ON b.id = i.branch_id
                   JOIN licenses l ON l.id = i.license_id
                   JOIN products p ON p.id = l.product_id
                   WHERE i.token_hash = ?""",
                (_token_hash(normalized_code),),
            ).fetchone()
            if invite is None or invite["used_at"] is not None or invite["revoked_at"] is not None:
                raise LicenseAuthorityError(401, "INVALID_INVITATION", "La invitación ya fue utilizada, revocada o no existe.")
            if invite["expires_at"] <= now:
                raise LicenseAuthorityError(410, "INVITATION_EXPIRED", "La invitación venció. Solicita una nueva.")
            license_row = dict(invite)
            license_row["revoked_at"] = invite["license_revoked_at"]
            license_row["expires_at"] = invite["license_expires_at"]
            state = self.authority._status(license_row, invite["product_status"], now)
            if state != "active":
                raise LicenseAuthorityError(403, f"LICENSE_{state.upper()}", "La licencia empresarial no está activa.")
            if invite["branch_status"] == "disabled":
                raise LicenseAuthorityError(403, "BRANCH_DISABLED", "La sucursal está deshabilitada.")
            already = connection.execute(
                """SELECT id FROM license_devices
                   WHERE license_id = ? AND installation_id = ? AND revoked_at IS NULL""",
                (invite["license_id"], installation_id),
            ).fetchone()
            if already is not None:
                raise LicenseAuthorityError(409, "DEVICE_ALREADY_REGISTERED", "Este teléfono ya está registrado en la empresa.")
            active_devices = connection.execute(
                """SELECT COUNT(*) FROM license_devices
                   WHERE branch_id = ? AND revoked_at IS NULL""",
                (invite["branch_id"],),
            ).fetchone()[0]
            pending_requests = connection.execute(
                """SELECT COUNT(*) FROM license_access_requests
                   WHERE branch_id = ? AND status = 'pending' AND expires_at > ?""",
                (invite["branch_id"], now),
            ).fetchone()[0]
            other_pending_invitations = connection.execute(
                """SELECT COUNT(*) FROM license_invitations
                   WHERE branch_id = ? AND id != ? AND used_at IS NULL
                     AND revoked_at IS NULL AND expires_at > ?""",
                (invite["branch_id"], invite["id"], now),
            ).fetchone()[0]
            if (
                active_devices + pending_requests + other_pending_invitations
                >= invite["devices_per_branch"]
            ):
                raise LicenseAuthorityError(409, "DEVICE_LIMIT_REACHED", "La sucursal ya alcanzó el límite de dispositivos.")
            self._ensure_license_device_capacity(
                connection,
                invite,
                now,
                exclude_invitation_id=str(invite["id"]),
            )
            device_id = str(uuid.uuid4())
            connection.execute(
                """INSERT INTO license_devices
                   (id, license_id, branch_id, installation_id, device_label,
                    token_hash, activated_at, last_validated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (device_id, invite["license_id"], invite["branch_id"], installation_id,
                 label, token_digest, now, now),
            )
            connection.execute(
                "UPDATE license_invitations SET used_at = ? WHERE id = ? AND used_at IS NULL",
                (now, invite["id"]),
            )
            connection.execute(
                "UPDATE license_branches SET status = 'active' WHERE id = ?",
                (invite["branch_id"],),
            )
            self.authority._event(
                connection, invite["license_id"], "enterprise.branch.joined", "mobile",
                {"branch_id": invite["branch_id"], "device_id": device_id, "invitation_id": invite["id"]},
            )
            branch_data = {
                "id": invite["branch_id"], "license_id": invite["license_id"],
                "branch_code": invite["branch_code"], "name": invite["branch_name"],
                "role": invite["role"], "status": "active", "created_at": invite["created_at"],
            }
            device_data = {
                "id": device_id, "installation_id": installation_id,
                "device_label": label, "token_hash": token_digest,
            }
            license_row = {
                **license_row, "id": invite["license_id"],
                "product_code": "eshokfix", "product_status": invite["product_status"],
            }
        return self._response(license_row, branch_data, device_data, token)

    def verify(
        self,
        activation_token: str,
        installation_id: str,
        device_public_key: str | None = None,
        device_challenge_id: str | None = None,
        device_signature: str | None = None,
        device_metadata: dict[str, Any] | None = None,
        require_device_proof: bool = False,
    ) -> dict[str, Any]:
        token_digest = _token_hash(activation_token.strip())
        now = iso(utc_now())
        identity = None
        if any((device_public_key, device_challenge_id, device_signature)):
            if not all((device_public_key, device_challenge_id, device_signature)):
                raise LicenseAuthorityError(
                    422, "DEVICE_PROOF_REQUIRED",
                    "Faltan datos para verificar la identidad del dispositivo.",
                )
            identity = self._consume_device_challenge(
                device_challenge_id,
                installation_id,
                device_public_key,
                device_signature,
                "device_validation",
                device_metadata,
            )
        # Legacy installations without a registered fingerprint remain verifiable
        # during migration. Every newly bound device has a fingerprint and must
        # prove possession of its private key on each online validation.
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT d.*, b.branch_code, b.name AS branch_name, b.role,
                          b.status AS branch_status, l.subject, l.organization_id,
                          l.revoked_at AS license_revoked_at,
                          l.not_before, l.expires_at, l.branch_limit,
                          l.devices_per_branch, l.max_devices_total, l.max_activations,
                          l.license_profile_id, l.license_mode, l.profile_snapshot_json,
                          l.permissions_json,
                          p.offline_grace_days, p.status AS product_status,
                          p.name AS product_name
                   FROM license_devices d
                   JOIN license_branches b ON b.id = d.branch_id
                   JOIN licenses l ON l.id = d.license_id
                   JOIN products p ON p.id = l.product_id
                   WHERE d.token_hash = ? AND d.revoked_at IS NULL""",
                (token_digest,),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(
                    401, "INVALID_ACTIVATION", "El dispositivo ya no está autorizado."
                )
            if row["installation_id"] != installation_id:
                raise LicenseAuthorityError(
                    403, "INSTALLATION_MISMATCH",
                    "La autorización pertenece a otro dispositivo.",
                )
            stored_fingerprint = row["device_fingerprint"]
            if stored_fingerprint and identity is None and require_device_proof:
                raise LicenseAuthorityError(
                    422, "DEVICE_PROOF_REQUIRED",
                    "Este equipo debe demostrar la posesión de su clave privada.",
                )
            if identity is not None:
                if stored_fingerprint and stored_fingerprint != identity["fingerprint"]:
                    raise LicenseAuthorityError(
                        403, "DEVICE_IDENTITY_MISMATCH",
                        "La prueba criptográfica pertenece a otro dispositivo.",
                    )
                if not stored_fingerprint:
                    connection.execute(
                        """UPDATE license_devices
                           SET device_public_key = ?, device_fingerprint = ?,
                               device_metadata_json = ?
                           WHERE id = ?""",
                        (
                            identity["public_key"],
                            identity["fingerprint"],
                            identity["metadata_json"],
                            row["id"],
                        ),
                    )
            license_row = dict(row)
            license_row["revoked_at"] = row["license_revoked_at"]
            state = self.authority._status(license_row, row["product_status"], now)
            if state != "active" or row["branch_status"] != "active":
                raise LicenseAuthorityError(
                    403, "LICENSE_NOT_ACTIVE",
                    "La licencia o sucursal ya no está activa.",
                )
            connection.execute(
                "UPDATE license_devices SET last_validated_at = ? WHERE id = ?",
                (now, row["id"]),
            )
            self.authority._event(
                connection,
                row["license_id"],
                "enterprise.device.validated",
                "mobile",
                {
                    "branch_id": row["branch_id"],
                    "device_id": row["id"],
                    "device_fingerprint": row["device_fingerprint"],
                },
            )
            license_data = {
                **license_row,
                "id": row["license_id"],
                "product_code": "eshokfix",
                "product_status": row["product_status"],
            }
            branch_data = {
                "id": row["branch_id"],
                "license_id": row["license_id"],
                "branch_code": row["branch_code"],
                "name": row["branch_name"],
                "role": row["role"],
                "status": row["branch_status"],
            }
            device_data = dict(row)
            if identity is not None:
                device_data.update(
                    {
                        "device_public_key": identity["public_key"],
                        "device_fingerprint": identity["fingerprint"],
                        "device_metadata_json": identity["metadata_json"],
                    }
                )
            device_data["last_validated_at"] = now
        return self._response(
            license_data,
            branch_data,
            device_data,
            activation_token,
        )


    @staticmethod
    def _safe_device_metadata(raw_value: str | None) -> dict[str, Any]:
        if not raw_value:
            return {}
        try:
            value = json.loads(raw_value)
        except (TypeError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def topology(self, license_id: str) -> list[dict[str, Any]]:
        with database(self.database_path) as connection:
            branches = connection.execute(
                """SELECT * FROM license_branches WHERE license_id = ?
                   ORDER BY CASE role WHEN 'primary' THEN 0 ELSE 1 END, created_at""",
                (license_id,),
            ).fetchall()
            result = []
            for branch in branches:
                devices = connection.execute(
                    """SELECT id, installation_id, device_label, activated_at,
                              last_validated_at, revoked_at, device_fingerprint,
                              device_metadata_json, is_primary_device
                       FROM license_devices WHERE branch_id = ?
                       ORDER BY is_primary_device DESC, activated_at, id""",
                    (branch["id"],),
                ).fetchall()
                invitations = connection.execute(
                    """SELECT id, expires_at, used_at, revoked_at, created_at
                       FROM license_invitations WHERE branch_id = ? ORDER BY created_at DESC""",
                    (branch["id"],),
                ).fetchall()
                result.append({
                    **dict(branch),
                    "devices": [
                        {
                            **dict(item),
                            "device_metadata": self._safe_device_metadata(
                                item["device_metadata_json"]
                            ),
                        }
                        for item in devices
                    ],
                    "invitations": [dict(item) for item in invitations],
                })
        return result

    def revoke_device(
        self,
        license_id: str,
        device_id: str,
        actor: str,
        reason: str | None = None,
    ) -> None:
        now = iso(utc_now())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT id, is_primary_device FROM license_devices
                   WHERE id = ? AND license_id = ? AND revoked_at IS NULL""",
                (device_id, license_id),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(404, "DEVICE_NOT_FOUND", "No se encontró un dispositivo activo.")
            if row["is_primary_device"]:
                raise LicenseAuthorityError(
                    409,
                    "PRIMARY_DEVICE_RELEASE_PAYMENT_REQUIRED",
                    "El dispositivo principal requiere una liberación administrativa con confirmación de pago y referencia.",
                )
            connection.execute(
                "UPDATE license_devices SET revoked_at = ? WHERE id = ?", (now, device_id)
            )
            connection.execute(
                """UPDATE license_access_requests
                   SET status = 'rejected', reviewed_at = ?
                   WHERE device_id = ? AND status = 'approved'""",
                (now, device_id),
            )
            self.authority._event(
                connection, license_id, "enterprise.device.revoked", actor,
                {"device_id": device_id, "reason": (reason or "").strip()[:500]},
            )

    def release_primary_device(
        self,
        license_id: str,
        device_id: str,
        actor: str,
        reason: str,
        payment_reference: str,
    ) -> dict[str, Any]:
        normalized_reason = reason.strip()[:500]
        normalized_reference = payment_reference.strip()[:160]
        if len(normalized_reason) < 5:
            raise LicenseAuthorityError(
                422, "PRIMARY_RELEASE_REASON_REQUIRED",
                "El motivo de liberación debe tener al menos cinco caracteres.",
            )
        if len(normalized_reference) < 3:
            raise LicenseAuthorityError(
                422, "PRIMARY_RELEASE_PAYMENT_REFERENCE_REQUIRED",
                "La referencia del pago es obligatoria.",
            )
        now = iso(utc_now())
        release_id = str(uuid.uuid4())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT d.id, d.is_primary_device, d.revoked_at,
                          b.role AS branch_role
                   FROM license_devices d
                   JOIN license_branches b ON b.id = d.branch_id
                   WHERE d.id = ? AND d.license_id = ?""",
                (device_id, license_id),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(
                    404, "DEVICE_NOT_FOUND", "No se encontró el dispositivo."
                )
            if row["revoked_at"] is not None:
                raise LicenseAuthorityError(
                    409, "DEVICE_ALREADY_RELEASED", "El dispositivo ya está liberado."
                )
            if not row["is_primary_device"] or row["branch_role"] != "primary":
                raise LicenseAuthorityError(
                    409, "NOT_PRIMARY_DEVICE",
                    "Esta operación está reservada al dispositivo principal de la licencia.",
                )
            duplicate = connection.execute(
                "SELECT id FROM enterprise_primary_device_releases WHERE payment_reference = ?",
                (normalized_reference,),
            ).fetchone()
            if duplicate is not None:
                raise LicenseAuthorityError(
                    409, "PAYMENT_REFERENCE_ALREADY_USED",
                    "La referencia de pago ya fue utilizada en otra liberación.",
                )
            connection.execute(
                """INSERT INTO enterprise_primary_device_releases
                   (id, license_id, device_id, payment_reference, reason, released_by, released_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    release_id, license_id, device_id, normalized_reference,
                    normalized_reason, actor, now,
                ),
            )
            connection.execute(
                "UPDATE license_devices SET revoked_at = ? WHERE id = ?",
                (now, device_id),
            )
            # Pending secondary requests must be re-submitted after a new primary binds.
            connection.execute(
                """UPDATE license_access_requests
                   SET status = 'rejected', reviewed_at = ?
                   WHERE license_id = ? AND status = 'pending'""",
                (now, license_id),
            )
            self.authority._event(
                connection,
                license_id,
                "enterprise.primary_device.released",
                actor,
                {
                    "device_id": device_id,
                    "release_id": release_id,
                    "payment_reference": normalized_reference,
                    "reason": normalized_reason,
                    "released_at": now,
                },
            )
        return {
            "release_id": release_id,
            "license_id": license_id,
            "device_id": device_id,
            "payment_reference": normalized_reference,
            "released_at": now,
            "released_by": actor,
            "status": "released",
        }

    def revoke_branch(
        self,
        license_id: str,
        branch_id: str,
        actor: str,
        reason: str | None = None,
    ) -> None:
        now = iso(utc_now())
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT id, role FROM license_branches WHERE id = ? AND license_id = ? AND status != 'disabled'",
                (branch_id, license_id),
            ).fetchone()
            if row is None:
                raise LicenseAuthorityError(404, "BRANCH_NOT_FOUND", "No se encontró una sucursal activa.")
            if row["role"] == "primary":
                raise LicenseAuthorityError(
                    409, "PRIMARY_BRANCH_PROTECTED",
                    "La sucursal principal no se puede deshabilitar. Revoca la licencia empresarial si necesitas cerrarla.",
                )
            connection.execute(
                "UPDATE license_branches SET status = 'disabled', disabled_at = ? WHERE id = ?",
                (now, branch_id),
            )
            connection.execute(
                "UPDATE license_devices SET revoked_at = ? WHERE branch_id = ? AND revoked_at IS NULL",
                (now, branch_id),
            )
            connection.execute(
                "UPDATE license_invitations SET revoked_at = ? WHERE branch_id = ? AND used_at IS NULL AND revoked_at IS NULL",
                (now, branch_id),
            )
            connection.execute(
                """UPDATE license_access_requests
                   SET status = 'rejected', reviewed_at = ?
                   WHERE branch_id = ? AND status = 'pending'""",
                (now, branch_id),
            )
            self.authority._event(
                connection, license_id, "enterprise.branch.revoked", actor,
                {"branch_id": branch_id, "reason": (reason or "").strip()[:500]},
            )
