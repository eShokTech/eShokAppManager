from __future__ import annotations

import datetime
import hashlib
import json
import re
import uuid
from typing import Any

from .database import database
from .licensing import LicenseAuthority, LicenseAuthorityError, iso, utc_now

MAX_OPERATION_BYTES = 256 * 1024
ENTITY_TYPE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


def _token_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class LecturaService:
    """Authenticated append-only operation log shared by every licensed device."""

    def __init__(self, database_path, authority: LicenseAuthority) -> None:
        self.database_path = database_path
        self.authority = authority

    def authorize_device(self, activation_token: str, installation_id: str) -> dict[str, Any]:
        token = activation_token.strip()
        installation = installation_id.strip()
        if not token or not installation:
            raise LicenseAuthorityError(
                401, "INVALID_ACTIVATION", "Faltan las credenciales del dispositivo."
            )
        with database(self.database_path) as connection:
            row = connection.execute(
                """SELECT d.*, b.status AS branch_status, l.revoked_at AS license_revoked_at,
                          l.expires_at, l.not_before, l.issued_at, l.subject,
                          l.license_mode, l.max_devices_total, l.max_activations,
                          l.branch_limit, l.devices_per_branch, l.profile_snapshot_json,
                          p.status AS product_status
                   FROM license_devices d
                   JOIN license_branches b ON b.id = d.branch_id
                   JOIN licenses l ON l.id = d.license_id
                   JOIN products p ON p.id = l.product_id
                   WHERE d.token_hash = ? AND d.installation_id = ?
                     AND d.revoked_at IS NULL""",
                (_token_hash(token), installation),
            ).fetchone()
        if row is None or row["branch_status"] != "active":
            raise LicenseAuthorityError(
                401, "INVALID_ACTIVATION", "El dispositivo no está autorizado para Lectura eShok."
            )
        license_row = dict(row)
        license_row["revoked_at"] = row["license_revoked_at"]
        state = self.authority._status(license_row, row["product_status"], iso(utc_now()))
        if state != "active":
            raise LicenseAuthorityError(
                403, f"LICENSE_{state.upper()}", "La licencia no permite sincronizar datos."
            )
        try:
            snapshot = json.loads(row["profile_snapshot_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            snapshot = {}
        features = snapshot.get("features", []) if isinstance(snapshot, dict) else []
        if not isinstance(features, list):
            features = []
        # Legacy fallback is deliberately narrow: multi-device or multi-branch
        # limits were the previous enterprise entitlement for Lectura. A
        # single-device license without recorded sync history remains local-only.
        if not features and row["profile_snapshot_json"] is None:
            if (
                int(row["branch_limit"] or 1) > 1
                or int(row["devices_per_branch"] or 1) > 1
                or int(row["max_devices_total"] or row["max_activations"] or 1) > 1
            ):
                features = ["lectura.sync"]
        if "lectura.sync" not in features:
            raise LicenseAuthorityError(
                403,
                "LICENSE_FEATURE_NOT_ENABLED",
                "Esta licencia no incluye la capacidad de sincronización Lectura eShok.",
            )
        return dict(row)

    def push_operation(
        self, activation_token: str, installation_id: str,
        operation: dict[str, Any],
    ) -> dict[str, Any]:
        device = self.authorize_device(activation_token, installation_id)
        try:
            operation_id = str(uuid.UUID(str(operation.get("operation_id", "")).strip()))
        except (ValueError, TypeError, AttributeError) as exc:
            raise LicenseAuthorityError(
                422, "INVALID_OPERATION_ID", "La operación necesita un identificador UUID válido."
            ) from exc

        raw_entity_type = operation.get("entity_type", "")
        raw_entity_id = operation.get("entity_id", "")
        raw_action = operation.get("action", "")
        if not all(isinstance(value, str) for value in (raw_entity_type, raw_entity_id, raw_action)):
            raise LicenseAuthorityError(
                422, "INVALID_ENTITY", "El tipo, identificador y acción deben ser texto."
            )
        entity_type = raw_entity_type.strip().lower()
        entity_id = raw_entity_id.strip()
        action = raw_action.strip().lower()
        if not ENTITY_TYPE.fullmatch(entity_type) or not entity_id or len(entity_id) > 160:
            raise LicenseAuthorityError(
                422, "INVALID_ENTITY", "El tipo o identificador del registro no es válido."
            )
        if action not in {"upsert", "delete"}:
            raise LicenseAuthorityError(
                422, "INVALID_ACTION", "La acción debe ser upsert o delete."
            )
        payload = operation.get("payload", {})
        if not isinstance(payload, dict):
            raise LicenseAuthorityError(
                422, "INVALID_PAYLOAD", "El contenido de la operación debe ser un objeto."
            )
        raw_base_sequence = operation.get("base_sequence", 0)
        if isinstance(raw_base_sequence, bool) or not isinstance(raw_base_sequence, int):
            raise LicenseAuthorityError(
                422, "INVALID_BASE_SEQUENCE", "La versión base debe ser un cursor entero."
            )
        base_sequence = raw_base_sequence
        if base_sequence < 0:
            raise LicenseAuthorityError(
                422, "INVALID_BASE_SEQUENCE", "La versión base no puede ser negativa."
            )
        try:
            payload_json = json.dumps(
                payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise LicenseAuthorityError(
                422, "INVALID_PAYLOAD", "El contenido debe ser JSON válido y finito."
            ) from exc
        if len(payload_json.encode("utf-8")) > MAX_OPERATION_BYTES:
            raise LicenseAuthorityError(
                413, "OPERATION_TOO_LARGE", "La operación supera el límite de 256 KB."
            )

        created_at = datetime.datetime.now(datetime.UTC).isoformat()
        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """SELECT sequence, device_id, entity_type, entity_id, action,
                          payload_json, base_sequence, conflict_with_sequence
                   FROM lectura_operations
                   WHERE license_id = ? AND operation_id = ?""",
                (device["license_id"], operation_id),
            ).fetchone()
            if existing:
                same_operation = (
                    existing["device_id"] == device["id"]
                    and existing["entity_type"] == entity_type
                    and existing["entity_id"] == entity_id
                    and existing["action"] == action
                    and existing["payload_json"] == payload_json
                    and int(existing["base_sequence"]) == base_sequence
                )
                if not same_operation:
                    raise LicenseAuthorityError(
                        409, "OPERATION_ID_REUSED",
                        "El identificador de operación ya pertenece a otra operación.",
                    )
                conflict_with = existing["conflict_with_sequence"]
                connection.execute(
                    """INSERT INTO lectura_device_cursors
                       (license_id, device_id, last_push_at)
                       VALUES (?, ?, ?)
                       ON CONFLICT(license_id, device_id) DO UPDATE SET
                           last_push_at = excluded.last_push_at""",
                    (device["license_id"], device["id"], iso(utc_now())),
                )
                return {
                    "sequence": int(existing["sequence"]),
                    "duplicate": True,
                    "conflict": conflict_with is not None,
                    "conflict_with_sequence": (
                        int(conflict_with) if conflict_with is not None else None
                    ),
                    "license_id": device["license_id"],
                    "device_id": device["id"],
                }
            server_cursor = int(connection.execute(
                "SELECT COALESCE(MAX(sequence), 0) FROM lectura_operations WHERE license_id = ?",
                (device["license_id"],),
            ).fetchone()[0])
            if base_sequence > server_cursor:
                raise LicenseAuthorityError(
                    422, "INVALID_BASE_SEQUENCE", "La versión base supera el cursor del servidor."
                )
            current = connection.execute(
                """SELECT sequence FROM lectura_operations
                   WHERE license_id = ? AND entity_type = ? AND entity_id = ?
                   ORDER BY sequence DESC LIMIT 1""",
                (device["license_id"], entity_type, entity_id),
            ).fetchone()
            current_sequence = int(current["sequence"]) if current else 0
            conflict_with = current_sequence if current_sequence > base_sequence else None
            cursor = connection.execute(
                """INSERT INTO lectura_operations
                   (license_id, branch_id, device_id, operation_id, entity_type,
                    entity_id, action, payload_json, base_sequence,
                    conflict_with_sequence, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (device["license_id"], device["branch_id"], device["id"],
                 operation_id, entity_type, entity_id, action, payload_json,
                 base_sequence, conflict_with, created_at),
            )
            sequence = int(cursor.lastrowid)
            connection.execute(
                """INSERT INTO lectura_device_cursors
                   (license_id, device_id, last_push_at)
                   VALUES (?, ?, ?)
                   ON CONFLICT(license_id, device_id) DO UPDATE SET
                       last_push_at = excluded.last_push_at""",
                (device["license_id"], device["id"], created_at),
            )
        return {
            "sequence": sequence, "duplicate": False,
            "conflict": conflict_with is not None,
            "conflict_with_sequence": conflict_with,
            "license_id": device["license_id"], "device_id": device["id"],
        }

    def device_status(
        self, activation_token: str, installation_id: str,
    ) -> dict[str, Any]:
        device = self.authorize_device(activation_token, installation_id)
        with database(self.database_path) as connection:
            server_cursor = int(connection.execute(
                "SELECT COALESCE(MAX(sequence), 0) FROM lectura_operations WHERE license_id = ?",
                (device["license_id"],),
            ).fetchone()[0])
            cursor = connection.execute(
                """SELECT acknowledged_sequence, last_push_at, last_pull_at
                   FROM lectura_device_cursors
                   WHERE license_id = ? AND device_id = ?""",
                (device["license_id"], device["id"]),
            ).fetchone()
            acknowledged = int(cursor["acknowledged_sequence"]) if cursor else 0
            pending = int(connection.execute(
                """SELECT COUNT(*) FROM lectura_operations
                   WHERE license_id = ? AND sequence > ? AND device_id <> ?""",
                (device["license_id"], acknowledged, device["id"]),
            ).fetchone()[0])
            last_operation = connection.execute(
                """SELECT MAX(created_at) FROM lectura_operations
                   WHERE license_id = ?""",
                (device["license_id"],),
            ).fetchone()[0]
        return {
            "service": "lectura-eshok",
            "authorized": True,
            "license_id": str(device["license_id"]),
            "branch_id": str(device["branch_id"]),
            "device_id": str(device["id"]),
            "server_cursor": server_cursor,
            "acknowledged_cursor": acknowledged,
            "pending_changes": pending,
            "last_push_at": cursor["last_push_at"] if cursor else None,
            "last_pull_at": cursor["last_pull_at"] if cursor else None,
            "last_operation_at": last_operation,
        }

    def pull_changes(
        self, activation_token: str, installation_id: str,
        *, after: int = 0, limit: int = 200,
    ) -> dict[str, Any]:
        device = self.authorize_device(activation_token, installation_id)
        if after < 0:
            raise LicenseAuthorityError(422, "INVALID_CURSOR", "El cursor no puede ser negativo.")
        limit = max(1, min(int(limit), 500))
        with database(self.database_path) as connection:
            latest = int(connection.execute(
                "SELECT COALESCE(MAX(sequence), 0) FROM lectura_operations WHERE license_id = ?",
                (device["license_id"],),
            ).fetchone()[0])
            if after > latest:
                raise LicenseAuthorityError(
                    422, "INVALID_CURSOR", "El cursor supera la última operación del servidor."
                )
            now = iso(utc_now())
            # The cursor sent by the client acknowledges changes it has already
            # committed locally during its previous pull. Keep it monotonic.
            connection.execute(
                """INSERT INTO lectura_device_cursors
                   (license_id, device_id, acknowledged_sequence, last_pull_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(license_id, device_id) DO UPDATE SET
                       acknowledged_sequence = MAX(
                           lectura_device_cursors.acknowledged_sequence,
                           excluded.acknowledged_sequence
                       ),
                       last_pull_at = excluded.last_pull_at""",
                (device["license_id"], device["id"], after, now),
            )
            rows = connection.execute(
                """SELECT sequence, branch_id, device_id, operation_id, entity_type,
                          entity_id, action, payload_json, base_sequence,
                          conflict_with_sequence, created_at
                   FROM lectura_operations
                   WHERE license_id = ? AND sequence > ?
                   ORDER BY sequence ASC LIMIT ?""",
                (device["license_id"], after, limit),
            ).fetchall()
        # Advance over every scanned row, including operations created by this
        # device. Only remote operations are returned to the caller.
        changes = [
            {
                "sequence": int(row["sequence"]),
                "branch_id": row["branch_id"],
                "device_id": row["device_id"],
                "operation_id": row["operation_id"],
                "entity_type": row["entity_type"],
                "entity_id": row["entity_id"],
                "action": row["action"],
                "payload": json.loads(row["payload_json"]),
                "base_sequence": int(row["base_sequence"]),
                "conflict": row["conflict_with_sequence"] is not None,
                "conflict_with_sequence": row["conflict_with_sequence"],
                "created_at": row["created_at"],
            }
            for row in rows
            if row["device_id"] != device["id"]
        ]
        scanned_cursor = int(rows[-1]["sequence"]) if rows else after
        return {
            "service": "lectura-eshok",
            "changes": changes,
            "next_cursor": scanned_cursor,
            "server_cursor": int(latest),
            "has_more": scanned_cursor < int(latest),
        }
