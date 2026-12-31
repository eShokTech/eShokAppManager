from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pin_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin')),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_account_id ON sessions(account_id);
CREATE TABLE IF NOT EXISTS login_attempts (
    username TEXT PRIMARY KEY COLLATE NOCASE,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT
);
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);
"""

LICENSE_PROFILE_SCHEMA = """
CREATE TABLE IF NOT EXISTS license_profiles (
    id TEXT PRIMARY KEY,
    product_id TEXT NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
    code TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    license_mode TEXT NOT NULL CHECK (
        license_mode IN ('standard', 'single_device', 'multi_device', 'multi_branch', 'custom')
    ),
    max_branches INTEGER NOT NULL CHECK (max_branches BETWEEN 1 AND 100),
    max_devices_total INTEGER NOT NULL CHECK (max_devices_total BETWEEN 1 AND 100),
    max_devices_per_branch INTEGER NOT NULL CHECK (max_devices_per_branch BETWEEN 1 AND 100),
    permissions_json TEXT NOT NULL,
    features_json TEXT NOT NULL DEFAULT '[]',
    profile_kind TEXT NOT NULL DEFAULT 'template'
        CHECK (profile_kind IN ('template', 'custom')),
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(product_id, code)
);
CREATE INDEX IF NOT EXISTS idx_license_profiles_product_status
    ON license_profiles(product_id, status);
"""

LICENSE_SCHEMA = """
CREATE TABLE IF NOT EXISTS products (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled')),
    offline_grace_days INTEGER NOT NULL DEFAULT 7
        CHECK (offline_grace_days BETWEEN 0 AND 30),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS license_signing_keys (
    key_id TEXT PRIMARY KEY,
    public_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    retired_at TEXT
);
CREATE TABLE IF NOT EXISTS licenses (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    product_id TEXT NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
    license_code_hash TEXT NOT NULL UNIQUE,
    license_code_ciphertext TEXT,
    sale_note TEXT NOT NULL DEFAULT '',
    payment_confirmed INTEGER,
    payment_confirmed_at TEXT,
    payment_confirmed_by TEXT,
    subject TEXT NOT NULL,
    max_activations INTEGER NOT NULL CHECK (max_activations BETWEEN 1 AND 100),
    permissions_json TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    not_before TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    revocation_reason TEXT,
    document_json TEXT NOT NULL,
    signature TEXT NOT NULL,
    key_id TEXT NOT NULL REFERENCES license_signing_keys(key_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_licenses_product_id ON licenses(product_id);
CREATE INDEX IF NOT EXISTS idx_licenses_issued_at ON licenses(issued_at);
CREATE TABLE IF NOT EXISTS license_activations (
    id TEXT PRIMARY KEY,
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE RESTRICT,
    installation_id TEXT NOT NULL,
    device_label TEXT,
    token_hash TEXT NOT NULL UNIQUE,
    activated_at TEXT NOT NULL,
    last_validated_at TEXT NOT NULL,
    deactivated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_license_activations_license_id
    ON license_activations(license_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_license_active_installation
    ON license_activations(license_id, installation_id)
    WHERE deactivated_at IS NULL;
CREATE TABLE IF NOT EXISTS license_events (
    id TEXT PRIMARY KEY,
    license_id TEXT REFERENCES licenses(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_license_events_license_id
    ON license_events(license_id, created_at);
"""


LECTURA_SCHEMA = """
CREATE TABLE IF NOT EXISTS lectura_operations (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE RESTRICT,
    branch_id TEXT NOT NULL REFERENCES license_branches(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES license_devices(id) ON DELETE RESTRICT,
    operation_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('upsert', 'delete')),
    payload_json TEXT NOT NULL,
    base_sequence INTEGER NOT NULL DEFAULT 0,
    conflict_with_sequence INTEGER,
    created_at TEXT NOT NULL,
    UNIQUE (license_id, operation_id)
);
CREATE INDEX IF NOT EXISTS idx_lectura_operations_license_sequence
    ON lectura_operations(license_id, sequence);
CREATE INDEX IF NOT EXISTS idx_lectura_operations_license_entity
    ON lectura_operations(license_id, entity_type, entity_id, sequence);
CREATE TABLE IF NOT EXISTS lectura_device_cursors (
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES license_devices(id) ON DELETE RESTRICT,
    acknowledged_sequence INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged_sequence >= 0),
    last_push_at TEXT,
    last_pull_at TEXT,
    PRIMARY KEY (license_id, device_id)
);
CREATE INDEX IF NOT EXISTS idx_lectura_device_cursors_license
    ON lectura_device_cursors(license_id, last_pull_at, last_push_at);
"""


ENTERPRISE_LICENSE_SCHEMA = """
CREATE TABLE IF NOT EXISTS license_branches (
    id TEXT PRIMARY KEY,
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE RESTRICT,
    branch_code TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('primary', 'secondary')),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'disabled', 'expired')),
    created_at TEXT NOT NULL,
    disabled_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_license_branches_license_id
    ON license_branches(license_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_license_primary_branch
    ON license_branches(license_id) WHERE role = 'primary';
CREATE TABLE IF NOT EXISTS license_devices (
    id TEXT PRIMARY KEY,
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE RESTRICT,
    branch_id TEXT NOT NULL REFERENCES license_branches(id) ON DELETE RESTRICT,
    installation_id TEXT NOT NULL,
    device_label TEXT,
    token_hash TEXT NOT NULL UNIQUE,
    activated_at TEXT NOT NULL,
    last_validated_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_license_devices_branch_id
    ON license_devices(branch_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_enterprise_active_installation
    ON license_devices(license_id, installation_id) WHERE revoked_at IS NULL;
CREATE TABLE IF NOT EXISTS license_invitations (
    id TEXT PRIMARY KEY,
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE RESTRICT,
    branch_id TEXT NOT NULL REFERENCES license_branches(id) ON DELETE RESTRICT,
    token_hash TEXT NOT NULL UNIQUE,
    created_by_device_id TEXT NOT NULL REFERENCES license_devices(id) ON DELETE RESTRICT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_license_invitations_branch_id
    ON license_invitations(branch_id);
CREATE INDEX IF NOT EXISTS idx_license_invitations_expiry
    ON license_invitations(expires_at);

CREATE TABLE IF NOT EXISTS license_device_challenges (
    id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL,
    device_public_key TEXT NOT NULL,
    device_fingerprint TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN (
        'primary_activation', 'access_request', 'device_validation',
        'device_pre_registration'
    )),
    nonce TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_challenges_expiry
    ON license_device_challenges(expires_at);
CREATE TABLE IF NOT EXISTS license_access_requests (
    id TEXT PRIMARY KEY,
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE RESTRICT,
    branch_id TEXT NOT NULL REFERENCES license_branches(id) ON DELETE RESTRICT,
    installation_id TEXT NOT NULL,
    device_label TEXT NOT NULL,
    device_public_key TEXT NOT NULL,
    device_fingerprint TEXT NOT NULL,
    device_metadata_json TEXT NOT NULL DEFAULT '{}',
    request_token_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    reviewed_at TEXT,
    reviewed_by_device_id TEXT REFERENCES license_devices(id) ON DELETE RESTRICT,
    device_id TEXT REFERENCES license_devices(id) ON DELETE RESTRICT,
    failed_approval_attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_license_access_requests_pending
    ON license_access_requests(license_id, status, expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_license_access_pending_fingerprint
    ON license_access_requests(license_id, device_fingerprint)
    WHERE status = 'pending';
CREATE TABLE IF NOT EXISTS enterprise_primary_device_releases (
    id TEXT PRIMARY KEY,
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES license_devices(id) ON DELETE RESTRICT,
    payment_reference TEXT NOT NULL UNIQUE,
    reason TEXT NOT NULL,
    released_by TEXT NOT NULL,
    released_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_primary_device_releases_license
    ON enterprise_primary_device_releases(license_id, released_at);

CREATE TABLE IF NOT EXISTS device_registrations (
    id TEXT PRIMARY KEY,
    device_code TEXT NOT NULL UNIQUE,
    installation_id TEXT NOT NULL,
    device_label TEXT NOT NULL,
    device_public_key TEXT NOT NULL,
    device_fingerprint TEXT NOT NULL UNIQUE,
    device_metadata_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'rejected', 'linked', 'expired')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    reviewed_at TEXT,
    reviewed_by TEXT,
    review_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_registrations_status_created
    ON device_registrations(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_registrations_installation
    ON device_registrations(installation_id);
"""



ENTERPRISE_IDENTITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS enterprise_users (
    id TEXT PRIMARY KEY,
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    username TEXT NOT NULL COLLATE NOCASE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('ADMIN', 'ENCARGADO', 'TECNICO', 'CAJA')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    pin_salt TEXT NOT NULL,
    pin_hash TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT,
    last_login_at TEXT,
    UNIQUE (license_id, username)
);
CREATE INDEX IF NOT EXISTS idx_enterprise_users_license_active
    ON enterprise_users(license_id, active, deleted_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_enterprise_users_single_admin
    ON enterprise_users(license_id)
    WHERE role = 'ADMIN' AND deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS enterprise_user_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    license_id TEXT REFERENCES licenses(id) ON DELETE SET NULL,
    user_id TEXT NOT NULL,
    actor_device_id TEXT,
    action TEXT NOT NULL CHECK (action IN ('created', 'updated', 'deleted')),
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_enterprise_user_events_license_sequence
    ON enterprise_user_events(license_id, sequence);

CREATE TABLE IF NOT EXISTS enterprise_identity_login_attempts (
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    username TEXT NOT NULL COLLATE NOCASE,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    PRIMARY KEY (license_id, username)
);
"""




APP_UPDATE_SCHEMA = """
CREATE TABLE IF NOT EXISTS app_update_releases (
    id TEXT PRIMARY KEY,
    tag_name TEXT NOT NULL UNIQUE,
    version TEXT NOT NULL,
    version_code INTEGER NOT NULL CHECK (version_code > 0),
    asset_size INTEGER NOT NULL CHECK (asset_size > 1024),
    asset_api_url TEXT NOT NULL,
    release_notes TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    imported_at TEXT NOT NULL,
    archived_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_app_update_releases_status
    ON app_update_releases(status, version_code DESC);
CREATE TABLE IF NOT EXISTS app_update_groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    created_at TEXT NOT NULL,
    archived_at TEXT
);
CREATE TABLE IF NOT EXISTS app_update_group_devices (
    group_id TEXT NOT NULL REFERENCES app_update_groups(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES license_devices(id) ON DELETE RESTRICT,
    added_at TEXT NOT NULL,
    PRIMARY KEY(group_id, device_id)
);
CREATE INDEX IF NOT EXISTS idx_app_update_group_devices_device
    ON app_update_group_devices(device_id);
CREATE TABLE IF NOT EXISTS app_update_assignments (
    id TEXT PRIMARY KEY,
    release_id TEXT NOT NULL REFERENCES app_update_releases(id) ON DELETE RESTRICT,
    target_type TEXT NOT NULL CHECK (target_type IN ('global', 'license', 'device', 'group')),
    target_id TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    ended_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_app_update_assignments_target
    ON app_update_assignments(target_type, target_id, is_active, created_at);
CREATE INDEX IF NOT EXISTS idx_app_update_assignments_release
    ON app_update_assignments(release_id, is_active);
"""


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA secure_delete = ON")
    return connection


def initialize(path: Path) -> None:
    connection = connect(path)
    try:
        # Migrate databases created by the first Phase 1 build.
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(accounts)").fetchall()
        }
        if "password_hash" in columns and "pin_hash" not in columns:
            connection.execute("ALTER TABLE accounts RENAME COLUMN password_hash TO pin_hash")

        connection.executescript(SCHEMA)
        connection.executescript(LICENSE_SCHEMA)
        connection.executescript(LICENSE_PROFILE_SCHEMA)
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS organizations (
                id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                responsible_name TEXT NOT NULL DEFAULT '',
                contact TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'disabled')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_organizations_display_name
                ON organizations(display_name COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_organizations_responsible
                ON organizations(responsible_name COLLATE NOCASE);
        """)

        # Phase 6: enterprise organization topology, branches and device seats.
        license_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(licenses)").fetchall()
        }
        if "branch_limit" not in license_columns:
            connection.execute(
                "ALTER TABLE licenses ADD COLUMN branch_limit INTEGER NOT NULL DEFAULT 1"
            )
        if "devices_per_branch" not in license_columns:
            connection.execute(
                "ALTER TABLE licenses ADD COLUMN devices_per_branch INTEGER NOT NULL DEFAULT 1"
            )
        if "license_code_ciphertext" not in license_columns:
            connection.execute(
                "ALTER TABLE licenses ADD COLUMN license_code_ciphertext TEXT"
            )
        if "sale_note" not in license_columns:
            connection.execute(
                "ALTER TABLE licenses ADD COLUMN sale_note TEXT NOT NULL DEFAULT ''"
            )
        if "payment_confirmed" not in license_columns:
            connection.execute(
                "ALTER TABLE licenses ADD COLUMN payment_confirmed INTEGER"
            )
        if "payment_confirmed_at" not in license_columns:
            connection.execute(
                "ALTER TABLE licenses ADD COLUMN payment_confirmed_at TEXT"
            )
        if "payment_confirmed_by" not in license_columns:
            connection.execute(
                "ALTER TABLE licenses ADD COLUMN payment_confirmed_by TEXT"
            )
        if "organization_id" not in license_columns:
            connection.execute("ALTER TABLE licenses ADD COLUMN organization_id TEXT")
        if "license_profile_id" not in license_columns:
            connection.execute("ALTER TABLE licenses ADD COLUMN license_profile_id TEXT")
        if "license_mode" not in license_columns:
            connection.execute("ALTER TABLE licenses ADD COLUMN license_mode TEXT")
        if "max_devices_total" not in license_columns:
            connection.execute("ALTER TABLE licenses ADD COLUMN max_devices_total INTEGER")
        if "profile_snapshot_json" not in license_columns:
            connection.execute("ALTER TABLE licenses ADD COLUMN profile_snapshot_json TEXT")
        # Existing installations used the license UUID as their organization
        # scope. Preserve that exact identity during migration so active devices
        # keep working; newly issued licenses receive a dedicated immutable UUID.
        connection.execute(
            """UPDATE licenses
               SET organization_id = id
               WHERE organization_id IS NULL OR TRIM(organization_id) = ''"""
        )
        # Preserve every existing organization UUID exactly.
        now_iso = datetime.now(UTC).isoformat()
        connection.execute(
            """INSERT OR IGNORE INTO organizations(
                   id, display_name, responsible_name, contact, status,
                   created_at, updated_at
               )
               SELECT organization_id, MAX(subject), '', '', 'active',
                      MIN(issued_at), ?
               FROM licenses
               WHERE organization_id IS NOT NULL AND TRIM(organization_id) <> ''
               GROUP BY organization_id""",
            (now_iso,),
        )
        connection.executescript(ENTERPRISE_LICENSE_SCHEMA)

        # Expand the existing challenge-purpose CHECK without discarding
        # pending or historical challenges from earlier App Manager builds.
        challenge_schema = connection.execute(
            """SELECT sql FROM sqlite_master
               WHERE type = 'table' AND name = 'license_device_challenges'"""
        ).fetchone()
        if (
            challenge_schema is not None
            and "device_pre_registration" not in str(challenge_schema["sql"])
        ):
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DROP INDEX IF EXISTS idx_device_challenges_expiry")
            connection.execute(
                "ALTER TABLE license_device_challenges "
                "RENAME TO license_device_challenges_legacy"
            )
            connection.execute(
                """CREATE TABLE license_device_challenges (
                    id TEXT PRIMARY KEY,
                    installation_id TEXT NOT NULL,
                    device_public_key TEXT NOT NULL,
                    device_fingerprint TEXT NOT NULL,
                    purpose TEXT NOT NULL CHECK (purpose IN (
                        'primary_activation', 'access_request',
                        'device_validation', 'device_pre_registration'
                    )),
                    nonce TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used_at TEXT
                )"""
            )
            connection.execute(
                """INSERT INTO license_device_challenges
                   (id, installation_id, device_public_key, device_fingerprint,
                    purpose, nonce, created_at, expires_at, used_at)
                   SELECT id, installation_id, device_public_key, device_fingerprint,
                          purpose, nonce, created_at, expires_at, used_at
                   FROM license_device_challenges_legacy"""
            )
            connection.execute("DROP TABLE license_device_challenges_legacy")
            connection.execute(
                "CREATE INDEX idx_device_challenges_expiry "
                "ON license_device_challenges(expires_at)"
            )
            connection.commit()

        # Phase 8: append-only operation log for Lectura eShok.
        connection.executescript(LECTURA_SCHEMA)
        connection.executescript(ENTERPRISE_IDENTITY_SCHEMA)
        connection.executescript(APP_UPDATE_SCHEMA)

        # Phase 13: declarative license profiles. Existing signed documents,
        # keys, organization IDs, device rows and sync history are deliberately
        # left untouched. New descriptive fields are backfilled from the exact
        # legacy limits already enforced by the enterprise activation flow.
        now = datetime.now(UTC).isoformat()
        legacy_licenses = connection.execute(
            """SELECT l.id, l.product_id, l.subject, l.max_activations,
                      l.branch_limit, l.devices_per_branch, l.permissions_json,
                      l.license_profile_id,
                      p.code AS product_code,
                      EXISTS(
                          SELECT 1 FROM lectura_operations o
                          WHERE o.license_id = l.id
                      ) AS has_lectura_operations
               FROM licenses l
               JOIN products p ON p.id = l.product_id
               WHERE l.license_profile_id IS NULL
                  OR l.license_mode IS NULL
                  OR l.max_devices_total IS NULL
                  OR l.profile_snapshot_json IS NULL"""
        ).fetchall()
        for legacy in legacy_licenses:
            product_code = str(legacy["product_code"] or "").strip().lower()
            branch_limit = max(1, int(legacy["branch_limit"] or 1))
            devices_per_branch = max(1, int(legacy["devices_per_branch"] or 1))
            max_devices_total = max(1, int(legacy["max_activations"] or 1))
            if product_code != "eshokfix":
                license_mode = "standard"
                features = []
            elif branch_limit > 1:
                license_mode = "multi_branch"
                features = ["lectura.sync"]
            elif devices_per_branch > 1 or max_devices_total > 1:
                license_mode = "multi_device"
                features = ["lectura.sync"]
            else:
                license_mode = "single_device"
                features = (
                    ["lectura.sync"]
                    if legacy["has_lectura_operations"] else []
                )
            try:
                permissions = json.loads(legacy["permissions_json"] or "[]")
            except (TypeError, json.JSONDecodeError):
                permissions = []
            if not isinstance(permissions, list):
                permissions = []
            normalized_permissions = sorted(
                {str(item).strip() for item in permissions if str(item).strip()}
            )
            profile_id = legacy["license_profile_id"]
            profile_code = None
            profile_name = "Configuración heredada (preservada)"
            if not profile_id:
                profile_id = str(uuid.uuid4())
                profile_code = f"legacy-{str(legacy['id']).replace('-', '')[:12].lower()}"
                profile_name = f"Configuración preservada · {str(legacy['subject'] or 'Licencia')[:100]}"
                connection.execute(
                    """INSERT OR IGNORE INTO license_profiles(
                           id, product_id, code, name, description, license_mode,
                           max_branches, max_devices_total, max_devices_per_branch,
                           permissions_json, features_json, profile_kind, status,
                           created_at, updated_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'custom', 'active', ?, ?)""",
                    (
                        profile_id, legacy["product_id"], profile_code, profile_name,
                        (
                            "Perfil creado automáticamente durante la migración v13. "
                            "Conserva exactamente los límites y permisos de la licencia original."
                        ),
                        license_mode, branch_limit, max_devices_total, devices_per_branch,
                        json.dumps(normalized_permissions, ensure_ascii=False),
                        json.dumps(features, ensure_ascii=False), now, now,
                    ),
                )
            snapshot = {
                "schema_version": 1,
                "source": "legacy_migration_v13",
                "profile_id": profile_id,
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
            connection.execute(
                """UPDATE licenses
                   SET license_profile_id = COALESCE(license_profile_id, ?),
                       license_mode = COALESCE(license_mode, ?),
                       max_devices_total = COALESCE(max_devices_total, ?),
                       profile_snapshot_json = COALESCE(profile_snapshot_json, ?)
                   WHERE id = ?""",
                (
                    profile_id,
                    license_mode,
                    max_devices_total,
                    json.dumps(snapshot, ensure_ascii=False, sort_keys=True),
                    legacy["id"],
                ),
            )

        # Commercial presets replace the generic templates for future sales.
        # Preserved legacy profiles (for example the existing Computech test
        # license) are deliberately not modified.
        products = connection.execute(
            "SELECT id, code FROM products WHERE code = 'eshokfix' COLLATE NOCASE"
        ).fetchall()
        for product in products:
            connection.execute(
                """UPDATE license_profiles
                   SET status = 'disabled', updated_at = ?
                   WHERE product_id = ? AND profile_kind = 'template'
                     AND code IN ('individual', 'multidispositivo-4', 'multisucursal-4x2')""",
                (now, product["id"]),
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
                    f"eshok-license-profile:{product['id']}:{code}",
                ))
                connection.execute(
                    """INSERT OR IGNORE INTO license_profiles(
                           id, product_id, code, name, description, license_mode,
                           max_branches, max_devices_total, max_devices_per_branch,
                           permissions_json, features_json, profile_kind, status,
                           created_at, updated_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'template', 'active', ?, ?)""",
                    (
                        profile_id, product["id"], code, name, description, mode,
                        branches, total_devices, devices_per_branch,
                        json.dumps(permissions, ensure_ascii=False),
                        json.dumps(features, ensure_ascii=False), now, now,
                    ),
                )


        # Phase 9: cryptographic device identity and primary-device approvals.
        device_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(license_devices)").fetchall()
        }
        device_migrations = {
            "device_public_key": "TEXT",
            "device_fingerprint": "TEXT",
            "device_metadata_json": "TEXT NOT NULL DEFAULT '{}'",
            "approval_pin_hash": "TEXT",
            "approval_pin_failed_attempts": "INTEGER NOT NULL DEFAULT 0",
            "approval_pin_locked_until": "TEXT",
            "is_primary_device": "INTEGER NOT NULL DEFAULT 0",
        }
        needs_primary_device_backfill = "is_primary_device" not in device_columns
        for column, definition in device_migrations.items():
            if column not in device_columns:
                connection.execute(
                    f"ALTER TABLE license_devices ADD COLUMN {column} {definition}"
                )
        # Backfill once only: a revoked root must never promote a secondary device.
        if needs_primary_device_backfill:
            connection.execute(
                """UPDATE license_devices SET is_primary_device = 1
                   WHERE id IN (
                       SELECT d.id
                       FROM license_devices d
                       JOIN license_branches b ON b.id = d.branch_id
                       WHERE b.role = 'primary' AND d.revoked_at IS NULL
                         AND NOT EXISTS (
                             SELECT 1 FROM license_devices earlier
                             WHERE earlier.branch_id = d.branch_id
                               AND earlier.revoked_at IS NULL
                               AND (
                                   earlier.activated_at < d.activated_at
                                   OR (earlier.activated_at = d.activated_at AND earlier.id < d.id)
                               )
                         )
                   )"""
            )

        applied_at = datetime.now(UTC).isoformat()
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (2, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (3, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (4, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (5, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (6, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (7, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (8, ?)",
            (applied_at,),
        )
        # Phase 10: pre-license device registration is created by
        # ENTERPRISE_LICENSE_SCHEMA above; record the schema milestone here.
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (9, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (10, ?)",
            (applied_at,),
        )
        # Phase 11: per-device Lectura delivery acknowledgements and activity.
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (11, ?)",
            (applied_at,),
        )
        # Phase 12: immutable enterprise organization identity, separate from
        # the commercial license key and the license record identifier.
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (12, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (13, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (14, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (15, ?)",
            (applied_at,),
        )
        connection.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (16, ?)",
            (applied_at,),
        )
        connection.execute("PRAGMA user_version = 16")
        connection.commit()
    finally:
        connection.close()


@contextmanager
def database(path: Path) -> Iterator[sqlite3.Connection]:
    connection = connect(path)
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
