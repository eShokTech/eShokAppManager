from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from eshok_app_manager.api import create_app, create_owner
from eshok_app_manager.config import Settings
from eshok_app_manager.database import database
from eshok_app_manager.key_store import Ed25519KeyStore
from eshok_app_manager.licensing import (
    activation_code_hashes,
    format_license_key,
    verify_license_document,
    verify_signed_document,
)
from eshok_app_manager.security import hash_pin


class TestProtector:
    def protect(self, value: bytes) -> bytes:
        return b"test-protected:" + value

    def unprotect(self, value: bytes) -> bytes:
        prefix = b"test-protected:"
        if not value.startswith(prefix):
            raise ValueError("Invalid protected value")
        return value[len(prefix):]


@pytest.fixture()
def licensing_client(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    create_owner(settings.database_path, "owner", hash_pin("123456"))
    with TestClient(create_app(settings, key_store=key_store)) as client:
        login = client.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": "123456"},
        )
        assert login.status_code == 200
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        yield client, headers, key_store, settings


def create_product(client: TestClient, headers: dict[str, str], code: str = "eshokfix"):
    response = client.post(
        "/api/v1/products",
        headers=headers,
        json={
            "code": code,
            "name": "eShokFix",
            "offline_grace_days": 7,
        },
    )
    assert response.status_code == 201
    return response.json()


def issue_license(
    client: TestClient,
    headers: dict[str, str],
    *,
    max_activations: int = 1,
    branch_limit: int = 1,
    devices_per_branch: int | None = None,
    product_code: str = "eshokfix",
    expires_at: datetime | None = None,
    not_before: datetime | None = None,
):
    payload = {
        "product_code": product_code,
        "subject": "Cliente de prueba",
        "max_activations": max_activations,
        "branch_limit": branch_limit,
        "devices_per_branch": devices_per_branch or max_activations,
        "permissions": ["use", "updates"],
        "payment_confirmed": True,
    }
    if expires_at is not None:
        payload["expires_at"] = expires_at.isoformat()
    if not_before is not None:
        payload["not_before"] = not_before.isoformat()
    response = client.post("/api/v1/licenses", headers=headers, json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def activate(
    client: TestClient,
    license_data: dict,
    installation_id: str = "install-001",
):
    return client.post(
        f"/api/v1/licenses/{license_data['id']}/activate",
        json={
            "activation_code": license_data["activation_code"],
            "installation_id": installation_id,
            "device_label": "PC de prueba",
        },
    )


def test_products_and_license_issuance_require_admin_authentication(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    assert client.get("/api/v1/products").status_code == 401
    assert client.post(
        "/api/v1/products",
        json={"code": "eshokfix", "name": "eShokFix"},
    ).status_code == 401

    product = create_product(client, headers)
    assert product["code"] == "eshokfix"
    assert product["offline_grace_days"] == 7

    issued = issue_license(client, headers)
    assert issued["status"] == "active"
    assert issued["product_code"] == "eshokfix"
    assert issued["max_activations"] == 1
    assert issued["license_key"] == issued["activation_code"]
    key_groups = issued["license_key"].split("-")
    assert key_groups[0] == "ESHK"
    assert len(key_groups) == 5
    assert all(len(group) == 4 for group in key_groups)
    assert all(
        character in "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
        for character in "".join(key_groups[1:])
    )
    assert issued["license_document"]["branch_limit"] == 1
    assert issued["license_document"]["devices_per_branch"] == 1

    listed = client.get("/api/v1/licenses", headers=headers)
    assert listed.status_code == 200
    assert listed.json()[0]["id"] == issued["id"]
    assert "activation_code" not in listed.json()[0]

    details = client.get(f"/api/v1/licenses/{issued['id']}", headers=headers)
    assert details.status_code == 200
    assert "activation_code" not in details.json()


def test_license_document_has_valid_ed25519_signature_and_public_key(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)
    issued = issue_license(client, headers)
    public_key_response = client.get("/api/v1/licensing/public-key")

    assert public_key_response.status_code == 200
    key_data = public_key_response.json()
    assert key_data["algorithm"] == "Ed25519"
    assert key_data["key_id"] == issued["key_id"]
    assert verify_license_document(
        issued["license_document"],
        issued["signature"],
        key_data["public_key"],
    )

    tampered = dict(issued["license_document"])
    tampered["subject"] = "Titular alterado"
    assert not verify_license_document(tampered, issued["signature"], key_data["public_key"])
    assert not verify_license_document(
        issued["license_document"],
        issued["signature"],
        base64.b64encode(b"x" * 32).decode("ascii"),
    )


def test_activation_and_online_validation_return_signed_document(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers, code="genericapp")
    issued = issue_license(client, headers, product_code="genericapp")

    activation = activate(client, issued)
    assert activation.status_code == 200, activation.text
    activation_data = activation.json()
    assert activation_data["activation_token"]
    assert activation_data["license_document"]["license_id"] == issued["id"]
    assert activation_data["offline_valid_until"]
    assert activation_data["validation_receipt"]["installation_id"] == "install-001"
    assert verify_signed_document(
        activation_data["validation_receipt"],
        activation_data["receipt_signature"],
        activation_data["public_key"],
    )
    assert verify_license_document(
        activation_data["license_document"],
        activation_data["signature"],
        activation_data["public_key"],
    )

    validation = client.post(
        f"/api/v1/licenses/{issued['id']}/validate",
        json={"activation_token": activation_data["activation_token"]},
    )
    assert validation.status_code == 200
    validated = validation.json()
    assert validated["valid"] is True
    assert validated["status"] == "active"
    assert validated["license_id"] == issued["id"]
    assert validated["offline_valid_until"]
    assert verify_signed_document(
        validated["validation_receipt"],
        validated["receipt_signature"],
        validated["public_key"],
    )


def test_activation_limit_and_reactivation_rotate_the_activation_token(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers, code="genericapp")
    issued = issue_license(client, headers, max_activations=1, product_code="genericapp")

    first = activate(client, issued, "install-one")
    assert first.status_code == 200
    first_token = first.json()["activation_token"]

    second = activate(client, issued, "install-two")
    assert second.status_code == 409
    assert second.json()["detail"]["code"] == "ACTIVATION_LIMIT_REACHED"

    same_installation = activate(client, issued, "install-one")
    assert same_installation.status_code == 200
    second_token = same_installation.json()["activation_token"]
    assert second_token != first_token

    old_token = client.post(
        f"/api/v1/licenses/{issued['id']}/validate",
        json={"activation_token": first_token},
    )
    new_token = client.post(
        f"/api/v1/licenses/{issued['id']}/validate",
        json={"activation_token": second_token},
    )
    assert old_token.status_code == 401
    assert new_token.status_code == 200
    details = client.get(f"/api/v1/licenses/{issued['id']}", headers=headers).json()
    assert details["active_activations"] == 1


def test_revocation_blocks_future_activation_and_validation(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers, code="genericapp")
    issued = issue_license(client, headers, product_code="genericapp")
    activation = activate(client, issued)
    token = activation.json()["activation_token"]

    revoked = client.post(
        f"/api/v1/licenses/{issued['id']}/revoke",
        headers=headers,
        json={"reason": "Solicitud del titular"},
    )
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"
    assert revoked.json()["revocation_reason"] == "Solicitud del titular"

    validation = client.post(
        f"/api/v1/licenses/{issued['id']}/validate",
        json={"activation_token": token},
    )
    assert validation.status_code == 200
    assert validation.json()["valid"] is False
    assert validation.json()["status"] == "revoked"

    denied_activation = activate(client, issued, "new-install")
    assert denied_activation.status_code == 409
    assert denied_activation.json()["detail"]["code"] == "LICENSE_REVOKED"


def test_expired_license_cannot_be_activated_and_can_be_renewed(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers, code="genericapp")
    now = datetime.now(UTC)
    issued = issue_license(
        client,
        headers,
        product_code="genericapp",
        not_before=now - timedelta(days=3),
        expires_at=now - timedelta(days=1),
    )

    assert issued["status"] == "expired"
    expired_activation = activate(client, issued)
    assert expired_activation.status_code == 409
    assert expired_activation.json()["detail"]["code"] == "LICENSE_EXPIRED"

    renewal = client.post(
        f"/api/v1/licenses/{issued['id']}/renew",
        headers=headers,
        json={"expires_at": (now + timedelta(days=90)).isoformat()},
    )
    assert renewal.status_code == 200
    renewed = renewal.json()
    assert renewed["status"] == "active"
    assert renewed["license_document"]["renewed_at"]
    key_data = client.get("/api/v1/licensing/public-key").json()
    assert verify_license_document(
        renewed["license_document"],
        renewed["signature"],
        key_data["public_key"],
    )


def test_signing_key_is_reused_and_missing_key_is_not_replaced(licensing_client):
    client, _headers, key_store, settings = licensing_client
    first = client.get("/api/v1/licensing/public-key")
    assert first.status_code == 200
    key_id = first.json()["key_id"]

    second_store = Ed25519KeyStore(key_store.directory, protector=TestProtector())
    assert second_store.load_or_create().key_id == key_id

    key_store.path.unlink()
    missing = client.get("/api/v1/licensing/public-key")
    assert missing.status_code == 503
    assert missing.json()["detail"]["code"] == "SIGNING_KEY_MISSING"
    assert not key_store.path.exists()

    with database(settings.database_path) as connection:
        registered = connection.execute(
            "SELECT COUNT(*) FROM license_signing_keys"
        ).fetchone()[0]
    assert registered == 1


def test_database_records_phase_three_migration(licensing_client):
    _client, _headers, _key_store, settings = licensing_client
    with database(settings.database_path) as connection:
        versions = [
            row["version"]
            for row in connection.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
        ]
        user_version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert versions == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
    assert user_version == 14




def test_license_profile_migration_preserves_legacy_capacity_and_signed_data(licensing_client):
    from eshok_app_manager.database import initialize

    client, headers, _key_store, settings = licensing_client
    create_product(client, headers)
    issued = issue_license(
        client,
        headers,
        max_activations=6,
        branch_limit=3,
        devices_per_branch=2,
    )

    with database(settings.database_path) as connection:
        original = connection.execute(
            """SELECT license_code_hash, document_json, signature, organization_id,
                      max_activations, branch_limit, devices_per_branch
               FROM licenses WHERE id = ?""",
            (issued["id"],),
        ).fetchone()
        connection.execute(
            """UPDATE licenses
               SET license_mode = NULL,
                   max_devices_total = NULL,
                   profile_snapshot_json = NULL
               WHERE id = ?""",
            (issued["id"],),
        )

    initialize(settings.database_path)

    with database(settings.database_path) as connection:
        migrated = connection.execute(
            """SELECT license_code_hash, document_json, signature, organization_id,
                      max_activations, branch_limit, devices_per_branch,
                      license_profile_id, license_mode, max_devices_total,
                      profile_snapshot_json
               FROM licenses WHERE id = ?""",
            (issued["id"],),
        ).fetchone()

    assert migrated["license_code_hash"] == original["license_code_hash"]
    assert migrated["document_json"] == original["document_json"]
    assert migrated["signature"] == original["signature"]
    assert migrated["organization_id"] == original["organization_id"]
    assert migrated["max_activations"] == 6
    assert migrated["branch_limit"] == 3
    assert migrated["devices_per_branch"] == 2
    assert migrated["license_profile_id"]
    assert migrated["license_mode"] == "multi_branch"
    assert migrated["max_devices_total"] == 6
    snapshot = json.loads(migrated["profile_snapshot_json"])
    assert snapshot["source"] == "legacy_migration_v13"
    assert snapshot["max_branches"] == 3
    assert snapshot["max_devices_total"] == 6
    assert snapshot["max_devices_per_branch"] == 2
    assert snapshot["permissions"] == ["updates", "use"]
    assert snapshot["features"] == ["lectura.sync"]


def test_license_profiles_are_reusable_and_issued_licenses_keep_a_frozen_snapshot(
    licensing_client,
):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)

    seeded = client.get("/api/v1/license-profiles?product_code=eshokfix", headers=headers)
    assert seeded.status_code == 200, seeded.text
    assert {item["code"] for item in seeded.json()} >= {
        "eshok", "eshok-empresarial", "eshok-experience"
    }
    presets = {item["code"]: item for item in seeded.json()}
    assert presets["eshok"]["max_devices_total"] == 1
    assert presets["eshok"]["features"] == []
    assert presets["eshok-empresarial"]["max_branches"] == 2
    assert presets["eshok-empresarial"]["max_devices_total"] == 2
    assert presets["eshok-empresarial"]["features"] == ["lectura.sync"]
    assert presets["eshok-experience"]["features"] == ["experience", "lectura.sync"]

    created = client.post(
        "/api/v1/license-profiles",
        headers=headers,
        json={
            "product_code": "eshokfix",
            "code": "multidispositivo-6",
            "name": "Multidispositivo 6",
            "description": "Una ubicación con seis terminales.",
            "license_mode": "multi_device",
            "max_branches": 1,
            "max_devices_total": 6,
            "max_devices_per_branch": 6,
            "permissions": ["use", "updates"],
            "features": ["lectura.sync"],
        },
    )
    assert created.status_code == 201, created.text
    profile = created.json()
    assert profile["max_devices_total"] == 6
    assert profile["features"] == ["lectura.sync"]

    issued_response = client.post(
        "/api/v1/licenses",
        headers=headers,
        json={
            "product_code": "eshokfix",
            "subject": "Empresa multidispositivo de prueba",
            "permissions": ["use"],
            "branch_limit": 1,
            "devices_per_branch": 1,
            "license_profile_id": profile["id"],
            "payment_confirmed": True,
        },
    )
    assert issued_response.status_code == 201, issued_response.text
    issued = issued_response.json()
    assert issued["max_activations"] == 6
    assert issued["branch_limit"] == 1
    assert issued["devices_per_branch"] == 6
    assert issued["license_profile_id"] == profile["id"]
    assert issued["license_mode"] == "multi_device"
    assert issued["max_devices_total"] == 6
    assert issued["features"] == ["lectura.sync"]
    assert issued["license_document"]["license_mode"] == "multi_device"
    assert issued["license_document"]["max_devices_total"] == 6
    assert issued["license_document"]["license_profile_name"] == "Multidispositivo 6"

    updated = client.put(
        f"/api/v1/license-profiles/{profile['id']}",
        headers=headers,
        json={
            "name": "Multidispositivo 6 actualizado",
            "description": "Versión nueva del perfil para próximas emisiones.",
            "license_mode": "multi_device",
            "max_branches": 1,
            "max_devices_total": 6,
            "max_devices_per_branch": 6,
            "permissions": ["use", "updates"],
            "features": ["lectura.sync"],
            "status": "active",
        },
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["name"] == "Multidispositivo 6 actualizado"

    details = client.get(
        f"/api/v1/licenses/{issued['id']}",
        headers=headers,
    )
    assert details.status_code == 200
    assert details.json()["license_profile_name"] == "Multidispositivo 6"
    assert details.json()["max_devices_total"] == 6


@pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI and NTFS ACL are Windows-specific")
def test_machine_dpapi_key_store_round_trips_encrypted_key(tmp_path):
    key_store = Ed25519KeyStore(tmp_path / "protected-keys")
    first = key_store.load_or_create()
    raw_private = first.private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    assert key_store.path.is_file()
    assert key_store.path.read_bytes() != raw_private
    second = Ed25519KeyStore(tmp_path / "protected-keys").load_or_create()
    assert second.key_id == first.key_id
    assert second.public_key == first.public_key



def test_license_list_and_details_keep_ids_for_existing_licenses(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)

    older_license = issue_license(client, headers)
    newer_license = issue_license(client, headers)

    listed = client.get("/api/v1/licenses", headers=headers)
    assert listed.status_code == 200
    listed_by_id = {item["id"]: item for item in listed.json()}

    # IDs are the licenses.id primary key and remain available for all rows.
    assert older_license["id"] in listed_by_id
    assert newer_license["id"] in listed_by_id
    assert listed_by_id[older_license["id"]]["subject"] == older_license["subject"]
    assert listed_by_id[newer_license["id"]]["subject"] == newer_license["subject"]

    older_details = client.get(
        f"/api/v1/licenses/{older_license['id']}",
        headers=headers,
    )
    assert older_details.status_code == 200
    assert older_details.json()["id"] == older_license["id"]



def test_eshokfix_requires_enterprise_primary_activation_without_license_uuid(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)
    issued = issue_license(client, headers, branch_limit=2, devices_per_branch=2)
    license_key = issued["license_key"]

    generic_activation = client.post(
        "/api/v1/licenses/activate",
        json={
            "product_code": "eshokfix",
            "license_key": license_key,
            "installation_id": "mobile-install-001",
            "device_label": "eShokFix Mobile",
        },
    )
    assert generic_activation.status_code == 409
    assert generic_activation.json()["detail"]["code"] == "ENTERPRISE_ACTIVATION_REQUIRED"

    # The primary route is available, but it refuses to bind a seat without
    # a challenge signed by the phone's persistent hardware-backed identity.
    primary_activation = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": license_key,
            "installation_id": "mobile-install-001",
            "device_label": "eShokFix Mobile",
            "branch_name": "Sucursal principal",
        },
    )
    assert primary_activation.status_code == 422
    assert primary_activation.json()["detail"]["code"] == "DEVICE_PROOF_REQUIRED"

    wrong_product = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "another-product",
            "license_key": license_key,
            "installation_id": "mobile-install-002",
        },
    )
    assert wrong_product.status_code == 401
    assert wrong_product.json()["detail"]["code"] == "INVALID_LICENSE_KEY"
def test_reissuing_commercial_key_invalidates_old_key_but_keeps_active_devices(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers, code="genericapp")
    issued = issue_license(client, headers, max_activations=2, product_code="genericapp")

    first_activation = activate(client, issued, "install-existing")
    assert first_activation.status_code == 200
    existing_token = first_activation.json()["activation_token"]

    reissued = client.post(
        f"/api/v1/licenses/{issued['id']}/reissue-key",
        headers=headers,
        json={},
    )
    assert reissued.status_code == 200, reissued.text
    new_key = reissued.json()["license_key"]
    assert new_key != issued["license_key"]
    assert reissued.json()["id"] == issued["id"]

    old_key_attempt = client.post(
        "/api/v1/licenses/activate",
        json={
            "product_code": "genericapp",
            "license_key": issued["license_key"],
            "installation_id": "install-new-old-key",
        },
    )
    assert old_key_attempt.status_code == 401

    new_key_activation = client.post(
        "/api/v1/licenses/activate",
        json={
            "product_code": "genericapp",
            "license_key": new_key,
            "installation_id": "install-new-key",
        },
    )
    assert new_key_activation.status_code == 200

    existing_device_validation = client.post(
        f"/api/v1/licenses/{issued['id']}/validate",
        json={"activation_token": existing_token},
    )
    assert existing_device_validation.status_code == 200
    assert existing_device_validation.json()["valid"] is True



def test_all_products_receive_the_same_eshk_customer_key_format(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    for product_code in ("eshokfix", "genericapp"):
        create_product(client, headers, code=product_code)
        issued = issue_license(client, headers, product_code=product_code)
        assert issued["license_key"].startswith("ESHK-")
        groups = issued["license_key"].split("-")
        assert len(groups) == 5
        assert groups[0] == "ESHK"
        assert all(len(group) == 4 for group in groups[1:])


def test_prefixing_a_legacy_key_preserves_its_original_activation_hash():
    legacy_key = "SD8B-DMGH-EMHS-274C"
    canonical_key = f"ESHK-{legacy_key}"
    assert format_license_key(legacy_key) == canonical_key
    assert format_license_key(canonical_key) == canonical_key
    legacy_hash = hashlib.sha256(legacy_key.encode("utf-8")).hexdigest()
    assert legacy_hash in activation_code_hashes(canonical_key)


def test_primary_license_customer_cannot_recover_or_replace_a_device_without_paid_release(
    licensing_client,
):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)
    issued = issue_license(client, headers, branch_limit=1, devices_per_branch=1)

    recovery = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "reinstalled-app-installation",
            "device_label": "Telefono recuperado",
            "branch_name": "Sucursal principal",
            "recover_existing": True,
        },
    )
    assert recovery.status_code == 409
    assert recovery.json()["detail"]["code"] == "PRIMARY_DEVICE_RELEASE_REQUIRED"
def test_primary_license_does_not_allow_customer_side_primary_recovery(
    licensing_client,
):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)
    issued = issue_license(client, headers, branch_limit=1, devices_per_branch=2)

    # Even a customer that knows the commercial key cannot replace the root
    # device. Only the paid, audited App Manager release path may free it.
    ambiguous = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "new-installation",
            "device_label": "Recuperación",
            "branch_name": "Sucursal principal",
            "recover_existing": True,
        },
    )
    assert ambiguous.status_code == 409
    assert ambiguous.json()["detail"]["code"] == "PRIMARY_DEVICE_RELEASE_REQUIRED"
def test_license_issuance_requires_payment_confirmation(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)

    rejected = client.post(
        "/api/v1/licenses",
        headers=headers,
        json={
            "product_code": "eshokfix",
            "subject": "Cliente sin pago",
            "permissions": ["use", "updates"],
        },
    )
    assert rejected.status_code == 422
    assert "confirmar que recibiste el pago" in rejected.json()["detail"]

    accepted = issue_license(client, headers)
    assert accepted["payment_confirmed"] is True
    assert accepted["payment_confirmed_by"] == "owner"


def test_sale_note_and_payment_confirmation_are_preserved(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)
    payload = {
        "product_code": "eshokfix",
        "subject": "Taller Demo",
        "sale_note": "Pago en efectivo, recibo 1042",
        "payment_confirmed": True,
        "permissions": ["use", "updates"],
        "branch_limit": 2,
        "devices_per_branch": 2,
    }
    created = client.post("/api/v1/licenses", headers=headers, json=payload)
    assert created.status_code == 201, created.text
    assert created.json()["sale_note"] == "Pago en efectivo, recibo 1042"
    assert created.json()["payment_confirmed"] is True

    listed = client.get("/api/v1/licenses", headers=headers)
    row = next(item for item in listed.json() if item["id"] == created.json()["id"])
    assert row["sale_note"] == "Pago en efectivo, recibo 1042"
    assert row["payment_confirmed"] is True


def test_license_key_can_be_revealed_after_pin_reauthentication_and_is_audited(
    licensing_client,
):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)
    issued = issue_license(client, headers)
    license_id = issued["id"]

    wrong_pin = client.post(
        f"/api/v1/licenses/{license_id}/reveal-key",
        headers=headers,
        json={"pin": "000000"},
    )
    assert wrong_pin.status_code == 401
    events = client.get("/api/v1/admin/events?limit=20", headers=headers).json()
    assert any(item["event_type"] == "license.key_reveal_denied" for item in events)

    revealed = client.post(
        f"/api/v1/licenses/{license_id}/reveal-key",
        headers=headers,
        json={"pin": "123456"},
    )
    assert revealed.status_code == 200, revealed.text
    assert revealed.json()["license_key"] == issued["license_key"]
    events = client.get("/api/v1/admin/events?limit=20", headers=headers).json()
    assert any(item["event_type"] == "license.key_revealed" for item in events)


def test_legacy_license_without_ciphertext_cannot_recover_key_but_can_rotate(
    licensing_client,
):
    client, headers, _key_store, settings = licensing_client
    create_product(client, headers)
    issued = issue_license(client, headers)
    with database(settings.database_path) as connection:
        connection.execute(
            "UPDATE licenses SET license_code_ciphertext = NULL WHERE id = ?",
            (issued["id"],),
        )

    reveal = client.post(
        f"/api/v1/licenses/{issued['id']}/reveal-key",
        headers=headers,
        json={"pin": "123456"},
    )
    assert reveal.status_code == 409
    assert reveal.json()["detail"]["code"] == "SERIAL_NOT_RECOVERABLE"

    rotated = client.post(
        f"/api/v1/licenses/{issued['id']}/reissue-key",
        headers=headers,
        json={},
    )
    assert rotated.status_code == 200
    assert rotated.json()["license_key"].startswith("ESHK-")


def test_generic_license_can_be_released_and_only_revoked_licenses_can_be_deleted(
    licensing_client,
):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers, code="genericapp")
    issued = issue_license(
        client,
        headers,
        product_code="genericapp",
        max_activations=2,
    )
    activation = activate(client, issued, "workstation-01")
    assert activation.status_code == 200

    release = client.post(
        f"/api/v1/licenses/{issued['id']}/release",
        headers=headers,
        json={"reason": "Cambio de computadora autorizado"},
    )
    assert release.status_code == 200, release.text
    assert release.json()["released_activations"] == 1
    assert release.json()["active_activations"] == 0

    not_revoked = client.request(
        "DELETE",
        f"/api/v1/licenses/{issued['id']}",
        headers=headers,
        json={"confirm": True, "reason": "Limpieza administrativa"},
    )
    assert not_revoked.status_code == 409

    revoked = client.post(
        f"/api/v1/licenses/{issued['id']}/revoke",
        headers=headers,
        json={"reason": "Solicitud del titular"},
    )
    assert revoked.status_code == 200

    deleted = client.request(
        "DELETE",
        f"/api/v1/licenses/{issued['id']}",
        headers=headers,
        json={"confirm": True, "reason": "Eliminación autorizada"},
    )
    assert deleted.status_code == 204

    events = client.get("/api/v1/admin/events?limit=50", headers=headers).json()
    assert any(
        item["event_type"] == "license.deleted"
        and item["details"].get("deleted_license_id") == issued["id"]
        for item in events
    )



def test_license_serial_vault_key_is_protected_by_machine_data_protector(tmp_path):
    protector = TestProtector()
    from eshok_app_manager.serial_vault import LicenseSerialVault

    vault_path = tmp_path / "keys" / "serial-vault.dpapi"
    vault = LicenseSerialVault(vault_path, protector)
    serial = "ESHK-SD8B-DMGH-EMHS-274C"

    encrypted = vault.encrypt(serial)
    on_disk = vault_path.read_bytes()

    assert b"ESHK-" not in on_disk
    assert on_disk.startswith(b"test-protected:")
    assert vault.decrypt(encrypted) == serial

    reloaded = LicenseSerialVault(vault_path, protector)
    assert reloaded.decrypt(encrypted) == serial



def test_predefined_license_can_be_customized_and_final_values_are_signed(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)

    response = client.get("/api/v1/license-profiles?product_code=eshokfix", headers=headers)
    assert response.status_code == 200, response.text
    enterprise = next(
        profile for profile in response.json()
        if profile["code"] == "eshok-empresarial"
    )

    issued_response = client.post(
        "/api/v1/licenses",
        headers=headers,
        json={
            "product_code": "eshokfix",
            "subject": "Taller personalizado",
            "max_activations": 4,
            "permissions": ["use"],
            "branch_limit": 2,
            "devices_per_branch": 2,
            "device_code": "EQ-0123456789-ABCDEF0123",
            "license_profile_id": enterprise["id"],
            "profile_configuration": {
                "license_mode": "multi_branch",
                "max_branches": 2,
                "max_devices_total": 4,
                "max_devices_per_branch": 2,
                "permissions": ["use"],
                "features": ["lectura.sync", "experience"],
            },
            "expires_at": "2027-06-07T23:59:59+00:00",
            "sale_note": "Acuerdo especial de cuatro dispositivos.",
            "payment_confirmed": True,
        },
    )
    assert issued_response.status_code == 201, issued_response.text
    issued = issued_response.json()

    assert issued["subject"] == "Taller personalizado"
    assert issued["max_activations"] == 4
    assert issued["branch_limit"] == 2
    assert issued["devices_per_branch"] == 2
    assert issued["max_devices_total"] == 4
    assert issued["license_profile_id"] == enterprise["id"]
    assert issued["license_profile_name"] == "Licencia eShok Empresarial"
    assert issued["features"] == ["experience", "lectura.sync"]
    assert issued["profile_snapshot"]["source"] == "profile_customized"
    assert issued["profile_snapshot"]["profile_code"] == "eshok-empresarial"
    assert issued["profile_snapshot"]["max_devices_total"] == 4
    assert issued["profile_snapshot"]["permissions"] == ["use"]

    document = issued["license_document"]
    assert document["max_devices_total"] == 4
    assert document["max_activations"] == 4
    assert document["branch_limit"] == 2
    assert document["devices_per_branch"] == 2
    assert document["permissions"] == ["use"]
    assert document["features"] == ["experience", "lectura.sync"]
    assert document["expires_at"] == "2027-06-07T23:59:59+00:00"


def test_custom_license_can_be_issued_without_a_profile(licensing_client):
    client, headers, _key_store, _settings = licensing_client
    create_product(client, headers)

    issued_response = client.post(
        "/api/v1/licenses",
        headers=headers,
        json={
            "product_code": "eshokfix",
            "subject": "Taller personalizado independiente",
            "max_activations": 1,
            "permissions": ["use"],
            "branch_limit": 1,
            "devices_per_branch": 1,
            "device_code": "EQ-0123456789-ABCDEF0123",
            "profile_configuration": {
                "license_mode": "single_device",
                "max_branches": 1,
                "max_devices_total": 1,
                "max_devices_per_branch": 1,
                "permissions": ["use"],
                "features": [],
            },
            "payment_confirmed": True,
        },
    )
    assert issued_response.status_code == 201, issued_response.text
    issued = issued_response.json()
    assert issued["license_profile_id"] is None
    assert issued["license_mode"] == "single_device"
    assert issued["max_devices_total"] == 1
    assert issued["features"] == []
    assert issued["profile_snapshot"]["source"] == "manual_issuance"
    assert issued["profile_snapshot"]["profile_name"] == "Configuración personalizada"
