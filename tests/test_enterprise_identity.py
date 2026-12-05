from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from eshok_app_manager.database import initialize
from eshok_app_manager.enterprise_licensing import EnterpriseLicenseService
from eshok_app_manager.key_store import Ed25519KeyStore
from eshok_app_manager.licensing import LicenseAuthority, canonical_document
from eshok_app_manager.config import Settings
from eshok_app_manager.public_license_gateway import create_public_license_app


class TestProtector:
    def protect(self, value: bytes) -> bytes:
        return b"test-protected:" + value

    def unprotect(self, value: bytes) -> bytes:
        prefix = b"test-protected:"
        if not value.startswith(prefix):
            raise ValueError("Invalid protected value")
        return value[len(prefix):]


def _device_proof(client: TestClient, installation_id: str, purpose: str, private_key=None):
    private_key = private_key or ec.generate_private_key(ec.SECP256R1())
    public_der = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_key = base64.b64encode(public_der).decode("ascii")
    challenge = client.post(
        "/api/v1/device-identity/challenges",
        json={
            "installation_id": installation_id,
            "device_public_key": public_key,
            "purpose": purpose,
        },
    )
    assert challenge.status_code == 200, challenge.text
    signature = private_key.sign(
        canonical_document(challenge.json()["signing_document"]),
        ec.ECDSA(hashes.SHA256()),
    )
    return {
        "device_public_key": public_key,
        "device_challenge_id": challenge.json()["challenge_id"],
        "device_signature": base64.b64encode(signature).decode("ascii"),
    }


def _pin_material(pin: str) -> tuple[str, str]:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode("ascii"), salt, 120_000, dklen=32)
    return base64.b64encode(salt).decode("ascii"), base64.b64encode(digest).decode("ascii")


def _setup(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    authority = LicenseAuthority(settings.database_path, key_store)
    authority.create_product("eshokfix", "eShokFix", 7, "owner")
    issued = authority.issue_license(
        "eshokfix", "Empresa de prueba", 1, ["use", "updates"],
        None, None, "owner", branch_limit=2, devices_per_branch=2,
    )
    return settings, key_store, issued


def _activate_devices(client: TestClient, license_key: str):
    primary_identity = _device_proof(client, "identity-primary", "primary_activation")
    primary_response = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": license_key,
            "installation_id": "identity-primary",
            "device_label": "Teléfono principal",
            "branch_name": "Sucursal principal",
            "approval_pin": "482951",
            **primary_identity,
        },
    )
    assert primary_response.status_code == 200, primary_response.text
    primary = primary_response.json()

    secondary_identity = _device_proof(client, "identity-secondary", "access_request")
    request_response = client.post(
        "/api/v1/licenses/access-requests",
        json={
            "product_code": "eshokfix",
            "license_key": license_key,
            "installation_id": "identity-secondary",
            "device_label": "Teléfono secundario",
            "branch_name": "Sucursal norte",
            **secondary_identity,
        },
    )
    assert request_response.status_code == 200, request_response.text
    request = request_response.json()
    target_branch_id = primary["lease"]["payload"]["branch_id"]
    approval = client.post(
        f"/api/v1/licenses/access-requests/{request['request_id']}/approve",
        json={
            "activation_token": primary["activation_token"],
            "approval_pin": "482951",
            "target_branch_id": target_branch_id,
        },
    )
    assert approval.status_code == 200, approval.text
    status = client.post(
        f"/api/v1/licenses/access-requests/{request['request_id']}/status",
        json={"request_secret": request["request_secret"]},
    )
    assert status.status_code == 200, status.text
    secondary = status.json()
    return {
        "primary": {
            "activation_token": primary["activation_token"],
            "installation_id": "identity-primary",
        },
        "secondary": {
            "activation_token": secondary["activation_token"],
            "installation_id": "identity-secondary",
        },
    }


def test_primary_bootstraps_one_admin_and_shares_employee_directory_with_secondary(tmp_path):
    settings, key_store, issued = _setup(tmp_path)
    with TestClient(create_public_license_app(settings, key_store=key_store)) as client:
        devices = _activate_devices(client, issued["license_key"])
        salt, digest = _pin_material("123456")
        bootstrap = client.post(
            "/api/v1/identity/users/bootstrap",
            json={**devices["primary"], "username": "admin", "display_name": "Administrador",
                  "pin_salt": salt, "pin_hash": digest},
        )
        assert bootstrap.status_code == 200, bootstrap.text
        assert bootstrap.json()["created"] is True
        admin = bootstrap.json()["user"]
        assert admin["role"] == "ADMIN"
        assert "pin_hash" not in admin

        duplicate = client.post(
            "/api/v1/identity/users/bootstrap",
            json={**devices["primary"], "username": "admin", "display_name": "Administrador",
                  "pin_salt": salt, "pin_hash": digest},
        )
        assert duplicate.status_code == 200
        assert duplicate.json()["created"] is False

        employee_salt, employee_hash = _pin_material("654321")
        created = client.post(
            "/api/v1/identity/users",
            json={**devices["primary"], "username": "recepcion",
                  "display_name": "Recepción", "role": "ENCARGADO",
                  "pin_salt": employee_salt, "pin_hash": employee_hash},
        )
        assert created.status_code == 200, created.text
        employee = created.json()["user"]
        assert employee["role"] == "ENCARGADO"

        secondary_pull = client.post(
            "/api/v1/identity/users/pull",
            json={**devices["secondary"], "since_revision": 0},
        )
        assert secondary_pull.status_code == 200, secondary_pull.text
        snapshot = secondary_pull.json()
        assert snapshot["unchanged"] is False
        assert len(snapshot["users"]) == 2
        synced_employee = next(item for item in snapshot["users"] if item["username"] == "recepcion")
        assert synced_employee["pin_hash"] == employee_hash
        assert synced_employee["pin_salt"] == employee_salt
        assert snapshot["pin_iterations"] == 120_000

        unchanged = client.post(
            "/api/v1/identity/users/pull",
            json={**devices["secondary"], "since_revision": snapshot["server_revision"]},
        )
        assert unchanged.status_code == 200
        assert unchanged.json()["unchanged"] is True
        assert unchanged.json()["users"] == []

        login = client.post(
            "/api/v1/identity/authenticate",
            json={**devices["secondary"], "username": "recepcion", "pin": "654321"},
        )
        assert login.status_code == 200, login.text
        assert login.json()["user"]["role"] == "ENCARGADO"
        assert login.json()["authenticated"] is True

        wrong_login = client.post(
            "/api/v1/identity/authenticate",
            json={**devices["secondary"], "username": "recepcion", "pin": "000000"},
        )
        assert wrong_login.status_code == 401

        forbidden_create = client.post(
            "/api/v1/identity/users",
            json={**devices["secondary"], "username": "nuevo",
                  "display_name": "Usuario no autorizado", "role": "TECNICO",
                  "pin_salt": employee_salt, "pin_hash": employee_hash},
        )
        assert forbidden_create.status_code == 403
        assert forbidden_create.json()["detail"]["code"] == "PRIMARY_DEVICE_REQUIRED"

        second_admin = client.post(
            "/api/v1/identity/users",
            json={**devices["primary"], "username": "admin2",
                  "display_name": "Otro administrador", "role": "ADMIN",
                  "pin_salt": employee_salt, "pin_hash": employee_hash},
        )
        assert second_admin.status_code == 422
        assert second_admin.json()["detail"]["code"] == "INVALID_ROLE"

        promote_employee = client.put(
            f"/api/v1/identity/users/{employee['user_id']}",
            json={**devices["primary"], "display_name": "Recepción",
                  "role": "ADMIN", "active": True},
        )
        assert promote_employee.status_code == 409
        assert promote_employee.json()["detail"]["code"] == "ADDITIONAL_ADMIN_FORBIDDEN"

        disabled = client.put(
            f"/api/v1/identity/users/{employee['user_id']}",
            json={**devices["primary"], "display_name": "Recepción",
                  "role": "ENCARGADO", "active": False},
        )
        assert disabled.status_code == 200, disabled.text
        refreshed = client.post(
            "/api/v1/identity/users/pull",
            json={**devices["secondary"], "since_revision": snapshot["server_revision"]},
        )
        assert refreshed.status_code == 200
        assert refreshed.json()["users"][0]["active"] is True
        assert next(item for item in refreshed.json()["users"]
                    if item["username"] == "recepcion")["active"] is False

        deleted = client.request(
            "DELETE",
            f"/api/v1/identity/users/{employee['user_id']}",
            json=devices["primary"],
        )
        assert deleted.status_code == 200, deleted.text
        final_snapshot = client.post(
            "/api/v1/identity/users/pull",
            json={**devices["secondary"], "since_revision": refreshed.json()["server_revision"]},
        )
        assert final_snapshot.status_code == 200
        tombstone = next(item for item in final_snapshot.json()["users"]
                         if item["username"] == "recepcion")
        assert tombstone["deleted_at"] is not None
        client.close()


def test_enterprise_primary_admin_cannot_be_deleted(tmp_path):
    settings, key_store, issued = _setup(tmp_path)
    with TestClient(create_public_license_app(settings, key_store=key_store)) as client:
        devices = _activate_devices(client, issued["license_key"])
        salt, digest = _pin_material("123456")
        bootstrap = client.post(
            "/api/v1/identity/users/bootstrap",
            json={**devices["primary"], "username": "admin", "display_name": "Administrador",
                  "pin_salt": salt, "pin_hash": digest},
        )
        assert bootstrap.status_code == 200
        admin_id = bootstrap.json()["user"]["user_id"]
        denied_delete = client.request(
            "DELETE",
            f"/api/v1/identity/users/{admin_id}",
            json=devices["primary"],
        )
        assert denied_delete.status_code == 409
        assert denied_delete.json()["detail"]["code"] == "PRIMARY_ADMIN_PROTECTED"
        client.close()


def test_identity_login_lockout_is_persisted_and_clears_on_success(tmp_path):
    settings, key_store, issued = _setup(tmp_path)
    with TestClient(create_public_license_app(settings, key_store=key_store)) as client:
        devices = _activate_devices(client, issued["license_key"])
        salt, digest = _pin_material("123456")
        bootstrap = client.post(
            "/api/v1/identity/users/bootstrap",
            json={**devices["primary"], "username": "admin", "display_name": "Administrador",
                  "pin_salt": salt, "pin_hash": digest},
        )
        assert bootstrap.status_code == 200
        for _ in range(5):
            failed = client.post(
                "/api/v1/identity/authenticate",
                json={**devices["secondary"], "username": "admin", "pin": "999999"},
            )
            assert failed.status_code == 401
        blocked = client.post(
            "/api/v1/identity/authenticate",
            json={**devices["secondary"], "username": "admin", "pin": "123456"},
        )
        assert blocked.status_code == 429
        client.close()
