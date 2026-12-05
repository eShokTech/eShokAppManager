from __future__ import annotations

import base64
import sys
from types import SimpleNamespace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

from eshok_app_manager.config import Settings
from eshok_app_manager.database import database, initialize
from eshok_app_manager.key_store import Ed25519KeyStore
from eshok_app_manager.licensing import LicenseAuthority, canonical_document
from eshok_app_manager.public_license_gateway import (
    _service_data_directory,
    create_public_license_app,
)


class TestProtector:
    def protect(self, value: bytes) -> bytes:
        return b"test-protected:" + value

    def unprotect(self, value: bytes) -> bytes:
        prefix = b"test-protected:"
        if not value.startswith(prefix):
            raise ValueError("Invalid protected value")
        return value[len(prefix):]


def _verify_lease(lease: dict, public_key_b64: str) -> bool:
    payload = lease["payload"]
    signature_text = lease["signature"]
    signature = base64.urlsafe_b64decode(
        signature_text + "=" * (-len(signature_text) % 4)
    )
    public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
    try:
        public_key.verify(signature, canonical_document(payload))
        return True
    except (InvalidSignature, ValueError):
        return False


def _device_proof(
    client: TestClient, installation_id: str, purpose: str, private_key=None
):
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
    document = challenge.json()["signing_document"]
    signature = private_key.sign(
        canonical_document(document),
        ec.ECDSA(hashes.SHA256()),
    )
    return {
        "device_public_key": public_key,
        "device_challenge_id": challenge.json()["challenge_id"],
        "device_signature": base64.b64encode(signature).decode("ascii"),
    }


def test_public_gateway_exposes_enterprise_client_flow_but_not_admin_controls(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    authority = LicenseAuthority(settings.database_path, key_store)
    authority.create_product("eshokfix", "eShokFix", 7, "owner")
    issued = authority.issue_license(
        "eshokfix",
        "Cliente remoto",
        1,
        ["use", "updates"],
        None,
        None,
        "owner",
        branch_limit=2,
        devices_per_branch=2,
    )

    app = create_public_license_app(settings, key_store=key_store)
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/api/v1/products").status_code == 404
        assert client.get("/api/v1/licenses").status_code == 404
        assert client.post("/api/v1/auth/session", json={}).status_code == 404
        assert client.post("/api/v1/licenses", json={}).status_code == 404
        assert client.post(
            f"/api/v1/licenses/{issued['id']}/revoke",
            json={"reason": "no"},
        ).status_code == 404

        key_response = client.get("/api/v1/licensing/public-key")
        assert key_response.status_code == 200
        key_data = key_response.json()
        assert key_data["algorithm"] == "Ed25519"
        assert len(base64.b64decode(key_data["public_key"])) == 32

        # The old generic activation route must not bypass enterprise seats.
        generic_activation = client.post(
            "/api/v1/licenses/activate",
            json={
                "product_code": "eshokfix",
                "license_key": issued["license_key"],
                "installation_id": "remote-install-legacy",
                "device_label": "eShokFix Mobile",
            },
        )
        assert generic_activation.status_code == 409
        assert generic_activation.json()["detail"]["code"] == "ENTERPRISE_ACTIVATION_REQUIRED"

        primary_private_key = ec.generate_private_key(ec.SECP256R1())
        primary_identity = _device_proof(
            client, "remote-primary-001", "primary_activation", primary_private_key
        )
        primary = client.post(
            "/api/v1/licenses/activate-primary",
            json={
                "product_code": "eshokfix",
                "license_key": issued["license_key"],
                "installation_id": "remote-primary-001",
                "device_label": "Equipo principal",
                "branch_name": "Sucursal principal",
                **primary_identity,
                "approval_pin": "482951",
            },
        )
        assert primary.status_code == 200, primary.text
        primary_data = primary.json()
        primary_lease = primary_data["lease"]
        assert primary_lease["payload"]["branch_role"] == "primary"
        assert primary_lease["payload"]["device_fingerprint"]
        assert _verify_lease(primary_lease, key_data["public_key"])

        legacy_invitation = client.post(
            "/api/v1/licenses/invitations",
            json={
                "activation_token": primary_data["activation_token"],
                "branch_name": "Sucursal no autorizada",
            },
        )
        assert legacy_invitation.status_code == 404

        secondary_private_key = ec.generate_private_key(ec.SECP256R1())
        secondary_identity = _device_proof(
            client, "remote-secondary-001", "access_request", secondary_private_key
        )
        secondary_request = client.post(
            "/api/v1/licenses/access-requests",
            json={
                "product_code": "eshokfix",
                "license_key": issued["license_key"],
                "installation_id": "remote-secondary-001",
                "device_label": "Equipo sucursal remota",
                "branch_name": "Sucursal remota",
                **secondary_identity,
            },
        )
        assert secondary_request.status_code == 200, secondary_request.text
        request_data = secondary_request.json()
        assert request_data["status"] == "pending"

        pending = client.post(
            "/api/v1/licenses/access-requests/pending",
            json={"activation_token": primary_data["activation_token"]},
        )
        assert pending.status_code == 200, pending.text
        pending_requests = pending.json()["requests"]
        assert len(pending_requests) == 1
        assert pending_requests[0]["device_fingerprint"] == (
            secondary_request.json()["device_fingerprint"]
        )
        primary_branch_id = primary_lease["payload"]["branch_id"]
        assert pending.json()["branches"][0]["id"] == primary_branch_id
        assert pending.json()["branches"][0]["available_seats"] == 1

        approved = client.post(
            f"/api/v1/licenses/access-requests/{request_data['request_id']}/approve",
            json={
                "activation_token": primary_data["activation_token"],
                "approval_pin": "482951",
                "target_branch_id": primary_branch_id,
            },
        )
        assert approved.status_code == 200, approved.text
        assert approved.json()["status"] == "approved"

        status = client.post(
            f"/api/v1/licenses/access-requests/{request_data['request_id']}/status",
            json={"request_secret": request_data["request_secret"]},
        )
        assert status.status_code == 200, status.text
        secondary_data = status.json()
        secondary_lease = secondary_data["lease"]
        assert secondary_lease["payload"]["branch_role"] == "primary"
        assert secondary_lease["payload"]["device_role"] == "member"
        assert secondary_lease["payload"]["branch_id"] == primary_branch_id
        assert _verify_lease(secondary_lease, key_data["public_key"])

        validation_identity = _device_proof(
            client, "remote-secondary-001", "device_validation", secondary_private_key
        )
        verified = client.post(
            "/api/v1/licenses/verify",
            json={
                "activation_token": secondary_data["activation_token"],
                "installation_id": "remote-secondary-001",
                **validation_identity,
            },
        )
        assert verified.status_code == 200, verified.text
        assert _verify_lease(verified.json()["lease"], key_data["public_key"])

        # A fingerprint-bound device must still prove possession of its key.
        unproven_bound_validation = client.post(
            "/api/v1/licenses/verify",
            json={
                "activation_token": secondary_data["activation_token"],
                "installation_id": "remote-secondary-001",
            },
        )
        assert unproven_bound_validation.status_code == 422
        assert unproven_bound_validation.json()["detail"]["code"] == (
            "DEVICE_PROOF_REQUIRED"
        )

        # Simulate a pre-identity installation carried forward by the additive migration.
        with database(settings.database_path) as connection:
            connection.execute(
                """UPDATE license_devices
                   SET device_public_key = NULL, device_fingerprint = NULL,
                       device_metadata_json = '{}'
                   WHERE id = ?""",
                (secondary_lease["payload"]["device_id"],),
            )
        legacy_verified = client.post(
            "/api/v1/licenses/verify",
            json={
                "activation_token": secondary_data["activation_token"],
                "installation_id": "remote-secondary-001",
            },
        )
        assert legacy_verified.status_code == 200, legacy_verified.text
        assert _verify_lease(legacy_verified.json()["lease"], key_data["public_key"])

        legacy_join = client.post(
            "/api/v1/licenses/join",
            json={
                "invitation_code": "INV-22222-22222-22222-22222",
                "installation_id": "remote-secondary-002",
                "device_label": "Equipo no autorizado",
            },
        )
        assert legacy_join.status_code == 404

        generic_validation = client.post(
            f"/api/v1/licenses/{issued['id']}/validate",
            json={"activation_token": primary_data["activation_token"]},
        )
        assert generic_validation.status_code == 409
        assert generic_validation.json()["detail"]["code"] == "ENTERPRISE_VALIDATION_REQUIRED"


def test_public_gateway_refuses_to_create_a_missing_authority_database(tmp_path):
    data_dir = tmp_path / "missing-authority"
    settings = Settings(data_dir=data_dir)
    key_store = Ed25519KeyStore(data_dir / "keys", protector=TestProtector())

    try:
        create_public_license_app(settings, key_store)
    except FileNotFoundError as exc:
        assert "no creará una base alternativa" in str(exc)
    else:
        raise AssertionError("The public gateway must not initialize a missing authority database.")

    assert not settings.database_path.exists()



def test_windows_gateway_refuses_missing_service_registry_path(monkeypatch):
    fake_winreg = SimpleNamespace(
        HKEY_LOCAL_MACHINE=object(),
        KEY_QUERY_VALUE=1,
        REG_SZ=1,
        OpenKey=lambda *_args, **_kwargs: (_ for _ in ()).throw(FileNotFoundError()),
    )
    monkeypatch.delenv("ESHOK_APP_MANAGER_DATA", raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)

    try:
        _service_data_directory()
    except RuntimeError as exc:
        assert "No se utilizará una carpeta de datos alternativa" in str(exc)
    else:
        raise AssertionError("The gateway must fail closed when the service registry path is missing.")


def test_windows_gateway_honors_explicit_data_directory_environment(monkeypatch):
    monkeypatch.setenv("ESHOK_APP_MANAGER_DATA", r"C:\ProgramData\eShok\AppManager")
    monkeypatch.setattr(sys, "platform", "win32")

    assert _service_data_directory() is None


def test_public_gateway_notifies_primary_over_websocket_when_access_is_requested(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    authority = LicenseAuthority(settings.database_path, key_store)
    authority.create_product("eshokfix", "eShokFix", 7, "owner")
    issued = authority.issue_license(
        "eshokfix",
        "Cliente websocket",
        1,
        ["use", "updates"],
        None,
        None,
        "owner",
        branch_limit=2,
        devices_per_branch=1,
    )
    app = create_public_license_app(settings, key_store=key_store)
    with TestClient(app) as client:
        primary_identity = _device_proof(
            client, "ws-primary", "primary_activation"
        )
        primary = client.post(
            "/api/v1/licenses/activate-primary",
            json={
                "product_code": "eshokfix",
                "license_key": issued["license_key"],
                "installation_id": "ws-primary",
                "device_label": "Principal",
                "branch_name": "Sucursal principal",
                **primary_identity,
                "approval_pin": "654321",
            },
        )
        assert primary.status_code == 200, primary.text

        with client.websocket_connect("/api/v1/live/primary") as websocket:
            websocket.send_json(
                {"activation_token": primary.json()["activation_token"]}
            )
            ready = websocket.receive_json()
            assert ready["type"] == "ready"
            assert ready["requests"] == []

            secondary_identity = _device_proof(
                client, "ws-secondary", "access_request"
            )
            request = client.post(
                "/api/v1/licenses/access-requests",
                json={
                    "product_code": "eshokfix",
                    "license_key": issued["license_key"],
                    "installation_id": "ws-secondary",
                    "device_label": "Samsung sucursal",
                    "branch_name": "Sucursal norte",
                    **secondary_identity,
                },
            )
            assert request.status_code == 200, request.text

            changed = websocket.receive_json()
            assert changed["type"] == "access_requests_changed"
            assert len(changed["requests"]) == 1
            assert changed["requests"][0]["device_label"] == "Samsung sucursal"
            assert changed["requests"][0]["device_fingerprint"] == (
                request.json()["device_fingerprint"]
            )


def test_public_gateway_exposes_signed_mobile_update_routes(tmp_path, monkeypatch):
    from eshok_app_manager import public_license_gateway

    settings = Settings(data_dir=tmp_path, github_token="read-only-token")
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    expected_metadata = {
        "version": "0.0.1.013",
        "version_code": 550,
        "asset_size": 2048,
        "download_url": "/api/v1/apps/eshokfix/updates/latest/apk",
    }
    monkeypatch.setattr(
        public_license_gateway,
        "latest_mobile_release",
        lambda token: expected_metadata if token == "read-only-token" else {},
    )

    def fake_download(token, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(b"PK" + b"x" * 2046)
        return destination

    monkeypatch.setattr(
        public_license_gateway,
        "download_latest_mobile_apk",
        fake_download,
    )
    with TestClient(create_public_license_app(settings, key_store=key_store)) as client:
        manifest = client.get("/api/v1/apps/eshokfix/updates/latest")
        assert manifest.status_code == 200
        assert manifest.json() == expected_metadata
        apk = client.get("/api/v1/apps/eshokfix/updates/latest/apk")
        assert apk.status_code == 200
        assert apk.content == b"PK" + b"x" * 2046


def test_public_gateway_requires_github_token_for_mobile_updates(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    with TestClient(create_public_license_app(settings, key_store=key_store)) as client:
        assert client.get("/api/v1/apps/eshokfix/updates/latest").status_code == 503
        assert client.get("/api/v1/apps/eshokfix/updates/latest/apk").status_code == 503


def test_public_gateway_registers_unlicensed_device_without_exposing_admin_queue(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)

    with TestClient(create_public_license_app(settings, key_store=key_store)) as client:
        installation_id = "fresh-install-no-license"
        proof = _device_proof(
            client,
            installation_id,
            "device_pre_registration",
        )
        response = client.post(
            "/api/v1/device-registrations",
            json={
                "installation_id": installation_id,
                "device_label": "POCO F6 de prueba",
                **proof,
                "device_metadata": {
                    "manufacturer": "Xiaomi",
                    "model": "POCO F6",
                    "os_version": "Android 16",
                    "sdk_int": 36,
                    "app_version": "0.0.1.017",
                    "unexpected_secret": "must-not-be-stored",
                },
            },
        )
        assert response.status_code == 201, response.text
        registration = response.json()
        assert registration["status"] == "pending"
        assert registration["device_code"].startswith("EQ-")
        assert registration["device_fingerprint"]
        assert registration["installation_id"] == installation_id
        assert registration["device_metadata"] == {
            "manufacturer": "Xiaomi",
            "model": "POCO F6",
            "os_version": "Android 16",
            "sdk_int": "36",
            "app_version": "0.0.1.017",
        }
        assert registration["expires_at"]

        # The public gateway may accept a registration, but it must never
        # expose the authenticated App Manager review queue.
        assert client.get("/api/v1/device-registrations").status_code == 405
        assert client.post(
            f"/api/v1/device-registrations/{registration['registration_id']}/reject",
            json={"reason": "not allowed"},
        ).status_code == 404
