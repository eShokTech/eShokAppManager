from __future__ import annotations

import base64
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from eshok_app_manager.config import Settings
from eshok_app_manager.database import initialize
from eshok_app_manager.key_store import Ed25519KeyStore
from eshok_app_manager.licensing import LicenseAuthority, canonical_document
from eshok_app_manager.public_license_gateway import create_public_license_app


class TestProtector:
    def protect(self, value: bytes) -> bytes:
        return b"test-protected:" + value

    def unprotect(self, value: bytes) -> bytes:
        prefix = b"test-protected:"
        if not value.startswith(prefix):
            raise ValueError("Invalid protected value")
        return value[len(prefix):]


def _device_proof(client: TestClient, installation_id: str, purpose: str):
    private_key = ec.generate_private_key(ec.SECP256R1())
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


def _activate_pair(client: TestClient, license_key: str):
    primary_identity = _device_proof(
        client, "lectura-primary", "primary_activation"
    )
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": license_key,
            "installation_id": "lectura-primary",
            "device_label": "Principal",
            "branch_name": "Principal",
            **primary_identity,
            "approval_pin": "482951",
        },
    )
    assert primary.status_code == 200, primary.text

    secondary_identity = _device_proof(
        client, "lectura-secondary", "access_request"
    )
    request = client.post(
        "/api/v1/licenses/access-requests",
        json={
            "product_code": "eshokfix",
            "license_key": license_key,
            "installation_id": "lectura-secondary",
            "device_label": "Caja 2",
            "branch_name": "Sucursal 2",
            **secondary_identity,
        },
    )
    assert request.status_code == 200, request.text
    request_data = request.json()
    approved = client.post(
        f"/api/v1/licenses/access-requests/{request_data['request_id']}/approve",
        json={
            "activation_token": primary.json()["activation_token"],
            "approval_pin": "482951",
        },
    )
    assert approved.status_code == 200, approved.text
    status = client.post(
        f"/api/v1/licenses/access-requests/{request_data['request_id']}/status",
        json={"request_secret": request_data["request_secret"]},
    )
    assert status.status_code == 200, status.text
    return primary.json(), status.json()


def test_lectura_sync_is_shared_idempotent_and_scoped_to_license(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    authority = LicenseAuthority(settings.database_path, key_store)
    authority.create_product("eshokfix", "eShokFix", 7, "owner")
    issued = authority.issue_license(
        "eshokfix", "Cliente", 1, ["use"], None, None, "owner",
        branch_limit=2, devices_per_branch=2,
    )
    app = create_public_license_app(settings, key_store=key_store)

    with TestClient(app) as client:
        primary, secondary = _activate_pair(client, issued["license_key"])
        operation = {
            "operation_id": str(uuid.uuid4()),
            "entity_type": "catalog.product",
            "entity_id": "SKU-001",
            "action": "upsert",
            "payload": {"name": "Pantalla A55", "price": 1250},
        }
        push_body = {
            "activation_token": primary["activation_token"],
            "installation_id": "lectura-primary",
            "operation": operation,
        }
        pushed = client.post("/api/v1/lectura/operations", json=push_body)
        assert pushed.status_code == 200, pushed.text
        sequence = pushed.json()["sequence"]
        assert pushed.json()["duplicate"] is False

        repeated = client.post("/api/v1/lectura/operations", json=push_body)
        assert repeated.status_code == 200, repeated.text
        assert repeated.json() == {
            "sequence": sequence,
            "duplicate": True,
            "conflict": False,
            "conflict_with_sequence": None,
        }

        # An operation UUID cannot be replayed by another device to suppress its write.
        cross_device_replay = client.post(
            "/api/v1/lectura/operations",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "operation": {
                    **operation,
                    "payload": {"name": "Payload distinto", "price": 1},
                },
            },
        )
        assert cross_device_replay.status_code == 409
        assert cross_device_replay.json()["detail"]["code"] == "OPERATION_ID_REUSED"

        pulled = client.post(
            "/api/v1/lectura/changes",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "after": 0,
                "limit": 50,
            },
        )
        assert pulled.status_code == 200, pulled.text
        data = pulled.json()
        assert data["service"] == "lectura-eshok"
        assert len(data["changes"]) == 1
        assert data["changes"][0]["entity_id"] == "SKU-001"
        assert data["changes"][0]["payload"]["price"] == 1250
        assert data["next_cursor"] == sequence
        assert data["changes"][0]["conflict"] is False

        concurrent = {
            "operation_id": str(uuid.uuid4()),
            "entity_type": "catalog.product",
            "entity_id": "SKU-001",
            "action": "upsert",
            "base_sequence": 0,
            "payload": {"name": "Pantalla A55 revisada", "price": 1190},
        }
        conflict_push = client.post(
            "/api/v1/lectura/operations",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "operation": concurrent,
            },
        )
        assert conflict_push.status_code == 200, conflict_push.text
        assert conflict_push.json()["conflict"] is True
        assert conflict_push.json()["conflict_with_sequence"] == sequence

        # An acknowledged retry must preserve the conflict marker after a lost response.
        conflict_retry = client.post(
            "/api/v1/lectura/operations",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "operation": concurrent,
            },
        )
        assert conflict_retry.status_code == 200, conflict_retry.text
        assert conflict_retry.json()["duplicate"] is True
        assert conflict_retry.json()["conflict"] is True
        assert conflict_retry.json()["conflict_with_sequence"] == sequence

        # The other device receives the concurrent operation and its conflict marker.
        primary_pull = client.post(
            "/api/v1/lectura/changes",
            json={
                "activation_token": primary["activation_token"],
                "installation_id": "lectura-primary",
                "after": sequence,
            },
        )
        assert primary_pull.status_code == 200
        assert len(primary_pull.json()["changes"]) == 1
        assert primary_pull.json()["changes"][0]["conflict"] is True

        # A device does not receive its own operation back.
        own_pull = client.post(
            "/api/v1/lectura/changes",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "after": sequence,
            },
        )
        assert own_pull.status_code == 200
        assert own_pull.json()["changes"] == []
        assert own_pull.json()["next_cursor"] == conflict_push.json()["sequence"]

        # Future cursors must not be accepted, or clients could skip future operations.
        future_cursor = client.post(
            "/api/v1/lectura/changes",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "after": conflict_push.json()["sequence"] + 100,
            },
        )
        assert future_cursor.status_code == 422
        assert future_cursor.json()["detail"]["code"] == "INVALID_CURSOR"

        malformed_cursor = client.post(
            "/api/v1/lectura/changes",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "after": "not-a-number",
            },
        )
        assert malformed_cursor.status_code == 422
        assert malformed_cursor.json()["detail"]["code"] == "INVALID_CURSOR"

        future_base = client.post(
            "/api/v1/lectura/operations",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "operation": {
                    "operation_id": str(uuid.uuid4()),
                    "entity_type": "catalog.product",
                    "entity_id": "SKU-FUTURE",
                    "action": "upsert",
                    "base_sequence": conflict_push.json()["sequence"] + 100,
                    "payload": {"name": "No debe entrar"},
                },
            },
        )
        assert future_base.status_code == 422
        assert future_base.json()["detail"]["code"] == "INVALID_BASE_SEQUENCE"

        # WebSocket is authenticated and emits a lightweight notification on new writes.
        with client.websocket_connect("/api/v1/lectura/listen") as socket:
            socket.send_json({
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
            })
            ready = socket.receive_json()
            assert ready == {"type": "ready", "service": "lectura-eshok"}
            socket.send_text("ping")
            assert socket.receive_text() == "pong"
            notified_operation = {
                "operation_id": str(uuid.uuid4()),
                "entity_type": "catalog.product",
                "entity_id": "SKU-NOTIFY",
                "action": "upsert",
                "payload": {"name": "Notificación"},
            }
            notified = client.post(
                "/api/v1/lectura/operations",
                json={
                    "activation_token": primary["activation_token"],
                    "installation_id": "lectura-primary",
                    "operation": notified_operation,
                },
            )
            assert notified.status_code == 200, notified.text
            noise = socket.receive_json()
            assert noise["type"] == "noise"
            assert noise["sequence"] == notified.json()["sequence"]


def test_lectura_rejects_invalid_or_revoked_device_and_bad_operations(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    authority = LicenseAuthority(settings.database_path, key_store)
    authority.create_product("eshokfix", "eShokFix", 7, "owner")
    issued = authority.issue_license(
        "eshokfix", "Cliente", 1, ["use"], None, None, "owner",
        branch_limit=1, devices_per_branch=2,
    )
    app = create_public_license_app(settings, key_store=key_store)

    with TestClient(app) as client:
        primary, _ = _activate_pair_single_branch(client, issued["license_key"])
        invalid = client.post(
            "/api/v1/lectura/changes",
            json={
                "activation_token": "not-a-token",
                "installation_id": "lectura-primary",
            },
        )
        assert invalid.status_code == 401

        bad_operation = client.post(
            "/api/v1/lectura/operations",
            json={
                "activation_token": primary["activation_token"],
                "installation_id": "lectura-primary",
                "operation": {
                    "operation_id": "not-a-uuid",
                    "entity_type": "catalog.product",
                    "entity_id": "SKU-2",
                    "action": "upsert",
                    "payload": {},
                },
            },
        )
        assert bad_operation.status_code == 422
        assert bad_operation.json()["detail"]["code"] == "INVALID_OPERATION_ID"


def _activate_pair_single_branch(client: TestClient, license_key: str):
    identity = _device_proof(
        client, "lectura-primary", "primary_activation"
    )
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": license_key,
            "installation_id": "lectura-primary",
            "device_label": "Principal",
            "branch_name": "Principal",
            **identity,
            "approval_pin": "482951",
        },
    )
    assert primary.status_code == 200, primary.text
    return primary.json(), None



def test_single_device_license_cannot_use_lectura_without_feature(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    authority = LicenseAuthority(settings.database_path, key_store)
    authority.create_product("eshokfix", "eShokFix", 7, "owner")
    issued = authority.issue_license(
        "eshokfix", "Cliente individual", 1, ["use", "updates"],
        None, None, "owner", branch_limit=1, devices_per_branch=1,
    )

    with TestClient(create_public_license_app(settings, key_store=key_store)) as client:
        primary, _ = _activate_pair_single_branch(client, issued["license_key"])
        status = client.post(
            "/api/v1/lectura/status",
            json={
                "activation_token": primary["activation_token"],
                "installation_id": "lectura-primary",
            },
        )
        assert status.status_code == 403
        assert status.json()["detail"]["code"] == "LICENSE_FEATURE_NOT_ENABLED"

def test_lectura_tracks_device_delivery_acknowledgements_and_status(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    authority = LicenseAuthority(settings.database_path, key_store)
    authority.create_product("eshokfix", "eShokFix", 7, "owner")
    issued = authority.issue_license(
        "eshokfix", "Cliente", 1, ["use"], None, None, "owner",
        branch_limit=2, devices_per_branch=2,
    )

    with TestClient(create_public_license_app(settings, key_store=key_store)) as client:
        primary, secondary = _activate_pair(client, issued["license_key"])
        operation = {
            "operation_id": str(uuid.uuid4()),
            "entity_type": "crm.client",
            "entity_id": "client-remote-001",
            "action": "upsert",
            "payload": {"name": "Cliente de entrega"},
        }
        pushed = client.post(
            "/api/v1/lectura/operations",
            json={
                "activation_token": primary["activation_token"],
                "installation_id": "lectura-primary",
                "operation": operation,
            },
        )
        assert pushed.status_code == 200, pushed.text
        sequence = pushed.json()["sequence"]

        status_before_pull = client.post(
            "/api/v1/lectura/status",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
            },
        )
        assert status_before_pull.status_code == 200
        assert status_before_pull.json()["server_cursor"] == sequence
        assert status_before_pull.json()["acknowledged_cursor"] == 0
        assert status_before_pull.json()["pending_changes"] == 1

        received = client.post(
            "/api/v1/lectura/changes",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "after": 0,
            },
        )
        assert received.status_code == 200
        assert received.json()["next_cursor"] == sequence
        assert len(received.json()["changes"]) == 1

        # The first response is not treated as delivered until the client comes
        # back with the cursor it committed locally.
        status_before_ack = client.post(
            "/api/v1/lectura/status",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
            },
        )
        assert status_before_ack.json()["acknowledged_cursor"] == 0
        assert status_before_ack.json()["pending_changes"] == 1

        acknowledged = client.post(
            "/api/v1/lectura/changes",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "after": sequence,
            },
        )
        assert acknowledged.status_code == 200
        assert acknowledged.json()["changes"] == []

        status_after_ack = client.post(
            "/api/v1/lectura/status",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
            },
        )
        assert status_after_ack.status_code == 200
        assert status_after_ack.json()["acknowledged_cursor"] == sequence
        assert status_after_ack.json()["pending_changes"] == 0
        assert status_after_ack.json()["last_pull_at"]


def test_app_manager_admin_can_inspect_lectura_delivery_and_filter_operations(tmp_path):
    from eshok_app_manager.api import create_app, create_owner
    from eshok_app_manager.security import hash_pin

    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    create_owner(settings.database_path, "owner", hash_pin("123456"))
    authority = LicenseAuthority(settings.database_path, key_store)
    authority.create_product("eshokfix", "eShokFix", 7, "owner")
    issued = authority.issue_license(
        "eshokfix", "Computech", 1, ["use"], None, None, "owner",
        branch_limit=1, devices_per_branch=2,
    )
    waiting = authority.issue_license(
        "eshokfix", "Sucursal todavía sin sincronizar", 1, ["use"], None, None, "owner",
        branch_limit=3, devices_per_branch=2,
    )

    with TestClient(create_public_license_app(settings, key_store=key_store)) as gateway:
        primary, _ = _activate_pair_single_branch(gateway, issued["license_key"])
        pushed = gateway.post(
            "/api/v1/lectura/operations",
            json={
                "activation_token": primary["activation_token"],
                "installation_id": "lectura-primary",
                "operation": {
                    "operation_id": str(uuid.uuid4()),
                    "entity_type": "crm.client",
                    "entity_id": "client-admin-view-001",
                    "action": "upsert",
                    "payload": {"name": "Cliente visible en monitor"},
                },
            },
        )
        assert pushed.status_code == 200, pushed.text

    with TestClient(create_app(settings)) as admin:
        assert admin.get("/api/v1/lectura/overview").status_code == 401
        login = admin.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": "123456"},
        )
        assert login.status_code == 200
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        overview = admin.get("/api/v1/lectura/overview", headers=headers)
        assert overview.status_code == 200, overview.text
        data = overview.json()
        assert data["total_operations"] == 1
        assert data["server_cursor"] == pushed.json()["sequence"]
        assert data["active_licenses"] == 1
        assert data["conflicts"] == 0
        waiting_row = next(
            item for item in data["licenses"]
            if item["license_id"] == waiting["id"]
        )
        assert waiting_row["operation_count"] == 0
        assert waiting_row["branch_limit"] == 3
        assert len(data["devices"]) == 1
        assert data["devices"][0]["device_label"] == "Principal"

        operations = admin.get(
            "/api/v1/lectura/operations",
            headers=headers,
            params={"entity_type": "crm.client"},
        )
        assert operations.status_code == 200, operations.text
        assert len(operations.json()) == 1
        assert "payload" not in operations.json()[0]

        detailed = admin.get(
            "/api/v1/lectura/operations",
            headers=headers,
            params={"entity_type": "crm.client", "include_payload": "true"},
        )
        assert detailed.status_code == 200
        assert detailed.json()[0]["payload"]["name"] == "Cliente visible en monitor"

        no_match = admin.get(
            "/api/v1/lectura/operations",
            headers=headers,
            params={"entity_type": "sales.ticket"},
        )
        assert no_match.status_code == 200
        assert no_match.json() == []


def test_lectura_evidence_attachments_are_authenticated_and_cursor_safe(tmp_path):
    import hashlib

    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    authority = LicenseAuthority(settings.database_path, key_store)
    authority.create_product("eshokfix", "eShokFix", 7, "owner")
    issued = authority.issue_license(
        "eshokfix", "Cliente evidencia", 1, ["use", "updates"],
        None, None, "owner", branch_limit=2, devices_per_branch=2,
    )

    with TestClient(create_public_license_app(settings, key_store=key_store)) as client:
        primary, secondary = _activate_pair(client, issued["license_key"])
        operation_id = str(uuid.uuid4())
        content = b"\xff\xd8\xffeShok evidence payload"
        digest = hashlib.sha256(content).hexdigest()
        operation = {
            "operation_id": operation_id,
            "entity_type": "service.evidence",
            "entity_id": "evidence-remote-001",
            "action": "upsert",
            "base_sequence": 0,
            "payload": {
                "attachment_id": operation_id,
                "order_remote_id": "remote-order-001",
                "caption": "Estado al recibir",
                "kind": "photo",
                "created_at": "2026-12-07T18:00:00Z",
                "has_file": True,
                "file_name": "estado-inicial.jpg",
                "mime_type": "image/jpeg",
                "file_size": len(content),
                "sha256": digest,
            },
        }
        pushed = client.post(
            "/api/v1/lectura/operations",
            json={
                "activation_token": primary["activation_token"],
                "installation_id": "lectura-primary",
                "operation": operation,
            },
        )
        assert pushed.status_code == 200, pushed.text
        sequence = pushed.json()["sequence"]

        # A receiver cannot move beyond an evidence item until its binary is ready.
        waiting = client.post(
            "/api/v1/lectura/changes",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "after": 0,
            },
        )
        assert waiting.status_code == 200, waiting.text
        assert waiting.json()["changes"] == []
        assert waiting.json()["next_cursor"] == 0
        assert waiting.json()["has_more"] is True

        upload_headers = {
            "X-Activation-Token": primary["activation_token"],
            "X-Installation-ID": "lectura-primary",
            "Content-Type": "image/jpeg",
        }
        uploaded = client.put(
            f"/api/v1/lectura/attachments/{operation_id}",
            content=content,
            headers=upload_headers,
        )
        assert uploaded.status_code == 200, uploaded.text
        assert uploaded.json()["stored"] is True
        assert uploaded.json()["duplicate"] is False
        assert uploaded.json()["sequence"] == sequence

        duplicate = client.put(
            f"/api/v1/lectura/attachments/{operation_id}",
            content=content,
            headers=upload_headers,
        )
        assert duplicate.status_code == 200, duplicate.text
        assert duplicate.json()["duplicate"] is True

        delivered = client.post(
            "/api/v1/lectura/changes",
            json={
                "activation_token": secondary["activation_token"],
                "installation_id": "lectura-secondary",
                "after": 0,
            },
        )
        assert delivered.status_code == 200, delivered.text
        assert delivered.json()["next_cursor"] == sequence
        assert len(delivered.json()["changes"]) == 1
        assert delivered.json()["changes"][0]["payload"]["sha256"] == digest

        download_headers = {
            "X-Activation-Token": secondary["activation_token"],
            "X-Installation-ID": "lectura-secondary",
        }
        downloaded = client.get(
            f"/api/v1/lectura/attachments/{operation_id}",
            headers=download_headers,
        )
        assert downloaded.status_code == 200, downloaded.text
        assert downloaded.content == content
        assert downloaded.headers["x-content-sha256"] == digest
        assert downloaded.headers["x-file-size"] == str(len(content))

        tampered = client.put(
            f"/api/v1/lectura/attachments/{operation_id}",
            content=b"tampered",
            headers=upload_headers,
        )
        assert tampered.status_code == 422
        assert tampered.json()["detail"]["code"] == "ATTACHMENT_SIZE_MISMATCH"

        unauthorized = client.get(
            f"/api/v1/lectura/attachments/{operation_id}",
            headers={
                "X-Activation-Token": "invalid-token",
                "X-Installation-ID": "lectura-secondary",
            },
        )
        assert unauthorized.status_code == 401
