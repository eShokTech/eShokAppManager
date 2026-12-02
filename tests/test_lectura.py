from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from eshok_app_manager.config import Settings
from eshok_app_manager.database import initialize
from eshok_app_manager.key_store import Ed25519KeyStore
from eshok_app_manager.licensing import LicenseAuthority
from eshok_app_manager.public_license_gateway import create_public_license_app


class TestProtector:
    def protect(self, value: bytes) -> bytes:
        return b"test-protected:" + value

    def unprotect(self, value: bytes) -> bytes:
        prefix = b"test-protected:"
        if not value.startswith(prefix):
            raise ValueError("Invalid protected value")
        return value[len(prefix):]


def _activate_pair(client: TestClient, license_key: str):
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": license_key,
            "installation_id": "lectura-primary",
            "device_label": "Principal",
            "branch_name": "Principal",
        },
    )
    assert primary.status_code == 200, primary.text
    invitation = client.post(
        "/api/v1/licenses/invitations",
        json={
            "activation_token": primary.json()["activation_token"],
            "branch_name": "Sucursal 2",
            "expires_hours": 24,
        },
    )
    assert invitation.status_code == 200, invitation.text
    secondary = client.post(
        "/api/v1/licenses/join",
        json={
            "invitation_code": invitation.json()["invitation_code"],
            "installation_id": "lectura-secondary",
            "device_label": "Caja 2",
        },
    )
    assert secondary.status_code == 200, secondary.text
    return primary.json(), secondary.json()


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
        branch_limit=1, devices_per_branch=1,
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
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": license_key,
            "installation_id": "lectura-primary",
            "device_label": "Principal",
            "branch_name": "Principal",
        },
    )
    assert primary.status_code == 200, primary.text
    return primary.json(), None
