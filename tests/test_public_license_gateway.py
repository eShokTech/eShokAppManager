from __future__ import annotations

from fastapi.testclient import TestClient

from eshok_app_manager.config import Settings
from eshok_app_manager.database import initialize
from eshok_app_manager.key_store import Ed25519KeyStore
from eshok_app_manager.licensing import LicenseAuthority, verify_signed_document
from eshok_app_manager.public_license_gateway import create_public_license_app


class TestProtector:
    def protect(self, value: bytes) -> bytes:
        return b"test-protected:" + value

    def unprotect(self, value: bytes) -> bytes:
        prefix = b"test-protected:"
        if not value.startswith(prefix):
            raise ValueError("Invalid protected value")
        return value[len(prefix):]


def test_public_gateway_only_exposes_license_activation_and_validation(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    initialize(settings.database_path)
    authority = LicenseAuthority(settings.database_path, key_store)
    authority.create_product("eshokfix", "eShokFix", 7, "owner")
    issued = authority.issue_license(
        "eshokfix",
        "Cliente remoto",
        1,
        ["use"],
        None,
        None,
        "owner",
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

        nonce = "a" * 43
        challenge = client.post(
            "/api/v1/licensing/challenge",
            json={"nonce": nonce},
        )
        assert challenge.status_code == 200
        challenge_data = challenge.json()
        assert challenge_data["challenge"]["nonce"] == nonce
        assert verify_signed_document(
            challenge_data["challenge"],
            challenge_data["signature"],
            challenge_data["public_key"],
        )

        activation = client.post(
            "/api/v1/licenses/activate",
            json={
                "product_code": "eshokfix",
                "license_key": issued["license_key"],
                "installation_id": "remote-install-001",
                "device_label": "eShokFix Mobile",
            },
        )
        assert activation.status_code == 200, activation.text
        activation_data = activation.json()
        assert activation_data["license_id"] == issued["id"]

        validation = client.post(
            f"/api/v1/licenses/{issued['id']}/validate",
            json={"activation_token": activation_data["activation_token"]},
        )
        assert validation.status_code == 200
        assert validation.json()["valid"] is True
