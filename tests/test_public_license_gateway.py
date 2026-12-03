from __future__ import annotations

import base64
import sys
from types import SimpleNamespace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

from eshok_app_manager.config import Settings
from eshok_app_manager.database import initialize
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

        primary = client.post(
            "/api/v1/licenses/activate-primary",
            json={
                "product_code": "eshokfix",
                "license_key": issued["license_key"],
                "installation_id": "remote-primary-001",
                "device_label": "Equipo principal",
                "branch_name": "Sucursal principal",
            },
        )
        assert primary.status_code == 200, primary.text
        primary_data = primary.json()
        primary_lease = primary_data["lease"]
        assert primary_lease["payload"]["branch_role"] == "primary"
        assert _verify_lease(primary_lease, key_data["public_key"])

        invitation = client.post(
            "/api/v1/licenses/invitations",
            json={
                "activation_token": primary_data["activation_token"],
                "branch_name": "Sucursal remota",
                "expires_hours": 24,
            },
        )
        assert invitation.status_code == 200, invitation.text
        invitation_data = invitation.json()
        assert invitation_data["invitation_code"].startswith("INV-")

        secondary = client.post(
            "/api/v1/licenses/join",
            json={
                "invitation_code": invitation_data["invitation_code"],
                "installation_id": "remote-secondary-001",
                "device_label": "Equipo sucursal remota",
            },
        )
        assert secondary.status_code == 200, secondary.text
        secondary_data = secondary.json()
        secondary_lease = secondary_data["lease"]
        assert secondary_lease["payload"]["branch_role"] == "secondary"
        assert secondary_lease["payload"]["branch_id"] == invitation_data["branch_id"]
        assert _verify_lease(secondary_lease, key_data["public_key"])

        verified = client.post(
            "/api/v1/licenses/verify",
            json={
                "activation_token": secondary_data["activation_token"],
                "installation_id": "remote-secondary-001",
            },
        )
        assert verified.status_code == 200, verified.text
        assert _verify_lease(verified.json()["lease"], key_data["public_key"])

        reused = client.post(
            "/api/v1/licenses/join",
            json={
                "invitation_code": invitation_data["invitation_code"],
                "installation_id": "remote-secondary-002",
                "device_label": "Equipo no autorizado",
            },
        )
        assert reused.status_code == 401
        assert reused.json()["detail"]["code"] == "INVALID_INVITATION"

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
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)

    try:
        _service_data_directory()
    except RuntimeError as exc:
        assert "No se utilizará una carpeta de datos alternativa" in str(exc)
    else:
        raise AssertionError("The gateway must fail closed when the service registry path is missing.")
