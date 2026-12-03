from __future__ import annotations

from fastapi.testclient import TestClient

from eshok_app_manager.api import create_app, create_owner
from eshok_app_manager.config import Settings
from eshok_app_manager.enterprise_licensing import public_gateway_url
from eshok_app_manager.key_store import Ed25519KeyStore
from eshok_app_manager.security import hash_pin


class TestProtector:
    def protect(self, value: bytes) -> bytes:
        return b"test-protected:" + value

    def unprotect(self, value: bytes) -> bytes:
        prefix = b"test-protected:"
        if not value.startswith(prefix):
            raise ValueError("Invalid protected value")
        return value[len(prefix):]


def _setup(tmp_path):
    settings = Settings(data_dir=tmp_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    create_owner(settings.database_path, "owner", hash_pin("123456"))
    app = create_app(settings, key_store=key_store)
    return TestClient(app), settings


def _issue(client: TestClient, branch_limit: int = 2, devices_per_branch: int = 2):
    login = client.post(
        "/api/v1/auth/session",
        json={"username": "owner", "pin": "123456"},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    product = client.post(
        "/api/v1/products",
        headers=headers,
        json={"code": "eshokfix", "name": "eShokFix", "offline_grace_days": 7},
    )
    assert product.status_code == 201, product.text
    issued = client.post(
        "/api/v1/licenses",
        headers=headers,
        json={
            "product_code": "eshokfix",
            "subject": "Computech",
            "permissions": ["use", "updates"],
            "branch_limit": branch_limit,
            "devices_per_branch": devices_per_branch,
            "payment_confirmed": True,
        },
    )
    assert issued.status_code == 201, issued.text
    return headers, issued.json()


def test_eshoK_enterprise_primary_and_secondary_branch_activation(tmp_path):
    client, _settings = _setup(tmp_path)
    headers, issued = _issue(client)

    assert issued["license_key"].startswith("ESHK-")
    assert issued["license_document"]["branch_limit"] == 2
    assert issued["license_document"]["devices_per_branch"] == 2
    assert issued["max_activations"] == 4

    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "device-primary-001",
            "device_label": "PC principal",
            "branch_name": "Sucursal principal",
        },
    )
    assert primary.status_code == 200, primary.text
    primary_data = primary.json()
    primary_payload = primary_data["lease"]["payload"]
    assert primary_payload["organization_name"] == "Computech"
    assert primary_payload["branch_role"] == "primary"
    assert primary_payload["branch_name"] == "Sucursal principal"
    assert primary_payload["device_fingerprint"] == "device-primary-001"

    # The license list and detail summary must report the same primary device
    # that appears in the enterprise branch topology.
    listed = client.get("/api/v1/licenses", headers=headers)
    assert listed.status_code == 200, listed.text
    listed_license = next(item for item in listed.json() if item["id"] == issued["id"])
    assert listed_license["device_label"] == "PC principal"
    assert listed_license["installation_id"] == "device-primary-001"
    assert listed_license["activated_at"]
    assert listed_license["last_validated_at"]

    primary_details = client.get(
        f"/api/v1/licenses/{issued['id']}",
        headers=headers,
    )
    assert primary_details.status_code == 200, primary_details.text
    assert primary_details.json()["device_label"] == "PC principal"
    assert primary_details.json()["installation_id"] == "device-primary-001"

    invitation = client.post(
        "/api/v1/licenses/invitations",
        json={
            "activation_token": primary_data["activation_token"],
            "branch_name": "Sucursal Reynosa Centro",
            "expires_hours": 24,
        },
    )
    assert invitation.status_code == 200, invitation.text
    invitation_data = invitation.json()
    assert invitation_data["invitation_code"].startswith("INV-")
    assert invitation_data["branch_name"] == "Sucursal Reynosa Centro"

    secondary = client.post(
        "/api/v1/licenses/join",
        json={
            "invitation_code": invitation_data["invitation_code"],
            "installation_id": "device-secondary-001",
            "device_label": "Teléfono sucursal centro",
        },
    )
    assert secondary.status_code == 200, secondary.text
    secondary_payload = secondary.json()["lease"]["payload"]
    assert secondary_payload["branch_role"] == "secondary"
    assert secondary_payload["branch_id"] == invitation_data["branch_id"]
    assert secondary_payload["devices_per_branch"] == 2

    reused = client.post(
        "/api/v1/licenses/join",
        json={
            "invitation_code": invitation_data["invitation_code"],
            "installation_id": "device-secondary-002",
            "device_label": "Equipo adicional",
        },
    )
    assert reused.status_code == 401
    assert reused.json()["detail"]["code"] == "INVALID_INVITATION"

    another_branch = client.post(
        "/api/v1/licenses/invitations",
        json={
            "activation_token": primary_data["activation_token"],
            "branch_name": "Tercera sucursal",
        },
    )
    assert another_branch.status_code == 409
    assert another_branch.json()["detail"]["code"] == "BRANCH_LIMIT_REACHED"

    details = client.get(
        f"/api/v1/licenses/{issued['id']}",
        headers=headers,
    )
    assert details.status_code == 200
    topology = details.json()["enterprise_branches"]
    assert len(topology) == 2
    assert sum(len(branch["devices"]) for branch in topology) == 2
    client.close()


def test_enterprise_device_limit_invitation_expiration_and_online_validation(tmp_path):
    client, _settings = _setup(tmp_path)
    _headers, issued = _issue(client, branch_limit=2, devices_per_branch=2)

    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "device-primary",
            "device_label": "Principal",
        },
    )
    assert primary.status_code == 200, primary.text
    primary_data = primary.json()
    branch_id = primary_data["lease"]["payload"]["branch_id"]

    invite = client.post(
        "/api/v1/licenses/invitations",
        json={
            "activation_token": primary_data["activation_token"],
            "branch_id": branch_id,
            "expires_hours": 1,
        },
    )
    assert invite.status_code == 200, invite.text

    joined = client.post(
        "/api/v1/licenses/join",
        json={
            "invitation_code": invite.json()["invitation_code"],
            "installation_id": "device-primary-2",
            "device_label": "Segundo dispositivo",
        },
    )
    assert joined.status_code == 200, joined.text

    full_branch = client.post(
        "/api/v1/licenses/invitations",
        json={
            "activation_token": primary_data["activation_token"],
            "branch_id": branch_id,
        },
    )
    assert full_branch.status_code == 409
    assert full_branch.json()["detail"]["code"] == "DEVICE_LIMIT_REACHED"

    validated = client.post(
        "/api/v1/licenses/verify",
        json={
            "activation_token": joined.json()["activation_token"],
            "installation_id": "device-primary-2",
        },
    )
    assert validated.status_code == 200, validated.text
    assert validated.json()["lease"]["payload"]["device_id"] == joined.json()["lease"]["payload"]["device_id"]

    wrong_device = client.post(
        "/api/v1/licenses/verify",
        json={
            "activation_token": joined.json()["activation_token"],
            "installation_id": "another-device",
        },
    )
    assert wrong_device.status_code == 403
    assert wrong_device.json()["detail"]["code"] == "INSTALLATION_MISMATCH"
    client.close()


def test_primary_only_invites_and_primary_branch_cannot_be_disabled(tmp_path):
    client, _settings = _setup(tmp_path)
    headers, issued = _issue(client, branch_limit=2, devices_per_branch=2)

    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "primary-role-device",
            "device_label": "Principal",
        },
    )
    assert primary.status_code == 200, primary.text
    primary_data = primary.json()

    branch_invitation = client.post(
        "/api/v1/licenses/invitations",
        json={
            "activation_token": primary_data["activation_token"],
            "branch_name": "Sucursal secundaria",
        },
    )
    assert branch_invitation.status_code == 200, branch_invitation.text
    branch_id = branch_invitation.json()["branch_id"]

    joined = client.post(
        "/api/v1/licenses/join",
        json={
            "invitation_code": branch_invitation.json()["invitation_code"],
            "installation_id": "secondary-role-device",
            "device_label": "Sucursal secundaria",
        },
    )
    assert joined.status_code == 200, joined.text

    denied_invitation = client.post(
        "/api/v1/licenses/invitations",
        json={
            "activation_token": joined.json()["activation_token"],
            "branch_name": "Sucursal no autorizada",
        },
    )
    assert denied_invitation.status_code == 403
    assert denied_invitation.json()["detail"]["code"] == "PRIMARY_DEVICE_REQUIRED"

    primary_branch_id = primary_data["lease"]["payload"]["branch_id"]
    protected = client.post(
        f"/api/v1/licenses/{issued['id']}/branches/{primary_branch_id}/revoke",
        headers=headers,
        json={},
    )
    assert protected.status_code == 409
    assert protected.json()["detail"]["code"] == "PRIMARY_BRANCH_PROTECTED"

    revoked_secondary = client.post(
        f"/api/v1/licenses/{issued['id']}/branches/{branch_id}/revoke",
        headers=headers,
        json={},
    )
    assert revoked_secondary.status_code == 204
    client.close()


def test_license_revocation_cascades_to_enterprise_topology(tmp_path):
    client, _settings = _setup(tmp_path)
    headers, issued = _issue(client, branch_limit=2, devices_per_branch=2)
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "revoke-primary",
            "device_label": "Principal",
        },
    )
    assert primary.status_code == 200, primary.text
    invitation = client.post(
        "/api/v1/licenses/invitations",
        json={
            "activation_token": primary.json()["activation_token"],
            "branch_name": "Sucursal a revocar",
        },
    )
    assert invitation.status_code == 200, invitation.text

    revoked = client.post(
        f"/api/v1/licenses/{issued['id']}/revoke",
        headers=headers,
        json={"reason": "Cierre de empresa"},
    )
    assert revoked.status_code == 200, revoked.text
    details = client.get(
        f"/api/v1/licenses/{issued['id']}",
        headers=headers,
    )
    assert details.status_code == 200
    assert details.json()["active_devices"] == 0
    assert details.json()["active_branches"] == 0
    assert all(
        branch["status"] == "disabled"
        for branch in details.json()["enterprise_branches"]
    )
    assert all(
        device["revoked_at"] is not None
        for branch in details.json()["enterprise_branches"]
        for device in branch["devices"]
    )
    assert all(
        invite["revoked_at"] is not None
        for branch in details.json()["enterprise_branches"]
        for invite in branch["invitations"]
        if invite["used_at"] is None
    )
    client.close()


def test_public_gateway_url_requires_clean_https_address(tmp_path):
    url_file = tmp_path / "public_license_gateway_url.txt"
    url_file.write_text(
        "\ufeffhttps://example-tunnel.trycloudflare.com\n",
        encoding="utf-8",
    )
    assert public_gateway_url(tmp_path) == "https://example-tunnel.trycloudflare.com"

    url_file.write_text("http://example-tunnel.trycloudflare.com", encoding="utf-8")
    assert public_gateway_url(tmp_path) is None

    url_file.write_text("https://example.com/path", encoding="utf-8")
    assert public_gateway_url(tmp_path) is None


def test_enterprise_license_key_requires_prefix_and_rejects_over_capacity(tmp_path):
    client, _settings = _setup(tmp_path)
    headers, _issued = _issue(client, branch_limit=10, devices_per_branch=10)
    too_large = client.post(
        "/api/v1/licenses",
        headers=headers,
        json={
            "product_code": "eshokfix",
            "subject": "Over capacity",
            "branch_limit": 11,
            "devices_per_branch": 10,
            "permissions": ["use"],
        },
    )
    assert too_large.status_code == 422
    client.close()
