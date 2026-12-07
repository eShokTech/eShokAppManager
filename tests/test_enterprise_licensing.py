from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from eshok_app_manager.api import create_app, create_owner
from eshok_app_manager.config import Settings
from eshok_app_manager.database import database, initialize
from eshok_app_manager.enterprise_licensing import public_gateway_url
from eshok_app_manager.key_store import Ed25519KeyStore
from eshok_app_manager.licensing import LicenseAuthorityError, canonical_document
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


def _issue(
    client: TestClient,
    branch_limit: int = 2,
    devices_per_branch: int = 2,
    device_code: str | None = None,
    max_devices_total: int | None = None,
):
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
    license_payload = {
        "product_code": "eshokfix",
        "subject": "Computech",
        "permissions": ["use", "updates"],
        "branch_limit": branch_limit,
        "devices_per_branch": devices_per_branch,
        "payment_confirmed": True,
        **({"device_code": device_code} if device_code else {}),
    }
    if max_devices_total is not None:
        profile = client.post(
            "/api/v1/license-profiles",
            headers=headers,
            json={
                "product_code": "eshokfix",
                "code": f"test-total-{max_devices_total}-{branch_limit}-{devices_per_branch}",
                "name": "Perfil de capacidad total de prueba",
                "description": "Configuración usada para probar la reserva global de dispositivos.",
                "license_mode": "multi_branch" if branch_limit > 1 else "multi_device",
                "max_branches": branch_limit,
                "max_devices_total": max_devices_total,
                "max_devices_per_branch": devices_per_branch,
                "permissions": ["use", "updates"],
                "features": ["lectura.sync"],
            },
        )
        assert profile.status_code == 201, profile.text
        license_payload["license_profile_id"] = profile.json()["id"]
    issued = client.post(
        "/api/v1/licenses",
        headers=headers,
        json=license_payload,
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

    primary_identity = _device_proof(
        client, "device-primary-001", "primary_activation"
    )
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "device-primary-001",
            "device_label": "PC principal",
            "branch_name": "Sucursal principal",
            "device_public_key": primary_identity["device_public_key"],
            "device_challenge_id": primary_identity["device_challenge_id"],
            "device_signature": primary_identity["device_signature"],
            "device_metadata": primary_identity["device_metadata"],
            "approval_pin": "482951",
        },
    )
    assert primary.status_code == 200, primary.text
    primary_data = primary.json()
    primary_payload = primary_data["lease"]["payload"]
    assert issued["organization_id"]
    assert primary_payload["organization_id"] == issued["organization_id"]
    assert primary_payload["organization_id"] != issued["id"]
    assert primary_payload["license_id"] == issued["id"]
    assert primary_payload["organization_name"] == "Computech"
    assert primary_payload["branch_role"] == "primary"
    assert primary_payload["device_role"] == "primary"
    assert primary_payload["branch_name"] == "Sucursal principal"
    assert primary_payload["device_fingerprint"] == primary_identity["device_fingerprint"]

    listed = client.get("/api/v1/licenses", headers=headers)
    assert listed.status_code == 200, listed.text
    listed_license = next(item for item in listed.json() if item["id"] == issued["id"])
    assert listed_license["device_label"] == "PC principal"
    assert listed_license["installation_id"] == "device-primary-001"
    assert listed_license["device_fingerprint"] == primary_identity["device_fingerprint"]
    assert listed_license["activated_at"]
    assert listed_license["last_validated_at"]

    primary_details = client.get(f"/api/v1/licenses/{issued['id']}", headers=headers)
    assert primary_details.status_code == 200, primary_details.text
    assert primary_details.json()["device_label"] == "PC principal"
    assert primary_details.json()["installation_id"] == "device-primary-001"
    assert primary_details.json()["device_metadata"]["model"] == "Pixel Test"

    secondary_identity = _device_proof(
        client, "device-secondary-001", "access_request"
    )
    request = client.post(
        "/api/v1/licenses/access-requests",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "device-secondary-001",
            "device_label": "Teléfono sucursal centro",
            "branch_name": "Sucursal Reynosa Centro",
            "device_public_key": secondary_identity["device_public_key"],
            "device_challenge_id": secondary_identity["device_challenge_id"],
            "device_signature": secondary_identity["device_signature"],
            "device_metadata": secondary_identity["device_metadata"],
        },
    )
    assert request.status_code == 200, request.text
    request_data = request.json()
    assert request_data["status"] == "pending"
    assert request_data["device_fingerprint"] == secondary_identity["device_fingerprint"]

    pending = client.post(
        "/api/v1/licenses/access-requests/pending",
        json={"activation_token": primary_data["activation_token"]},
    )
    assert pending.status_code == 200, pending.text
    assert len(pending.json()["requests"]) == 1
    assert pending.json()["requests"][0]["device_label"] == "Teléfono sucursal centro"

    approved = client.post(
        f"/api/v1/licenses/access-requests/{request_data['request_id']}/approve",
        json={
            "activation_token": primary_data["activation_token"],
            "approval_pin": "482951",
        },
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"

    authorized = client.post(
        f"/api/v1/licenses/access-requests/{request_data['request_id']}/status",
        json={"request_secret": request_data["request_secret"]},
    )
    assert authorized.status_code == 200, authorized.text
    secondary_payload = authorized.json()["lease"]["payload"]
    assert secondary_payload["organization_id"] == primary_payload["organization_id"]
    assert secondary_payload["license_id"] == primary_payload["license_id"]
    assert secondary_payload["branch_role"] == "secondary"
    assert secondary_payload["device_role"] == "member"
    assert secondary_payload["branch_name"] == "Sucursal Reynosa Centro"
    assert secondary_payload["device_fingerprint"] == secondary_identity["device_fingerprint"]
    assert secondary_payload["devices_per_branch"] == 2

    details = client.get(f"/api/v1/licenses/{issued['id']}", headers=headers)
    topology = details.json()["enterprise_branches"]
    assert len(topology) == 2
    assert sum(len(branch["devices"]) for branch in topology) == 2
    client.close()


def test_enterprise_device_limit_invitation_expiration_and_online_validation(tmp_path):
    client, _settings = _setup(tmp_path)
    _headers, issued = _issue(client, branch_limit=2, devices_per_branch=2)

    primary_identity = _device_proof(
        client, "device-primary", "primary_activation"
    )
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "device-primary",
            "device_label": "Principal",
            "device_public_key": primary_identity["device_public_key"],
            "device_challenge_id": primary_identity["device_challenge_id"],
            "device_signature": primary_identity["device_signature"],
            "device_metadata": primary_identity["device_metadata"],
            "approval_pin": "482951",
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
    assert (
        joined.json()["lease"]["payload"]["organization_id"]
        == primary_data["lease"]["payload"]["organization_id"]
    )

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

    primary_identity = _device_proof(
        client, "primary-role-device", "primary_activation"
    )
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "primary-role-device",
            "device_label": "Principal",
            "device_public_key": primary_identity["device_public_key"],
            "device_challenge_id": primary_identity["device_challenge_id"],
            "device_signature": primary_identity["device_signature"],
            "device_metadata": primary_identity["device_metadata"],
            "approval_pin": "482951",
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
    assert joined.json()["lease"]["payload"]["branch_role"] == "secondary"
    assert (
        joined.json()["lease"]["payload"]["organization_id"]
        == primary_data["lease"]["payload"]["organization_id"]
    )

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
    primary_identity = _device_proof(
        client, "revoke-primary", "primary_activation"
    )
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "revoke-primary",
            "device_label": "Principal",
            "device_public_key": primary_identity["device_public_key"],
            "device_challenge_id": primary_identity["device_challenge_id"],
            "device_signature": primary_identity["device_signature"],
            "device_metadata": primary_identity["device_metadata"],
            "approval_pin": "482951",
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


class _DeviceProof(dict):
    """JSON-safe public proof with its private test key kept out-of-band."""

    def __init__(self, values, private_key):
        super().__init__(values)
        self.private_key = private_key


def _device_proof(
    client: TestClient,
    installation_id: str,
    purpose: str,
    private_key=None,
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
    signing_document = challenge.json()["signing_document"]
    signature = private_key.sign(
        canonical_document(signing_document),
        ec.ECDSA(hashes.SHA256()),
    )
    return _DeviceProof({
        "device_public_key": public_key,
        "device_challenge_id": challenge.json()["challenge_id"],
        "device_signature": base64.b64encode(signature).decode("ascii"),
        "device_metadata": {
            "manufacturer": "Google",
            "model": "Pixel Test",
            "os_version": "Android 16",
            "sdk_int": 36,
            "app_version": "0.2.0",
        },
        "device_fingerprint": challenge.json()["device_fingerprint"],
    }, private_key)




def test_legacy_enterprise_license_migration_preserves_live_computech_access(tmp_path):
    from eshok_app_manager.database import database, initialize

    client, settings = _setup(tmp_path)
    _headers, issued = _issue(client, branch_limit=2, devices_per_branch=2)
    identity = _device_proof(client, "computech-primary", "primary_activation")
    activated = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "computech-primary",
            "device_label": "Computech principal",
            "branch_name": "Computech",
            "device_public_key": identity["device_public_key"],
            "device_challenge_id": identity["device_challenge_id"],
            "device_signature": identity["device_signature"],
            "device_metadata": identity["device_metadata"],
            "approval_pin": "482951",
        },
    )
    assert activated.status_code == 200, activated.text
    activation_token = activated.json()["activation_token"]

    with database(settings.database_path) as connection:
        before = connection.execute(
            """SELECT license_code_hash, document_json, signature, organization_id,
                      max_activations, branch_limit, devices_per_branch
               FROM licenses WHERE id = ?""",
            (issued["id"],),
        ).fetchone()
        active_device_count = connection.execute(
            "SELECT COUNT(*) FROM license_devices WHERE license_id = ? AND revoked_at IS NULL",
            (issued["id"],),
        ).fetchone()[0]
        connection.execute(
            """UPDATE licenses
               SET license_profile_id = NULL,
                   license_mode = NULL,
                   max_devices_total = NULL,
                   profile_snapshot_json = NULL
               WHERE id = ?""",
            (issued["id"],),
        )

    initialize(settings.database_path)

    with database(settings.database_path) as connection:
        after = connection.execute(
            """SELECT license_code_hash, document_json, signature, organization_id,
                      max_activations, branch_limit, devices_per_branch,
                      license_profile_id, license_mode, max_devices_total,
                      profile_snapshot_json
               FROM licenses WHERE id = ?""",
            (issued["id"],),
        ).fetchone()
        device_count_after = connection.execute(
            "SELECT COUNT(*) FROM license_devices WHERE license_id = ? AND revoked_at IS NULL",
            (issued["id"],),
        ).fetchone()[0]

    assert after["license_code_hash"] == before["license_code_hash"]
    assert after["document_json"] == before["document_json"]
    assert after["signature"] == before["signature"]
    assert after["organization_id"] == before["organization_id"]
    assert after["max_activations"] == 4
    assert after["branch_limit"] == 2
    assert after["devices_per_branch"] == 2
    assert after["license_profile_id"]
    assert after["license_mode"] == "multi_branch"
    assert after["max_devices_total"] == 4
    assert device_count_after == active_device_count == 1
    snapshot = json.loads(after["profile_snapshot_json"])
    assert snapshot["source"] == "legacy_migration_v13"
    assert snapshot["license_mode"] == "multi_branch"
    assert snapshot["features"] == ["lectura.sync"]

    # The existing primary token remains accepted after the metadata migration.
    pending = client.post(
        "/api/v1/licenses/access-requests/pending",
        json={"activation_token": activation_token},
    )
    assert pending.status_code == 200, pending.text

    validation = _device_proof(
        client,
        "computech-primary",
        "device_validation",
        private_key=identity.private_key,
    )
    verified = client.post(
        "/api/v1/licenses/verify",
        json={
            "activation_token": activation_token,
            "installation_id": "computech-primary",
            "device_public_key": validation["device_public_key"],
            "device_challenge_id": validation["device_challenge_id"],
            "device_signature": validation["device_signature"],
            "device_metadata": validation["device_metadata"],
        },
    )
    assert verified.status_code == 200, verified.text
    lease = verified.json()["lease"]["payload"]
    assert lease["license_mode"] == "multi_branch"
    assert lease["max_devices_total"] == 4
    assert lease["features"] == ["lectura.sync"]


def test_license_total_device_cap_reserves_pending_requests_and_appears_in_leases(tmp_path):
    client, _settings = _setup(tmp_path)
    _headers, issued = _issue(
        client,
        branch_limit=2,
        devices_per_branch=2,
        max_devices_total=2,
    )
    assert issued["license_mode"] == "multi_branch"
    assert issued["max_devices_total"] == 2

    primary_identity = _device_proof(
        client, "capacity-primary", "primary_activation"
    )
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "capacity-primary",
            "device_label": "Principal",
            "branch_name": "Sucursal principal",
            "device_public_key": primary_identity["device_public_key"],
            "device_challenge_id": primary_identity["device_challenge_id"],
            "device_signature": primary_identity["device_signature"],
            "device_metadata": primary_identity["device_metadata"],
            "approval_pin": "482951",
        },
    )
    assert primary.status_code == 200, primary.text
    activation_token = primary.json()["activation_token"]

    secondary_identity = _device_proof(
        client, "capacity-secondary", "access_request"
    )
    request = client.post(
        "/api/v1/licenses/access-requests",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "capacity-secondary",
            "device_label": "Segundo dispositivo",
            "branch_name": "Segunda sucursal",
            "device_public_key": secondary_identity["device_public_key"],
            "device_challenge_id": secondary_identity["device_challenge_id"],
            "device_signature": secondary_identity["device_signature"],
            "device_metadata": secondary_identity["device_metadata"],
        },
    )
    assert request.status_code == 200, request.text

    overflow_identity = _device_proof(
        client, "capacity-overflow", "access_request"
    )
    overflow = client.post(
        "/api/v1/licenses/access-requests",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "capacity-overflow",
            "device_label": "Tercer dispositivo",
            "branch_name": "Tercera sucursal",
            "device_public_key": overflow_identity["device_public_key"],
            "device_challenge_id": overflow_identity["device_challenge_id"],
            "device_signature": overflow_identity["device_signature"],
            "device_metadata": overflow_identity["device_metadata"],
        },
    )
    assert overflow.status_code == 409
    assert overflow.json()["detail"]["code"] == "LICENSE_DEVICE_LIMIT_REACHED"

    approved = client.post(
        f"/api/v1/licenses/access-requests/{request.json()['request_id']}/approve",
        json={"activation_token": activation_token, "approval_pin": "482951"},
    )
    assert approved.status_code == 200, approved.text
    authorized = client.post(
        f"/api/v1/licenses/access-requests/{request.json()['request_id']}/status",
        json={"request_secret": request.json()["request_secret"]},
    )
    assert authorized.status_code == 200, authorized.text
    secondary_lease = authorized.json()["lease"]["payload"]
    assert secondary_lease["license_mode"] == "multi_branch"
    assert secondary_lease["max_devices_total"] == 2
    assert secondary_lease["features"] == ["lectura.sync"]

    client.close()


def test_device_identity_primary_and_secondary_approval_flow(tmp_path):
    client, _settings = _setup(tmp_path)
    headers, issued = _issue(client, branch_limit=3, devices_per_branch=2)

    primary_identity = _device_proof(
        client, "installation-primary", "primary_activation"
    )
    primary_payload = {
        "product_code": "eshokfix",
        "license_key": issued["license_key"],
        "installation_id": "installation-primary",
        "device_label": "Pixel principal",
        "branch_name": "Sucursal principal",
        "device_public_key": primary_identity["device_public_key"],
        "device_challenge_id": primary_identity["device_challenge_id"],
        "device_signature": primary_identity["device_signature"],
        "device_metadata": primary_identity["device_metadata"],
        "approval_pin": "482951",
    }
    primary = client.post("/api/v1/licenses/activate-primary", json=primary_payload)
    assert primary.status_code == 200, primary.text
    primary_data = primary.json()
    primary_branch_id = primary_data["lease"]["payload"]["branch_id"]
    assert primary_data["lease"]["payload"]["device_role"] == "primary"
    assert primary_data["lease"]["payload"]["device_role"] == "primary"
    assert primary_data["lease"]["payload"]["device_fingerprint"] == (
        primary_identity["device_fingerprint"]
    )
    assert primary_data["lease"]["payload"]["device_metadata"]["model"] == "Pixel Test"

    details = client.get(
        f"/api/v1/licenses/{issued['id']}",
        headers=headers,
    )
    assert details.status_code == 200
    primary_branch = details.json()["enterprise_branches"][0]
    registered_primary = primary_branch["devices"][0]
    assert registered_primary["is_primary_device"] == 1
    assert registered_primary["device_fingerprint"] == primary_identity["device_fingerprint"]
    assert registered_primary["device_metadata"]["manufacturer"] == "Google"
    assert registered_primary["device_metadata"]["model"] == "Pixel Test"
    assert registered_primary["device_metadata"]["os_version"] == "Android 16"

    unproven_validation = client.post(
        "/api/v1/licenses/verify",
        json={
            "activation_token": primary_data["activation_token"],
            "installation_id": "installation-primary",
        },
    )
    assert unproven_validation.status_code == 422
    assert unproven_validation.json()["detail"]["code"] == "DEVICE_PROOF_REQUIRED"

    secondary_identity = _device_proof(
        client, "installation-secondary", "access_request"
    )
    access_request = client.post(
        "/api/v1/licenses/access-requests",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "installation-secondary",
            "device_label": "Samsung sucursal centro",
            "branch_name": "Sucursal Centro",
            "device_public_key": secondary_identity["device_public_key"],
            "device_challenge_id": secondary_identity["device_challenge_id"],
            "device_signature": secondary_identity["device_signature"],
            "device_metadata": secondary_identity["device_metadata"],
        },
    )
    assert access_request.status_code == 200, access_request.text
    pending = access_request.json()
    assert pending["status"] == "pending"
    assert len(pending["request_secret"]) >= 40

    listed = client.post(
        "/api/v1/licenses/access-requests/pending",
        json={"activation_token": primary_data["activation_token"]},
    )
    assert listed.status_code == 200, listed.text
    listed_requests = listed.json()["requests"]
    assert len(listed_requests) == 1
    assert listed_requests[0]["device_label"] == "Samsung sucursal centro"
    assert listed_requests[0]["device_fingerprint"] == secondary_identity["device_fingerprint"]
    assert "request_secret" not in listed_requests[0]

    topology = client.get(
        f"/api/v1/licenses/{issued['id']}",
        headers=headers,
    ).json()["enterprise_branches"]
    secondary_branch = next(branch for branch in topology if branch["id"] == pending["branch_id"])
    assert secondary_branch["status"] == "pending"
    assert secondary_branch["devices"] == []

    wrong_pin = client.post(
        f"/api/v1/licenses/access-requests/{pending['request_id']}/approve",
        json={
            "activation_token": primary_data["activation_token"],
            "approval_pin": "000000",
        },
    )
    assert wrong_pin.status_code == 401
    assert wrong_pin.json()["detail"]["code"] == "INVALID_APPROVAL_PIN"

    approved = client.post(
        f"/api/v1/licenses/access-requests/{pending['request_id']}/approve",
        json={
            "activation_token": primary_data["activation_token"],
            "approval_pin": "482951",
            "target_branch_id": primary_branch_id,
        },
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"

    status = client.post(
        f"/api/v1/licenses/access-requests/{pending['request_id']}/status",
        json={"request_secret": pending["request_secret"]},
    )
    assert status.status_code == 200, status.text
    status_data = status.json()
    assert status_data["status"] == "approved"
    assert status_data["activation_token"] == pending["request_secret"]
    assert status_data["lease"]["payload"]["branch_role"] == "primary"
    assert status_data["lease"]["payload"]["device_role"] == "member"
    assert status_data["lease"]["payload"]["branch_id"] == primary_branch_id
    assert status_data["lease"]["payload"]["branch_name"] == "Sucursal principal"
    assert status_data["lease"]["payload"]["device_fingerprint"] == (
        secondary_identity["device_fingerprint"]
    )
    assert status_data["lease"]["payload"]["license_expires_at"] is None
    assert status_data["lease"]["payload"]["expires_at"] != pending["expires_at"]

    validation_identity = _device_proof(
        client, "installation-secondary", "device_validation",
        secondary_identity.private_key,
    )
    verified = client.post(
        "/api/v1/licenses/verify",
        json={
            "activation_token": pending["request_secret"],
            "installation_id": "installation-secondary",
            **validation_identity,
        },
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["lease"]["payload"]["device_role"] == "member"
    assert verified.json()["lease"]["payload"]["branch_id"] == primary_branch_id
    assert verified.json()["lease"]["payload"]["device_fingerprint"] == (
        secondary_identity["device_fingerprint"]
    )

    # Revoking the root does not silently promote a member on database restart.
    topology_after_join = client.get(
        f"/api/v1/licenses/{issued['id']}",
        headers=headers,
    ).json()["enterprise_branches"]
    primary_device_id = next(
        device["id"]
        for branch in topology_after_join
        for device in branch["devices"]
        if device.get("is_primary_device") == 1
    )
    member_device_id = next(
        device["id"]
        for branch in topology_after_join
        for device in branch["devices"]
        if device.get("is_primary_device") == 0 and device.get("revoked_at") is None
    )
    client.app.state.enterprise_licenses.release_primary_device(
        issued["id"],
        primary_device_id,
        "test",
        "root device replacement",
        "TEST-PAID-RELEASE-001",
    )
    from eshok_app_manager.database import initialize
    initialize(_settings.database_path)
    with pytest.raises(LicenseAuthorityError) as error:
        client.app.state.enterprise_licenses.list_pending_access_requests(
            pending["request_secret"]
        )
    assert error.value.code == "INVALID_ACTIVATION"
    from eshok_app_manager.database import database
    with database(_settings.database_path) as connection:
        member = connection.execute(
            "SELECT is_primary_device FROM license_devices WHERE id = ?",
            (member_device_id,),
        ).fetchone()
    assert member["is_primary_device"] == 0

    client.app.state.enterprise_licenses.revoke_device(
        issued["id"], member_device_id, "test", "remove secondary member"
    )

    replay = client.post(
        "/api/v1/device-identity/challenges",
        json={
            "installation_id": "installation-secondary",
            "device_public_key": secondary_identity["device_public_key"],
            "purpose": "access_request",
        },
    )
    assert replay.status_code == 200
    reused_challenge = replay.json()
    reused_signature = secondary_identity.private_key.sign(
        canonical_document(reused_challenge["signing_document"]),
        ec.ECDSA(hashes.SHA256()),
    )
    replay_request = client.post(
        "/api/v1/licenses/access-requests",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "installation-secondary",
            "device_label": "Duplicado",
            "branch_name": "Sucursal duplicada",
            "device_public_key": secondary_identity["device_public_key"],
            "device_challenge_id": reused_challenge["challenge_id"],
            "device_signature": base64.b64encode(reused_signature).decode("ascii"),
        },
    )
    assert replay_request.status_code == 409
    assert replay_request.json()["detail"]["code"] == "PRIMARY_DEVICE_REQUIRED"

    client.close()


def test_device_challenge_is_single_use_and_bad_pin_attempts_persist(tmp_path):
    client, _settings = _setup(tmp_path)
    _headers, issued = _issue(client, branch_limit=2, devices_per_branch=1)
    primary_identity = _device_proof(client, "primary-once", "primary_activation")
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "primary-once",
            "device_label": "Principal",
            "device_public_key": primary_identity["device_public_key"],
            "device_challenge_id": primary_identity["device_challenge_id"],
            "device_signature": primary_identity["device_signature"],
            "approval_pin": "123987",
        },
    )
    assert primary.status_code == 200, primary.text

    duplicate_identity = _device_proof(
        client, "different-installation", "primary_activation"
    )
    duplicate_activation = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "different-installation",
            "device_label": "Clon",
            "device_public_key": duplicate_identity["device_public_key"],
            "device_challenge_id": duplicate_identity["device_challenge_id"],
            "device_signature": duplicate_identity["device_signature"],
        },
    )
    assert duplicate_activation.status_code == 409
    assert duplicate_activation.json()["detail"]["code"] == "PRIMARY_DEVICE_ALREADY_BOUND"

    challenge = _device_proof(client, "secondary-bad-pin", "access_request")
    request = client.post(
        "/api/v1/licenses/access-requests",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "secondary-bad-pin",
            "device_label": "Secundario",
            "branch_name": "Sucursal secundaria",
            "device_public_key": challenge["device_public_key"],
            "device_challenge_id": challenge["device_challenge_id"],
            "device_signature": challenge["device_signature"],
        },
    )
    assert request.status_code == 200, request.text
    request_id = request.json()["request_id"]
    for attempt in range(5):
        failed = client.post(
            f"/api/v1/licenses/access-requests/{request_id}/approve",
            json={
                "activation_token": primary.json()["activation_token"],
                "approval_pin": "000000",
            },
        )
        assert failed.status_code == (429 if attempt == 4 else 401)
    final_status = client.post(
        f"/api/v1/licenses/access-requests/{request_id}/status",
        json={"request_secret": request.json()["request_secret"]},
    )
    assert final_status.status_code == 200
    assert final_status.json()["status"] == "rejected"
    client.close()


def test_primary_biometric_approval_is_bound_to_request_and_decision(tmp_path):
    client, _settings = _setup(tmp_path)
    _headers, issued = _issue(client, branch_limit=3, devices_per_branch=2)
    primary_identity = _device_proof(
        client, "installation-primary-biometric", "primary_activation"
    )
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "installation-primary-biometric",
            "device_label": "Pixel principal",
            "branch_name": "Sucursal principal",
            "device_public_key": primary_identity["device_public_key"],
            "device_challenge_id": primary_identity["device_challenge_id"],
            "device_signature": primary_identity["device_signature"],
            "device_metadata": primary_identity["device_metadata"],
            "approval_pin": "482951",
        },
    )
    assert primary.status_code == 200, primary.text
    activation_token = primary.json()["activation_token"]

    secondary_identity = _device_proof(
        client, "installation-secondary-biometric", "access_request"
    )
    requested = client.post(
        "/api/v1/licenses/access-requests",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "installation-secondary-biometric",
            "device_label": "Sucursal secundaria",
            "branch_name": "Sucursal Norte",
            "device_public_key": secondary_identity["device_public_key"],
            "device_challenge_id": secondary_identity["device_challenge_id"],
            "device_signature": secondary_identity["device_signature"],
            "device_metadata": secondary_identity["device_metadata"],
        },
    )
    assert requested.status_code == 200, requested.text
    access = requested.json()

    challenge = client.post(
        f"/api/v1/licenses/access-requests/{access['request_id']}/approval-document",
        json={"activation_token": activation_token, "decision": "approve"},
    )
    assert challenge.status_code == 200, challenge.text
    document = challenge.json()["signing_document"]
    assert document["request_id"] == access["request_id"]
    assert document["decision"] == "approve"

    signature = primary_identity.private_key.sign(
        canonical_document(document),
        ec.ECDSA(hashes.SHA256()),
    )
    signed_approval = client.post(
        f"/api/v1/licenses/access-requests/{access['request_id']}/approve",
        json={
            "activation_token": activation_token,
            "approval_signature": base64.b64encode(signature).decode("ascii"),
        },
    )
    assert signed_approval.status_code == 200, signed_approval.text
    assert signed_approval.json()["status"] == "approved"

    second_identity = _device_proof(
        client, "installation-secondary-biometric-2", "access_request"
    )
    second_request = client.post(
        "/api/v1/licenses/access-requests",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "installation-secondary-biometric-2",
            "device_label": "Otra sucursal",
            "branch_name": "Sucursal Sur",
            "device_public_key": second_identity["device_public_key"],
            "device_challenge_id": second_identity["device_challenge_id"],
            "device_signature": second_identity["device_signature"],
            "device_metadata": second_identity["device_metadata"],
        },
    )
    assert second_request.status_code == 200, second_request.text
    replay = client.post(
        f"/api/v1/licenses/access-requests/{second_request.json()['request_id']}/approve",
        json={
            "activation_token": activation_token,
            "approval_signature": base64.b64encode(signature).decode("ascii"),
        },
    )
    assert replay.status_code == 401
    assert replay.json()["detail"]["code"] == "INVALID_BIOMETRIC_APPROVAL"
    client.close()

def test_primary_device_requires_paid_admin_release_before_rebinding(tmp_path):
    client, _settings = _setup(tmp_path)
    _headers, issued = _issue(client, branch_limit=2, devices_per_branch=2)

    primary_identity = _device_proof(
        client, "primary-paid-release-old", "primary_activation"
    )
    primary = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "primary-paid-release-old",
            "device_label": "Principal anterior",
            "branch_name": "Sucursal principal",
            "device_public_key": primary_identity["device_public_key"],
            "device_challenge_id": primary_identity["device_challenge_id"],
            "device_signature": primary_identity["device_signature"],
            "device_metadata": primary_identity["device_metadata"],
            "approval_pin": "482951",
        },
    )
    assert primary.status_code == 200, primary.text
    primary_data = primary.json()
    device_id = primary_data["lease"]["payload"]["device_id"]
    license_id = issued["id"]
    assert primary_data["lease"]["payload"]["device_role"] == "primary"

    # Customer-side recovery and ordinary revoke must never move the root seat.
    replacement_identity = _device_proof(
        client, "primary-paid-release-new", "primary_activation"
    )
    recovery = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "primary-paid-release-new",
            "device_label": "Principal nuevo",
            "branch_name": "Sucursal principal",
            "recover_existing": True,
            "device_public_key": replacement_identity["device_public_key"],
            "device_challenge_id": replacement_identity["device_challenge_id"],
            "device_signature": replacement_identity["device_signature"],
            "device_metadata": replacement_identity["device_metadata"],
            "approval_pin": "482951",
        },
    )
    assert recovery.status_code == 409
    assert recovery.json()["detail"]["code"] == "PRIMARY_DEVICE_RELEASE_REQUIRED"

    ordinary_revoke = client.post(
        f"/api/v1/licenses/{license_id}/devices/{device_id}/revoke",
        headers=_headers,
        json={"reason": "Intento de liberación"},
    )
    assert ordinary_revoke.status_code == 409
    assert ordinary_revoke.json()["detail"]["code"] == (
        "PRIMARY_DEVICE_RELEASE_PAYMENT_REQUIRED"
    )

    missing_payment = client.post(
        f"/api/v1/licenses/{license_id}/devices/{device_id}/release-primary",
        headers=_headers,
        json={
            "payment_confirmed": False,
            "payment_reference": "RECIBO-001",
            "reason": "Cambio de teléfono",
            "pin": "123456",
        },
    )
    assert missing_payment.status_code == 422

    wrong_pin = client.post(
        f"/api/v1/licenses/{license_id}/devices/{device_id}/release-primary",
        headers=_headers,
        json={
            "payment_confirmed": True,
            "payment_reference": "RECIBO-001",
            "reason": "Cambio de teléfono",
            "pin": "000000",
        },
    )
    assert wrong_pin.status_code == 401

    released = client.post(
        f"/api/v1/licenses/{license_id}/devices/{device_id}/release-primary",
        headers=_headers,
        json={
            "payment_confirmed": True,
            "payment_reference": "RECIBO-001",
            "reason": "Cambio de teléfono autorizado",
            "pin": "123456",
        },
    )
    assert released.status_code == 200, released.text
    assert released.json()["status"] == "released"
    assert released.json()["payment_reference"] == "RECIBO-001"

    old_token = client.post(
        "/api/v1/licenses/verify",
        json={
            "activation_token": primary_data["activation_token"],
            "installation_id": "primary-paid-release-old",
        },
    )
    assert old_token.status_code == 401

    new_identity = _device_proof(
        client, "primary-paid-release-new", "primary_activation"
    )
    rebound = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "primary-paid-release-new",
            "device_label": "Principal nuevo",
            "branch_name": "Sucursal principal",
            "device_public_key": new_identity["device_public_key"],
            "device_challenge_id": new_identity["device_challenge_id"],
            "device_signature": new_identity["device_signature"],
            "device_metadata": new_identity["device_metadata"],
            "approval_pin": "482951",
        },
    )
    assert rebound.status_code == 200, rebound.text
    assert rebound.json()["lease"]["payload"]["device_role"] == "primary"
    assert (
        rebound.json()["lease"]["payload"]["device_fingerprint"]
        == new_identity["device_fingerprint"]
    )

    with database(_settings.database_path) as connection:
        release_rows = connection.execute(
            """SELECT payment_reference, reason, released_by
               FROM enterprise_primary_device_releases
               WHERE license_id = ?""",
            (license_id,),
        ).fetchall()
    assert len(release_rows) == 1
    assert release_rows[0]["payment_reference"] == "RECIBO-001"
    assert release_rows[0]["released_by"] == "owner"
    client.close()


def test_delete_revoked_enterprise_license_removes_all_fk_children_and_keeps_audit(tmp_path):
    client, settings = _setup(tmp_path)
    headers, issued = _issue(client, branch_limit=2, devices_per_branch=2)

    identity = _device_proof(
        client, "delete-enterprise-primary", "primary_activation"
    )
    activated = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": "delete-enterprise-primary",
            "device_label": "Principal de prueba",
            "branch_name": "Sucursal principal",
            "device_public_key": identity["device_public_key"],
            "device_challenge_id": identity["device_challenge_id"],
            "device_signature": identity["device_signature"],
            "device_metadata": identity["device_metadata"],
            "approval_pin": "482951",
        },
    )
    assert activated.status_code == 200, activated.text
    payload = activated.json()["lease"]["payload"]
    license_id = issued["id"]
    branch_id = payload["branch_id"]
    device_id = payload["device_id"]

    # Seed every enterprise FK dependent that the previous delete path missed.
    with database(settings.database_path) as connection:
        connection.execute(
            """INSERT INTO license_access_requests
               (id, license_id, branch_id, installation_id, device_label,
                device_public_key, device_fingerprint, device_metadata_json,
                request_token_hash, status, created_at, expires_at, reviewed_at,
                reviewed_by_device_id, device_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'rejected', ?, ?, ?, ?, ?)""",
            (
                "delete-access-request",
                license_id,
                branch_id,
                "delete-secondary-install",
                "Equipo secundario de prueba",
                identity["device_public_key"],
                identity["device_fingerprint"],
                "{}",
                "delete-request-token-hash",
                "2026-12-04T12:00:00+00:00",
                "2026-12-05T12:00:00+00:00",
                "2026-12-04T12:01:00+00:00",
                device_id,
                device_id,
            ),
        )
        connection.execute(
            """INSERT INTO license_invitations
               (id, license_id, branch_id, token_hash, created_by_device_id,
                expires_at, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                "delete-invitation",
                license_id,
                branch_id,
                "delete-invitation-token-hash",
                device_id,
                "2026-12-05T12:00:00+00:00",
                "2026-12-04T12:00:00+00:00",
            ),
        )
        connection.execute(
            """INSERT INTO enterprise_primary_device_releases
               (id, license_id, device_id, payment_reference, reason,
                released_by, released_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                "delete-primary-release",
                license_id,
                device_id,
                "DELETE-TEST-PAYMENT-001",
                "Registro de liberación de prueba",
                "owner",
                "2026-12-04T12:02:00+00:00",
            ),
        )
        connection.execute(
            """INSERT INTO lectura_operations
               (license_id, branch_id, device_id, operation_id, entity_type,
                entity_id, action, payload_json, base_sequence, created_at)
               VALUES (?, ?, ?, ?, ?, ?, 'upsert', '{}', 0, ?)""",
            (
                license_id,
                branch_id,
                device_id,
                "delete-lectura-operation",
                "product",
                "delete-test-product",
                "2026-12-04T12:03:00+00:00",
            ),
        )

    revoked = client.post(
        f"/api/v1/licenses/{license_id}/revoke",
        headers=headers,
        json={"reason": "Prueba de eliminación empresarial"},
    )
    assert revoked.status_code == 200, revoked.text

    deleted = client.request(
        "DELETE",
        f"/api/v1/licenses/{license_id}",
        headers=headers,
        json={"confirm": True, "reason": "Eliminar prueba empresarial"},
    )
    assert deleted.status_code == 204, deleted.text

    with database(settings.database_path) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM licenses WHERE id = ?", (license_id,)
        ).fetchone()[0] == 0
        for table in (
            "license_access_requests",
            "license_invitations",
            "enterprise_primary_device_releases",
            "lectura_operations",
            "license_devices",
            "license_branches",
            "license_activations",
        ):
            assert connection.execute(
                f"SELECT COUNT(*) FROM {table} WHERE license_id = ?",
                (license_id,),
            ).fetchone()[0] == 0

    events = client.get("/api/v1/admin/events?limit=50", headers=headers)
    assert events.status_code == 200, events.text
    assert any(
        item["event_type"] == "license.deleted"
        and item["details"].get("deleted_license_id") == license_id
        and item["details"].get("audit_history_preserved") is True
        for item in events.json()
    )
    client.close()


def test_enterprise_license_rejects_a_different_phone_id(tmp_path):
    client, settings = _setup(tmp_path)
    installation_id = "phone-that-owns-license"
    intended_device = _device_proof(
        client, installation_id, "primary_activation"
    )
    fingerprint = intended_device["device_fingerprint"]
    prefix = fingerprint[:20].upper()
    device_code = f"EQ-{prefix[:10]}-{prefix[10:20]}"

    _headers, issued = _issue(client, device_code=device_code)

    # A different cryptographic identity cannot activate the issued key,
    # even when it claims the same installation ID.
    other_device = _device_proof(
        client, installation_id, "primary_activation"
    )
    rejected = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": installation_id,
            "device_label": "Otro teléfono",
            "branch_name": "Sucursal principal",
            "approval_pin": "482951",
            **other_device,
        },
    )
    assert rejected.status_code == 409, rejected.text
    assert "LICENSE_DEVICE_MISMATCH" in rejected.text

    # The identity whose fingerprint generated the EQ code can activate it.
    matching_device = _device_proof(
        client,
        installation_id,
        "primary_activation",
        private_key=intended_device.private_key,
    )
    accepted = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": installation_id,
            "device_label": "Teléfono autorizado",
            "branch_name": "Sucursal principal",
            "approval_pin": "482951",
            **matching_device,
        },
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["lease"]["payload"]["device_code"] == device_code

    with database(settings.database_path) as connection:
        stored = connection.execute(
            "SELECT document_json FROM licenses WHERE id = ?",
            (issued["id"],),
        ).fetchone()
    assert json.loads(stored["document_json"])["device_code"] == device_code
    client.close()


def test_pre_registration_creates_pending_device_and_admin_can_review_it(tmp_path):
    client, _settings = _setup(tmp_path)
    installation_id = "pre-register-installation-001"
    proof = _device_proof(client, installation_id, "device_pre_registration")
    service = client.app.state.enterprise_licenses

    registration = service.register_pending_device(
        installation_id,
        "Samsung de prueba",
        proof["device_public_key"],
        proof["device_challenge_id"],
        proof["device_signature"],
        proof["device_metadata"],
    )

    fingerprint = proof["device_fingerprint"]
    code_prefix = fingerprint[:20].upper()
    expected_code = f"EQ-{code_prefix[:10]}-{code_prefix[10:20]}"
    assert registration["device_code"] == expected_code
    assert registration["device_fingerprint"] == fingerprint
    assert registration["status"] == "pending"
    assert registration["device_metadata"]["model"] == "Pixel Test"
    assert registration["expires_at"]

    # Repeated registration from the same Keystore identity is idempotent.
    refreshed_proof = _device_proof(
        client,
        installation_id,
        "device_pre_registration",
        private_key=proof.private_key,
    )
    refreshed = service.register_pending_device(
        installation_id,
        "Samsung de prueba",
        refreshed_proof["device_public_key"],
        refreshed_proof["device_challenge_id"],
        refreshed_proof["device_signature"],
        refreshed_proof["device_metadata"],
    )
    assert refreshed["registration_id"] == registration["registration_id"]
    assert refreshed["device_code"] == registration["device_code"]

    with pytest.raises(LicenseAuthorityError) as replay:
        service.register_pending_device(
            installation_id,
            "Samsung de prueba",
            refreshed_proof["device_public_key"],
            refreshed_proof["device_challenge_id"],
            refreshed_proof["device_signature"],
            refreshed_proof["device_metadata"],
        )
    assert replay.value.code in {"DEVICE_CHALLENGE_INVALID", "DEVICE_CHALLENGE_REPLAYED"}

    login = client.post(
        "/api/v1/auth/session",
        json={"username": "owner", "pin": "123456"},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    pending = client.get("/api/v1/device-registrations", headers=headers)
    assert pending.status_code == 200, pending.text
    assert len(pending.json()) == 1
    assert pending.json()[0]["device_code"] == expected_code

    rejected = client.post(
        f"/api/v1/device-registrations/{registration['registration_id']}/reject",
        headers=headers,
        json={"reason": "Equipo de prueba no autorizado"},
    )
    assert rejected.status_code == 204, rejected.text

    pending_after = client.get("/api/v1/device-registrations", headers=headers)
    assert pending_after.status_code == 200
    assert pending_after.json() == []

    rejected_rows = client.get(
        "/api/v1/device-registrations?status_filter=rejected",
        headers=headers,
    )
    assert rejected_rows.status_code == 200
    assert len(rejected_rows.json()) == 1
    assert rejected_rows.json()[0]["status"] == "rejected"
    assert rejected_rows.json()[0]["review_reason"] == "Equipo de prueba no autorizado"

    client.close()


def test_legacy_device_challenge_table_migrates_without_losing_rows(tmp_path):
    import sqlite3

    database_path = tmp_path / "legacy-device-challenges.sqlite3"
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            """CREATE TABLE license_device_challenges (
                id TEXT PRIMARY KEY,
                installation_id TEXT NOT NULL,
                device_public_key TEXT NOT NULL,
                device_fingerprint TEXT NOT NULL,
                purpose TEXT NOT NULL CHECK (purpose IN (
                    'primary_activation', 'access_request', 'device_validation'
                )),
                nonce TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used_at TEXT
            )"""
        )
        connection.execute(
            """CREATE INDEX idx_device_challenges_expiry
               ON license_device_challenges(expires_at)"""
        )
        connection.execute(
            """INSERT INTO license_device_challenges
               (id, installation_id, device_public_key, device_fingerprint,
                purpose, nonce, created_at, expires_at, used_at)
               VALUES ('legacy-challenge', 'legacy-install', 'public-key',
                       'legacy-fingerprint', 'primary_activation', 'nonce',
                       '2026-12-04T12:00:00+00:00',
                       '2026-12-04T12:02:00+00:00', NULL)"""
        )

    from eshok_app_manager.database import initialize

    initialize(database_path)
    with database(database_path) as connection:
        row = connection.execute(
            "SELECT * FROM license_device_challenges WHERE id = 'legacy-challenge'"
        ).fetchone()
        assert row is not None
        assert row["purpose"] == "primary_activation"
        schema = connection.execute(
            """SELECT sql FROM sqlite_master
               WHERE type = 'table' AND name = 'license_device_challenges'"""
        ).fetchone()["sql"]
        assert "device_pre_registration" in schema
        assert connection.execute(
            "SELECT COUNT(*) FROM device_registrations"
        ).fetchone()[0] == 0


def test_active_enterprise_device_cannot_register_as_unlicensed(tmp_path):
    client, _settings = _setup(tmp_path)
    _headers, issued = _issue(client)
    installation_id = "already-licensed-installation"
    primary_proof = _device_proof(
        client,
        installation_id,
        "primary_activation",
    )
    activation = client.post(
        "/api/v1/licenses/activate-primary",
        json={
            "product_code": "eshokfix",
            "license_key": issued["license_key"],
            "installation_id": installation_id,
            "device_label": "Equipo ya licenciado",
            "branch_name": "Sucursal principal",
            "approval_pin": "482951",
            **primary_proof,
        },
    )
    assert activation.status_code == 200, activation.text

    registration_proof = _device_proof(
        client,
        installation_id,
        "device_pre_registration",
        private_key=primary_proof.private_key,
    )
    with pytest.raises(LicenseAuthorityError) as error:
        client.app.state.enterprise_licenses.register_pending_device(
            installation_id,
            "Equipo ya licenciado",
            registration_proof["device_public_key"],
            registration_proof["device_challenge_id"],
            registration_proof["device_signature"],
            registration_proof["device_metadata"],
        )
    assert error.value.status_code == 409
    assert error.value.code == "DEVICE_ALREADY_LICENSED"
    client.close()

def test_organization_identity_is_preserved_by_key_reissue_and_legacy_migration(tmp_path):
    client, settings = _setup(tmp_path)
    headers, issued = _issue(client)
    original_organization_id = issued["organization_id"]
    assert original_organization_id

    reissued = client.post(
        f"/api/v1/licenses/{issued['id']}/reissue-key",
        headers=headers,
    )
    assert reissued.status_code == 200, reissued.text
    assert reissued.json()["organization_id"] == original_organization_id

    # Simulate a database created before the organization_id column existed.
    # Reinitialization must backfill the legacy organization to its current
    # license UUID so already-activated installations retain their scope.
    with database(settings.database_path) as connection:
        connection.execute("ALTER TABLE licenses DROP COLUMN organization_id")

    initialize(settings.database_path)
    with database(settings.database_path) as connection:
        migrated = connection.execute(
            "SELECT organization_id FROM licenses WHERE id = ?",
            (issued["id"],),
        ).fetchone()
    assert migrated is not None
    assert migrated["organization_id"] == issued["id"]
    client.close()


