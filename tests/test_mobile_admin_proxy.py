from __future__ import annotations

from io import BytesIO
from urllib.error import HTTPError

from fastapi.testclient import TestClient

from eshok_app_manager import public_license_gateway
from eshok_app_manager.config import Settings
from eshok_app_manager.database import initialize
from eshok_app_manager.key_store import Ed25519KeyStore


class TestProtector:
    def protect(self, value: bytes) -> bytes:
        return b"test-protected:" + value

    def unprotect(self, value: bytes) -> bytes:
        return value.removeprefix(b"test-protected:")


def test_mobile_admin_proxy_forwards_only_allowlisted_authenticated_requests(tmp_path, monkeypatch):
    settings = Settings(data_dir=tmp_path)
    initialize(settings.database_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())
    captured = {}

    class Upstream:
        status = 200
        def __init__(self):
            self.headers = {"Content-Type": "application/json; charset=utf-8"}
        def __enter__(self): return self
        def __exit__(self, *_args): return False
        def read(self): return b'{"licenses":{"total":3}}'

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["authorization"] = request.get_header("Authorization")
        captured["timeout"] = timeout
        captured["method"] = request.get_method()
        captured["body"] = request.data
        return Upstream()

    monkeypatch.setattr(public_license_gateway, "urlopen", fake_urlopen)
    with TestClient(public_license_gateway.create_public_license_app(settings, key_store)) as client:
        response = client.get(
            "/api/v1/mobile/admin/admin/dashboard",
            headers={"Authorization": "Bearer mobile-session-token"},
        )
        assert response.status_code == 200
        assert response.json() == {"licenses": {"total": 3}}
        assert captured["url"] == "http://127.0.0.1:8787/api/v1/admin/dashboard"
        dashboard_url = captured["url"]
        assert captured["authorization"] == "Bearer mobile-session-token"
        assert captured["timeout"] == 12

        profiles = client.get(
            "/api/v1/mobile/admin/license-profiles",
            params={"product_code": "eshokfix", "include_disabled": "false"},
            headers={"Authorization": "Bearer mobile-session-token"},
        )
        assert profiles.status_code == 200
        assert captured["url"] == (
            "http://127.0.0.1:8787/api/v1/license-profiles"
            "?product_code=eshokfix&include_disabled=false"
        )

        create_profile = client.post(
            "/api/v1/mobile/admin/license-profiles",
            json={"product_code": "eshokfix", "code": "mobile-test"},
            headers={"Authorization": "Bearer mobile-session-token"},
        )
        assert create_profile.status_code == 405
        assert "solo se pueden administrar desde App Manager de escritorio" in (
            create_profile.json()["detail"]
        )
        # A denied mutation does not reach the local desktop authority.
        assert captured["url"] == (
            "http://127.0.0.1:8787/api/v1/license-profiles"
            "?product_code=eshokfix&include_disabled=false"
        )
        assert captured["method"] == "GET"

        denied = client.get("/api/v1/mobile/admin/internal/database-dump")
        assert denied.status_code == 404
        assert captured["url"] == (
            "http://127.0.0.1:8787/api/v1/license-profiles"
            "?product_code=eshokfix&include_disabled=false"
        )
        assert dashboard_url.endswith("/admin/dashboard")


def test_mobile_admin_proxy_requires_local_upstream_and_preserves_upstream_errors(tmp_path, monkeypatch):
    settings = Settings(data_dir=tmp_path)
    initialize(settings.database_path)
    key_store = Ed25519KeyStore(tmp_path / "keys", protector=TestProtector())

    def fail_urlopen(request, timeout):
        raise HTTPError(
            request.full_url, 401, "Unauthorized",
            {"Content-Type": "application/json"},
            BytesIO(b'{"detail":"Credenciales incorrectas"}'),
        )

    monkeypatch.setattr(public_license_gateway, "urlopen", fail_urlopen)
    with TestClient(public_license_gateway.create_public_license_app(settings, key_store)) as client:
        response = client.post(
            "/api/v1/mobile/admin/auth/session",
            json={"username": "admin", "pin": "000000"},
        )
        assert response.status_code == 401
        assert response.json()["detail"] == "Credenciales incorrectas"
