from pathlib import Path

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

from eshok_app_manager.api import create_app, create_owner, reset_owner_pin
from eshok_app_manager.config import Settings, is_loopback_host
from eshok_app_manager.database import database, initialize
from eshok_app_manager.security import hash_pin


@pytest.fixture()
def client(tmp_path: Path):
    settings = Settings(data_dir=tmp_path, token_ttl_hours=1)
    create_owner(settings.database_path, "owner", hash_pin("123456"))
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def test_health_is_available(client: TestClient):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_server_status_requires_authentication(client: TestClient):
    response = client.get("/api/v1/server/status")
    assert response.status_code == 401


def test_login_me_and_logout(client: TestClient):
    login = client.post(
        "/api/v1/auth/session",
        json={"username": "owner", "pin": "123456"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == "owner"
    assert me.json()["role"] == "owner"

    status = client.get("/api/v1/server/status", headers=headers)
    assert status.status_code == 200
    assert status.json()["database"] == "connected"

    logout = client.delete("/api/v1/auth/session", headers=headers)
    assert logout.status_code == 204
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_wrong_pin_is_rejected(client: TestClient):
    response = client.post(
        "/api/v1/auth/session",
        json={"username": "owner", "pin": "999999"},
    )
    assert response.status_code == 401


def test_pin_must_be_exactly_six_digits(client: TestClient):
    for invalid_pin in ("12345", "1234567", "12a456", "abcdef"):
        response = client.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": invalid_pin},
        )
        assert response.status_code == 422


def test_login_locks_after_five_failed_attempts(client: TestClient):
    for _ in range(5):
        response = client.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": "999999"},
        )
        assert response.status_code == 401
    blocked = client.post(
        "/api/v1/auth/session",
        json={"username": "owner", "pin": "123456"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_owner_can_only_be_created_once(tmp_path: Path):
    db = tmp_path / "data" / "app.sqlite3"
    create_owner(db, "owner", hash_pin("123456"))
    with pytest.raises(RuntimeError):
        create_owner(db, "second", hash_pin("654321"))


def test_owner_persists_after_app_recreation(tmp_path: Path):
    settings = Settings(data_dir=tmp_path)
    create_owner(settings.database_path, "owner", hash_pin("123456"))
    with TestClient(create_app(settings)) as first_client:
        login = first_client.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": "123456"},
        )
        assert login.status_code == 200
    with TestClient(create_app(settings)) as second_client:
        response = second_client.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": "123456"},
        )
        assert response.status_code == 200


def test_local_pin_recovery_invalidates_sessions_and_clears_lockout(tmp_path: Path):
    settings = Settings(data_dir=tmp_path)
    create_owner(settings.database_path, "owner", hash_pin("001234"))
    with TestClient(create_app(settings)) as client:
        login = client.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": "001234"},
        )
        token = login.json()["access_token"]

        for _ in range(5):
            failed = client.post(
                "/api/v1/auth/session",
                json={"username": "owner", "pin": "999999"},
            )
            assert failed.status_code == 401

        blocked = client.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": "001234"},
        )
        assert blocked.status_code == 429

        reset_owner_pin(settings.database_path, "owner", hash_pin("654321"))
        assert client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        ).status_code == 401
        assert client.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": "654321"},
        ).status_code == 200


def test_pin_hash_is_not_plaintext():
    hashed = hash_pin("123456")
    assert hashed != "123456"
    assert hashed.startswith("$argon2")


def test_legacy_account_can_be_recovered_after_pin_schema_migration(tmp_path: Path):
    import sqlite3

    db = tmp_path / "data" / "app-manager.sqlite3"
    db.parent.mkdir(parents=True)
    connection = sqlite3.connect(db)
    connection.executescript(
        """CREATE TABLE accounts (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('owner', 'admin')),
            created_at TEXT NOT NULL
        );"""
    )
    connection.execute(
        "INSERT INTO accounts VALUES (?, ?, ?, ?, ?)",
        ("legacy-id", "owner", PasswordHasher().hash("legacy password longer than 12"), "owner",
         "2026-01-01T00:00:00+00:00"),
    )
    connection.commit()
    connection.close()

    initialize(db)
    with database(db) as connection:
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(accounts)").fetchall()
        }
    assert "pin_hash" in columns
    assert "password_hash" not in columns

    reset_owner_pin(db, "owner", hash_pin("000123"))
    settings = Settings(data_dir=tmp_path)
    with TestClient(create_app(settings)) as client:
        login = client.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": "000123"},
        )
    assert login.status_code == 200


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_loopback_hosts_are_allowed(host: str):
    assert is_loopback_host(host)


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "example.com"])
def test_non_loopback_hosts_are_rejected(host: str):
    assert not is_loopback_host(host)


def test_mobile_update_feed_requires_private_github_token(client: TestClient):
    response = client.get("/api/v1/apps/eshokfix/updates/latest")
    assert response.status_code == 503
    assert "solo lectura" in response.json()["detail"].lower()

def test_mobile_update_source_releases_require_admin_and_return_github_catalog(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    settings = Settings(data_dir=tmp_path, github_token="test-read-token")
    create_owner(settings.database_path, "owner", hash_pin("123456"))
    expected = [
        {
            "tag_name": "mobile-1845",
            "version": "0.0.1.0122",
            "version_code": 1845,
            "asset_size": 1024 * 1024,
            "asset_api_url": (
                "https://api.github.com/repos/eShokTech/eShokFixMobile/releases/assets/1"
            ),
            "release_notes": "Test release",
            "published_at": "2026-12-29T00:00:00Z",
            "prerelease": False,
        }
    ]
    monkeypatch.setattr(
        "eshok_app_manager.api.list_mobile_releases",
        lambda token: expected if token == "test-read-token" else [],
    )

    with TestClient(create_app(settings)) as test_client:
        unauthenticated = test_client.get(
            "/api/v1/apps/eshokfix/updates/releases/sources"
        )
        assert unauthenticated.status_code == 401

        login = test_client.post(
            "/api/v1/auth/session",
            json={"username": "owner", "pin": "123456"},
        )
        token = login.json()["access_token"]
        response = test_client.get(
            "/api/v1/apps/eshokfix/updates/releases/sources",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    assert response.json() == expected

