from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eshok_app_manager.api import create_app, create_owner
from eshok_app_manager.config import Settings
from eshok_app_manager.security import hash_password


@pytest.fixture()
def client(tmp_path: Path):
    settings = Settings(data_dir=tmp_path, token_ttl_hours=1)
    create_owner(settings.database_path, "owner", hash_password("correct horse battery"))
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
        json={"username": "owner", "password": "correct horse battery"},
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


def test_wrong_password_is_rejected(client: TestClient):
    response = client.post(
        "/api/v1/auth/session",
        json={"username": "owner", "password": "not-the-password"},
    )
    assert response.status_code == 401


def test_owner_can_only_be_created_once(tmp_path: Path):
    db = tmp_path / "data" / "app.sqlite3"
    create_owner(db, "owner", hash_password("correct horse battery"))
    with pytest.raises(RuntimeError):
        create_owner(db, "second", hash_password("another strong password"))
