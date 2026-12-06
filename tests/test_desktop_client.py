from __future__ import annotations

import io
import json
from typing import Self
from unittest.mock import Mock
from urllib.error import HTTPError, URLError

import pytest

from eshok_app_manager.client import APIError, AppManagerClient


class FakeResponse:
    def __init__(self, payload: dict | None = None) -> None:
        self.raw = (
            json.dumps(payload).encode("utf-8") if payload is not None else b""
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self) -> bytes:
        return self.raw


def mocked_client(
    response: FakeResponse | None = None,
    error: Exception | None = None,
) -> tuple[AppManagerClient, Mock]:
    client = AppManagerClient("http://127.0.0.1:8787")
    client._opener = Mock()
    if error is not None:
        client._opener.open.side_effect = error
    else:
        client._opener.open.return_value = response or FakeResponse()
    return client, client._opener.open


def test_client_refuses_non_loopback_or_non_http_urls() -> None:
    invalid_urls = (
        "https://localhost:8787",
        "http://192.168.1.10:8787",
        "http://example.com:8787",
        "http://user@localhost:8787",
        "http://localhost:8787/api/v1",
        "http://localhost:8787?target=elsewhere",
    )
    for url in invalid_urls:
        with pytest.raises(ValueError):
            AppManagerClient(url)


@pytest.mark.parametrize(
    "url",
    (
        "http://127.0.0.1:8787",
        "http://localhost:8787/",
        "http://[::1]:8787",
    ),
)
def test_client_accepts_loopback_urls(url: str) -> None:
    client = AppManagerClient(url)
    assert client.base_url == url.rstrip("/")


def test_client_rejects_invalid_timeout() -> None:
    with pytest.raises(ValueError, match="mayor que cero"):
        AppManagerClient("http://127.0.0.1:8787", timeout=0)


def test_client_bypasses_system_proxy_settings() -> None:
    client = AppManagerClient("http://127.0.0.1:8787")
    proxy_handlers = [
        handler
        for handler in client._opener.handlers
        if handler.__class__.__name__ == "ProxyHandler"
    ]
    assert proxy_handlers == []


def test_login_posts_credentials_and_returns_session() -> None:
    response = FakeResponse(
        {
            "access_token": "opaque-token",
            "expires_at": "2026-11-30T20:00:00+00:00",
            "account": {"username": "admin", "role": "owner"},
        }
    )
    client, open_url = mocked_client(response)
    session = client.login("admin", "001234")

    request = open_url.call_args.args[0]
    assert request.get_method() == "POST"
    assert request.full_url == "http://127.0.0.1:8787/api/v1/auth/session"
    assert json.loads(request.data) == {"username": "admin", "pin": "001234"}
    assert request.get_header("Content-type") == "application/json"
    assert session.access_token == "opaque-token"
    assert session.username == "admin"
    assert session.role == "owner"


def test_authorized_status_request_sends_bearer_token() -> None:
    client, open_url = mocked_client(
        FakeResponse({"status": "running", "database": "connected"})
    )
    status = client.server_status("secret-token")

    request = open_url.call_args.args[0]
    assert request.get_method() == "GET"
    assert request.full_url == "http://127.0.0.1:8787/api/v1/server/status"
    assert request.get_header("Authorization") == "Bearer secret-token"
    assert status["database"] == "connected"


def test_logout_accepts_empty_no_content_response() -> None:
    client, open_url = mocked_client()
    client.logout("secret-token")

    request = open_url.call_args.args[0]
    assert request.get_method() == "DELETE"
    assert request.get_header("Authorization") == "Bearer secret-token"


def test_http_error_preserves_status_and_safe_api_detail() -> None:
    error = HTTPError(
        "http://127.0.0.1:8787/api/v1/auth/session",
        401,
        "Unauthorized",
        hdrs=None,
        fp=io.BytesIO(b'{"detail":"Credenciales incorrectas"}'),
    )
    client, _open_url = mocked_client(error=error)
    with pytest.raises(APIError, match="Credenciales incorrectas") as captured:
        client.login("admin", "000000")

    assert captured.value.status_code == 401


def test_connection_error_becomes_user_friendly_api_error() -> None:
    client, _open_url = mocked_client(error=URLError("connection refused"))
    with pytest.raises(APIError, match="servicio local") as captured:
        client.health()

    assert captured.value.status_code is None


def test_invalid_json_response_is_rejected() -> None:
    class InvalidResponse(FakeResponse):
        def __init__(self) -> None:
            self.raw = b"not-json"

    client, _open_url = mocked_client(InvalidResponse())
    with pytest.raises(APIError, match="respuesta no válida"):
        client.health()


def test_login_rejects_incomplete_session_response() -> None:
    client, _open_url = mocked_client(FakeResponse({"access_token": "token"}))
    with pytest.raises(APIError, match="incompleta"):
        client.login("admin", "123456")


def test_lectura_overview_uses_authenticated_admin_endpoint() -> None:
    client, open_url = mocked_client(
        FakeResponse({"total_operations": 3, "server_cursor": 3, "devices": []})
    )
    result = client.lectura_overview("secret-token")

    request = open_url.call_args.args[0]
    assert request.get_method() == "GET"
    assert request.full_url == "http://127.0.0.1:8787/api/v1/lectura/overview"
    assert request.get_header("Authorization") == "Bearer secret-token"
    assert result["server_cursor"] == 3


def test_lectura_operations_url_encodes_filters_and_uses_safe_default_payload() -> None:
    client, open_url = mocked_client(FakeResponse([]))
    rows = client.list_lectura_operations(
        "secret-token",
        limit=50,
        license_id="license / 001",
        entity_type="crm.client",
    )

    request = open_url.call_args.args[0]
    assert request.get_method() == "GET"
    assert request.full_url.endswith(
        "/api/v1/lectura/operations?limit=50&offset=0"
        "&license_id=license+%2F+001&entity_type=crm.client"
    )
    assert request.get_header("Authorization") == "Bearer secret-token"
    assert rows == []
