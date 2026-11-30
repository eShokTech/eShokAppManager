from __future__ import annotations

import io
import json
from typing import Self
from unittest.mock import patch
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


def test_login_posts_credentials_and_returns_session() -> None:
    response = FakeResponse(
        {
            "access_token": "opaque-token",
            "expires_at": "2026-11-30T20:00:00+00:00",
            "account": {"username": "admin", "role": "owner"},
        }
    )
    with patch(
        "eshok_app_manager.client.urlopen",
        return_value=response,
    ) as open_url:
        session = AppManagerClient("http://127.0.0.1:8787").login("admin", "001234")

    request = open_url.call_args.args[0]
    assert request.get_method() == "POST"
    assert request.full_url == "http://127.0.0.1:8787/api/v1/auth/session"
    assert json.loads(request.data) == {"username": "admin", "pin": "001234"}
    assert request.get_header("Content-type") == "application/json"
    assert session.access_token == "opaque-token"
    assert session.username == "admin"
    assert session.role == "owner"


def test_authorized_status_request_sends_bearer_token() -> None:
    response = FakeResponse({"status": "running", "database": "connected"})
    with patch(
        "eshok_app_manager.client.urlopen",
        return_value=response,
    ) as open_url:
        status = AppManagerClient("http://127.0.0.1:8787").server_status("secret-token")

    request = open_url.call_args.args[0]
    assert request.get_method() == "GET"
    assert request.full_url == "http://127.0.0.1:8787/api/v1/server/status"
    assert request.get_header("Authorization") == "Bearer secret-token"
    assert status["database"] == "connected"


def test_logout_accepts_empty_no_content_response() -> None:
    with patch(
        "eshok_app_manager.client.urlopen",
        return_value=FakeResponse(),
    ) as open_url:
        AppManagerClient("http://127.0.0.1:8787").logout("secret-token")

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
    with (
        patch("eshok_app_manager.client.urlopen", side_effect=error),
        pytest.raises(APIError, match="Credenciales incorrectas") as captured,
    ):
        AppManagerClient("http://127.0.0.1:8787").login("admin", "000000")

    assert captured.value.status_code == 401


def test_connection_error_becomes_user_friendly_api_error() -> None:
    with (
        patch(
            "eshok_app_manager.client.urlopen",
            side_effect=URLError("connection refused"),
        ),
        pytest.raises(APIError, match="servicio local") as captured,
    ):
        AppManagerClient("http://127.0.0.1:8787").health()

    assert captured.value.status_code is None


def test_invalid_json_response_is_rejected() -> None:
    class InvalidResponse(FakeResponse):
        def __init__(self) -> None:
            self.raw = b"not-json"

    with (
        patch(
            "eshok_app_manager.client.urlopen",
            return_value=InvalidResponse(),
        ),
        pytest.raises(APIError, match="respuesta no válida"),
    ):
        AppManagerClient("http://127.0.0.1:8787").health()


def test_login_rejects_incomplete_session_response() -> None:
    with (
        patch(
            "eshok_app_manager.client.urlopen",
            return_value=FakeResponse({"access_token": "token"}),
        ),
        pytest.raises(APIError, match="incompleta"),
    ):
        AppManagerClient("http://127.0.0.1:8787").login("admin", "123456")
