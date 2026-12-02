from __future__ import annotations

from typing import Any

import pytest

from eshok_app_manager import licensing_page
from eshok_app_manager.client import APIError, AppManagerClient


@pytest.fixture()
def client() -> AppManagerClient:
    return AppManagerClient("http://127.0.0.1:8787")


def test_product_and_license_lists_use_authenticated_local_routes(
    client: AppManagerClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str, str | None]] = []

    def request(
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> Any:
        calls.append((method, path, token))
        if path == "/api/v1/products":
            return [{"code": "eshokfix", "status": "active"}]
        if path == "/api/v1/licenses":
            return [{"id": "license-001", "status": "active"}]
        raise AssertionError(f"Unexpected route: {method} {path}")

    monkeypatch.setattr(client, "_request", request)

    assert client.list_products("session-token")[0]["code"] == "eshokfix"
    assert client.list_licenses("session-token")[0]["id"] == "license-001"
    assert calls == [
        ("GET", "/api/v1/products", "session-token"),
        ("GET", "/api/v1/licenses", "session-token"),
    ]


def test_create_product_sends_grace_period_and_session(
    client: AppManagerClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def request(
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> Any:
        captured.update(method=method, path=path, payload=payload, token=token)
        return {"code": "eshokfix", "offline_grace_days": 7}

    monkeypatch.setattr(client, "_request", request)

    result = client.create_product(
        "session-token",
        "eshokfix",
        "eShokFix",
        offline_grace_days=7,
    )

    assert result["code"] == "eshokfix"
    assert captured == {
        "method": "POST",
        "path": "/api/v1/products",
        "payload": {
            "code": "eshokfix",
            "name": "eShokFix",
            "offline_grace_days": 7,
        },
        "token": "session-token",
    }


def test_create_license_omits_optional_expiry_when_perpetual(
    client: AppManagerClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def request(
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> Any:
        captured.update(method=method, path=path, payload=payload, token=token)
        return {"id": "license-001", "activation_code": "EAM1-test-only"}

    monkeypatch.setattr(client, "_request", request)

    result = client.create_license(
        "session-token",
        "genericapp",
        "Cliente de prueba",
        max_activations=2,
        permissions=["use", "updates"],
    )

    assert result["id"] == "license-001"
    assert captured["method"] == "POST"
    assert captured["path"] == "/api/v1/licenses"
    assert captured["token"] == "session-token"
    assert captured["payload"] == {
        "product_code": "genericapp",
        "subject": "Cliente de prueba",
        "max_activations": 2,
        "permissions": ["use", "updates"],
    }
    assert "expires_at" not in captured["payload"]
    assert "not_before" not in captured["payload"]


def test_renew_and_revoke_use_the_selected_license_id(
    client: AppManagerClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str, dict[str, Any] | None, str | None]] = []

    def request(
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> Any:
        calls.append((method, path, payload, token))
        return {"id": "license-001", "status": "active"}

    monkeypatch.setattr(client, "_request", request)

    client.renew_license(
        "session-token",
        "license-001",
        "2027-11-30T23:59:59-06:00",
    )
    client.revoke_license("session-token", "license-001", "Solicitud del titular")

    assert calls == [
        (
            "POST",
            "/api/v1/licenses/license-001/renew",
            {"expires_at": "2027-11-30T23:59:59-06:00"},
            "session-token",
        ),
        (
            "POST",
            "/api/v1/licenses/license-001/revoke",
            {"reason": "Solicitud del titular"},
            "session-token",
        ),
    ]


def test_client_rejects_unexpected_license_response_shape(
    client: AppManagerClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client, "_request", lambda *args, **kwargs: {"unexpected": "object"})

    with pytest.raises(APIError, match="lista de productos"):
        client.list_products("session-token")



def test_license_manager_is_embedded_in_the_main_window() -> None:
    from PySide6.QtWidgets import QDialog, QWidget

    assert issubclass(licensing_page.LicenseManagerPage, QWidget)
    assert not issubclass(licensing_page.LicenseManagerPage, QDialog)
    assert not hasattr(licensing_page, "LicenseIssueDialog")
    assert not hasattr(licensing_page, "LicenseRenewDialog")
    assert not hasattr(licensing_page, "ActivationCodeDialog")
