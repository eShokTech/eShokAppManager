from __future__ import annotations

from unittest.mock import Mock

import pytest
from PySide6.QtWidgets import QApplication

from eshok_app_manager.client import APIError, AuthSession
from eshok_app_manager.config import Settings
from eshok_app_manager.desktop import DesktopWindow


@pytest.fixture(scope="session")
def qapp() -> QApplication:
    application = QApplication.instance()
    if application is None:
        application = QApplication([])
    application.setQuitOnLastWindowClosed(False)
    return application


def create_window(monkeypatch: pytest.MonkeyPatch, tmp_path) -> DesktopWindow:
    settings = Settings(data_dir=tmp_path)
    monkeypatch.setattr(
        "eshok_app_manager.desktop.Settings.from_env",
        lambda: settings,
    )
    return DesktopWindow()


def test_desktop_login_opens_dashboard_and_logout_returns_to_login(
    qapp: QApplication,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    window = create_window(monkeypatch, tmp_path)
    session = AuthSession(
        access_token="session-token",
        expires_at="2026-11-30T20:00:00+00:00",
        username="admin",
        role="owner",
    )
    window.client.login = Mock(return_value=session)
    window.client.server_status = Mock(
        return_value={
            "service": "eShok App Manager",
            "version": "0.1.0",
            "status": "running",
            "database": "connected",
            "accounts": 1,
            "active_sessions": 1,
            "server_time": "2026-11-30T20:00:00+00:00",
            "authenticated_as": "admin",
        }
    )
    window.client.logout = Mock()

    window.pin_input.setText("001234")
    window.handle_login()

    assert window.session == session
    assert window.stack.currentWidget() is window.dashboard_page
    assert window.status_pill.text() == "EN LÍNEA"
    assert window.service_value.text() == "RUNNING"
    assert window.database_value.text() == "CONNECTED"
    assert window.accounts_value.text() == "1"
    assert window.sessions_value.text() == "1"

    window.handle_logout()

    window.client.logout.assert_called_once_with("session-token")
    assert window.session is None
    assert window.stack.currentWidget() is window.login_page
    assert window.login_error.text() == "Sesión cerrada."
    assert not window.refresh_timer.isActive()
    window.close()


def test_expired_session_returns_to_login_without_restarting_refresh_timer(
    qapp: QApplication,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    window = create_window(monkeypatch, tmp_path)
    session = AuthSession(
        access_token="expired-token",
        expires_at="2026-11-30T20:00:00+00:00",
        username="admin",
        role="owner",
    )
    window.client.login = Mock(return_value=session)
    window.client.server_status = Mock(
        side_effect=APIError("Sesión vencida", status_code=401)
    )

    window.pin_input.setText("001234")
    window.handle_login()

    assert window.session is None
    assert window.stack.currentWidget() is window.login_page
    assert window.login_error.text() == (
        "La sesión venció. Inicia sesión nuevamente."
    )
    assert not window.refresh_timer.isActive()
    window.close()
