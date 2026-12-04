from __future__ import annotations

from unittest.mock import Mock

import pytest
from PySide6.QtWidgets import QApplication, QLineEdit, QSizePolicy

from eshok_app_manager.client import APIError, AuthSession
from eshok_app_manager.config import Settings
from eshok_app_manager.desktop import DesktopWindow
from eshok_app_manager.licensing_page import LicenseManagerPage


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


def test_desktop_login_opens_admin_workspace_and_logout_returns_to_login(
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
    window.client.admin_dashboard = Mock(
        return_value={
            "licenses": {"total": 3, "available": 1, "activated": 2, "revoked": 0},
            "active_products": 2,
            "recent_events": [],
        }
    )
    window.client.logout = Mock()

    window.pin_input.setText("001234")
    window.handle_login()

    assert window.session == session
    assert window.stack.currentWidget() is window.workspace_page
    assert window.current_section == "dashboard"
    assert window.status_pill.text() == "EN LÍNEA"
    assert window.dashboard_view.metric_values["available"].text() == "1"
    assert window.dashboard_view.metric_values["activated"].text() == "2"
    assert window.dashboard_view.metric_values["products"].text() == "2"
    assert window.audit_page is not None
    assert window.settings_view is not None
    assert set(window.nav_buttons) == {"dashboard", "licenses", "events", "settings"}

    window.show_section("licenses")
    assert window.workspace_content.currentWidget() is window.license_page
    window.show_section("events")
    assert window.workspace_content.currentWidget() is window.audit_page
    window.show_section("settings")
    assert window.workspace_content.currentWidget() is window.settings_view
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


def test_license_details_show_and_copy_license_id_for_existing_licenses(
    qapp: QApplication,
) -> None:
    new_license_id = "a3d9035e-6c7d-4e8a-a8b7-f7a6e3e6d001"
    existing_license_id = "3471f739-d47d-4ad4-b9e3-6ccb5740a7c5"
    client = Mock()
    client.list_products.return_value = [
        {
            "code": "eshokfix",
            "name": "eShokFix",
            "status": "active",
            "offline_grace_days": 7,
        }
    ]
    client.list_licenses.return_value = [
        {
            "id": new_license_id,
            "product_code": "eshokfix",
            "product_name": "eShokFix",
            "subject": "Licencia nueva",
            "status": "active",
            "active_activations": 0,
            "max_activations": 1,
            "issued_at": "2026-12-01T20:07:00+00:00",
            "expires_at": None,
        },
        {
            "id": existing_license_id,
            "product_code": "eshokfix",
            "product_name": "eShokFix",
            "subject": "Licencia antigua",
            "status": "active",
            "active_activations": 1,
            "max_activations": 1,
            "issued_at": "2026-11-30T20:07:00+00:00",
            "expires_at": "2027-12-01T23:59:59+00:00",
        },
    ]
    client.get_license.return_value = {
        "id": existing_license_id,
        "product_code": "eshokfix",
        "product_name": "eShokFix",
        "subject": "Licencia antigua",
        "status": "active",
        "active_activations": 1,
        "max_activations": 1,
        "issued_at": "2026-11-30T20:07:00+00:00",
        "not_before": "2026-11-30T20:07:00+00:00",
        "expires_at": "2027-12-01T23:59:59+00:00",
        "license_document": {"permissions": ["use"]},
        "key_id": "3f2e657a6554c522",
        "revocation_reason": None,
        "enterprise_branches": [
            {
                "id": "branch-primary", "branch_code": "PRI-123456",
                "name": "Sucursal principal", "role": "primary", "status": "active",
                "devices": [{
                    "id": "device-primary", "device_label": "POCO F6",
                    "installation_id": "install-fingerprint-001",
                    "device_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "is_primary_device": True,
                    "device_metadata": {
                        "manufacturer": "Xiaomi",
                        "model": "POCO F6",
                        "os_version": "Android 16",
                    },
                    "activated_at": "2026-12-02T20:07:00+00:00",
                    "last_validated_at": "2026-12-03T14:20:00+00:00",
                    "revoked_at": None,
                }],
                "invitations": [],
            }
        ],
    }

    page = LicenseManagerPage(client, "session-token", lambda: None)
    try:
        # The API returns IDs for all rows, including licenses issued before
        # this UI enhancement. They must render without changing stored data.
        assert page.license_table.rowCount() == 2
        assert page.license_table.item(0, 6).text() == new_license_id
        assert page.license_table.item(1, 6).text() == existing_license_id
        assert page.license_table.item(1, 6).toolTip() == existing_license_id

        page.license_table.selectRow(1)
        page.show_license_details()

        assert page.detail_labels["license_id"].text() == existing_license_id
        assert page.detail_labels["device"].text() == "POCO F6"
        assert page.detail_labels["fingerprint"].text() == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        assert page.detail_labels["device_info"].text() == "Xiaomi · POCO F6 · Android 16"
        assert page.device_table.columnCount() == 5
        assert page.device_table.item(0, 2).text() == "aaaaaaaaaaaaaaaa…"
        assert page.detail_labels["last_validated"].text() == "03/12/2026 14:20"
        assert not page.details_panel.isHidden()
        assert page.license_views.currentWidget() is page.details_page
        assert page.copy_license_id_button.isEnabled()
        page.branch_table.selectRow(0)
        page.device_table.selectRow(0)
        assert page.release_primary_device_button.isEnabled()
        assert not page.revoke_device_button.isEnabled()
        page.release_selected_primary_device()
        assert page.pending_inline_action[0] == "primary_device_release"
        assert page._active_action_dialog is not None
        assert page._active_action_dialog.isModal()
        assert not page.primary_release_controls.isHidden()
        assert page.primary_release_pin_input.echoMode() == QLineEdit.EchoMode.Password
        page.cancel_inline_action()
        assert page._active_action_dialog is None

        page.copy_license_id_button.click()

        assert QApplication.clipboard().text() == existing_license_id
        assert page.feedback_label.text() == "ID de licencia copiado al portapapeles."
        page.begin_inline_action(
            "device", "device-001", "Teléfono de prueba",
            "Indica el motivo para liberar este dispositivo.",
        )
        assert page._active_action_dialog is not None
        assert page._active_action_dialog.isModal()
        assert page.license_views.currentWidget() is page.details_page
        page.show_previous_license_view()
        assert page._active_action_dialog is None
        assert page.license_views.currentWidget() is page.details_page
        page.show_license_list()
        assert page.license_views.currentWidget() is page.license_list_page
        assert page.license_table.rowCount() == 2
    finally:
        page.close()



def test_existing_license_can_rotate_its_customer_key_in_the_same_screen(
    qapp: QApplication,
) -> None:
    license_id = "3471f739-d47d-4ad4-b9e3-6ccb5740a7c5"
    new_key = "ABCD-EFGH-JKLM-NPQR"
    client = Mock()
    client.list_products.return_value = [
        {
            "code": "eshokfix",
            "name": "eShokFix",
            "status": "active",
            "offline_grace_days": 7,
        }
    ]
    client.list_licenses.return_value = [
        {
            "id": license_id,
            "product_code": "eshokfix",
            "product_name": "eShokFix",
            "subject": "Prueba eShokFix",
            "status": "active",
            "active_activations": 0,
            "max_activations": 1,
            "issued_at": "2026-12-01T20:07:00+00:00",
            "expires_at": None,
        }
    ]
    client.reissue_license_key.return_value = {
        "id": license_id,
        "license_key": new_key,
    }

    page = LicenseManagerPage(client, "session-token", lambda: None)
    try:
        page.license_table.selectRow(0)
        assert page.reissue_key_button.isEnabled()

        page.show_reissue_key_form()
        assert not page.reissue_panel.isHidden()
        assert page.license_views.currentWidget() is page.reissue_page

        page.reissue_confirm_button.click()

        client.reissue_license_key.assert_called_once_with(
            "session-token",
            license_id,
        )
        assert page.activation_code_input.text() == f"ESHK-{new_key}"
        assert not page.activation_panel.isHidden()
        assert page.license_views.currentWidget() is page.activation_page
        assert page.reissue_panel.isHidden()
        assert "clave anterior quedó invalidada" in page.feedback_label.text()
    finally:
        page.close()



def test_license_overview_uses_compact_table_and_live_summary_metrics(
    qapp: QApplication,
) -> None:
    client = Mock()
    client.list_products.return_value = [
        {"code": "eshokfix", "name": "eShokFix", "status": "active"},
        {"code": "other", "name": "Other", "status": "disabled"},
    ]
    client.list_licenses.return_value = [
        {"id": "license-active", "product_code": "eshokfix", "product_name": "eShokFix",
         "subject": "Taller Norte", "status": "active", "active_branches": 1,
         "branch_limit": 2, "active_devices": 1, "devices_per_branch": 2,
         "issued_at": "2026-12-01T18:00:00+00:00", "expires_at": None},
        {"id": "license-expired", "product_code": "other", "product_name": "Other",
         "subject": "Taller Sur", "status": "expired", "active_activations": 0,
         "max_activations": 1, "issued_at": "2026-11-01T18:00:00+00:00",
         "expires_at": "2026-11-30T23:59:59+00:00"},
    ]

    page = LicenseManagerPage(client, "session-token", lambda: None)
    try:
        assert page.overview_metrics["total"].text() == "2"
        assert page.overview_metrics["active"].text() == "1"
        assert page.overview_metrics["attention"].text() == "1"
        assert page.overview_metrics["products"].text() == "1"
        assert page.overview_metrics["container"].parentWidget() is page
        assert not page.license_table.isColumnHidden(4)
        assert page.license_table.isColumnHidden(6)
        assert page.license_table.minimumHeight() >= 260
        assert (
            page.license_table.sizePolicy().verticalPolicy()
            == QSizePolicy.Policy.Expanding
        )
    finally:
        page.close()


def test_pending_device_registration_tab_shows_identity_and_copy_actions(
    qapp: QApplication,
) -> None:
    fingerprint = "a" * 64
    client = Mock()
    client.list_products.return_value = [
        {
            "code": "eshokfix",
            "name": "eShokFix",
            "status": "active",
            "offline_grace_days": 7,
        }
    ]
    client.list_licenses.return_value = []
    client.list_device_registrations.return_value = [
        {
            "registration_id": "registration-001",
            "device_code": "EQ-AAAAAAAAAA-AAAAAAAAAA",
            "installation_id": "install-001",
            "device_label": "POCO F6 Computech",
            "device_fingerprint": fingerprint,
            "device_metadata": {
                "manufacturer": "Xiaomi",
                "model": "POCO F6",
                "os_version": "Android 16",
                "sdk_int": "36",
                "app_version": "0.0.1.017",
            },
            "status": "pending",
            "created_at": "2026-12-04T12:00:00+00:00",
            "expires_at": "2027-01-03T12:00:00+00:00",
        }
    ]

    page = LicenseManagerPage(client, "session-token", lambda: None)
    try:
        assert page.tabs.count() == 3
        assert page.tabs.tabText(1) == "Dispositivos pendientes"
        assert page.pending_device_table.rowCount() == 1
        assert page.pending_device_table.item(0, 0).text() == "EQ-AAAAAAAAAA-AAAAAAAAAA"
        assert page.pending_device_table.item(0, 2).text() == "Xiaomi · POCO F6"
        assert page.pending_device_table.item(0, 3).text() == "Android 16"

        page.pending_device_table.selectRow(0)
        assert page.copy_pending_device_code_button.isEnabled()
        assert page.copy_pending_installation_button.isEnabled()
        assert page.reject_pending_device_button.isEnabled()

        page.copy_pending_device_code_button.click()
        assert QApplication.clipboard().text() == "EQ-AAAAAAAAAA-AAAAAAAAAA"

        page.copy_pending_installation_button.click()
        assert QApplication.clipboard().text() == "install-001"
    finally:
        page.close()
