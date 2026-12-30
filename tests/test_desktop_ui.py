from __future__ import annotations

from datetime import datetime
from unittest.mock import Mock

import pytest
from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication, QLineEdit, QSizePolicy

from eshok_app_manager.admin_views import LecturaPage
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


def wait_until(qapp: QApplication, predicate, timeout_ms: int = 5000) -> None:
    if predicate():
        return
    loop = QEventLoop()
    poll = QTimer()
    deadline = QTimer()
    poll.setInterval(10)
    poll.timeout.connect(lambda: loop.quit() if predicate() else None)
    deadline.setSingleShot(True)
    deadline.timeout.connect(loop.quit)
    poll.start()
    deadline.start(timeout_ms)
    loop.exec()
    poll.stop()
    deadline.stop()
    assert predicate(), "La operación de interfaz no terminó dentro del tiempo esperado."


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
    window.client.lectura_overview = Mock(
        return_value={
            "total_operations": 1,
            "server_cursor": 1,
            "active_licenses": 1,
            "conflicts": 0,
            "last_operation_at": "2026-12-05T19:00:00+00:00",
            "server_time": "2026-12-05T19:00:01+00:00",
            "licenses": [
                {
                    "license_id": "license-multi",
                    "organization_id": "organization-computech",
                    "subject": "Computech",
                    "product_name": "eShokFix",
                    "branch_limit": 4,
                    "devices_per_branch": 3,
                    "active_branches": 2,
                    "active_devices": 2,
                    "operation_count": 1,
                    "server_cursor": 1,
                    "last_operation_at": "2026-12-05T19:00:00+00:00",
                    "license_status": "active",
                    "revoked_at": None,
                },
                {
                    "license_id": "license-single",
                    "organization_id": "organization-single",
                    "subject": "Licencia individual",
                    "product_name": "eShokFix",
                    "branch_limit": 1,
                    "devices_per_branch": 1,
                    "active_branches": 1,
                    "active_devices": 1,
                    "operation_count": 1,
                    "server_cursor": 1,
                    "last_operation_at": "2026-12-05T19:00:00+00:00",
                    "license_status": "active",
                    "revoked_at": None,
                },
            ],
            "devices": [
                {
                    "device_id": "device-1",
                    "license_id": "license-multi",
                    "device_label": "Principal",
                    "branch_name": "Principal",
                    "branch_status": "active",
                    "connection_state": "online",
                    "acknowledged_cursor": 1,
                    "server_cursor": 1,
                    "pending_changes": 0,
                    "last_push_at": "2026-12-05T19:00:00+00:00",
                    "last_pull_at": "2026-12-05T19:00:01+00:00",
                },
                {
                    "device_id": "device-revoked",
                    "license_id": "license-multi",
                    "device_label": "Teléfono retirado",
                    "branch_name": "Principal",
                    "branch_status": "active",
                    "revoked_at": "2026-12-05T19:00:00+00:00",
                    "connection_state": "revoked",
                    "acknowledged_cursor": 0,
                    "server_cursor": 1,
                    "pending_changes": 1,
                },
            ],
        }
    )
    window.client.list_lectura_operations = Mock(
        return_value=[
            {
                "sequence": 1,
                "created_at": "2026-12-05T19:00:00+00:00",
                "subject": "Computech",
                "branch_name": "Principal",
                "device_label": "Principal",
                "entity_type": "crm.client",
                "entity_id": "client-1",
                "action": "upsert",
                "conflict_with_sequence": None,
            },
        ]
    )
    window.client.list_products = Mock(return_value=[])
    window.client.list_licenses = Mock(return_value=[])
    window.client.list_update_releases = Mock(return_value=[])
    window.client.list_source_update_releases = Mock(return_value=[])
    window.client.list_update_targets = Mock(
        return_value={"licenses": [], "devices": [], "groups": []}
    )
    window.client.list_update_assignments = Mock(return_value=[])
    window.client.logout = Mock()

    window.pin_input.setText("001234")
    window.handle_login()

    wait_until(
        qapp,
        lambda: window.session == session
        and window.status_pill.text() == "EN LÍNEA"
        and window.dashboard_view.metric_values["available"].text() == "1",
    )
    assert window.stack.currentWidget() is window.workspace_page
    assert window.current_section == "dashboard"
    assert window.dashboard_view.metric_values["activated"].text() == "2"
    assert window.dashboard_view.metric_values["products"].text() == "2"
    # Login creates only the initial dashboard; other sections stay unloaded.
    assert window.audit_page is None
    assert window.lectura_page is None
    assert window.settings_view is None
    assert window.updates_view is None
    assert set(window.nav_buttons) == {"dashboard", "licenses", "updates", "lectura", "events", "settings"}

    window.show_section("licenses")
    assert window.workspace_content.currentWidget() is window.license_page
    window.show_section("lectura")
    assert window.workspace_content.currentWidget() is window.lectura_page
    assert window.lectura_page.companies_table.rowCount() == 2
    assert window.lectura_page.list_metric_values["companies"].text() == "2"
    assert window.lectura_page.companies_table.item(1, 0).text() == "Licencia individual"
    window.lectura_page.open_company("license-multi")
    assert window.lectura_page.metric_values["operations"].text() == "1"
    assert window.lectura_page.devices_table.rowCount() == 1
    assert window.lectura_page.operations_table.rowCount() == 1
    assert "1 dispositivo(s) revocado(s)" in window.lectura_page.revoked_history_label.text()
    window.show_section("events")
    assert window.workspace_content.currentWidget() is window.audit_page
    window.show_section("settings")
    assert window.workspace_content.currentWidget() is window.settings_view
    window.show_section("updates")
    assert window.workspace_content.currentWidget() is window.updates_view
    wait_until(qapp, lambda: window.client.list_update_releases.called)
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

    wait_until(
        qapp,
        lambda: window.session is None
        and window.stack.currentWidget() is window.login_page
        and window.login_error.text()
        == "La sesión venció. Inicia sesión nuevamente.",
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
        assert page.license_table.item(0, 9).text() == new_license_id
        assert page.license_table.item(1, 9).text() == existing_license_id
        assert page.license_table.item(1, 9).toolTip() == existing_license_id

        page.license_table.selectRow(1)
        page.show_license_details()

        assert page.detail_labels["license_id"].text() == existing_license_id
        assert page.detail_labels["device"].text() == "POCO F6"
        assert page.detail_labels["fingerprint"].text() == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        assert page.detail_labels["device_info"].text() == "Xiaomi · POCO F6 · Android 16"
        assert page.device_table.columnCount() == 5
        assert page.device_table.item(0, 2).text() == "aaaaaaaaaaaaaaaa…"
        expected_last_validated = datetime.fromisoformat(
            "2026-12-03T14:20:00+00:00"
        ).astimezone().strftime("%d/%m/%Y %H:%M")
        assert page.detail_labels["last_validated"].text() == expected_last_validated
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
        assert not page.license_table.isColumnHidden(5)
        assert page.license_table.isColumnHidden(9)
        assert page.license_table.minimumHeight() >= 260
        assert (
            page.license_table.sizePolicy().verticalPolicy()
            == QSizePolicy.Policy.Expanding
        )
    finally:
        page.close()


def test_commercial_license_dialog_has_editable_presets_and_protects_computech(
    qapp: QApplication,
) -> None:
    client = Mock()
    client.list_products.return_value = [
        {
            "code": "eshokfix",
            "name": "eShokFix",
            "status": "active",
            "offline_grace_days": 7,
        }
    ]
    client.list_license_profiles.return_value = [
        {
            "id": "preset-individual",
            "product_code": "eshokfix",
            "product_name": "eShokFix",
            "code": "eshok",
            "name": "Licencia eShok",
            "license_mode": "single_device",
            "max_branches": 1,
            "max_devices_total": 1,
            "max_devices_per_branch": 1,
            "permissions": ["use", "updates"],
            "features": [],
            "status": "active",
        },
        {
            "id": "preset-business",
            "product_code": "eshokfix",
            "product_name": "eShokFix",
            "code": "eshok-empresarial",
            "name": "Licencia eShok Empresarial",
            "license_mode": "multi_branch",
            "max_branches": 2,
            "max_devices_total": 2,
            "max_devices_per_branch": 1,
            "permissions": ["use", "updates"],
            "features": ["lectura.sync"],
            "status": "active",
        },
        {
            "id": "preset-experience",
            "product_code": "eshokfix",
            "product_name": "eShokFix",
            "code": "eshok-experience",
            "name": "eShok Experience",
            "license_mode": "multi_branch",
            "max_branches": 2,
            "max_devices_total": 2,
            "max_devices_per_branch": 1,
            "permissions": ["use", "updates"],
            "features": ["experience", "lectura.sync"],
            "status": "active",
        },
        {
            "id": "computech-preserved",
            "product_code": "eshokfix",
            "product_name": "eShokFix",
            "code": "legacy-computech",
            "name": "Configuración preservada · Computech",
            "license_mode": "multi_device",
            "max_branches": 1,
            "max_devices_total": 2,
            "max_devices_per_branch": 2,
            "permissions": ["use", "updates"],
            "features": ["lectura.sync"],
            "status": "active",
        },
    ]
    client.list_licenses.return_value = []

    page = LicenseManagerPage(client, "session-token", lambda: None)
    try:
        assert page.tabs.count() == 3
        assert [page.tabs.tabText(i) for i in range(page.tabs.count())] == [
            "Licencias", "Perfiles", "Productos"
        ]
        assert page.profiles_table.rowCount() == 4
        assert [page.profiles_table.item(row, 0).text() for row in range(3)] == [
            "Licencia eShok",
            "Licencia eShok Empresarial",
            "eShok Experience",
        ]
        assert page.profiles_table.item(3, 0).text() == "Configuración preservada · Computech"
        assert page.profiles_table.item(3, 6).text() == "Preservada · solo lectura"
        assert not hasattr(page, "profile_new_button")
        assert not hasattr(page, "profile_edit_button")

        assert page.issue_type_input.currentData() == "predefined"
        assert page.issue_profile_input.count() == 3
        assert page.issue_profile_input.currentText() == "Licencia eShok"
        assert page.issue_branch_limit_input.value() == 1
        assert page.issue_devices_per_branch_input.value() == 1
        assert page.issue_permission_use_input.isChecked()
        assert page.issue_permission_updates_input.isChecked()
        assert not page.issue_feature_sync_input.isChecked()

        page.issue_profile_input.setCurrentIndex(1)
        assert page.issue_branch_limit_input.value() == 2
        assert page.issue_devices_per_branch_input.value() == 1
        assert page.issue_feature_sync_input.isChecked()

        # The prefilled limits remain editable before issue.
        page.issue_devices_per_branch_input.setValue(2)
        assert page.issue_total_devices_label.text() == "Dispositivos totales: 4"

        page.issue_type_input.setCurrentIndex(1)
        assert page.issue_branch_limit_input.value() == 0
        assert page.issue_devices_per_branch_input.value() == 0
        assert not page.issue_permission_use_input.isChecked()
        assert not page.issue_permission_updates_input.isChecked()
        assert not page.issue_feature_sync_input.isChecked()
        assert not page.issue_feature_experience_input.isChecked()
        assert not page.issue_expiry_enabled_input.isChecked()

        # Return to a preset and validate that a missing phone EQ is rejected.
        page.issue_type_input.setCurrentIndex(0)
        page.issue_profile_input.setCurrentIndex(0)
        page.issue_subject_input.setText("Computech test")
        page.issue_device_code_input.clear()
        page.issue_payment_confirmed_input.setChecked(True)
        page.issue_license()
        client.create_license.assert_not_called()
        assert "ID EQ" in page.issue_form_error.text()
    finally:
        page.close()


def test_lectura_monitor_shows_active_licenses_before_first_sync_and_single_branch(
    qapp: QApplication,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    window = create_window(monkeypatch, tmp_path)
    page = LecturaPage(window.client, "session-token")
    page.client.lectura_overview = Mock(return_value={
        "total_operations": 14,
        "server_cursor": 14,
        "active_licenses": 3,
        "conflicts": 0,
        "last_operation_at": "2026-12-07T12:00:00+00:00",
        "server_time": "2026-12-07T12:00:01+00:00",
        "licenses": [
            {
                "license_id": "multi-active",
                "organization_id": "org-a",
                "subject": "Computech",
                "branch_limit": 4,
                "active_branches": 2,
                "active_devices": 3,
                "operation_count": 8,
                "license_status": "active",
            },
            {
                "license_id": "single",
                "organization_id": "org-b",
                "subject": "Licencia individual",
                "branch_limit": 1,
                "active_branches": 1,
                "active_devices": 1,
                "operation_count": 2,
                "license_status": "active",
            },
            {
                "license_id": "waiting",
                "organization_id": "org-c",
                "subject": "Sucursal sin primer envío",
                "branch_limit": 4,
                "active_branches": 2,
                "active_devices": 2,
                "operation_count": 0,
                "license_status": "active",
            },
            {
                "license_id": "empty",
                "organization_id": "org-d",
                "subject": "Empresa sin dispositivos",
                "branch_limit": 2,
                "active_branches": 1,
                "active_devices": 0,
                "operation_count": 0,
                "license_status": "active",
            },
            {
                "license_id": "revoked",
                "organization_id": "org-e",
                "subject": "Empresa revocada",
                "branch_limit": 4,
                "active_branches": 0,
                "active_devices": 0,
                "operation_count": 4,
                "license_status": "revoked",
                "revoked_at": "2026-12-07T11:00:00+00:00",
            },
        ],
        "devices": [
            {
                "license_id": "multi-active",
                "device_id": "device-a",
                "branch_status": "active",
                "connection_state": "online",
            },
            {
                "license_id": "single",
                "device_id": "device-b",
                "branch_status": "active",
                "connection_state": "idle",
            },
            {
                "license_id": "waiting",
                "device_id": "device-c",
                "branch_status": "active",
                "connection_state": "idle",
            },
        ],
    })
    try:
        page.refresh()
        assert page.companies_table.rowCount() == 4
        assert [
            page.companies_table.item(row, 0).text()
            for row in range(page.companies_table.rowCount())
        ] == [
            "Computech",
            "Licencia individual",
            "Sucursal sin primer envío",
            "Empresa sin dispositivos",
        ]
        assert page.companies_table.item(0, 5).text() == "ACTIVIDAD RECIENTE"
        assert page.companies_table.item(1, 5).text() == "CON HISTORIAL"
        assert page.companies_table.item(2, 5).text() == "SIN OPERACIONES"
        assert page.companies_table.item(3, 5).text() == "SIN DISPOSITIVOS"
        assert page.list_metric_values["companies"].text() == "4"
        assert page.list_metric_values["branches"].text() == "6"
        assert page.list_metric_values["devices"].text() == "6"
        assert page.list_metric_values["operations"].text() == "14"
        assert "esperando su primera operación" in page.list_feedback.text()
    finally:
        window.close()


def test_license_creation_is_embedded_and_commercial_label_is_not_a_window(
    qapp: QApplication,
) -> None:
    client = Mock()
    client.list_products.return_value = [
        {
            "code": "eshokfix",
            "name": "eShokFix",
            "status": "active",
            "offline_grace_days": 7,
        }
    ]
    client.list_license_profiles.return_value = []
    client.list_licenses.return_value = []

    page = LicenseManagerPage(client, "session-token", lambda: None)
    try:
        assert page.license_views.indexOf(page.issue_form_page) >= 0
        assert page.issue_profile_label.parentWidget() is not None
        assert not page.issue_profile_label.isWindow()
        assert not hasattr(page, "issue_dialog")

        page.toggle_issue_form()
        assert page.license_views.currentWidget() is page.issue_form_page

        page.show_license_list()
        assert page.license_views.currentWidget() is page.license_list_page
    finally:
        page.close()
