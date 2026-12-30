from __future__ import annotations

import sys

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .admin_views import AuditPage, DashboardPage, LecturaPage, SettingsPage
from .background import run_background
from .client import APIError, AppManagerClient, AuthSession
from .config import Settings
from .licensing_page import LicenseManagerPage
from .updates_page import UpdatesPage


class DesktopWindow(QMainWindow):
    """Single-window administrative console for the Windows service."""

    def __init__(self) -> None:
        super().__init__()
        self.settings = Settings.from_env()
        host = f"[{self.settings.host}]" if ":" in self.settings.host else self.settings.host
        self.client = AppManagerClient(
            f"http://{host}:{self.settings.port}",
            timeout=2.5,
        )
        self.session: AuthSession | None = None
        self.dashboard_view: DashboardPage | None = None
        self.license_page: LicenseManagerPage | None = None
        self.audit_page: AuditPage | None = None
        self.lectura_page: LecturaPage | None = None
        self.settings_view: SettingsPage | None = None
        self.updates_view: UpdatesPage | None = None
        self.nav_buttons: dict[str, QPushButton] = {}
        self.current_section = "dashboard"

        self.setWindowTitle("eShok App Manager")
        self.setMinimumSize(1000, 660)
        self.resize(1180, 760)
        self.setStyleSheet(self._stylesheet())

        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)
        self.login_page = self._build_login_page()
        self.dashboard_page = self._build_workspace_page()
        # Keep this alias: the authenticated application is the persistent
        # workspace shell, and the inner stack changes its current section.
        self.workspace_page = self.dashboard_page
        self.stack.addWidget(self.login_page)
        self.stack.addWidget(self.workspace_page)
        self.stack.setCurrentWidget(self.login_page)

        self.refresh_timer = QTimer(self)
        self.refresh_timer.setInterval(15000)
        self.refresh_timer.timeout.connect(self._refresh_visible_section)

    @staticmethod
    def _stylesheet() -> str:
        return """
        QMainWindow, QWidget#appBackground {
            background: #F5F3F8;
            color: #252033;
            font-family: "Segoe UI";
            font-size: 9pt;
        }
        QLabel#brandMark {
            color: #6C4AB6;
            font-size: 16pt;
            font-weight: 800;
        }
        QLabel#pageTitle {
            color: #211A31;
            font-size: 21pt;
            font-weight: 750;
        }
        QLabel#sectionTitle {
            color: #292238;
            font-size: 11pt;
            font-weight: 700;
        }
        QLabel#mutedText, QLabel#cardCaption {
            color: #777184;
        }
        QFrame#loginCard, QFrame#topBar, QFrame#adminCard, QFrame#adminMetricCard {
            background: #FFFFFF;
            border: 1px solid #E8E2F0;
            border-radius: 13px;
        }
        QFrame#sidebar {
            background: #FFFFFF;
            border: 1px solid #E8E2F0;
        }
        QFrame#remoteStatusBar {
            background: #FBFAFD;
            border-bottom: 1px solid #E8E2F0;
        }
        QPushButton {
            border: 1px solid #DDD6E8;
            border-radius: 8px;
            padding: 9px 13px;
            background: #FFFFFF;
            color: #473B5D;
            font-weight: 650;
        }
        QPushButton:hover { background: #F3EFF9; }
        QPushButton:disabled {
            color: #A9A3B1;
            background: #F0EEF3;
        }
        QPushButton#primaryButton {
            background: #6C4AB6;
            border: 1px solid #6C4AB6;
            color: #FFFFFF;
        }
        QPushButton#primaryButton:hover { background: #593A9C; }
        QPushButton#navButton {
            text-align: left;
            border: 0;
            border-radius: 8px;
            padding: 12px 15px;
            background: transparent;
            color: #433A50;
            font-weight: 550;
        }
        QPushButton#navButton:hover { background: #F3EFF9; }
        QPushButton#navButton[selected="true"] {
            background: #EEE8F7;
            color: #56399A;
            font-weight: 750;
        }
        QLabel#statusPill {
            color: #276749;
            background: #E7F5ED;
            border-radius: 12px;
            padding: 7px 12px;
            font-weight: 750;
        }
        QLabel#statusWarning {
            color: #8B5A12;
            background: #FFF3D9;
            border-radius: 12px;
            padding: 7px 12px;
            font-weight: 750;
        }
        QLabel#metricValue {
            color: #251D35;
            font-size: 23pt;
            font-weight: 750;
        }
        QLabel#metricCaption {
            color: #756A81;
            font-size: 8pt;
            font-weight: 750;
            letter-spacing: 0.4px;
        }
        QLabel#errorText { color: #A22B37; }
        QLineEdit {
            background: #FFFFFF;
            border: 1px solid #DCD5E7;
            border-radius: 8px;
            padding: 9px 10px;
            color: #252033;
            selection-background-color: #6C4AB6;
        }
        QLineEdit:focus {
            border: 2px solid #8C70C8;
            padding: 8px 9px;
        }
        QComboBox, QDateEdit, QSpinBox {
            background: #FFFFFF;
            border: 1px solid #DCD5E7;
            border-radius: 8px;
            padding: 7px 9px;
            color: #252033;
        }
        QTableWidget {
            background: #FFFFFF;
            alternate-background-color: #F8F6FB;
            border: 1px solid #E8E2EF;
            border-radius: 10px;
            gridline-color: #EEEAF3;
            selection-background-color: #E8E0F3;
            selection-color: #30253E;
        }
        QTableWidget::item { padding: 6px; }
        QHeaderView::section {
            background: #F5F1FA;
            color: #59496F;
            border: 0;
            border-bottom: 1px solid #E8E2EF;
            padding: 8px 7px;
            font-weight: 700;
        }
        QTabWidget::pane {
            border: 1px solid #E8E2F0;
            border-radius: 10px;
            background: #FFFFFF;
        }
        QTabBar::tab {
            background: #EEEAF4;
            color: #59496F;
            border: 0;
            padding: 9px 15px;
            margin-right: 3px;
            border-top-left-radius: 7px;
            border-top-right-radius: 7px;
            font-weight: 650;
        }
        QTabBar::tab:selected { background: #FFFFFF; }
        """

    def _build_login_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("appBackground")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(28, 28, 28, 28)
        outer.addStretch(1)

        center = QHBoxLayout()
        center.addStretch(1)
        card = QFrame()
        card.setObjectName("loginCard")
        card.setMaximumWidth(440)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(34, 32, 34, 32)
        card_layout.setSpacing(13)

        brand = QLabel("eShok")
        brand.setObjectName("brandMark")
        title = QLabel("App Manager")
        title.setObjectName("pageTitle")
        subtitle = QLabel("Centro de administración local")
        subtitle.setObjectName("mutedText")
        self.login_status = QLabel(
            f"Conectando con el servicio en {self.settings.host}:{self.settings.port}"
        )
        self.login_status.setObjectName("mutedText")
        self.login_status.setWordWrap(True)

        username_label = QLabel("Usuario")
        self.username_input = QLineEdit("admin")
        self.username_input.setPlaceholderText("Usuario administrador")
        self.username_input.setClearButtonEnabled(True)

        pin_label = QLabel("PIN de administrador")
        self.pin_input = QLineEdit()
        self.pin_input.setPlaceholderText("Introduce tu PIN de 6 dígitos")
        self.pin_input.setMaxLength(6)
        self.pin_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.pin_input.setInputMethodHints(Qt.InputMethodHint.ImhDigitsOnly)

        self.login_error = QLabel("")
        self.login_error.setObjectName("errorText")
        self.login_error.setWordWrap(True)

        self.login_button = QPushButton("Iniciar sesión")
        self.login_button.setObjectName("primaryButton")
        self.login_button.setDefault(True)
        self.login_button.clicked.connect(self.handle_login)
        self.pin_input.returnPressed.connect(self.handle_login)

        card_layout.addWidget(brand)
        card_layout.addWidget(title)
        card_layout.addWidget(subtitle)
        card_layout.addSpacing(8)
        card_layout.addWidget(username_label)
        card_layout.addWidget(self.username_input)
        card_layout.addWidget(pin_label)
        card_layout.addWidget(self.pin_input)
        card_layout.addWidget(self.login_error)
        card_layout.addSpacing(3)
        card_layout.addWidget(self.login_button)
        card_layout.addSpacing(7)
        card_layout.addWidget(self.login_status)

        center.addWidget(card)
        center.addStretch(1)
        outer.addLayout(center)
        outer.addStretch(1)

        footer = QLabel("El servicio, las licencias y los datos permanecen en esta PC.")
        footer.setObjectName("mutedText")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        outer.addWidget(footer)
        return page

    def _build_workspace_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("appBackground")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        header = QFrame()
        header.setObjectName("topBar")
        header.setFixedHeight(68)
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(22, 8, 20, 8)
        brand = QLabel("eShok")
        brand.setObjectName("brandMark")
        brand_subtitle = QVBoxLayout()
        brand_title = QLabel("APP MANAGER")
        brand_title.setObjectName("sectionTitle")
        brand_hint = QLabel("Centro de administración local")
        brand_hint.setObjectName("mutedText")
        brand_subtitle.addWidget(brand_title)
        brand_subtitle.addWidget(brand_hint)
        header_layout.addWidget(brand)
        header_layout.addSpacing(5)
        header_layout.addLayout(brand_subtitle)
        header_layout.addStretch(1)
        self.status_pill = QLabel("CONSULTANDO")
        self.status_pill.setObjectName("statusWarning")
        self.header_user = QLabel("Administrador: —")
        self.header_user.setObjectName("mutedText")
        self.refresh_button = QPushButton("Actualizar")
        self.refresh_button.clicked.connect(self.refresh_current_page)
        self.logout_button = QPushButton("Cerrar sesión")
        self.logout_button.clicked.connect(self.handle_logout)
        header_layout.addWidget(self.status_pill)
        header_layout.addWidget(self.header_user)
        header_layout.addWidget(self.refresh_button)
        header_layout.addWidget(self.logout_button)
        outer.addWidget(header)

        # Keep the public mobile gateway address visible across every section.
        # The admin API remains local; only this restricted HTTPS origin is shown.
        remote_bar = QFrame()
        remote_bar.setObjectName("remoteStatusBar")
        remote_layout = QHBoxLayout(remote_bar)
        remote_layout.setContentsMargins(22, 7, 20, 7)
        remote_layout.setSpacing(10)
        remote_caption = QLabel("GATEWAY HTTPS")
        remote_caption.setObjectName("mutedText")
        remote_caption.setStyleSheet("font-size: 8pt; font-weight: 750; letter-spacing: 0.5px;")
        self.remote_url_label = QLabel("Consultando dirección pública…")
        self.remote_url_label.setObjectName("mutedText")
        self.remote_url_label.setMinimumWidth(0)
        self.remote_url_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.remote_url_label.setToolTip("Dirección HTTPS del gateway restringido para eShokFix Mobile")
        self.remote_copy_button = QPushButton("Copiar URL")
        self.remote_copy_button.setEnabled(False)
        self.remote_copy_button.clicked.connect(self.copy_remote_gateway_url)
        remote_layout.addWidget(remote_caption)
        remote_layout.addWidget(self.remote_url_label, 1)
        remote_layout.addWidget(self.remote_copy_button)
        outer.addWidget(remote_bar)

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(205)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(10, 18, 10, 12)
        sidebar_layout.setSpacing(4)
        sidebar_title = QLabel("ADMINISTRACIÓN")
        sidebar_title.setObjectName("mutedText")
        sidebar_title.setStyleSheet("font-size: 8pt; font-weight: 750; letter-spacing: 0.6px;")
        sidebar_layout.addWidget(sidebar_title)
        sidebar_layout.addSpacing(8)
        for key, label in (
            ("dashboard", "Resumen"),
            ("licenses", "Licencias"),
            ("updates", "Actualizaciones"),
            ("lectura", "Lectura eShok"),
            ("events", "Auditoría"),
            ("settings", "Configuración"),
        ):
            button = QPushButton(label)
            button.setObjectName("navButton")
            button.setProperty("selected", key == "dashboard")
            button.clicked.connect(lambda _checked=False, selected=key: self.show_section(selected))
            sidebar_layout.addWidget(button)
            self.nav_buttons[key] = button
        sidebar_layout.addStretch(1)
        divider = QFrame()
        divider.setFrameShape(QFrame.Shape.HLine)
        divider.setStyleSheet("color: #E8E2F0;")
        sidebar_layout.addWidget(divider)
        self.sidebar_account = QLabel("Cuenta: —")
        self.sidebar_account.setObjectName("mutedText")
        sidebar_layout.addWidget(self.sidebar_account)
        self.sidebar_version = QLabel(f"Versión {__import__('eshok_app_manager').__version__}")
        self.sidebar_version.setObjectName("mutedText")
        sidebar_layout.addWidget(self.sidebar_version)

        self.workspace_content = QStackedWidget()
        self.workspace_content.setObjectName("workspaceContent")
        body.addWidget(sidebar)
        body.addWidget(self.workspace_content, 1)
        body_widget = QWidget()
        body_widget.setLayout(body)
        outer.addWidget(body_widget, 1)

        footer = QLabel(
            "eShok Tech · Administración central de licencias · Las operaciones quedan registradas"
        )
        footer.setObjectName("mutedText")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer.setFixedHeight(25)
        outer.addWidget(footer)
        return page

    def _clear_workspace_views(self) -> None:
        while self.workspace_content.count():
            widget = self.workspace_content.widget(0)
            self.workspace_content.removeWidget(widget)
            widget.deleteLater()
        self.dashboard_view = None
        self.license_page = None
        self.audit_page = None
        self.lectura_page = None
        self.settings_view = None
        self.updates_view = None

    def _build_workspace_views(self) -> None:
        if self.session is None:
            return
        self._clear_workspace_views()
        username = self.session.username
        self.header_user.setText(f"Administrador: {username}")
        self.sidebar_account.setText(f"Cuenta: {username}")

        # Build only the first screen after login. Other sections are created
        # when opened, so their initial data requests cannot delay sign-in.
        self.dashboard_view = DashboardPage(
            self.client,
            self.session.access_token,
            username,
            self._open_licenses_from_dashboard,
            self.workspace_content,
        )
        self.workspace_content.addWidget(self.dashboard_view)
        self.current_section = "dashboard"
        self.workspace_content.setCurrentWidget(self.dashboard_view)
        for key, button in self.nav_buttons.items():
            selected = key == "dashboard"
            button.setProperty("selected", selected)
            button.style().unpolish(button)
            button.style().polish(button)

    def _ensure_workspace_view(self, section: str) -> QWidget | None:
        if self.session is None:
            return None
        token = self.session.access_token
        username = self.session.username
        if section == "dashboard":
            return self.dashboard_view
        if section == "licenses" and self.license_page is None:
            self.license_page = LicenseManagerPage(
                self.client, token, self.show_dashboard, self.workspace_content
            )
            self.workspace_content.addWidget(self.license_page)
        elif section == "lectura" and self.lectura_page is None:
            self.lectura_page = LecturaPage(
                self.client, token, self.workspace_content
            )
            self.workspace_content.addWidget(self.lectura_page)
        elif section == "events" and self.audit_page is None:
            self.audit_page = AuditPage(
                self.client, token, self.workspace_content
            )
            self.workspace_content.addWidget(self.audit_page)
        elif section == "settings" and self.settings_view is None:
            self.settings_view = SettingsPage(
                self.client,
                token,
                username,
                self.client.base_url,
                str(self.settings.data_dir),
                self._pin_changed,
                self.workspace_content,
            )
            self.workspace_content.addWidget(self.settings_view)
        elif section == "updates" and self.updates_view is None:
            self.updates_view = UpdatesPage(
                self.client, token, self.workspace_content
            )
            self.workspace_content.addWidget(self.updates_view)
        return {
            "licenses": self.license_page,
            "lectura": self.lectura_page,
            "events": self.audit_page,
            "settings": self.settings_view,
            "updates": self.updates_view,
        }.get(section)

    def show_section(self, section: str) -> None:
        if self.session is None:
            return
        page = self._ensure_workspace_view(section)
        if page is None:
            return
        if self.license_page is not None and section != "licenses":
            self.license_page.hide_activation_code()
        self.current_section = section
        self.workspace_content.setCurrentWidget(page)
        for key, button in self.nav_buttons.items():
            selected = key == section
            button.setProperty("selected", selected)
            button.style().unpolish(button)
            button.style().polish(button)
        if section == "dashboard":
            self.refresh_dashboard()
        elif section == "licenses" and self.license_page is not None:
            self.license_page.refresh_all(silent=True)
        elif section == "lectura" and self.lectura_page is not None:
            self.lectura_page.refresh()
        elif section == "events" and self.audit_page is not None:
            self.audit_page.refresh()
        elif section == "updates" and self.updates_view is not None:
            self.updates_view.refresh()

    def show_dashboard(self) -> None:
        self.show_section("dashboard")

    def open_license_manager(self) -> None:
        self.show_section("licenses")

    def _open_licenses_from_dashboard(self, create: bool = False) -> None:
        self.show_section("licenses")
        if create and self.license_page is not None:
            self.license_page.toggle_issue_form()

    def show_audit(self) -> None:
        self.show_section("events")

    def show_settings(self) -> None:
        self.show_section("settings")

    def handle_login(self) -> None:
        if not self.login_button.isEnabled():
            return
        username = self.username_input.text().strip()
        pin = self.pin_input.text()
        if not username:
            self.login_error.setText("Introduce tu nombre de usuario.")
            self.username_input.setFocus()
            return
        if len(pin) != 6 or not pin.isdigit():
            self.login_error.setText("El PIN debe contener exactamente 6 dígitos.")
            self.pin_input.setFocus()
            return

        self.login_button.setEnabled(False)
        self.login_button.setText("Verificando…")
        self.login_error.clear()
        self.login_status.setText("Verificando acceso con el servicio local…")

        def login_succeeded(session: AuthSession) -> None:
            self.session = session
            self.pin_input.clear()
            self.login_button.setEnabled(True)
            self.login_button.setText("Iniciar sesión")
            self._build_workspace_views()
            self.stack.setCurrentWidget(self.workspace_page)
            self.refresh_timer.start()
            self.refresh_dashboard()

        def login_failed(exc: Exception) -> None:
            self.session = None
            self.pin_input.clear()
            self.login_button.setEnabled(True)
            self.login_button.setText("Iniciar sesión")
            self.login_error.setText(str(exc))
            self.login_status.setText(
                "Servicio local no disponible"
                if not isinstance(exc, APIError) or exc.status_code is None
                else "No fue posible iniciar sesión"
            )

        run_background(self, lambda: self.client.login(username, pin), login_succeeded, login_failed)

    def _refresh_visible_section(self) -> None:
        if self.current_section == "lectura" and self.lectura_page is not None:
            self.lectura_page.refresh()
        elif self.current_section == "dashboard":
            self.refresh_dashboard()

    def refresh_current_page(self) -> None:
        if self.current_section == "dashboard":
            self.refresh_dashboard()
        elif self.current_section == "licenses" and self.license_page is not None:
            self.license_page.refresh_all()
        elif self.current_section == "lectura" and self.lectura_page is not None:
            self.lectura_page.refresh()
        elif self.current_section == "events" and self.audit_page is not None:
            self.audit_page.refresh()
        elif self.current_section == "settings" and self.settings_view is not None:
            self.settings_view.test_connection()
        elif self.current_section == "updates" and self.updates_view is not None:
            self.updates_view.refresh()

    def refresh_dashboard(self) -> None:
        if self.session is None:
            return
        token = self.session.access_token
        self.refresh_button.setEnabled(False)

        def load_dashboard() -> tuple[dict, dict]:
            status = self.client.server_status(token)
            dashboard = self.client.admin_dashboard(token)
            return status, dashboard

        def loaded(result: tuple[dict, dict]) -> None:
            status, dashboard = result
            self._apply_server_status(status)
            if self.dashboard_view is not None:
                self.dashboard_view.apply_data(dashboard)
            self.refresh_button.setEnabled(True)

        def failed(exc: Exception) -> None:
            self.remote_url_label.setText("No se pudo consultar la URL HTTPS del gateway.")
            self.remote_copy_button.setEnabled(False)
            if isinstance(exc, APIError) and exc.status_code == 401:
                self._return_to_login("La sesión venció. Inicia sesión nuevamente.")
                return
            self.status_pill.setText("SIN RESPUESTA")
            self.status_pill.setObjectName("statusWarning")
            self.status_pill.style().unpolish(self.status_pill)
            self.status_pill.style().polish(self.status_pill)
            if self.dashboard_view is not None:
                self.dashboard_view.error_label.setText(str(exc))
            self.refresh_button.setEnabled(True)

        run_background(self, load_dashboard, loaded, failed)

    def _apply_server_status(self, status: dict) -> None:
        service_state = str(status.get("status", "unknown")).upper()
        self.status_pill.setText("EN LÍNEA" if service_state == "RUNNING" else service_state)
        self.status_pill.setObjectName(
            "statusPill" if service_state == "RUNNING" else "statusWarning"
        )
        self.status_pill.style().unpolish(self.status_pill)
        self.status_pill.style().polish(self.status_pill)
        remote_gateway = status.get("remote_gateway")
        remote_url = (
            str(remote_gateway.get("url") or "").strip()
            if isinstance(remote_gateway, dict)
            else ""
        )
        self.remote_url_label.setText(
            remote_url or "Sin URL HTTPS configurada. Activa la conexión remota en Configuración."
        )
        self.remote_url_label.setToolTip(remote_url or "Gateway remoto no configurado")
        self.remote_copy_button.setEnabled(bool(remote_url))

    def copy_remote_gateway_url(self) -> None:
        value = self.remote_url_label.text().strip()
        if value.startswith("https://"):
            QApplication.clipboard().setText(value)
            self.remote_copy_button.setText("Copiada")
            QTimer.singleShot(1800, lambda: self.remote_copy_button.setText("Copiar URL"))

    def _pin_changed(self) -> None:
        self._return_to_login("PIN actualizado. Inicia sesión nuevamente.")

    def handle_logout(self) -> None:
        token = self.session.access_token if self.session else None
        self.session = None
        self.refresh_timer.stop()
        if token:
            try:
                self.client.logout(token)
            except APIError:
                pass
        self._return_to_login("Sesión cerrada.")

    def _return_to_login(self, message: str) -> None:
        self.refresh_timer.stop()
        self.session = None
        self._clear_workspace_views()
        self.pin_input.clear()
        self.login_error.setText(message)
        self.login_status.setText(
            f"Servicio local: {self.settings.host}:{self.settings.port}"
        )
        self.stack.setCurrentWidget(self.login_page)
        self.pin_input.setFocus()

    def closeEvent(self, event) -> None:
        token = self.session.access_token if self.session else None
        self.refresh_timer.stop()
        self.session = None
        if token:
            try:
                self.client.logout(token)
            except APIError:
                pass
        event.accept()


def main() -> None:
    app = QApplication(sys.argv)
    try:
        window = DesktopWindow()
    except (ValueError, OSError) as exc:
        QMessageBox.critical(None, "eShok App Manager", str(exc))
        raise SystemExit(1) from exc
    window.show()
    raise SystemExit(app.exec())
