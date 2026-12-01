from __future__ import annotations

import sys
from datetime import datetime

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGridLayout,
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

from .client import APIError, AppManagerClient, AuthSession
from .config import Settings
from .licensing_page import LicenseManagerPage


class DesktopWindow(QMainWindow):
    """Desktop console for the already-running Windows service."""

    def __init__(self) -> None:
        super().__init__()
        self.settings = Settings.from_env()
        host = f"[{self.settings.host}]" if ":" in self.settings.host else self.settings.host
        self.client = AppManagerClient(
            f"http://{host}:{self.settings.port}",
            timeout=2.5,
        )
        self.session: AuthSession | None = None
        self.license_page: LicenseManagerPage | None = None

        self.setWindowTitle("eShok App Manager")
        self.setMinimumSize(760, 600)
        self.resize(900, 680)
        self.setStyleSheet(self._stylesheet())

        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)
        self.login_page = self._build_login_page()
        self.dashboard_page = self._build_dashboard_page()
        self.stack.addWidget(self.login_page)
        self.stack.addWidget(self.dashboard_page)
        self.stack.setCurrentWidget(self.login_page)

        self.refresh_timer = QTimer(self)
        self.refresh_timer.setInterval(15000)
        self.refresh_timer.timeout.connect(self.refresh_dashboard)

    @staticmethod
    def _stylesheet() -> str:
        return """
        QMainWindow, QWidget#appBackground {
            background: #F6F4FA;
            color: #252033;
            font-family: "Segoe UI";
            font-size: 10pt;
        }
        QLabel#brandMark {
            color: #6C4AB6;
            font-size: 15pt;
            font-weight: 800;
        }
        QLabel#pageTitle {
            color: #211A31;
            font-size: 22pt;
            font-weight: 750;
        }
        QLabel#sectionTitle {
            color: #292238;
            font-size: 12pt;
            font-weight: 700;
        }
        QLabel#mutedText, QLabel#cardCaption {
            color: #777184;
        }
        QFrame#loginCard, QFrame#metricCard, QFrame#topBar {
            background: #FFFFFF;
            border: 1px solid #E8E2F0;
            border-radius: 16px;
        }
        QLineEdit {
            background: #FFFFFF;
            border: 1px solid #DCD5E7;
            border-radius: 9px;
            padding: 11px 12px;
            color: #252033;
            selection-background-color: #6C4AB6;
        }
        QLineEdit:focus {
            border: 2px solid #8C70C8;
            padding: 10px 11px;
        }
        QPushButton {
            border: 1px solid #DDD6E8;
            border-radius: 9px;
            padding: 10px 15px;
            background: #FFFFFF;
            color: #473B5D;
            font-weight: 650;
        }
        QPushButton:hover {
            background: #F3EFF9;
        }
        QPushButton:disabled {
            color: #A9A3B1;
            background: #F0EEF3;
        }
        QPushButton#primaryButton {
            background: #6C4AB6;
            border: 1px solid #6C4AB6;
            color: #FFFFFF;
        }
        QPushButton#primaryButton:hover {
            background: #593A9C;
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
        QLabel#errorText {
            color: #A22B37;
        }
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
        subtitle = QLabel("Consola de administración local")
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

        footer = QLabel("El servicio y los datos permanecen en esta PC.")
        footer.setObjectName("mutedText")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        outer.addWidget(footer)
        return page

    def _metric_card(
        self,
        title: str,
        value: str,
        caption: str,
    ) -> tuple[QFrame, QLabel, QLabel]:
        card = QFrame()
        card.setObjectName("metricCard")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 17, 20, 17)
        layout.setSpacing(6)

        heading = QLabel(title)
        heading.setObjectName("mutedText")
        value_label = QLabel(value)
        value_label.setObjectName("metricValue")
        caption_label = QLabel(caption)
        caption_label.setObjectName("cardCaption")
        caption_label.setWordWrap(True)

        layout.addWidget(heading)
        layout.addWidget(value_label)
        layout.addWidget(caption_label)
        layout.addStretch(1)
        return card, value_label, caption_label

    def _build_dashboard_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("appBackground")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 25, 28, 25)
        layout.setSpacing(18)

        top_bar = QFrame()
        top_bar.setObjectName("topBar")
        top_layout = QHBoxLayout(top_bar)
        top_layout.setContentsMargins(20, 14, 20, 14)
        brand_column = QVBoxLayout()
        brand = QLabel("eShok App Manager")
        brand.setObjectName("sectionTitle")
        self.dashboard_subtitle = QLabel("Centro de administración local")
        self.dashboard_subtitle.setObjectName("mutedText")
        brand_column.addWidget(brand)
        brand_column.addWidget(self.dashboard_subtitle)
        top_layout.addLayout(brand_column)
        top_layout.addStretch(1)

        self.status_pill = QLabel("CONSULTANDO")
        self.status_pill.setObjectName("statusWarning")
        self.licenses_button = QPushButton("Licencias")
        self.licenses_button.clicked.connect(self.open_license_manager)
        self.refresh_button = QPushButton("Actualizar")
        self.refresh_button.clicked.connect(self.refresh_dashboard)
        self.logout_button = QPushButton("Cerrar sesión")
        self.logout_button.clicked.connect(self.handle_logout)
        top_layout.addWidget(self.status_pill)
        top_layout.addWidget(self.licenses_button)
        top_layout.addWidget(self.refresh_button)
        top_layout.addWidget(self.logout_button)
        layout.addWidget(top_bar)

        welcome = QLabel("Resumen del servidor")
        welcome.setObjectName("pageTitle")
        layout.addWidget(welcome)

        description = QLabel(
            "Esta consola consulta el servicio Windows activo. "
            "No inicia una segunda instancia del servidor."
        )
        description.setObjectName("mutedText")
        layout.addWidget(description)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(14)

        service_card, self.service_value, self.service_caption = self._metric_card(
            "SERVICIO", "Consultando", "API local de eShok App Manager"
        )
        database_card, self.database_value, self.database_caption = self._metric_card(
            "BASE DE DATOS", "Consultando", "Almacenamiento local de la PC"
        )
        accounts_card, self.accounts_value, self.accounts_caption = self._metric_card(
            "CUENTAS", "—", "Cuentas registradas"
        )
        sessions_card, self.sessions_value, self.sessions_caption = self._metric_card(
            "SESIONES ACTIVAS", "—", "Sesiones todavía vigentes"
        )

        grid.addWidget(service_card, 0, 0)
        grid.addWidget(database_card, 0, 1)
        grid.addWidget(accounts_card, 1, 0)
        grid.addWidget(sessions_card, 1, 1)
        layout.addLayout(grid)

        details = QFrame()
        details.setObjectName("metricCard")
        details_layout = QVBoxLayout(details)
        details_layout.setContentsMargins(20, 16, 20, 16)
        details_layout.setSpacing(7)
        details_title = QLabel("Sesión actual")
        details_title.setObjectName("sectionTitle")
        self.identity_label = QLabel("Usuario: —")
        self.version_label = QLabel("Versión: —")
        self.time_label = QLabel("Hora del servidor: —")
        self.connection_label = QLabel(
            f"Dirección local: http://{self.settings.host}:{self.settings.port}"
        )
        for label in (
            self.identity_label,
            self.version_label,
            self.time_label,
            self.connection_label,
        ):
            label.setObjectName("mutedText")
        self.dashboard_error = QLabel("")
        self.dashboard_error.setObjectName("errorText")
        self.dashboard_error.setWordWrap(True)
        details_layout.addWidget(details_title)
        details_layout.addWidget(self.identity_label)
        details_layout.addWidget(self.version_label)
        details_layout.addWidget(self.time_label)
        details_layout.addWidget(self.connection_label)
        details_layout.addWidget(self.dashboard_error)
        layout.addWidget(details)
        layout.addStretch(1)

        note = QLabel("Acceso limitado a esta PC. La administración remota aún no está habilitada.")
        note.setObjectName("mutedText")
        layout.addWidget(note)
        return page

    def handle_login(self) -> None:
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
        self.login_error.clear()
        self.login_status.setText("Verificando acceso con el servicio local...")
        try:
            self.session = self.client.login(username, pin)
        except APIError as exc:
            self.session = None
            self.login_error.setText(str(exc))
            self.login_status.setText(
                "Servicio local no disponible"
                if exc.status_code is None
                else "No fue posible iniciar sesión"
            )
        finally:
            self.pin_input.clear()
            self.login_button.setEnabled(True)

        if self.session is not None:
            self.stack.setCurrentWidget(self.dashboard_page)
            self.refresh_dashboard()
            if self.session is not None:
                self.refresh_timer.start()

    def open_license_manager(self) -> None:
        if self.session is None:
            return
        if self.license_page is not None:
            self.stack.removeWidget(self.license_page)
            self.license_page.deleteLater()
        self.license_page = LicenseManagerPage(
            self.client,
            self.session.access_token,
            self.show_dashboard,
            self.stack,
        )
        self.stack.addWidget(self.license_page)
        self.stack.setCurrentWidget(self.license_page)

    def show_dashboard(self) -> None:
        if self.license_page is not None:
            self.license_page.hide_activation_code()
        self.stack.setCurrentWidget(self.dashboard_page)

    def refresh_dashboard(self) -> None:
        if self.session is None:
            return
        self.refresh_button.setEnabled(False)
        try:
            status = self.client.server_status(self.session.access_token)
        except APIError as exc:
            if exc.status_code == 401:
                self._return_to_login("La sesión venció. Inicia sesión nuevamente.")
            else:
                self.status_pill.setText("SIN RESPUESTA")
                self.status_pill.setObjectName("statusWarning")
                self.status_pill.setStyleSheet("")
                self.dashboard_error.setText(str(exc))
                self.service_value.setText("No disponible")
                self.database_value.setText("—")
                self.refresh_button.setEnabled(True)
            return
        finally:
            # A 401 switches pages, so update the button only when the dashboard
            # remains visible.
            if self.stack.currentWidget() is self.dashboard_page:
                self.refresh_button.setEnabled(True)

        service_state = str(status.get("status", "unknown")).upper()
        database_state = str(status.get("database", "unknown")).upper()
        self.status_pill.setText("EN LÍNEA" if service_state == "RUNNING" else service_state)
        self.status_pill.setObjectName(
            "statusPill" if service_state == "RUNNING" else "statusWarning"
        )
        self.status_pill.style().unpolish(self.status_pill)
        self.status_pill.style().polish(self.status_pill)

        self.service_value.setText(service_state)
        self.service_caption.setText(str(status.get("service", "Servicio local")))
        self.database_value.setText(database_state)
        self.database_caption.setText(
            "Base de datos disponible"
            if database_state == "CONNECTED"
            else "Revisar conexión de almacenamiento"
        )
        self.accounts_value.setText(str(status.get("accounts", "—")))
        self.sessions_value.setText(str(status.get("active_sessions", "—")))
        self.identity_label.setText(
            f"Usuario: {status.get('authenticated_as', self.session.username)}"
        )
        self.version_label.setText(f"Versión: {status.get('version', '—')}")
        self.time_label.setText(
            f"Hora del servidor: {self._format_server_time(status.get('server_time'))}"
        )
        self.dashboard_error.clear()

    @staticmethod
    def _format_server_time(value: object) -> str:
        if not isinstance(value, str):
            return "—"
        try:
            parsed = datetime.fromisoformat(value)
            return parsed.astimezone().strftime("%d/%m/%Y %H:%M:%S")
        except ValueError:
            return value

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
        if self.license_page is not None:
            self.stack.removeWidget(self.license_page)
            self.license_page.deleteLater()
            self.license_page = None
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


if __name__ == "__main__":
    main()
