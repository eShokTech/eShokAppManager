from __future__ import annotations

# isort: skip_file

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QThread, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .client import APIError, AppManagerClient
from .remote_access import (
    TAILSCALE_WINDOWS_DOWNLOAD_URL,
    RemoteAccessError,
    configure_tailscale_funnel,
    tailscale_funnel_status,
)


_EVENT_LABELS = {
    "license.issued": "Licencia generada",
    "license.activated": "Activación",
    "license.device.activated": "Dispositivo activado",
    "license.device.validated": "Dispositivo validado",
    "license.key_reissued": "Clave renovada",
    "license.key_revealed": "Clave consultada",
    "license.key_reveal_denied": "Consulta de clave rechazada",
    "license.renewed": "Licencia renovada",
    "license.released": "Licencia liberada",
    "license.revoked": "Licencia revocada",
    "license.deleted": "Licencia eliminada",
    "enterprise.primary.activated": "Sucursal principal activada",
    "enterprise.primary.reauthenticated": "Dispositivo principal revalidado",
    "enterprise.primary.recovered": "Dispositivo principal recuperado",
    "enterprise.branch.invited": "Invitación creada",
    "enterprise.branch.joined": "Sucursal incorporada",
    "enterprise.branch.revoked": "Sucursal deshabilitada",
    "enterprise.device.revoked": "Dispositivo revocado",
}


def _format_datetime(value: object) -> str:
    if not isinstance(value, str) or not value:
        return "—"
    try:
        from datetime import datetime

        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone()
        return parsed.strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return value


def _event_description(event: dict[str, Any]) -> str:
    event_type = str(event.get("event_type", ""))
    return _EVENT_LABELS.get(event_type, event_type.replace(".", " ").capitalize() or "Operación")


def _surface_card(title: str) -> tuple[QFrame, QVBoxLayout]:
    card = QFrame()
    card.setObjectName("adminCard")
    layout = QVBoxLayout(card)
    layout.setContentsMargins(17, 14, 17, 14)
    layout.setSpacing(8)
    heading = QLabel(title)
    heading.setObjectName("sectionTitle")
    layout.addWidget(heading)
    return card, layout


class DashboardPage(QWidget):
    """Administrative summary matching the old License Manager overview."""

    def __init__(
        self,
        client: AppManagerClient,
        token: str,
        username: str,
        open_licenses: Callable[[bool], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.client = client
        self.token = token
        self.username = username
        self.open_licenses = open_licenses
        self.metric_values: dict[str, QLabel] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 23, 26, 20)
        layout.setSpacing(15)

        title = QLabel("Resumen")
        title.setObjectName("pageTitle")
        subtitle = QLabel("Estado general de las licencias y actividad de eShok App Manager.")
        subtitle.setObjectName("mutedText")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        metric_grid = QGridLayout()
        metric_grid.setHorizontalSpacing(12)
        metric_grid.setVerticalSpacing(12)
        for index, (key, caption, color, helper) in enumerate(
            (
                ("available", "DISPONIBLES", "#3978BD", "Sin dispositivos vinculados"),
                ("activated", "ACTIVADAS", "#29966F", "Con equipos autorizados"),
                ("revoked", "BLOQUEADAS", "#B65E69", "Bloqueadas por administración"),
                ("products", "PRODUCTOS ACTIVOS", "#6C4AB6", "Disponibles para emitir"),
            )
        ):
            card = QFrame()
            card.setObjectName("adminMetricCard")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(17, 13, 17, 13)
            card_layout.setSpacing(4)
            caption_label = QLabel(caption)
            caption_label.setObjectName("metricCaption")
            value_label = QLabel("—")
            value_label.setObjectName("metricValue")
            value_label.setStyleSheet(f"color: {color};")
            helper_label = QLabel(helper)
            helper_label.setObjectName("mutedText")
            card_layout.addWidget(caption_label)
            card_layout.addWidget(value_label)
            card_layout.addWidget(helper_label)
            metric_grid.addWidget(card, index // 4, index % 4)
            self.metric_values[key] = value_label
        layout.addLayout(metric_grid)

        actions = QHBoxLayout()
        self.create_license_button = QPushButton("+ Generar licencia")
        self.create_license_button.setObjectName("primaryButton")
        self.create_license_button.clicked.connect(lambda: self.open_licenses(True))
        self.view_licenses_button = QPushButton("Ver licencias")
        self.view_licenses_button.clicked.connect(lambda: self.open_licenses(False))
        actions.addWidget(self.create_license_button)
        actions.addWidget(self.view_licenses_button)
        actions.addStretch(1)
        self.refresh_button = QPushButton("Actualizar resumen")
        self.refresh_button.clicked.connect(self.refresh)
        actions.addWidget(self.refresh_button)
        layout.addLayout(actions)

        recent_card, recent_layout = _surface_card("Actividad reciente")
        self.recent_table = QTableWidget(0, 4)
        self.recent_table.setHorizontalHeaderLabels(
            ["Fecha", "Operación", "Referencia", "Administrador / detalle"]
        )
        self._configure_table(self.recent_table)
        self.recent_table.setMaximumHeight(330)
        recent_layout.addWidget(self.recent_table)
        self.error_label = QLabel("")
        self.error_label.setObjectName("errorText")
        self.error_label.setWordWrap(True)
        recent_layout.addWidget(self.error_label)
        layout.addWidget(recent_card, 1)

    @staticmethod
    def _configure_table(table: QTableWidget) -> None:
        from PySide6.QtWidgets import QHeaderView

        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.verticalHeader().setVisible(False)
        table.setAlternatingRowColors(True)
        table.setShowGrid(False)
        table.verticalHeader().setDefaultSectionSize(36)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

    def refresh(self) -> None:
        self.refresh_button.setEnabled(False)
        try:
            data = self.client.admin_dashboard(self.token)
        except APIError as exc:
            self.error_label.setText(str(exc))
            self.refresh_button.setEnabled(True)
            return

        counts = data.get("licenses", {})
        for key in ("available", "activated", "revoked"):
            self.metric_values[key].setText(str(counts.get(key, 0)))
        self.metric_values["products"].setText(str(data.get("active_products", 0)))
        events = data.get("recent_events", [])
        self.recent_table.setRowCount(len(events))
        for row, event in enumerate(events):
            values = (
                _format_datetime(event.get("created_at")),
                _event_description(event),
                str(event.get("subject") or event.get("license_id") or "—"),
                f"{event.get('actor', '—')} · {event.get('detail', '')}",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 3:
                    item.setToolTip(value)
                self.recent_table.setItem(row, column, item)
        self.error_label.clear()
        self.refresh_button.setEnabled(True)


class AuditPage(QWidget):
    """Global administrative event log."""

    def __init__(
        self,
        client: AppManagerClient,
        token: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.client = client
        self.token = token
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 23, 26, 20)
        layout.setSpacing(12)

        heading = QHBoxLayout()
        title_column = QVBoxLayout()
        title = QLabel("Auditoría")
        title.setObjectName("pageTitle")
        subtitle = QLabel(
            "Registro de emisiones, activaciones, renovaciones, liberaciones y revocaciones."
        )
        subtitle.setObjectName("mutedText")
        title_column.addWidget(title)
        title_column.addWidget(subtitle)
        heading.addLayout(title_column)
        heading.addStretch(1)
        self.refresh_button = QPushButton("Actualizar")
        self.refresh_button.clicked.connect(self.refresh)
        heading.addWidget(self.refresh_button)
        layout.addLayout(heading)

        card, card_layout = _surface_card("Operaciones registradas")
        self.events_table = QTableWidget(0, 5)
        self.events_table.setHorizontalHeaderLabels(
            ["Fecha", "Operación", "Cliente / producto", "Administrador", "Detalle"]
        )
        DashboardPage._configure_table(self.events_table)
        card_layout.addWidget(self.events_table, 1)
        self.feedback_label = QLabel("")
        self.feedback_label.setObjectName("errorText")
        card_layout.addWidget(self.feedback_label)
        layout.addWidget(card, 1)

    def refresh(self) -> None:
        self.refresh_button.setEnabled(False)
        try:
            events = self.client.list_admin_events(self.token, limit=300)
        except APIError as exc:
            self.feedback_label.setText(str(exc))
            self.refresh_button.setEnabled(True)
            return
        self.events_table.setRowCount(len(events))
        for row, event in enumerate(events):
            values = (
                _format_datetime(event.get("created_at")),
                _event_description(event),
                f"{event.get('subject', '—')} · {event.get('product_name', '—')}",
                str(event.get("actor", "—")),
                str(event.get("detail", "")),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column in {2, 4}:
                    item.setToolTip(value)
                self.events_table.setItem(row, column, item)
        self.feedback_label.clear()
        self.refresh_button.setEnabled(True)




class LecturaPage(QWidget):
    """Live server-side view of operations received and acknowledged by mobile devices."""

    def __init__(
        self,
        client: AppManagerClient,
        token: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.client = client
        self.token = token
        self.metric_values: dict[str, QLabel] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 23, 26, 20)
        layout.setSpacing(12)

        heading = QHBoxLayout()
        title_column = QVBoxLayout()
        title = QLabel("Lectura eShok")
        title.setObjectName("pageTitle")
        subtitle = QLabel(
            "Operaciones recibidas por App Manager y confirmaciones de descarga de cada dispositivo."
        )
        subtitle.setObjectName("mutedText")
        title_column.addWidget(title)
        title_column.addWidget(subtitle)
        heading.addLayout(title_column)
        heading.addStretch(1)
        self.refresh_button = QPushButton("Actualizar")
        self.refresh_button.setObjectName("primaryButton")
        self.refresh_button.clicked.connect(self.refresh)
        heading.addWidget(self.refresh_button)
        layout.addLayout(heading)

        metric_grid = QGridLayout()
        metric_grid.setHorizontalSpacing(10)
        metric_grid.setVerticalSpacing(10)
        metric_specs = (
            ("operations", "OPERACIONES RECIBIDAS", "#6C4AB6"),
            ("licenses", "EMPRESAS CON ACTIVIDAD", "#3978BD"),
            ("devices", "DISPOSITIVOS EN LÍNEA", "#29966F"),
            ("pending", "CAMBIOS POR RECOGER", "#B77A2D"),
            ("conflicts", "CONFLICTOS DETECTADOS", "#B65E69"),
        )
        for index, (key, caption, color) in enumerate(metric_specs):
            card = QFrame()
            card.setObjectName("adminMetricCard")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(13, 10, 13, 10)
            card_layout.setSpacing(3)
            caption_label = QLabel(caption)
            caption_label.setObjectName("metricCaption")
            caption_label.setWordWrap(True)
            value_label = QLabel("—")
            value_label.setObjectName("metricValue")
            value_label.setStyleSheet(f"color: {color};")
            card_layout.addWidget(caption_label)
            card_layout.addWidget(value_label)
            metric_grid.addWidget(card, 0, index)
            self.metric_values[key] = value_label
        layout.addLayout(metric_grid)

        devices_card, devices_layout = _surface_card("Dispositivos y entrega de cambios")
        self.devices_table = QTableWidget(0, 7)
        self.devices_table.setHorizontalHeaderLabels(
            [
                "Sucursal",
                "Dispositivo",
                "Estado",
                "Último envío",
                "Última descarga",
                "Cursor reconocido / servidor",
                "Pendientes",
            ]
        )
        DashboardPage._configure_table(self.devices_table)
        self.devices_table.setMaximumHeight(255)
        devices_layout.addWidget(self.devices_table)
        layout.addWidget(devices_card)

        operations_card, operations_layout = _surface_card("Últimas operaciones recibidas")
        filters = QHBoxLayout()
        self.license_filter = QLineEdit()
        self.license_filter.setPlaceholderText("Filtrar por ID de licencia")
        self.entity_filter = QLineEdit()
        self.entity_filter.setPlaceholderText("Tipo de entidad, por ejemplo crm.client")
        self.filter_button = QPushButton("Aplicar filtros")
        self.filter_button.clicked.connect(self.refresh)
        filters.addWidget(self.license_filter, 1)
        filters.addWidget(self.entity_filter, 1)
        filters.addWidget(self.filter_button)
        operations_layout.addLayout(filters)
        self.operations_table = QTableWidget(0, 8)
        self.operations_table.setHorizontalHeaderLabels(
            [
                "Secuencia",
                "Fecha",
                "Empresa",
                "Sucursal",
                "Dispositivo",
                "Entidad",
                "Acción",
                "Conflicto",
            ]
        )
        DashboardPage._configure_table(self.operations_table)
        operations_layout.addWidget(self.operations_table, 1)
        layout.addWidget(operations_card, 1)

        self.feedback_label = QLabel("")
        self.feedback_label.setObjectName("errorText")
        self.feedback_label.setWordWrap(True)
        layout.addWidget(self.feedback_label)

    def refresh(self) -> None:
        self.refresh_button.setEnabled(False)
        self.filter_button.setEnabled(False)
        try:
            overview = self.client.lectura_overview(self.token)
            operations = self.client.list_lectura_operations(
                self.token,
                limit=150,
                license_id=self.license_filter.text().strip() or None,
                entity_type=self.entity_filter.text().strip() or None,
            )
        except APIError as exc:
            self.feedback_label.setText(str(exc))
            self.refresh_button.setEnabled(True)
            self.filter_button.setEnabled(True)
            return

        devices = overview.get("devices", [])
        pending_total = sum(int(item.get("pending_changes", 0)) for item in devices)
        online_total = sum(
            1 for item in devices if item.get("connection_state") == "online"
        )
        self.metric_values["operations"].setText(str(overview.get("total_operations", 0)))
        self.metric_values["licenses"].setText(str(overview.get("active_licenses", 0)))
        self.metric_values["devices"].setText(str(online_total))
        self.metric_values["pending"].setText(str(pending_total))
        self.metric_values["conflicts"].setText(str(overview.get("conflicts", 0)))

        self.devices_table.setRowCount(len(devices))
        for row, device in enumerate(devices):
            state = str(device.get("connection_state", "idle")).upper()
            cursor = (
                f"{device.get('acknowledged_cursor', 0)} / "
                f"{device.get('server_cursor', 0)}"
            )
            values = (
                str(device.get("branch_name") or "—"),
                str(device.get("device_label") or device.get("device_id") or "—"),
                {
                    "ONLINE": "EN LÍNEA",
                    "REVOKED": "REVOCADO",
                    "DISABLED": "SUCURSAL INACTIVA",
                }.get(state, "SIN ACTIVIDAD"),
                _format_datetime(device.get("last_push_at")),
                _format_datetime(device.get("last_pull_at")),
                cursor,
                str(device.get("pending_changes", 0)),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column in {0, 1, 5}:
                    item.setToolTip(value)
                self.devices_table.setItem(row, column, item)

        self.operations_table.setRowCount(len(operations))
        for row, operation in enumerate(operations):
            conflict = operation.get("conflict_with_sequence")
            values = (
                str(operation.get("sequence", "—")),
                _format_datetime(operation.get("created_at")),
                str(operation.get("subject") or operation.get("license_id") or "—"),
                str(operation.get("branch_name") or "—"),
                str(operation.get("device_label") or "—"),
                f"{operation.get('entity_type', '—')} · {operation.get('entity_id', '—')}",
                str(operation.get("action", "—")).upper(),
                f"Sí · #{conflict}" if conflict is not None else "No",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column in {2, 4, 5}:
                    item.setToolTip(value)
                self.operations_table.setItem(row, column, item)

        last_operation = _format_datetime(overview.get("last_operation_at"))
        if int(overview.get("total_operations", 0)) == 0:
            self.feedback_label.setText(
                "Lectura está listo, pero todavía no ha recibido operaciones de ningún móvil. "
                "Revisa que el gateway HTTPS en el servidor sea el que aparece en las invitaciones."
            )
        else:
            self.feedback_label.setText(
                f"Última operación recibida: {last_operation} · "
                f"Cursor global: {overview.get('server_cursor', 0)} · "
                f"Actualizado: {_format_datetime(overview.get('server_time'))}"
            )
        self.refresh_button.setEnabled(True)
        self.filter_button.setEnabled(True)


class _TailscaleSetupWorker(QThread):
    configured = Signal(str)
    failed = Signal(str)

    def __init__(self, data_directory: str) -> None:
        super().__init__()
        self.data_directory = data_directory

    def run(self) -> None:
        try:
            public_url = configure_tailscale_funnel(self.data_directory)
        except (RemoteAccessError, OSError, RuntimeError) as exc:
            self.failed.emit(str(exc))
        else:
            self.configured.emit(public_url)


class SettingsPage(QWidget):
    """Local service and owner PIN settings."""

    def __init__(
        self,
        client: AppManagerClient,
        token: str,
        username: str,
        base_url: str,
        data_dir: str,
        on_pin_changed: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.client = client
        self.token = token
        self.username = username
        self.on_pin_changed = on_pin_changed
        self.data_dir = data_dir
        self.remote_worker: _TailscaleSetupWorker | None = None
        self.remote_public_url: str | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 23, 26, 20)
        layout.setSpacing(14)
        title = QLabel("Configuración")
        title.setObjectName("pageTitle")
        subtitle = QLabel("Conexión local de App Manager y seguridad de la cuenta administradora.")
        subtitle.setObjectName("mutedText")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        server_card, server_layout = _surface_card("Servicio local")
        server_layout.addWidget(QLabel(f"Dirección: {base_url}"))
        server_layout.addWidget(QLabel(f"Datos locales: {data_dir}"))
        server_layout.addWidget(QLabel("Servicio: eShokAppManager · Puerto 8787"))
        server_layout.addWidget(QLabel("El panel administrativo permanece en esta PC. La gestión remota de licencias usa únicamente el gateway público restringido."))
        test_button = QPushButton("Probar conexión")
        test_button.clicked.connect(self.test_connection)
        server_layout.addWidget(test_button, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(server_card)

        remote_card, remote_layout = _surface_card("Conexión remota sin ADB")
        remote_layout.addWidget(QLabel(
            "Publica únicamente el gateway seguro de licencias, Lectura y actualizaciones. "
            "El panel administrativo y la base de datos no se exponen."
        ))
        self.remote_status = QLabel("Consultando Tailscale Funnel…")
        self.remote_status.setObjectName("mutedText")
        self.remote_status.setWordWrap(True)
        remote_layout.addWidget(self.remote_status)
        self.remote_url_label = QLabel("")
        self.remote_url_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.remote_url_label.setWordWrap(True)
        remote_layout.addWidget(self.remote_url_label)
        remote_actions = QHBoxLayout()
        self.install_tailscale_button = QPushButton("Instalar / abrir Tailscale")
        self.install_tailscale_button.clicked.connect(self.open_tailscale_download)
        self.configure_remote_button = QPushButton("Activar conexión remota")
        self.configure_remote_button.setObjectName("primaryButton")
        self.configure_remote_button.clicked.connect(self.configure_remote_access)
        self.refresh_remote_button = QPushButton("Comprobar estado")
        self.refresh_remote_button.clicked.connect(self.refresh_remote_status)
        self.copy_remote_button = QPushButton("Copiar URL")
        self.copy_remote_button.setEnabled(False)
        self.copy_remote_button.clicked.connect(self.copy_remote_url)
        remote_actions.addWidget(self.install_tailscale_button)
        remote_actions.addWidget(self.configure_remote_button)
        remote_actions.addWidget(self.refresh_remote_button)
        remote_actions.addWidget(self.copy_remote_button)
        remote_layout.addLayout(remote_actions)
        remote_note = QLabel(
            "Configuración única: instala Tailscale en esta PC, inicia sesión y habilita "
            "HTTPS/Funnel en su panel. Después activa aquí la conexión. El teléfono no "
            "necesita Tailscale, USB ni ADB. La PC debe permanecer encendida y conectada."
        )
        remote_note.setObjectName("mutedText")
        remote_note.setWordWrap(True)
        remote_layout.addWidget(remote_note)
        layout.addWidget(remote_card)
        self.refresh_remote_status()

        account_card, account_layout = _surface_card("Seguridad de la cuenta")
        account_layout.addWidget(QLabel(f"Administrador: {username}"))
        account_layout.addWidget(QLabel("Al cambiar el PIN, las sesiones actuales se revocarán y será necesario iniciar sesión nuevamente."))
        form = QGridLayout()
        self.current_pin = QLineEdit()
        self.current_pin.setMaxLength(6)
        self.current_pin.setEchoMode(QLineEdit.EchoMode.Password)
        self.current_pin.setPlaceholderText("PIN actual")
        self.new_pin = QLineEdit()
        self.new_pin.setMaxLength(6)
        self.new_pin.setEchoMode(QLineEdit.EchoMode.Password)
        self.new_pin.setPlaceholderText("Nuevo PIN de 6 dígitos")
        self.confirm_pin = QLineEdit()
        self.confirm_pin.setMaxLength(6)
        self.confirm_pin.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_pin.setPlaceholderText("Repite el nuevo PIN")
        form.addWidget(QLabel("PIN actual"), 0, 0)
        form.addWidget(self.current_pin, 1, 0)
        form.addWidget(QLabel("Nuevo PIN"), 0, 1)
        form.addWidget(self.new_pin, 1, 1)
        form.addWidget(QLabel("Confirmar PIN"), 0, 2)
        form.addWidget(self.confirm_pin, 1, 2)
        account_layout.addLayout(form)
        actions = QHBoxLayout()
        actions.addStretch(1)
        self.change_pin_button = QPushButton("Actualizar PIN")
        self.change_pin_button.setObjectName("primaryButton")
        self.change_pin_button.clicked.connect(self.change_pin)
        actions.addWidget(self.change_pin_button)
        account_layout.addLayout(actions)
        self.feedback = QLabel("")
        self.feedback.setObjectName("mutedText")
        self.feedback.setWordWrap(True)
        account_layout.addWidget(self.feedback)
        layout.addWidget(account_card)
        layout.addStretch(1)


    def open_tailscale_download(self) -> None:
        QDesktopServices.openUrl(QUrl(TAILSCALE_WINDOWS_DOWNLOAD_URL))

    def refresh_remote_status(self) -> None:
        status = tailscale_funnel_status(self.data_dir)
        self.remote_public_url = (
            str(status["public_url"]) if status.get("public_url") else None
        )
        self.remote_status.setText(str(status.get("message", "Estado remoto desconocido.")))
        self.remote_url_label.setText(self.remote_public_url or "")
        self.copy_remote_button.setEnabled(bool(self.remote_public_url))
        if not status.get("installed"):
            self.remote_status.setText(
                str(status.get("message", "Instala Tailscale para continuar."))
            )
        elif status.get("online"):
            self.remote_status.setText("EN LÍNEA · " + str(status.get("message", "")))
        elif status.get("configured"):
            self.remote_status.setText(
                "CONFIGURADO, SIN CONEXIÓN · " + str(status.get("message", ""))
            )

    def configure_remote_access(self) -> None:
        if self.remote_worker is not None and self.remote_worker.isRunning():
            return
        self.configure_remote_button.setEnabled(False)
        self.install_tailscale_button.setEnabled(False)
        self.refresh_remote_button.setEnabled(False)
        self.remote_status.setText(
            "Activando Funnel HTTPS y comprobando que el gateway eShok esté publicado…"
        )
        self.remote_worker = _TailscaleSetupWorker(self.data_dir)
        self.remote_worker.configured.connect(self._remote_configured)
        self.remote_worker.failed.connect(self._remote_setup_failed)
        self.remote_worker.finished.connect(self._remote_worker_finished)
        self.remote_worker.start()

    def _remote_configured(self, public_url: str) -> None:
        self.remote_public_url = public_url
        self.remote_url_label.setText(public_url)
        self.remote_status.setText(
            "EN LÍNEA · App Manager está publicado por HTTPS. "
            "Copia esta URL en Activación empresarial de eShokFix."
        )
        self.copy_remote_button.setEnabled(True)
        QApplication.clipboard().setText(public_url)
        QMessageBox.information(
            self,
            "Conexión remota activada",
            "Tailscale Funnel está publicando el gateway restringido de eShok. "
            "La URL ya fue copiada para pegarla en eShokFix:\n\n"
            f"{public_url}\n\n"
            "El servicio de Windows mantendrá disponible el gateway después de "
            "reiniciar la PC. No necesitas conectar el teléfono por USB.",
        )

    def _remote_setup_failed(self, message: str) -> None:
        self.remote_status.setText(f"No se pudo activar el acceso remoto: {message}")
        if "No se encontró Tailscale" in message:
            answer = QMessageBox.question(
                self,
                "Instalar Tailscale",
                "Tailscale no está instalado. ¿Abrir la descarga oficial para Windows?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if answer == QMessageBox.StandardButton.Yes:
                self.open_tailscale_download()
        else:
            QMessageBox.warning(self, "Acceso remoto", message)

    def _remote_worker_finished(self) -> None:
        self.configure_remote_button.setEnabled(True)
        self.install_tailscale_button.setEnabled(True)
        self.refresh_remote_button.setEnabled(True)
        self.remote_worker = None
        self.refresh_remote_status()

    def copy_remote_url(self) -> None:
        if self.remote_public_url:
            QApplication.clipboard().setText(self.remote_public_url)
            self.remote_status.setText("URL HTTPS copiada al portapapeles.")

    def test_connection(self) -> None:
        try:
            data = self.client.health()
            QMessageBox.information(
                self,
                "Conexión correcta",
                f"Servicio: {data.get('service', 'eShok App Manager')}\nEstado: {data.get('status', 'ok')}",
            )
        except APIError as exc:
            QMessageBox.critical(self, "Sin conexión", str(exc))

    def change_pin(self) -> None:
        current = self.current_pin.text()
        new = self.new_pin.text()
        confirm = self.confirm_pin.text()
        if not current.isdigit() or len(current) != 6:
            self.feedback.setText("El PIN actual debe tener seis dígitos.")
            return
        if not new.isdigit() or len(new) != 6:
            self.feedback.setText("El nuevo PIN debe tener seis dígitos.")
            return
        if new != confirm:
            self.feedback.setText("Los nuevos PIN no coinciden.")
            return
        if new == current:
            self.feedback.setText("El nuevo PIN debe ser diferente al actual.")
            return
        answer = QMessageBox.question(
            self,
            "Cambiar PIN",
            "Se cerrarán las sesiones activas del administrador. ¿Deseas continuar?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.change_pin_button.setEnabled(False)
        try:
            self.client.change_pin(self.token, current, new)
        except APIError as exc:
            self.feedback.setText(str(exc))
            self.change_pin_button.setEnabled(True)
            return
        self.current_pin.clear()
        self.new_pin.clear()
        self.confirm_pin.clear()
        self.feedback.setText("PIN actualizado. Inicia sesión nuevamente.")
        self.on_pin_changed()
