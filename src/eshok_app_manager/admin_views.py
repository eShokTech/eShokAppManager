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
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .client import APIError, AppManagerClient
from .background import run_background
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
        self.error_label.setText("Actualizando resumen…")

        def loaded(data: dict[str, Any]) -> None:
            self.apply_data(data)
            self.refresh_button.setEnabled(True)

        def failed(exc: Exception) -> None:
            self.error_label.setText(str(exc))
            self.refresh_button.setEnabled(True)

        run_background(
            self,
            lambda: self.client.admin_dashboard(self.token),
            loaded,
            failed,
        )

    def apply_data(self, data: dict[str, Any]) -> None:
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
    """Company-first Lectura monitor with isolated diagnostics per multi-branch license."""

    def __init__(
        self,
        client: AppManagerClient,
        token: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.client = client
        self.token = token
        self._overview: dict[str, Any] = {}
        self._companies: dict[str, dict[str, Any]] = {}
        self._selected_company: dict[str, Any] | None = None
        self.metric_values: dict[str, QLabel] = {}
        self.list_metric_values: dict[str, QLabel] = {}

        root = QVBoxLayout(self)
        root.setContentsMargins(26, 23, 26, 20)
        root.setSpacing(14)

        heading = QHBoxLayout()
        title_column = QVBoxLayout()
        title = QLabel("Lectura eShok")
        title.setObjectName("pageTitle")
        subtitle = QLabel(
            "Supervisa licencias, sucursales, dispositivos y operaciones, incluso antes del primer envío."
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
        root.addLayout(heading)

        self.page_stack = QStackedWidget()
        root.addWidget(self.page_stack, 1)
        self._build_company_list_page()
        self._build_company_detail_page()
        self.page_stack.setCurrentWidget(self.company_list_page)

    def _metric_grid(
        self,
        specs: tuple[tuple[str, str, str], ...],
        target: dict[str, QLabel],
        columns: int,
    ) -> QWidget:
        container = QWidget()
        grid = QGridLayout(container)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)
        for index, (key, caption, color) in enumerate(specs):
            card = QFrame()
            card.setObjectName("adminMetricCard")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(15, 12, 15, 12)
            card_layout.setSpacing(4)
            caption_label = QLabel(caption)
            caption_label.setObjectName("metricCaption")
            caption_label.setWordWrap(True)
            value_label = QLabel("—")
            value_label.setObjectName("metricValue")
            value_label.setStyleSheet(f"color: {color};")
            card_layout.addWidget(caption_label)
            card_layout.addWidget(value_label)
            grid.addWidget(card, index // columns, index % columns)
            target[key] = value_label
        return container

    def _build_company_list_page(self) -> None:
        self.company_list_page = QWidget()
        layout = QVBoxLayout(self.company_list_page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(13)

        layout.addWidget(self._metric_grid(
            (
                ("companies", "EMPRESAS MULTISUCURSAL", "#6C4AB6"),
                ("branches", "SUCURSALES ACTIVAS", "#3978BD"),
                ("devices", "DISPOSITIVOS AUTORIZADOS", "#29966F"),
                ("operations", "OPERACIONES RECIBIDAS", "#B77A2D"),
            ),
            self.list_metric_values,
            4,
        ))

        card, card_layout = _surface_card("Licencias y actividad de Lectura eShok")
        intro = QLabel(
            "Todas las licencias activas aparecen aquí, incluso si todavía no han enviado su primera operación."
        )
        intro.setObjectName("mutedText")
        intro.setWordWrap(True)
        card_layout.addWidget(intro)

        self.companies_table = QTableWidget(0, 7)
        self.companies_table.setHorizontalHeaderLabels(
            [
                "Empresa",
                "Producto",
                "Sucursales activas",
                "Dispositivos",
                "Operaciones",
                "Estado de Lectura",
                "Último movimiento",
            ]
        )
        DashboardPage._configure_table(self.companies_table)
        self.companies_table.setMinimumHeight(250)
        self.companies_table.itemDoubleClicked.connect(
            lambda _item: self.open_selected_company()
        )
        card_layout.addWidget(self.companies_table, 1)

        actions = QHBoxLayout()
        self.list_feedback = QLabel("")
        self.list_feedback.setObjectName("mutedText")
        self.list_feedback.setWordWrap(True)
        actions.addWidget(self.list_feedback, 1)
        self.open_company_button = QPushButton("Abrir empresa")
        self.open_company_button.setObjectName("primaryButton")
        self.open_company_button.setEnabled(False)
        self.open_company_button.clicked.connect(self.open_selected_company)
        actions.addWidget(self.open_company_button)
        card_layout.addLayout(actions)
        self.companies_table.itemSelectionChanged.connect(
            lambda: self.open_company_button.setEnabled(
                bool(self.companies_table.selectionModel().selectedRows())
            )
        )
        layout.addWidget(card, 1)
        self.page_stack.addWidget(self.company_list_page)

    def _build_company_detail_page(self) -> None:
        self.company_detail_page = QWidget()
        layout = QVBoxLayout(self.company_detail_page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        heading = QHBoxLayout()
        self.back_button = QPushButton("← Empresas")
        self.back_button.clicked.connect(self.show_company_list)
        heading.addWidget(self.back_button, alignment=Qt.AlignmentFlag.AlignTop)
        title_column = QVBoxLayout()
        self.detail_title = QLabel("Empresa")
        self.detail_title.setObjectName("pageTitle")
        self.detail_subtitle = QLabel("")
        self.detail_subtitle.setObjectName("mutedText")
        self.detail_subtitle.setWordWrap(True)
        title_column.addWidget(self.detail_title)
        title_column.addWidget(self.detail_subtitle)
        heading.addLayout(title_column, 1)
        layout.addLayout(heading)

        layout.addWidget(self._metric_grid(
            (
                ("operations", "OPERACIONES RECIBIDAS", "#6C4AB6"),
                ("branches", "SUCURSALES ACTIVAS", "#3978BD"),
                ("devices", "DISPOSITIVOS EN LÍNEA", "#29966F"),
                ("pending", "CAMBIOS POR RECOGER", "#B77A2D"),
                ("conflicts", "CONFLICTOS DETECTADOS", "#B65E69"),
            ),
            self.metric_values,
            5,
        ))

        devices_card, devices_layout = _surface_card("Sucursales y dispositivos activos")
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
        self.devices_table.setMinimumHeight(180)
        devices_layout.addWidget(self.devices_table)
        self.revoked_history_label = QLabel("")
        self.revoked_history_label.setObjectName("mutedText")
        self.revoked_history_label.setWordWrap(True)
        devices_layout.addWidget(self.revoked_history_label)
        layout.addWidget(devices_card)

        operations_card, operations_layout = _surface_card("Últimas operaciones de esta empresa")
        filters = QHBoxLayout()
        self.entity_filter = QLineEdit()
        self.entity_filter.setPlaceholderText(
            "Filtrar por entidad, por ejemplo crm.client o catalog.product"
        )
        self.filter_button = QPushButton("Aplicar filtro")
        self.filter_button.clicked.connect(self.refresh_company_detail)
        self.entity_filter.returnPressed.connect(self.refresh_company_detail)
        filters.addWidget(self.entity_filter, 1)
        filters.addWidget(self.filter_button)
        operations_layout.addLayout(filters)
        self.operations_table = QTableWidget(0, 7)
        self.operations_table.setHorizontalHeaderLabels(
            [
                "Secuencia",
                "Fecha",
                "Sucursal",
                "Dispositivo",
                "Entidad",
                "Acción",
                "Conflicto",
            ]
        )
        DashboardPage._configure_table(self.operations_table)
        operations_layout.addWidget(self.operations_table, 1)
        self.detail_feedback = QLabel("")
        self.detail_feedback.setObjectName("mutedText")
        self.detail_feedback.setWordWrap(True)
        operations_layout.addWidget(self.detail_feedback)
        layout.addWidget(operations_card, 1)
        self.page_stack.addWidget(self.company_detail_page)

    @staticmethod
    def _is_active_license(item: dict[str, Any]) -> bool:
        return (
            item.get("license_status", "active") == "active"
            and not item.get("revoked_at")
        )

    @staticmethod
    def _license_sync_status(
        company: dict[str, Any],
        devices: list[dict[str, Any]],
    ) -> str:
        active_devices = int(company.get("active_devices", 0) or 0)
        operation_count = int(company.get("operation_count", 0) or 0)
        if active_devices <= 0:
            return "SIN DISPOSITIVOS"
        if operation_count <= 0:
            return "SIN OPERACIONES"

        license_id = str(company.get("license_id") or "")
        recent_devices = [
            device for device in devices
            if str(device.get("license_id") or "") == license_id
            and not device.get("revoked_at")
            and device.get("branch_status") == "active"
        ]
        if any(device.get("connection_state") == "online" for device in recent_devices):
            return "ACTIVIDAD RECIENTE"
        return "CON HISTORIAL"

    def refresh(self) -> None:
        self.refresh_button.setEnabled(False)
        self.open_company_button.setEnabled(False)
        try:
            overview = self.client.lectura_overview(self.token)
        except APIError as exc:
            self.list_feedback.setText(str(exc))
            self.refresh_button.setEnabled(True)
            return

        self._overview = overview
        licenses = [
            item for item in overview.get("licenses", [])
            if isinstance(item, dict) and self._is_active_license(item)
        ]
        self._companies = {
            str(item.get("license_id")): item
            for item in licenses
            if item.get("license_id")
        }
        self.companies_table.setRowCount(len(licenses))
        for row, company in enumerate(licenses):
            active_branches = int(company.get("active_branches", 0) or 0)
            branch_limit = int(company.get("branch_limit", 1) or 1)
            sync_status = self._license_sync_status(
                company,
                [
                    device for device in overview.get("devices", [])
                    if isinstance(device, dict)
                ],
            )
            values = (
                str(company.get("subject") or "Empresa sin nombre"),
                str(company.get("product_name") or company.get("product_code") or "eShokFix"),
                f"{active_branches} / {branch_limit}",
                str(company.get("active_devices", 0)),
                str(company.get("operation_count", 0)),
                sync_status,
                _format_datetime(company.get("last_operation_at")),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setToolTip(
                        f"Licencia: {company.get('license_id', '—')}\n"
                        f"Empresa: {company.get('organization_id', '—')}"
                    )
                elif column == 5:
                    item.setToolTip({
                        "SIN DISPOSITIVOS": "La licencia está activa, pero no tiene dispositivos autorizados en sucursales activas.",
                        "SIN OPERACIONES": "Hay dispositivos autorizados, pero App Manager todavía no ha recibido operaciones de Lectura.",
                        "ACTIVIDAD RECIENTE": "Al menos un dispositivo registró actividad en los últimos 90 segundos.",
                        "CON HISTORIAL": "La empresa ya tiene operaciones registradas, pero ningún dispositivo reportó actividad en los últimos 90 segundos.",
                    }.get(sync_status, sync_status))
                self.companies_table.setItem(row, column, item)
            self.companies_table.item(row, 0).setData(
                Qt.ItemDataRole.UserRole,
                str(company.get("license_id")),
            )

        self.list_metric_values["companies"].setText(str(len(licenses)))
        self.list_metric_values["branches"].setText(
            str(sum(int(item.get("active_branches", 0) or 0) for item in licenses))
        )
        self.list_metric_values["devices"].setText(
            str(sum(int(item.get("active_devices", 0) or 0) for item in licenses))
        )
        self.list_metric_values["operations"].setText(
            str(overview.get("total_operations", 0))
        )
        waiting_first_operation = sum(
            1 for item in licenses
            if int(item.get("active_devices", 0) or 0) > 0
            and int(item.get("operation_count", 0) or 0) == 0
        )
        if not licenses:
            self.list_feedback.setText(
                "La consulta al servidor fue correcta, pero no hay licencias activas para mostrar. "
                "Revisa el apartado Licencias."
            )
        else:
            self.list_feedback.setText(
                f"Consulta correcta · {len(licenses)} licencia(s) activa(s) · "
                f"{overview.get('total_operations', 0)} operación(es) registradas · "
                f"{waiting_first_operation} esperando su primera operación · "
                f"Servidor: {_format_datetime(overview.get('server_time'))}"
            )

        if self._selected_company is not None:
            selected_id = str(self._selected_company.get("license_id") or "")
            refreshed = self._companies.get(selected_id)
            if refreshed is not None:
                self._selected_company = refreshed
                self.refresh_company_detail()
            else:
                self.show_company_list()

        self.refresh_button.setEnabled(True)

    def open_selected_company(self) -> None:
        rows = self.companies_table.selectionModel().selectedRows()
        if not rows:
            return
        item = self.companies_table.item(rows[0].row(), 0)
        license_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        if license_id:
            self.open_company(str(license_id))

    def open_company(self, license_id: str) -> None:
        company = self._companies.get(license_id)
        if company is None:
            return
        self._selected_company = company
        self.entity_filter.clear()
        self.page_stack.setCurrentWidget(self.company_detail_page)
        self.refresh_company_detail()

    def show_company_list(self) -> None:
        self._selected_company = None
        self.page_stack.setCurrentWidget(self.company_list_page)

    def refresh_company_detail(self) -> None:
        company = self._selected_company
        if company is None:
            return
        self.filter_button.setEnabled(False)
        try:
            overview = self.client.lectura_overview(
                self.token,
                license_id=str(company["license_id"]),
            )
            operations = self.client.list_lectura_operations(
                self.token,
                limit=200,
                license_id=str(company["license_id"]),
                entity_type=self.entity_filter.text().strip() or None,
            )
        except APIError as exc:
            self.detail_feedback.setText(str(exc))
            self.filter_button.setEnabled(True)
            return

        devices = [
            item for item in overview.get("devices", [])
            if item.get("license_id") == company.get("license_id")
        ]
        active_devices = [
            item for item in devices
            if not item.get("revoked_at") and item.get("branch_status") == "active"
        ]
        historical_devices = [
            item for item in devices
            if item.get("revoked_at") or item.get("branch_status") != "active"
        ]
        self.detail_title.setText(str(company.get("subject") or "Empresa"))
        self.detail_subtitle.setText(
            f"{company.get('product_name') or 'eShokFix'} · "
            f"Licencia {company.get('license_id')} · "
            f"Identidad de empresa {company.get('organization_id') or '—'}"
        )

        pending_total = sum(int(item.get("pending_changes", 0) or 0) for item in active_devices)
        online_total = sum(
            1 for item in active_devices if item.get("connection_state") == "online"
        )
        self.metric_values["operations"].setText(str(company.get("operation_count", 0)))
        self.metric_values["branches"].setText(
            f"{company.get('active_branches', 0)} / {company.get('branch_limit', 1)}"
        )
        self.metric_values["devices"].setText(str(online_total))
        self.metric_values["pending"].setText(str(pending_total))
        self.metric_values["conflicts"].setText(
            str(company.get("conflict_count", 0))
        )

        self.devices_table.setRowCount(len(active_devices))
        for row, device in enumerate(active_devices):
            cursor = (
                f"{device.get('acknowledged_cursor', 0)} / "
                f"{device.get('server_cursor', 0)}"
            )
            values = (
                str(device.get("branch_name") or "—"),
                str(device.get("device_label") or device.get("device_id") or "—"),
                "EN LÍNEA" if device.get("connection_state") == "online" else "SIN ACTIVIDAD",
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

        self.revoked_history_label.setText(
            f"Historial: {len(historical_devices)} dispositivo(s) revocado(s) o pertenecientes "
            "a sucursales deshabilitadas. Se conservan para auditoría, pero no aparecen "
            "como dispositivos activos ni se contabilizan en pendientes."
        )

        self.operations_table.setRowCount(len(operations))
        for row, operation in enumerate(operations):
            conflict = operation.get("conflict_with_sequence")
            values = (
                str(operation.get("sequence", "—")),
                _format_datetime(operation.get("created_at")),
                str(operation.get("branch_name") or "—"),
                str(operation.get("device_label") or "—"),
                f"{operation.get('entity_type', '—')} · {operation.get('entity_id', '—')}",
                str(operation.get("action", "—")).upper(),
                f"Sí · #{conflict}" if conflict is not None else "No",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column in {2, 3, 4}:
                    item.setToolTip(value)
                self.operations_table.setItem(row, column, item)

        self.detail_feedback.setText(
            f"Cursor global de la empresa: {company.get('server_cursor', 0)} · "
            f"Actualizado: {_format_datetime(overview.get('server_time'))} · "
            f"Operaciones mostradas: {len(operations)}"
        )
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
