from __future__ import annotations

import calendar
import re
from collections.abc import Callable
from datetime import date, datetime, time, timedelta
from typing import Any

from PySide6.QtCore import QDate, Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDateEdit,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from .client import APIError, AppManagerClient
from .licensing import format_license_key

_STATUS_LABELS = {
    "active": "Activa",
    "pending": "Pendiente",
    "expired": "Vencida",
    "revoked": "Bloqueada",
    "suspended": "Suspendida",
}

_PREDEFINED_LICENSE_CODES = ("eshok", "eshok-empresarial", "eshok-experience")
_PREDEFINED_LICENSE_FALLBACKS: dict[str, dict[str, Any]] = {
    "eshok": {
        "code": "eshok", "name": "Licencia eShok",
        "description": "Uso completo en local para una empresa y un dispositivo servidor. App Manager valida la vigencia.",
        "license_mode": "single_device", "max_branches": 1,
        "max_devices_total": 1, "max_devices_per_branch": 1,
        "permissions": ["use", "updates"], "features": [],
    },
    "eshok-empresarial": {
        "code": "eshok-empresarial", "name": "Licencia eShok Empresarial",
        "description": "Dos dispositivos: servidor principal y una sucursal, con interconexión y sincronización en vivo.",
        "license_mode": "multi_branch", "max_branches": 2,
        "max_devices_total": 2, "max_devices_per_branch": 1,
        "permissions": ["use", "updates"], "features": ["lectura.sync"],
    },
    "eshok-experience": {
        "code": "eshok-experience", "name": "eShok Experience",
        "description": "Dos dispositivos, interconexión en vivo y nivel Experience para módulos adicionales aprobados a futuro.",
        "license_mode": "multi_branch", "max_branches": 2,
        "max_devices_total": 2, "max_devices_per_branch": 1,
        "permissions": ["use", "updates"], "features": ["lectura.sync", "experience"],
    },
}


def _add_months(value: date, months: int) -> date:
    total_month = value.month - 1 + months
    year = value.year + total_month // 12
    month = total_month % 12 + 1
    day = min(value.day, calendar.monthrange(year, month)[1])
    return date(year, month, day)


def _format_datetime(value: object) -> str:
    if not isinstance(value, str) or not value:
        return "Sin vencimiento"
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone()
        return parsed.strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return value


def _expiry_from_date(value: QDate) -> str:
    selected = date.fromisoformat(value.toString(Qt.DateFormat.ISODate))
    local_timezone = datetime.now().astimezone().tzinfo
    expiration = datetime.combine(
        selected,
        time(hour=23, minute=59, second=59),
        tzinfo=local_timezone,
    )
    return expiration.isoformat()


class LicenseManagerPage(QWidget):
    """Inline product and license management page inside the main application window."""

    def __init__(
        self,
        client: AppManagerClient,
        token: str,
        on_back: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.client = client
        self.token = token
        self.on_back = on_back
        self.products: list[dict[str, Any]] = []
        self.profiles: list[dict[str, Any]] = []
        self.selected_profile_id: str | None = None
        self.licenses: list[dict[str, Any]] = []
        self.license_offset = 0
        self.more_licenses_available = False
        self.current_details: dict[str, Any] | None = None
        self.pending_device_registrations: list[dict[str, Any]] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(9)

        heading = QHBoxLayout()
        title_column = QVBoxLayout()
        title = QLabel("Licencias")
        title.setObjectName("pageTitle")
        description = QLabel(
            "Administra licencias, equipos autorizados y productos eShok."
        )
        description.setObjectName("mutedText")
        title_column.addWidget(title)
        title_column.addWidget(description)
        heading.addLayout(title_column, 1)
        layout.addLayout(heading)

        self.overview_metrics = self._build_overview_metrics()
        layout.addWidget(self.overview_metrics["container"])

        self.tabs = QTabWidget()
        self.tabs.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        self.tabs.addTab(self._build_licenses_tab(), "Licencias")
        self.tabs.addTab(self._build_profiles_tab(), "Perfiles")
        self.tabs.addTab(self._build_products_tab(), "Productos")
        layout.addWidget(self.tabs, 1)

        self.feedback_label = QLabel("")
        self.feedback_label.setObjectName("mutedText")
        self.feedback_label.setWordWrap(True)
        layout.addWidget(self.feedback_label)
        self.refresh_all(silent=True)

    @staticmethod
    def _card(title: str) -> tuple[QFrame, QVBoxLayout]:
        frame = QFrame()
        frame.setObjectName("metricCard")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(16, 13, 16, 13)
        layout.setSpacing(8)
        heading = QLabel(title)
        heading.setObjectName("sectionTitle")
        layout.addWidget(heading)
        return frame, layout

    def _build_overview_metrics(self) -> dict[str, Any]:
        container = QFrame()
        container.setObjectName("licenseOverview")
        row = QHBoxLayout(container)
        row.setContentsMargins(0, 2, 0, 2)
        row.setSpacing(10)
        metrics: dict[str, Any] = {"container": container}
        cards = (
            ("total", "LICENCIAS EMITIDAS", "Todas las claves"),
            ("active", "LICENCIAS ACTIVAS", "Con autorización vigente"),
            ("attention", "REQUIEREN ATENCIÓN", "Pendientes, vencidas o revocadas"),
            ("products", "PRODUCTOS ACTIVOS", "Disponibles para emitir"),
        )
        for key, title, hint in cards:
            card = QFrame()
            card.setObjectName("overviewMetric")
            card.setMinimumWidth(0)
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(13, 10, 13, 10)
            card_layout.setSpacing(3)
            label = QLabel(title)
            label.setObjectName("metricLabel")
            value = QLabel("0")
            value.setObjectName("metricValue")
            helper = QLabel(hint)
            helper.setObjectName("metricHint")
            helper.setWordWrap(True)
            card_layout.addWidget(label)
            card_layout.addWidget(value)
            card_layout.addWidget(helper)
            row.addWidget(card, 1)
            metrics[key] = value
        self.setStyleSheet(self.styleSheet() + """
            QFrame#licenseOverview { background: transparent; }
            QFrame#overviewMetric {
                background: #FFFFFF;
                border: 1px solid #E8E2EF;
                border-radius: 13px;
            }
            QLabel#metricLabel {
                color: #756A81;
                font-size: 9px;
                font-weight: 700;
                letter-spacing: 0.6px;
            }
            QLabel#metricValue {
                color: #30253E;
                font-size: 25px;
                font-weight: 800;
            }
            QLabel#metricHint {
                color: #8C8298;
                font-size: 10px;
            }
            QFrame#metricCard, QFrame#internalPageHeader {
                background: #FFFFFF;
                border: 1px solid #E8E2EF;
                border-radius: 14px;
            }
            QLabel#sectionTitle {
                color: #30253E;
                font-size: 15px;
                font-weight: 800;
            }
            QPushButton#backButton {
                background: #F1ECF8;
                color: #60429E;
                border: 1px solid #E4DCF0;
                border-radius: 9px;
                padding: 9px 13px;
                font-weight: 750;
            }
            QPushButton#backButton:hover { background: #E8E0F3; }
            QTableWidget {
                background: #FFFFFF;
                alternate-background-color: #FAF8FC;
                border: 1px solid #E8E2EF;
                border-radius: 10px;
                gridline-color: #F0ECF4;
                selection-background-color: #E8E0F3;
                selection-color: #30253E;
            }
            QTableWidget::item { padding: 7px; }
            QTableWidget#licenseTable {
                background: #FFFFFF;
                alternate-background-color: #F8F6FB;
                border: 1px solid #E8E2EF;
                border-radius: 12px;
                gridline-color: #EEEAF3;
                selection-background-color: #E8E0F3;
                selection-color: #30253E;
            }
            QTableWidget#licenseTable::item { padding: 7px; }
            QTableWidget#profileTable {
                background: #FFFFFF;
                alternate-background-color: #F8F6FB;
                border: 1px solid #E8E2EF;
                border-radius: 12px;
                gridline-color: #EEEAF3;
                selection-background-color: #E8E0F3;
                selection-color: #30253E;
            }
            QTableWidget#profileTable::item { padding: 7px; }
            QTableWidget#profileTable QHeaderView::section {
                background: #F5F1FA;
                color: #59496F;
                border: 0;
                border-bottom: 1px solid #E8E2EF;
                padding: 9px 7px;
                font-weight: 700;
            }
            QTableWidget#licenseTable QHeaderView::section {
                background: #F5F1FA;
                color: #59496F;
                border: 0;
                border-bottom: 1px solid #E8E2EF;
                padding: 9px 7px;
                font-weight: 700;
            }
        """)
        return metrics

    def _update_overview_metrics(self) -> None:
        total = len(self.licenses)
        active = sum(item.get("status") == "active" for item in self.licenses)
        attention = sum(
            item.get("status") in {"pending", "expired", "revoked", "suspended"}
            for item in self.licenses
        )
        products = sum(item.get("status") == "active" for item in self.products)
        self.overview_metrics["total"].setText(str(total))
        self.overview_metrics["active"].setText(str(active))
        self.overview_metrics["attention"].setText(str(attention))
        self.overview_metrics["products"].setText(str(products))

    def _build_internal_page(self, title: str, panel: QFrame, description: str) -> QWidget:
        """Wrap a form or detail card in a scrollable in-window screen."""
        page = QWidget()
        page.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        page_layout = QVBoxLayout(page)
        page_layout.setContentsMargins(16, 12, 16, 14)
        page_layout.setSpacing(12)
        header = QFrame()
        header.setObjectName("internalPageHeader")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(14, 12, 14, 12)
        back_button = QPushButton("‹  Volver a licencias")
        back_button.setObjectName("backButton")
        back_button.clicked.connect(self.show_previous_license_view)
        title_column = QVBoxLayout()
        heading = QLabel(title)
        heading.setObjectName("sectionTitle")
        hint = QLabel(description)
        hint.setObjectName("mutedText")
        hint.setWordWrap(True)
        title_column.addWidget(heading)
        title_column.addWidget(hint)
        header_layout.addWidget(back_button, 0, Qt.AlignmentFlag.AlignVCenter)
        header_layout.addSpacing(8)
        header_layout.addLayout(title_column, 1)
        page_layout.addWidget(header)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(12)
        panel.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        panel.show()
        content_layout.addWidget(panel, 1)
        scroll.setWidget(content)
        page_layout.addWidget(scroll, 1)
        return page

    def _build_licenses_tab(self) -> QWidget:
        page = QWidget()
        page_layout = QVBoxLayout(page)
        page_layout.setContentsMargins(0, 0, 0, 0)
        self.license_views = QStackedWidget()
        self.license_views.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        page_layout.addWidget(self.license_views, 1)
        list_page = QWidget()
        layout = QVBoxLayout(list_page)
        layout.setContentsMargins(4, 8, 4, 4)
        layout.setSpacing(8)
        list_page.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )

        table_heading = QHBoxLayout()
        section_title = QLabel("Licencias emitidas")
        section_title.setObjectName("sectionTitle")
        section_hint = QLabel("Selecciona una fila para administrar sus detalles")
        section_hint.setObjectName("mutedText")
        table_heading.addWidget(section_title)
        table_heading.addStretch(1)
        table_heading.addWidget(section_hint)
        layout.addLayout(table_heading)

        toolbar = QHBoxLayout()
        self.license_search = QLineEdit()
        self.license_search.setPlaceholderText(
            "Buscar cliente, producto, dispositivo, huella o UUID..."
        )
        self.license_search.setMinimumWidth(180)
        self.license_search.textChanged.connect(self.filter_licenses)
        toolbar.addWidget(self.license_search, 1)
        self.license_status_input = QComboBox()
        self.license_status_input.addItem("Todas", "all")
        self.license_status_input.addItem("Disponibles", "available")
        self.license_status_input.addItem("Activadas", "activated")
        self.license_status_input.addItem("Bloqueadas", "blocked")
        self.license_status_input.addItem("Vencidas", "expired")
        self.license_status_input.currentIndexChanged.connect(
            lambda _index: self.load_licenses(reset=True)
        )
        toolbar.addWidget(self.license_status_input)
        self.issue_toggle_button = QPushButton("Generar licencia")
        self.issue_toggle_button.setObjectName("primaryButton")
        self.issue_toggle_button.clicked.connect(self.toggle_issue_form)
        toolbar.addWidget(self.issue_toggle_button)
        layout.addLayout(toolbar)

        self._build_issue_page()

        self.activation_panel, activation_layout = self._card(
            "Clave de licencia · se muestra una sola vez"
        )
        activation_description = QLabel(
            "Clave ESHK-XXXX-XXXX-XXXX-XXXX. App Manager conserva un hash para validar "
            "y una copia cifrada local que solo se revela después de confirmar el PIN."
        )
        activation_description.setObjectName("mutedText")
        activation_description.setWordWrap(True)
        activation_layout.addWidget(activation_description)
        self.activation_device_code_label = QLabel("")
        self.activation_device_code_label.setObjectName("mutedText")
        self.activation_device_code_label.setWordWrap(True)
        activation_layout.addWidget(self.activation_device_code_label)
        activation_row = QHBoxLayout()
        self.activation_code_input = QLineEdit()
        self.activation_code_input.setReadOnly(True)
        self.activation_code_input.setCursorPosition(0)
        copy_button = QPushButton("Copiar clave")
        copy_button.setObjectName("primaryButton")
        copy_button.clicked.connect(self.copy_activation_code)
        hide_code_button = QPushButton("Ocultar clave")
        hide_code_button.clicked.connect(self.hide_activation_code)
        activation_row.addWidget(self.activation_code_input, 1)
        activation_row.addWidget(copy_button)
        activation_row.addWidget(hide_code_button)
        activation_layout.addLayout(activation_row)
        self.activation_copy_status = QLabel("")
        self.activation_copy_status.setObjectName("mutedText")
        activation_layout.addWidget(self.activation_copy_status)
        self.activation_panel.hide()

        self.license_table = QTableWidget(0, 11)
        self.license_table.setObjectName("licenseTable")
        self.license_table.setHorizontalHeaderLabels(
            [
                "Cliente / empresa",
                "Producto",
                "Perfil",
                "Modalidad",
                "Capacidad",
                "Estado",
                "Dispositivo principal",
                "Creada",
                "Última actividad",
                "ID interno",
                "Huella",
            ]
        )
        self.license_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.license_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.license_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.license_table.verticalHeader().setVisible(False)
        self.license_table.setAlternatingRowColors(True)
        self.license_table.setShowGrid(False)
        self.license_table.verticalHeader().setDefaultSectionSize(42)
        self.license_table.setColumnHidden(9, True)
        self.license_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.license_table.setMinimumHeight(300)
        self.license_table.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        self.license_table.itemSelectionChanged.connect(self.update_action_state)
        self.license_table.cellDoubleClicked.connect(
            lambda _row, _column: self.show_license_details()
        )
        layout.addWidget(self.license_table, 1)

        actions = QHBoxLayout()
        self.details_button = QPushButton("Ver detalle")
        self.details_button.clicked.connect(self.show_license_details)
        self.release_button = QPushButton("Liberar")
        self.release_button.clicked.connect(self.release_selected)
        self.block_button = QPushButton("Bloquear")
        self.block_button.clicked.connect(self.show_revoke_form)
        self.reissue_key_button = QPushButton("Nueva clave")
        self.reissue_key_button.clicked.connect(self.show_reissue_key_form)
        self.renew_button = QPushButton("Renovar")
        self.renew_button.clicked.connect(self.show_renew_form)
        self.delete_blocked_button = QPushButton("Eliminar bloqueada")
        self.delete_blocked_button.clicked.connect(self.delete_selected)
        self.load_more_button = QPushButton("Cargar siguientes 100")
        self.load_more_button.clicked.connect(lambda: self.load_licenses(reset=False))
        for button in (
            self.details_button,
            self.release_button,
            self.block_button,
            self.reissue_key_button,
            self.renew_button,
            self.delete_blocked_button,
        ):
            button.setEnabled(False)
            actions.addWidget(button)
        actions.addStretch(1)
        self.license_count_label = QLabel("0 licencias")
        self.license_count_label.setObjectName("mutedText")
        actions.addWidget(self.license_count_label)
        actions.addWidget(self.load_more_button)
        layout.addLayout(actions)

        self.reissue_panel, reissue_layout = self._card("Generar una nueva clave de licencia")
        reissue_description = QLabel(
            "La clave anterior dejará de servir para nuevas activaciones. "
            "Los dispositivos que ya están activados conservarán su token y seguirán validando normalmente."
        )
        reissue_description.setObjectName("mutedText")
        reissue_description.setWordWrap(True)
        reissue_layout.addWidget(reissue_description)
        reissue_actions = QHBoxLayout()
        reissue_actions.addStretch(1)
        reissue_cancel = QPushButton("Cancelar")
        reissue_cancel.clicked.connect(self.show_license_list)
        self.reissue_confirm_button = QPushButton("Generar nueva clave")
        self.reissue_confirm_button.setObjectName("primaryButton")
        self.reissue_confirm_button.clicked.connect(self.reissue_license_key)
        reissue_actions.addWidget(reissue_cancel)
        reissue_actions.addWidget(self.reissue_confirm_button)
        reissue_layout.addLayout(reissue_actions)
        self.reissue_panel.hide()

        self.details_panel, details_layout = self._card("Detalles de la licencia")
        self.detail_labels: dict[str, QLabel] = {}
        detail_grid = QGridLayout()
        detail_fields = (
            ("license_id", "ID de licencia"),
            ("product", "Producto"),
            ("subject", "Cliente / empresa"),
            ("status", "Estado"),
            ("issued", "Creada"),
            ("starts", "Válida desde"),
            ("expires", "Vencimiento"),
            ("activations", "Dispositivos activos"),
            ("branches", "Sucursales activas"),
            ("branch_capacity", "Capacidad por sucursal"),
            ("branch_names", "Sucursales registradas"),
            ("permissions", "Permisos"),
            ("key_id", "Identificador de firma"),
            ("revocation_reason", "Motivo de bloqueo"),
            ("sale_note", "Nota de venta"),
            ("payment", "Pago confirmado por"),
            ("device", "Dispositivo principal"),
            ("device_info", "Modelo / sistema"),
            ("fingerprint", "Huella criptográfica SHA-256"),
            ("last_validated", "Última validación"),
        )
        for index, (key, label_text) in enumerate(detail_fields):
            row, column = divmod(index, 2)
            label = QLabel("—")
            label.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
            )
            detail_grid.addWidget(QLabel(f"{label_text}:"), row, column * 2)
            detail_grid.addWidget(label, row, column * 2 + 1)
            self.detail_labels[key] = label
        details_layout.addLayout(detail_grid)

        self.enterprise_branches: list[dict[str, Any]] = []
        self.current_license_id: str | None = None
        self.enterprise_management_panel = QFrame()
        enterprise_layout = QGridLayout(self.enterprise_management_panel)
        enterprise_layout.setContentsMargins(0, 10, 0, 0)
        enterprise_layout.setHorizontalSpacing(12)
        enterprise_layout.setVerticalSpacing(7)
        branch_heading = QLabel("Sucursales de esta empresa")
        device_heading = QLabel("Dispositivos de la sucursal seleccionada")
        branch_heading.setObjectName("sectionTitle")
        device_heading.setObjectName("sectionTitle")
        enterprise_layout.addWidget(branch_heading, 0, 0)
        enterprise_layout.addWidget(device_heading, 0, 1)
        self.branch_table = QTableWidget(0, 4)
        self.branch_table.setHorizontalHeaderLabels(
            ["Sucursal", "Código", "Estado", "Dispositivos"]
        )
        self.branch_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.branch_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.branch_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.branch_table.verticalHeader().setVisible(False)
        self.branch_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.branch_table.setMinimumHeight(170)
        self.branch_table.setMaximumHeight(16777215)
        self.branch_table.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        self.branch_table.itemSelectionChanged.connect(self.populate_enterprise_devices)
        enterprise_layout.addWidget(self.branch_table, 1, 0)
        self.device_table = QTableWidget(0, 5)
        self.device_table.setHorizontalHeaderLabels(
            ["Dispositivo", "Estado", "Huella SHA-256", "Activado", "Última validación"]
        )
        self.device_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.device_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.device_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.device_table.verticalHeader().setVisible(False)
        self.device_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.device_table.setMinimumHeight(170)
        self.device_table.setMaximumHeight(16777215)
        self.device_table.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        self.device_table.itemSelectionChanged.connect(self.update_enterprise_action_state)
        enterprise_layout.addWidget(self.device_table, 1, 1)
        enterprise_actions = QHBoxLayout()
        self.revoke_branch_button = QPushButton("Liberar sucursal secundaria")
        self.revoke_branch_button.clicked.connect(self.revoke_selected_enterprise_branch)
        self.revoke_device_button = QPushButton("Liberar dispositivo secundario")
        self.revoke_device_button.clicked.connect(self.revoke_selected_enterprise_device)
        self.release_primary_device_button = QPushButton("Liberar principal (con pago)")
        self.release_primary_device_button.clicked.connect(
            self.release_selected_primary_device
        )
        enterprise_actions.addWidget(self.revoke_branch_button)
        enterprise_actions.addWidget(self.revoke_device_button)
        enterprise_actions.addWidget(self.release_primary_device_button)
        enterprise_actions.addStretch(1)
        enterprise_layout.addLayout(enterprise_actions, 2, 0, 1, 2)
        self.enterprise_management_panel.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        details_layout.addWidget(self.enterprise_management_panel, 1)
        self.enterprise_management_panel.hide()

        self.events_table = QTableWidget(0, 4)
        self.events_table.setHorizontalHeaderLabels(
            ["Fecha", "Operación", "Administrador", "Detalle"]
        )
        self.events_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.events_table.verticalHeader().setVisible(False)
        self.events_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.events_table.setMaximumHeight(16777215)
        self.events_table.setMinimumHeight(120)
        details_layout.addWidget(QLabel("Historial de esta licencia"))
        details_layout.addWidget(self.events_table, 1)

        details_actions = QHBoxLayout()
        self.reveal_key_pin_input = QLineEdit()
        self.reveal_key_pin_input.setMaxLength(6)
        self.reveal_key_pin_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.reveal_key_pin_input.setPlaceholderText("PIN de administrador")
        self.reveal_key_pin_input.setFixedWidth(190)
        self.reveal_key_pin_input.setInputMethodHints(Qt.InputMethodHint.ImhDigitsOnly)
        self.reveal_key_button = QPushButton("Consultar número de serie")
        self.reveal_key_button.clicked.connect(self.reveal_selected_license_key)
        details_actions.addWidget(self.reveal_key_pin_input)
        details_actions.addWidget(self.reveal_key_button)
        details_actions.addStretch(1)
        details_layout.addLayout(details_actions)

        self.copy_license_id_button = QPushButton("Copiar ID de licencia")
        self.copy_license_id_button.setEnabled(False)
        self.copy_license_id_button.clicked.connect(self.copy_license_id)
        details_layout.addWidget(
            self.copy_license_id_button,
            alignment=Qt.AlignmentFlag.AlignRight,
        )
        self.details_panel.hide()

        self.pending_inline_action: tuple[str, str, str] | None = None
        self.inline_action_panel, inline_action_layout = self._card("Confirmar acción")
        self.inline_action_description = QLabel("")
        self.inline_action_description.setObjectName("mutedText")
        self.inline_action_description.setWordWrap(True)
        self.inline_action_reason_input = QLineEdit()
        self.inline_action_reason_input.setMaxLength(500)
        self.inline_action_reason_input.setPlaceholderText("Motivo (mínimo cinco caracteres)")
        inline_action_layout.addWidget(self.inline_action_description)
        inline_action_layout.addWidget(self.inline_action_reason_input)
        self.primary_release_controls = QWidget()
        primary_release_layout = QHBoxLayout(self.primary_release_controls)
        primary_release_layout.setContentsMargins(0, 0, 0, 0)
        self.primary_release_pin_input = QLineEdit()
        self.primary_release_pin_input.setMaxLength(6)
        self.primary_release_pin_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.primary_release_pin_input.setInputMethodHints(Qt.InputMethodHint.ImhDigitsOnly)
        self.primary_release_pin_input.setPlaceholderText("PIN de administrador")
        self.primary_release_payment_reference_input = QLineEdit()
        self.primary_release_payment_reference_input.setMaxLength(160)
        self.primary_release_payment_reference_input.setPlaceholderText(
            "Referencia de pago / recibo"
        )
        self.primary_release_payment_confirmed = QCheckBox(
            "Confirmo que el pago fue recibido"
        )
        primary_release_layout.addWidget(self.primary_release_pin_input)
        primary_release_layout.addWidget(self.primary_release_payment_reference_input, 1)
        primary_release_layout.addWidget(self.primary_release_payment_confirmed)
        inline_action_layout.addWidget(self.primary_release_controls)
        self.primary_release_controls.hide()
        inline_action_buttons = QHBoxLayout()
        inline_action_buttons.addStretch(1)
        cancel_inline_action = QPushButton("Cancelar")
        cancel_inline_action.clicked.connect(self.cancel_inline_action)
        self.inline_action_confirm_button = QPushButton("Confirmar")
        self.inline_action_confirm_button.setObjectName("primaryButton")
        self.inline_action_confirm_button.clicked.connect(self.confirm_inline_action)
        inline_action_buttons.addWidget(cancel_inline_action)
        inline_action_buttons.addWidget(self.inline_action_confirm_button)
        inline_action_layout.addLayout(inline_action_buttons)
        self.inline_action_panel.hide()

        self.renew_panel, renew_layout = self._card("Renovar licencia")
        renew_row = QHBoxLayout()
        renew_row.addWidget(QLabel("Nueva fecha de vencimiento"))
        self.renew_expiry_input = QDateEdit()
        self.renew_expiry_input.setCalendarPopup(True)
        self.renew_expiry_input.setDisplayFormat("dd/MM/yyyy")
        self.renew_expiry_input.setMinimumDate(QDate.currentDate().addDays(1))
        renew_row.addWidget(self.renew_expiry_input)
        renew_row.addStretch(1)
        self.renew_confirm_button = QPushButton("Confirmar renovación")
        self.renew_confirm_button.setObjectName("primaryButton")
        self.renew_confirm_button.clicked.connect(self.renew_license)
        renew_cancel = QPushButton("Cancelar")
        renew_cancel.clicked.connect(self.show_license_list)
        renew_row.addWidget(renew_cancel)
        renew_row.addWidget(self.renew_confirm_button)
        renew_layout.addLayout(renew_row)
        self.renew_panel.hide()

        self.revoke_panel, revoke_layout = self._card("Bloquear licencia")
        revoke_description = QLabel(
            "El bloqueo impedirá nuevas activaciones y se aplicará en la siguiente validación online del cliente."
        )
        revoke_description.setObjectName("mutedText")
        revoke_description.setWordWrap(True)
        revoke_layout.addWidget(revoke_description)
        revoke_row = QHBoxLayout()
        self.revoke_reason_input = QLineEdit()
        self.revoke_reason_input.setMaxLength(500)
        self.revoke_reason_input.setPlaceholderText("Motivo de la revocación")
        self.revoke_confirm_button = QPushButton("Confirmar bloqueo")
        self.revoke_confirm_button.setObjectName("primaryButton")
        self.revoke_confirm_button.clicked.connect(self.revoke_license)
        revoke_cancel = QPushButton("Cancelar")
        revoke_cancel.clicked.connect(self.show_license_list)
        revoke_row.addWidget(self.revoke_reason_input, 1)
        revoke_row.addWidget(revoke_cancel)
        revoke_row.addWidget(self.revoke_confirm_button)
        revoke_layout.addLayout(revoke_row)
        self.revoke_panel.hide()
        self.license_list_page = list_page
        self.activation_page = self._build_internal_page("Clave generada", self.activation_panel,
            "Copia y resguarda la clave. App Manager conserva una copia cifrada.")
        self.details_page = self._build_internal_page("Detalle de licencia", self.details_panel,
            "Información, sucursales, dispositivos y actividad de esta licencia.")
        self.reissue_page = self._build_internal_page("Renovar clave comercial", self.reissue_panel,
            "La clave anterior dejará de autorizar nuevas activaciones.")
        self.inline_action_page = self._build_internal_page("Confirmar operación", self.inline_action_panel,
            "Revisa el alcance de la operación e indica el motivo para continuar.")
        self.renew_page = self._build_internal_page("Renovar licencia", self.renew_panel,
            "Define la nueva fecha de vencimiento de esta licencia.")
        self.revoke_page = self._build_internal_page("Bloquear licencia", self.revoke_panel,
            "El bloqueo se aplicará en la siguiente validación online del cliente.")
        for internal_page in (self.license_list_page, self.issue_form_page, self.activation_page,
                              self.details_page, self.reissue_page, self.inline_action_page,
                              self.renew_page, self.revoke_page):
            self.license_views.addWidget(internal_page)
        self.license_views.setCurrentWidget(self.license_list_page)
        self._action_return_page = self.license_list_page
        return page

    def _build_issue_page(self) -> None:
        """Build the license-sale flow as an in-app screen, not a top-level window."""
        self.issue_form_page = QWidget(self.license_views)
        self.issue_form_page.setObjectName("issueFormPage")
        self.issue_form_page.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        root = QVBoxLayout(self.issue_form_page)
        root.setContentsMargins(16, 12, 16, 14)
        root.setSpacing(12)
        heading = QHBoxLayout()
        heading.setSpacing(10)
        back_button = QPushButton("‹  Volver a licencias")
        back_button.setObjectName("backButton")
        back_button.clicked.connect(self.show_previous_license_view)
        title_column = QVBoxLayout()
        title_column.setSpacing(3)
        title = QLabel("Crear licencia")
        title.setObjectName("pageTitle")
        subtitle = QLabel(
            "Selecciona una licencia predefinida o crea una configuración personalizada. "
            "Puedes ajustar los valores antes de generar."
        )
        subtitle.setObjectName("mutedText")
        subtitle.setWordWrap(True)
        title_column.addWidget(title)
        title_column.addWidget(subtitle)
        heading.addWidget(back_button, 0, Qt.AlignmentFlag.AlignVCenter)
        heading.addLayout(title_column, 1)
        root.addLayout(heading)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 4, 0)
        content_layout.setSpacing(10)

        def section(title_text: str, helper: str = "") -> tuple[QFrame, QVBoxLayout]:
            frame = QFrame()
            frame.setObjectName("metricCard")
            section_layout = QVBoxLayout(frame)
            section_layout.setContentsMargins(15, 13, 15, 13)
            section_layout.setSpacing(8)
            label = QLabel(title_text)
            label.setObjectName("sectionTitle")
            section_layout.addWidget(label)
            if helper:
                hint = QLabel(helper)
                hint.setObjectName("mutedText")
                hint.setWordWrap(True)
                section_layout.addWidget(hint)
            content_layout.addWidget(frame)
            return frame, section_layout

        _company_frame, company_layout = section(
            "1. Empresa y dispositivo",
            "El ID EQ vincula la licencia al teléfono que solicitó la autorización.",
        )
        company_grid = QGridLayout()
        company_grid.setHorizontalSpacing(12)
        company_grid.setVerticalSpacing(6)
        self.issue_product_input = QComboBox()
        self.issue_product_input.currentIndexChanged.connect(self.update_license_mode)
        self.issue_subject_input = QLineEdit()
        self.issue_subject_input.setMaxLength(160)
        self.issue_subject_input.setPlaceholderText("Nombre del taller, local o empresa")
        self.issue_device_code_label = QLabel("ID del teléfono eShokFix")
        self.issue_device_code_input = QLineEdit()
        self.issue_device_code_input.setMaxLength(24)
        self.issue_device_code_input.setPlaceholderText("EQ-XXXXXXXXXX-XXXXXXXXXX")
        self.issue_device_code_input.setClearButtonEnabled(True)
        self.issue_activations_label = QLabel("Activaciones permitidas")
        self.issue_activations_input = QSpinBox()
        self.issue_activations_input.setRange(1, 100)
        self.issue_activations_input.setValue(1)
        company_grid.addWidget(QLabel("Producto"), 0, 0)
        company_grid.addWidget(QLabel("Empresa"), 0, 1)
        company_grid.addWidget(self.issue_product_input, 1, 0)
        company_grid.addWidget(self.issue_subject_input, 1, 1)
        company_grid.addWidget(self.issue_device_code_label, 2, 0)
        company_grid.addWidget(self.issue_device_code_input, 3, 0)
        company_grid.addWidget(self.issue_activations_label, 2, 1)
        company_grid.addWidget(self.issue_activations_input, 3, 1)
        company_layout.addLayout(company_grid)

        _type_frame, type_layout = section(
            "2. Tipo de licencia",
            "Las predefinidas cargan una configuración comercial lista para usar. "
            "Personalizada empieza en blanco.",
        )
        type_grid = QGridLayout()
        type_grid.setHorizontalSpacing(12)
        type_grid.addWidget(QLabel("Modalidad de creación"), 0, 0)
        self.issue_type_input = QComboBox()
        self.issue_type_input.addItem("Predefinida", "predefined")
        self.issue_type_input.addItem("Personalizada", "custom")
        self.issue_type_input.currentIndexChanged.connect(self.apply_issue_type_mode)
        self.issue_profile_label = QLabel("Licencia predefinida")
        type_grid.addWidget(self.issue_profile_label, 0, 1)
        self.issue_profile_input = QComboBox()
        self.issue_profile_input.currentIndexChanged.connect(
            self.apply_selected_issue_profile
        )
        self.issue_profile_summary = QLabel("")
        self.issue_profile_summary.setObjectName("mutedText")
        self.issue_profile_summary.setWordWrap(True)
        type_grid.addWidget(self.issue_type_input, 1, 0)
        type_grid.addWidget(self.issue_profile_input, 1, 1)
        type_layout.addLayout(type_grid)
        type_layout.addWidget(self.issue_profile_summary)

        _capacity_frame, capacity_layout = section(
            "3. Capacidad y permisos",
            "Los valores se pueden editar incluso cuando partes de una licencia predefinida.",
        )
        capacity_grid = QGridLayout()
        capacity_grid.setHorizontalSpacing(12)
        capacity_grid.setVerticalSpacing(6)
        self.issue_branch_limit_label = QLabel("Sucursales / dispositivos autorizados")
        self.issue_branch_limit_input = QSpinBox()
        self.issue_branch_limit_input.setRange(0, 100)
        self.issue_branch_limit_input.setValue(0)
        self.issue_devices_per_branch_label = QLabel("Dispositivos por sucursal")
        self.issue_devices_per_branch_input = QSpinBox()
        self.issue_devices_per_branch_input.setRange(0, 100)
        self.issue_devices_per_branch_input.setValue(0)
        self.issue_total_devices_label = QLabel("Dispositivos totales: —")
        self.issue_total_devices_label.setObjectName("mutedText")
        self.issue_branch_limit_input.valueChanged.connect(self.update_issue_capacity_summary)
        self.issue_devices_per_branch_input.valueChanged.connect(self.update_issue_capacity_summary)
        capacity_grid.addWidget(self.issue_branch_limit_label, 0, 0)
        capacity_grid.addWidget(self.issue_devices_per_branch_label, 0, 1)
        capacity_grid.addWidget(self.issue_branch_limit_input, 1, 0)
        capacity_grid.addWidget(self.issue_devices_per_branch_input, 1, 1)
        capacity_grid.addWidget(self.issue_total_devices_label, 2, 0, 1, 2)
        capacity_layout.addLayout(capacity_grid)

        permissions_title = QLabel("Permisos")
        permissions_title.setObjectName("sectionTitle")
        capacity_layout.addWidget(permissions_title)
        permission_row = QHBoxLayout()
        self.issue_permission_use_input = QCheckBox("Uso completo de eShokFix")
        self.issue_permission_updates_input = QCheckBox("Recibir actualizaciones")
        self.issue_permission_use_input.setChecked(True)
        self.issue_permission_updates_input.setChecked(True)
        permission_row.addWidget(self.issue_permission_use_input)
        permission_row.addWidget(self.issue_permission_updates_input)
        permission_row.addStretch(1)
        capacity_layout.addLayout(permission_row)

        features_title = QLabel("Funciones incluidas")
        features_title.setObjectName("sectionTitle")
        capacity_layout.addWidget(features_title)
        self.issue_feature_sync_input = QCheckBox(
            "Interconexión y sincronización en vivo (Lectura eShok)"
        )
        self.issue_feature_experience_input = QCheckBox(
            "Nivel Experience · módulos adicionales aprobados a futuro"
        )
        capacity_layout.addWidget(self.issue_feature_sync_input)
        capacity_layout.addWidget(self.issue_feature_experience_input)
        self.issue_feature_experience_input.setToolTip(
            "Identifica el nivel Experience. Los módulos adicionales se habilitarán "
            "cuando se publiquen y sean aprobados."
        )

        _term_frame, term_layout = section(
            "4. Vigencia",
            "La fecha puede ajustarse manualmente antes de emitir.",
        )
        term_grid = QGridLayout()
        term_grid.setHorizontalSpacing(12)
        self.issue_months_label = QLabel("Meses de vigencia")
        self.issue_months_input = QSpinBox()
        self.issue_months_input.setRange(0, 120)
        self.issue_months_input.setValue(0)
        self.issue_months_input.valueChanged.connect(self.update_individual_expiry)
        self.issue_term_label = QLabel("Plazo")
        self.issue_term_input = QComboBox()
        self.issue_term_input.currentIndexChanged.connect(self.apply_issue_term)
        self.issue_expiry_enabled_input = QCheckBox("Definir fecha de vencimiento")
        self.issue_expiry_enabled_input.setChecked(False)
        self.issue_expiry_input = QDateEdit(QDate.currentDate().addMonths(1))
        self.issue_expiry_input.setCalendarPopup(True)
        self.issue_expiry_input.setDisplayFormat("dd/MM/yyyy")
        self.issue_expiry_input.setMinimumDate(QDate.currentDate().addDays(1))
        self.issue_expiry_input.setEnabled(False)
        self.issue_expiry_enabled_input.toggled.connect(self.issue_expiry_input.setEnabled)
        term_grid.addWidget(self.issue_months_label, 0, 0)
        term_grid.addWidget(self.issue_term_label, 0, 0)
        term_grid.addWidget(self.issue_expiry_enabled_input, 0, 1)
        term_grid.addWidget(self.issue_months_input, 1, 0)
        term_grid.addWidget(self.issue_term_input, 1, 0)
        term_grid.addWidget(self.issue_expiry_input, 1, 1)
        term_layout.addLayout(term_grid)
        self.issue_support_hint = QLabel("")
        self.issue_support_hint.setObjectName("mutedText")
        self.issue_support_hint.setWordWrap(True)
        term_layout.addWidget(self.issue_support_hint)

        _sale_frame, sale_layout = section(
            "5. Venta",
            "La nota y la confirmación de pago se conservan en el registro de la licencia.",
        )
        self.issue_sale_note_input = QTextEdit()
        self.issue_sale_note_input.setPlaceholderText(
            "Nota de venta: forma de pago, folio, referencia o acuerdo (opcional)"
        )
        self.issue_sale_note_input.setMaximumHeight(76)
        sale_layout.addWidget(QLabel("Nota de venta"))
        sale_layout.addWidget(self.issue_sale_note_input)
        self.issue_payment_confirmed_input = QCheckBox(
            "Confirmo que recibí el pago y autorizo emitir esta licencia"
        )
        sale_layout.addWidget(self.issue_payment_confirmed_input)

        scroll.setWidget(content)
        root.addWidget(scroll, 1)
        self.issue_form_error = QLabel("")
        self.issue_form_error.setStyleSheet("color: #A22B37;")
        self.issue_form_error.setWordWrap(True)
        self.issue_form_error.hide()
        root.addWidget(self.issue_form_error)
        actions = QHBoxLayout()
        actions.addStretch(1)
        cancel = QPushButton("Cancelar")
        cancel.clicked.connect(self.show_license_list)
        self.issue_button = QPushButton("Generar licencia")
        self.issue_button.setObjectName("primaryButton")
        self.issue_button.clicked.connect(self.issue_license)
        actions.addWidget(cancel)
        actions.addWidget(self.issue_button)
        root.addLayout(actions)
        self.issue_form_page.setStyleSheet(self.styleSheet() + """
            QWidget#issueFormPage { background: #F7F5FA; }
            QFrame#metricCard {
                background: #FFFFFF;
                border: 1px solid #E8E2EF;
                border-radius: 13px;
            }
        """)

    def _build_products_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 14, 8, 8)
        layout.setSpacing(12)

        self.product_form_panel, form_layout = self._card("Registrar producto")
        description = QLabel(
            "Configura el identificador del producto y los días de gracia offline "
            "que heredarán sus nuevas licencias."
        )
        description.setObjectName("mutedText")
        description.setWordWrap(True)
        form_layout.addWidget(description)

        form = QGridLayout()
        self.product_code_input = QLineEdit()
        self.product_code_input.setMaxLength(64)
        self.product_code_input.setPlaceholderText("ej. eshokfix")
        self.product_name_input = QLineEdit()
        self.product_name_input.setMaxLength(120)
        self.product_name_input.setPlaceholderText("Nombre del producto")
        self.grace_days_input = QSpinBox()
        self.grace_days_input.setRange(0, 30)
        self.grace_days_input.setValue(7)
        self.create_product_button = QPushButton("Registrar producto")
        self.create_product_button.setObjectName("primaryButton")
        self.create_product_button.clicked.connect(self.create_product)

        form.addWidget(QLabel("Código"), 0, 0)
        form.addWidget(QLabel("Nombre"), 0, 1)
        form.addWidget(QLabel("Gracia offline (días)"), 0, 2)
        form.addWidget(self.product_code_input, 1, 0)
        form.addWidget(self.product_name_input, 1, 1)
        form.addWidget(self.grace_days_input, 1, 2)
        form.addWidget(self.create_product_button, 1, 3)
        form_layout.addLayout(form)
        layout.addWidget(self.product_form_panel)

        products_title = QLabel("Productos registrados")
        products_title.setObjectName("sectionTitle")
        layout.addWidget(products_title)
        self.product_table = QTableWidget(0, 4)
        self.product_table.setHorizontalHeaderLabels(
            ["Código", "Nombre", "Gracia offline", "Estado"]
        )
        self.product_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.product_table.verticalHeader().setVisible(False)
        self.product_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.product_table.setMinimumHeight(260)
        self.product_table.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        layout.addWidget(self.product_table, 1)
        return page

    def _build_profiles_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 14, 8, 8)
        layout.setSpacing(10)
        heading = QVBoxLayout()
        title = QLabel("Licencias predefinidas")
        title.setObjectName("sectionTitle")
        hint = QLabel(
            "Estas son las modalidades comerciales disponibles. Al generar una licencia "
            "puedes ajustar sus valores o elegir una configuración personalizada."
        )
        hint.setObjectName("mutedText")
        hint.setWordWrap(True)
        heading.addWidget(title)
        heading.addWidget(hint)
        layout.addLayout(heading)
        self.profile_count_label = QLabel("Modalidades comerciales")
        self.profile_count_label.setObjectName("mutedText")
        layout.addWidget(self.profile_count_label)
        self.profiles_table = QTableWidget(0, 7)
        self.profiles_table.setObjectName("profileTable")
        self.profiles_table.setHorizontalHeaderLabels([
            "Licencia / configuración", "Producto", "Modalidad", "Sucursales",
            "Dispositivos", "Funciones incluidas", "Estado",
        ])
        self.profiles_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.profiles_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.profiles_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.profiles_table.verticalHeader().setVisible(False)
        self.profiles_table.setAlternatingRowColors(True)
        self.profiles_table.setShowGrid(False)
        self.profiles_table.verticalHeader().setDefaultSectionSize(48)
        self.profiles_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.profiles_table.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        layout.addWidget(self.profiles_table, 1)
        footer = QLabel(
            "Computech y otras configuraciones ya emitidas se conservan como registros protegidos. "
            "No se modifican al cambiar estas modalidades comerciales."
        )
        footer.setObjectName("mutedText")
        footer.setWordWrap(True)
        layout.addWidget(footer)
        return page

    def _build_pending_device_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 14, 8, 8)
        layout.setSpacing(10)

        heading = QHBoxLayout()
        title_column = QVBoxLayout()
        title = QLabel("Dispositivos pendientes de registro")
        title.setObjectName("sectionTitle")
        description = QLabel(
            "Equipos eShokFix que ya demostraron su identidad criptográfica, "
            "pero todavía no tienen una licencia vinculada."
        )
        description.setObjectName("mutedText")
        description.setWordWrap(True)
        title_column.addWidget(title)
        title_column.addWidget(description)
        heading.addLayout(title_column, 1)
        self.refresh_pending_devices_button = QPushButton("Actualizar")
        self.refresh_pending_devices_button.clicked.connect(
            self.load_device_registrations
        )
        heading.addWidget(self.refresh_pending_devices_button)
        layout.addLayout(heading)

        self.pending_device_table = QTableWidget(0, 7)
        self.pending_device_table.setHorizontalHeaderLabels(
            [
                "ID del equipo",
                "Nombre",
                "Fabricante / modelo",
                "Android",
                "Huella SHA-256",
                "Registrado",
                "Estado",
            ]
        )
        self.pending_device_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.pending_device_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.pending_device_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.pending_device_table.verticalHeader().setVisible(False)
        self.pending_device_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.pending_device_table.setMinimumHeight(280)
        self.pending_device_table.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        self.pending_device_table.itemSelectionChanged.connect(
            self._update_pending_device_selection
        )
        self.pending_device_table.itemDoubleClicked.connect(
            lambda _item: self.show_pending_device_details()
        )
        layout.addWidget(self.pending_device_table, 1)

        self.pending_device_details = QLabel(
            "Selecciona un equipo para consultar su ID completo y metadatos."
        )
        self.pending_device_details.setObjectName("mutedText")
        self.pending_device_details.setWordWrap(True)
        self.pending_device_details.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        layout.addWidget(self.pending_device_details)

        actions = QHBoxLayout()
        self.copy_pending_device_code_button = QPushButton("Copiar ID")
        self.copy_pending_device_code_button.setEnabled(False)
        self.copy_pending_device_code_button.clicked.connect(
            self.copy_pending_device_code
        )
        self.copy_pending_installation_button = QPushButton(
            "Copiar ID de instalación"
        )
        self.copy_pending_installation_button.setEnabled(False)
        self.copy_pending_installation_button.clicked.connect(
            self.copy_pending_installation_id
        )
        actions.addWidget(self.copy_pending_device_code_button)
        actions.addWidget(self.copy_pending_installation_button)
        actions.addStretch(1)
        self.reject_pending_device_button = QPushButton("Rechazar registro")
        self.reject_pending_device_button.setEnabled(False)
        self.reject_pending_device_button.clicked.connect(
            self.reject_selected_device_registration
        )
        actions.addWidget(self.reject_pending_device_button)
        layout.addLayout(actions)
        return page

    def _selected_pending_device(self) -> dict[str, Any] | None:
        selected = self.pending_device_table.selectionModel().selectedRows()
        if not selected:
            return None
        row = selected[0].row()
        if row < 0 or row >= len(self.pending_device_registrations):
            return None
        return self.pending_device_registrations[row]

    def _update_pending_device_selection(self) -> None:
        registration = self._selected_pending_device()
        enabled = registration is not None
        self.copy_pending_device_code_button.setEnabled(enabled)
        self.copy_pending_installation_button.setEnabled(enabled)
        self.reject_pending_device_button.setEnabled(
            enabled and registration.get("status") == "pending"
        )
        if registration is None:
            self.pending_device_details.setText(
                "Selecciona un equipo para consultar su ID completo y metadatos."
            )
            return
        metadata = registration.get("device_metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        self.pending_device_details.setText(
            f"ID: {registration.get('device_code', '—')}  ·  "
            f"Instalación: {registration.get('installation_id', '—')}  ·  "
            f"Huella: {registration.get('device_fingerprint', '—')}  ·  "
            f"Expira: {_format_datetime(registration.get('expires_at'))}"
        )

    def load_device_registrations(self, *_args, silent: bool = False) -> None:
        try:
            result = self.client.list_device_registrations(
                self.token,
                status_filter="pending",
                limit=200,
            )
        except APIError as exc:
            if not silent:
                self._set_feedback(str(exc), error=True)
            return
        if not isinstance(result, list):
            result = []
        self.pending_device_registrations = result
        self.pending_device_table.setRowCount(len(result))
        for row_index, registration in enumerate(result):
            metadata = registration.get("device_metadata")
            if not isinstance(metadata, dict):
                metadata = {}
            model = " · ".join(
                str(metadata.get(key, "")).strip()
                for key in ("manufacturer", "model")
                if str(metadata.get(key, "")).strip()
            ) or "Sin datos"
            android = str(metadata.get("os_version") or "—")
            fingerprint = str(registration.get("device_fingerprint") or "")
            values = (
                str(registration.get("device_code") or "—"),
                str(registration.get("device_label") or "—"),
                model,
                android,
                f"{fingerprint[:16]}…" if fingerprint else "—",
                _format_datetime(registration.get("created_at")),
                "Pendiente",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(
                    fingerprint if column == 4 else str(registration.get("installation_id", ""))
                )
                self.pending_device_table.setItem(row_index, column, item)
        self._update_pending_device_selection()
        if not silent:
            self._set_feedback(
                f"{len(result)} dispositivos pendientes de registro."
            )

    def show_pending_device_details(self) -> None:
        registration = self._selected_pending_device()
        if registration is None:
            return
        metadata = registration.get("device_metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        details = [
            f"ID del dispositivo: {registration.get('device_code', '—')}",
            f"Nombre: {registration.get('device_label', '—')}",
            f"ID de instalación: {registration.get('installation_id', '—')}",
            f"Huella SHA-256: {registration.get('device_fingerprint', '—')}",
            f"Fabricante: {metadata.get('manufacturer', '—')}",
            f"Modelo: {metadata.get('model', '—')}",
            f"Dispositivo Android: {metadata.get('device', '—')}",
            f"Versión Android: {metadata.get('os_version', '—')}",
            f"SDK: {metadata.get('sdk_int', '—')}",
            f"Versión eShokFix: {metadata.get('app_version', '—')}",
            f"Fecha de registro: {_format_datetime(registration.get('created_at'))}",
        ]
        QMessageBox.information(
            self,
            "Identidad del dispositivo",
            "\\n".join(details),
        )

    def copy_pending_device_code(self) -> None:
        registration = self._selected_pending_device()
        if registration is None:
            return
        QApplication.clipboard().setText(str(registration.get("device_code", "")))
        self._set_feedback("ID del dispositivo copiado al portapapeles.")

    def copy_pending_installation_id(self) -> None:
        registration = self._selected_pending_device()
        if registration is None:
            return
        QApplication.clipboard().setText(
            str(registration.get("installation_id", ""))
        )
        self._set_feedback("ID de instalación copiado al portapapeles.")

    def reject_selected_device_registration(self) -> None:
        registration = self._selected_pending_device()
        if registration is None or registration.get("status") != "pending":
            return

        dialog = QDialog(self)
        dialog.setWindowTitle("Rechazar registro de dispositivo")
        dialog.setModal(True)
        dialog.setMinimumWidth(430)
        dialog.setMaximumWidth(520)
        root = QVBoxLayout(dialog)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)
        code_label = QLabel(
            f"Se rechazará {registration.get('device_code', 'este dispositivo')}. "
            "No se emitirá ninguna licencia ni se concederá acceso."
        )
        code_label.setWordWrap(True)
        root.addWidget(code_label)
        reason_input = QLineEdit(dialog)
        reason_input.setMaxLength(500)
        reason_input.setPlaceholderText("Motivo (mínimo cinco caracteres)")
        root.addWidget(reason_input)
        error_label = QLabel("")
        error_label.setStyleSheet("color: #A22B37;")
        error_label.setWordWrap(True)
        error_label.hide()
        root.addWidget(error_label)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel = QPushButton("Cancelar")
        confirm = QPushButton("Rechazar dispositivo")
        confirm.setObjectName("primaryButton")
        buttons.addWidget(cancel)
        buttons.addWidget(confirm)
        root.addLayout(buttons)
        cancel.clicked.connect(dialog.reject)

        def confirm_rejection() -> None:
            reason = reason_input.text().strip()
            if len(reason) < 5:
                error_label.setText("El motivo debe tener al menos cinco caracteres.")
                error_label.show()
                reason_input.setFocus()
                return
            confirm.setEnabled(False)
            try:
                self.client.reject_device_registration(
                    self.token,
                    str(registration["registration_id"]),
                    reason,
                )
            except APIError as exc:
                confirm.setEnabled(True)
                error_label.setText(str(exc))
                error_label.show()
                return
            dialog.accept()
            self.load_device_registrations(silent=True)
            self._set_feedback("Registro de dispositivo rechazado.")

        confirm.clicked.connect(confirm_rejection)
        dialog.exec()

    def update_license_mode(self, _index: int = 0) -> None:
        product_code = str(self.issue_product_input.currentData() or "").strip().lower()
        enterprise_mode = product_code == "eshokfix"
        for widget in (
            self.issue_device_code_label, self.issue_device_code_input,
            self.issue_type_input, self.issue_profile_label, self.issue_profile_input,
            self.issue_branch_limit_label, self.issue_branch_limit_input,
            self.issue_devices_per_branch_label, self.issue_devices_per_branch_input,
            self.issue_total_devices_label, self.issue_feature_sync_input,
            self.issue_feature_experience_input,
        ):
            widget.setVisible(enterprise_mode)
        self.issue_permission_use_input.setVisible(True)
        self.issue_permission_updates_input.setVisible(True)
        self.issue_activations_label.setVisible(not enterprise_mode)
        self.issue_activations_input.setVisible(not enterprise_mode)
        if enterprise_mode:
            self.populate_issue_profiles()
            self.apply_issue_type_mode()

    def populate_profiles(self) -> None:
        if not hasattr(self, "profiles_table"):
            return
        visible_profiles = [
            profile for profile in self.profiles
            if (
                str(profile.get("code") or "") in _PREDEFINED_LICENSE_CODES
                and profile.get("status") == "active"
            )
            or str(profile.get("code") or "").startswith("legacy-")
        ]
        order = {code: index for index, code in enumerate(_PREDEFINED_LICENSE_CODES)}
        visible_profiles.sort(
            key=lambda item: (
                1 if str(item.get("code") or "").startswith("legacy-") else 0,
                order.get(str(item.get("code") or ""), 99),
                str(item.get("name") or "").casefold(),
            )
        )
        mode_labels = {
            "standard": "Estándar", "single_device": "Individual",
            "multi_device": "Multidispositivo", "multi_branch": "Multisucursal",
            "custom": "Personalizada",
        }
        feature_labels = {
            "lectura.sync": "Interconexión en vivo",
            "experience": "Nivel Experience",
        }
        self.profiles_table.setRowCount(len(visible_profiles))
        for row, profile in enumerate(visible_profiles):
            code = str(profile.get("code") or "")
            preserved = code.startswith("legacy-")
            capabilities = profile.get("features", [])
            if not isinstance(capabilities, list):
                capabilities = []
            capability_text = ", ".join(
                feature_labels.get(str(value), str(value)) for value in capabilities
            ) or "Uso local"
            if code == "eshok-experience":
                capability_text += " · Módulos futuros aprobados"
            values = (
                str(profile.get("name") or "Perfil"),
                str(profile.get("product_name") or profile.get("product_code") or "—"),
                mode_labels.get(str(profile.get("license_mode")), "Personalizada"),
                str(profile.get("max_branches", 1)),
                f"{profile.get('max_devices_total', 1)} total · {profile.get('max_devices_per_branch', 1)} por sucursal",
                capability_text,
                "Preservada · solo lectura" if preserved else "Disponible",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, profile.get("id"))
                    item.setToolTip(str(profile.get("description") or profile.get("code") or ""))
                self.profiles_table.setItem(row, column, item)
        preset_count = sum(
            str(profile.get("code") or "") in _PREDEFINED_LICENSE_CODES
            for profile in visible_profiles
        )
        preserved_count = sum(
            str(profile.get("code") or "").startswith("legacy-")
            for profile in visible_profiles
        )
        self.profile_count_label.setText(
            f"{preset_count} modalidades comerciales · {preserved_count} configuraciones preservadas"
        )

    def update_profile_selection(self) -> None:
        """Commercial presets are customized during issuance, never in-place."""
        return

    def _selected_issue_preset(self) -> dict[str, Any] | None:
        selected = self.issue_profile_input.currentData()
        if isinstance(selected, str) and selected.startswith("preset:"):
            return dict(_PREDEFINED_LICENSE_FALLBACKS.get(selected.removeprefix("preset:"), {})) or None
        return next(
            (item for item in self.profiles if item.get("id") == selected),
            None,
        )

    def populate_issue_profiles(self) -> None:
        selected = self.issue_profile_input.currentData()
        product_code = str(self.issue_product_input.currentData() or "").strip().lower()
        self.issue_profile_input.blockSignals(True)
        self.issue_profile_input.clear()
        if product_code == "eshokfix":
            available = [
                item for item in self.profiles
                if str(item.get("product_code") or "").lower() == product_code
                and item.get("status") == "active"
                and str(item.get("code") or "") in _PREDEFINED_LICENSE_CODES
            ]
            for profile in available:
                self.issue_profile_input.addItem(
                    str(profile.get("name") or "Licencia eShok"),
                    profile.get("id"),
                )
            if not available:
                for code in _PREDEFINED_LICENSE_CODES:
                    self.issue_profile_input.addItem(
                        str(_PREDEFINED_LICENSE_FALLBACKS[code]["name"]),
                        f"preset:{code}",
                    )
        index = self.issue_profile_input.findData(selected)
        self.issue_profile_input.setCurrentIndex(max(index, 0))
        self.issue_profile_input.blockSignals(False)

    def apply_issue_type_mode(self, _index: int = 0) -> None:
        custom = self.issue_type_input.currentData() == "custom"
        self.issue_profile_input.setEnabled(not custom)
        if custom:
            self.issue_branch_limit_input.setValue(0)
            self.issue_devices_per_branch_input.setValue(0)
            self.issue_permission_use_input.setChecked(False)
            self.issue_permission_updates_input.setChecked(False)
            self.issue_feature_sync_input.setChecked(False)
            self.issue_feature_experience_input.setChecked(False)
            self.issue_months_input.setValue(0)
            self.issue_term_input.clear()
            self.issue_months_label.hide()
            self.issue_months_input.hide()
            self.issue_term_label.hide()
            self.issue_term_input.hide()
            self.issue_expiry_enabled_input.setChecked(False)
            self.issue_expiry_enabled_input.setEnabled(True)
            self.issue_expiry_input.setEnabled(False)
            self.issue_support_hint.setText(
                "Define los límites, permisos, funciones y vigencia que requiere esta empresa."
            )
            self.issue_profile_summary.setText(
                "Configuración personalizada: todos los valores comienzan en blanco."
            )
            self.update_issue_capacity_summary()
            return
        self.apply_selected_issue_profile()

    def apply_selected_issue_profile(self, _index: int = 0) -> None:
        if self.issue_type_input.currentData() == "custom":
            return
        profile = self._selected_issue_preset()
        if profile is None:
            self.issue_profile_summary.setText("No hay modalidades predefinidas disponibles.")
            return
        self.issue_branch_limit_input.setValue(int(profile.get("max_branches", 1)))
        self.issue_devices_per_branch_input.setValue(int(profile.get("max_devices_per_branch", 1)))
        permissions = profile.get("permissions", [])
        features = profile.get("features", [])
        self.issue_permission_use_input.setChecked("use" in permissions)
        self.issue_permission_updates_input.setChecked("updates" in permissions)
        self.issue_feature_sync_input.setChecked("lectura.sync" in features)
        self.issue_feature_experience_input.setChecked("experience" in features)
        self.issue_profile_summary.setText(str(profile.get("description") or ""))
        self._configure_issue_term(str(profile.get("code") or ""))
        self.update_issue_capacity_summary()

    def _configure_issue_term(self, profile_code: str) -> None:
        self.issue_term_input.blockSignals(True)
        self.issue_term_input.clear()
        self.issue_months_input.setValue(0)
        self.issue_support_hint.clear()
        self.issue_months_label.hide()
        self.issue_months_input.hide()
        self.issue_term_label.hide()
        self.issue_term_input.hide()
        if profile_code == "eshok":
            self.issue_months_label.show()
            self.issue_months_input.show()
            self.issue_months_input.setValue(1)
            self.issue_expiry_enabled_input.setEnabled(False)
            self.issue_expiry_enabled_input.setChecked(True)
            self.update_individual_expiry(1)
        elif profile_code == "eshok-empresarial":
            self.issue_term_label.show()
            self.issue_term_input.show()
            self.issue_term_input.addItem("3 meses", 3)
            self.issue_term_input.addItem("6 meses", 6)
            self.issue_term_input.addItem("1 año", 12)
            self.issue_term_input.addItem("Personalizar fecha", None)
            self.issue_expiry_enabled_input.setEnabled(True)
            self.issue_expiry_enabled_input.setChecked(True)
            self.issue_term_input.setCurrentIndex(0)
            self.apply_issue_term()
        elif profile_code == "eshok-experience":
            self.issue_term_label.show()
            self.issue_term_input.show()
            self.issue_term_input.addItem("6 meses", 6)
            self.issue_term_input.addItem("1 año", 12)
            self.issue_term_input.addItem("Permanente", 0)
            self.issue_term_input.addItem("Personalizar fecha", None)
            self.issue_expiry_enabled_input.setEnabled(True)
            self.issue_expiry_enabled_input.setChecked(True)
            self.issue_term_input.setCurrentIndex(0)
            self.apply_issue_term()
        else:
            self.issue_expiry_enabled_input.setEnabled(True)
            self.issue_expiry_enabled_input.setChecked(False)
        self.issue_term_input.blockSignals(False)

    def update_individual_expiry(self, months: int) -> None:
        if months < 1:
            return
        target = _add_months(date.today(), months)
        self.issue_expiry_input.setDate(QDate(target.year, target.month, target.day))
        self.issue_expiry_enabled_input.setChecked(True)

    def apply_issue_term(self, _index: int = 0) -> None:
        months = self.issue_term_input.currentData()
        if months is None:
            self.issue_expiry_enabled_input.setEnabled(True)
            self.issue_expiry_enabled_input.setChecked(True)
            self.issue_support_hint.clear()
            return
        if int(months) == 0:
            self.issue_expiry_enabled_input.setChecked(False)
            self.issue_expiry_enabled_input.setEnabled(False)
            support_until = _add_months(date.today(), 12)
            self.issue_support_hint.setText(
                "Licencia permanente. Incluye soporte hasta "
                f"{support_until.strftime('%d/%m/%Y')}; la extensión se acuerda y cotiza por separado."
            )
            return
        self.issue_expiry_enabled_input.setEnabled(True)
        self.issue_expiry_enabled_input.setChecked(True)
        target = _add_months(date.today(), int(months))
        self.issue_expiry_input.setDate(QDate(target.year, target.month, target.day))
        self.issue_support_hint.clear()

    def update_issue_capacity_summary(self, _value: int = 0) -> None:
        branches = self.issue_branch_limit_input.value()
        devices = self.issue_devices_per_branch_input.value()
        if branches < 1 or devices < 1:
            self.issue_total_devices_label.setText("Dispositivos totales: por definir")
        else:
            self.issue_total_devices_label.setText(f"Dispositivos totales: {branches * devices}")

    def _set_feedback(self, message: str, error: bool = False) -> None:
        self.feedback_label.setText(message)
        self.feedback_label.setStyleSheet(
            "color: #A22B37;" if error else "color: #276749;"
        )

    def refresh_all(self, checked: bool = False, silent: bool = False) -> None:
        try:
            self.products = self.client.list_products(self.token)
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            return

        try:
            loaded_profiles = self.client.list_license_profiles(
                self.token,
                include_disabled=True,
            )
            self.profiles = (
                loaded_profiles if isinstance(loaded_profiles, list) else []
            )
        except (APIError, AttributeError, TypeError) as exc:
            self.profiles = []
            self._set_feedback(f"No se pudieron cargar los perfiles de licencia: {exc}", error=True)
        self.populate_products()
        self.populate_profiles()
        self.populate_issue_products()
        self.load_licenses(reset=True, silent=True)
        self._update_overview_metrics()
        if not silent:
            self._set_feedback("Información actualizada.")

    def load_licenses(self, reset: bool = True, silent: bool = False) -> None:
        if reset:
            self.license_offset = 0
            self.licenses = []
        status_filter = self.license_status_input.currentData()
        if status_filter == "all":
            status_filter = None
        self.load_more_button.setEnabled(True)
        self.load_more_button.setText("Cargando..." if not reset else "Actualizar lista")
        try:
            batch = self.client.list_licenses(
                self.token,
                limit=100,
                offset=self.license_offset,
                status_filter=status_filter,
            )
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            self.load_more_button.setEnabled(False)
            return
        self.licenses.extend(batch)
        self.license_offset += len(batch)
        self.more_licenses_available = len(batch) == 100
        self.populate_licenses()
        if not silent:
            self._set_feedback(f"{len(self.licenses)} licencias cargadas.")


    def populate_products(self) -> None:
        self.product_table.setRowCount(len(self.products))
        for row, product in enumerate(self.products):
            values = (
                str(product.get("code", "—")),
                str(product.get("name", "—")),
                f"{product.get('offline_grace_days', 0)} días",
                str(product.get("status", "—")).capitalize(),
            )
            for column, value in enumerate(values):
                self.product_table.setItem(row, column, QTableWidgetItem(value))

    def populate_issue_products(self) -> None:
        current_code = self.issue_product_input.currentData()
        self.issue_product_input.clear()
        for product in self.products:
            if product.get("status") != "active":
                continue
            label = (
                f"{product.get('name', product.get('code'))} "
                f"({product.get('code')})"
            )
            self.issue_product_input.addItem(label, product.get("code"))
        if current_code:
            index = self.issue_product_input.findData(current_code)
            if index >= 0:
                self.issue_product_input.setCurrentIndex(index)
        self.update_license_mode()

    def populate_licenses(self) -> None:
        selected_id = None
        selected = self.selected_license()
        if selected:
            selected_id = selected.get("id")
        self.license_table.blockSignals(True)
        self.license_table.setRowCount(len(self.licenses))
        for row, license_data in enumerate(self.licenses):
            self.license_table.setRowHeight(row, 40)
            status = str(license_data.get("status", "unknown"))
            fingerprint = str(license_data.get("installation_id") or "")
            fingerprint_short = (
                fingerprint[:12] + ("…" if len(fingerprint) > 12 else "")
                if fingerprint else "—"
            )
            values = (
                str(license_data.get("subject") or "Sin etiqueta"),
                str(license_data.get("product_name") or license_data.get("product_code") or "—"),
                str(license_data.get("license_profile_name") or "Configuración manual"),
                {
                    "standard": "Estándar",
                    "single_device": "Individual",
                    "multi_device": "Multidispositivo",
                    "multi_branch": "Multisucursal",
                    "custom": "Personalizada",
                }.get(str(license_data.get("license_mode")), "—"),
                (
                    f"{license_data.get('max_devices_total', license_data.get('max_activations', 1))} dispositivos · "
                    f"{license_data.get('branch_limit', 1)} sucursal(es)"
                ),
                _STATUS_LABELS.get(status, status.capitalize()),
                str(license_data.get("device_label") or "Sin activar"),
                _format_datetime(license_data.get("issued_at")),
                _format_datetime(
                    license_data.get("last_validated_at")
                    or license_data.get("activated_at")
                ) if license_data.get("last_validated_at") or license_data.get("activated_at") else "—",
                str(license_data.get("id") or "—"),
                fingerprint_short,
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, license_data.get("id"))
                if column in {9, 10}:
                    item.setToolTip(
                        str(license_data.get("id") if column == 9 else fingerprint or "—")
                    )
                if column == 5 and status == "revoked":
                    item.setForeground(Qt.GlobalColor.red)
                self.license_table.setItem(row, column, item)
            if license_data.get("id") == selected_id:
                self.license_table.selectRow(row)
        self.license_table.blockSignals(False)
        self.filter_licenses(self.license_search.text())
        self.license_count_label.setText(
            f"{len(self.licenses)} cargadas"
            + (" · hay más" if self.more_licenses_available else "")
        )
        self.load_more_button.setEnabled(self.more_licenses_available)
        self.load_more_button.setText(
            "Cargar siguientes 100" if self.more_licenses_available else "Lista completa"
        )
        self.update_action_state()

    def filter_licenses(self, query: str) -> None:
        normalized = query.strip().casefold()
        visible = 0
        for row in range(self.license_table.rowCount()):
            values = [
                self.license_table.item(row, column).text()
                for column in range(self.license_table.columnCount())
                if self.license_table.item(row, column) is not None
            ]
            first = self.license_table.item(row, 0)
            license_id = first.data(Qt.ItemDataRole.UserRole) if first else None
            license_data = next(
                (item for item in self.licenses if item.get("id") == license_id),
                {},
            )
            # Enterprise topology is already returned by /licenses and contains
            # branch names plus each device's label and signed Android metadata.
            # Include these fields in search without exposing fingerprints in UI.
            enterprise_branches = license_data.get("enterprise_branches", [])
            if isinstance(enterprise_branches, list):
                for branch in enterprise_branches:
                    if not isinstance(branch, dict):
                        continue
                    values.append(str(branch.get("name") or ""))
                    devices = branch.get("devices", [])
                    if not isinstance(devices, list):
                        continue
                    for device in devices:
                        if not isinstance(device, dict):
                            continue
                        values.append(str(device.get("device_label") or ""))
                        metadata = device.get("device_metadata", {})
                        if isinstance(metadata, dict):
                            values.extend(
                                str(metadata.get(key) or "")
                                for key in ("manufacturer", "model", "device", "os_version")
                            )
            hidden = bool(normalized) and normalized not in " ".join(values).casefold()
            self.license_table.setRowHidden(row, hidden)
            if not hidden:
                visible += 1
        self.license_count_label.setText(
            f"{visible} visibles · {len(self.licenses)} cargadas"
        )

    def selected_license(self) -> dict[str, Any] | None:
        row = self.license_table.currentRow()
        if row < 0:
            return None
        first = self.license_table.item(row, 0)
        if first is None:
            return None
        license_id = first.data(Qt.ItemDataRole.UserRole)
        return next(
            (item for item in self.licenses if item.get("id") == license_id),
            None,
        )

    def show_previous_license_view(self) -> None:
        """Close an open action dialog without changing the current license view."""
        if getattr(self, "_active_action_dialog", None) is not None:
            self.cancel_inline_action()
            return
        if self.license_views.currentWidget() is self.inline_action_page:
            self.cancel_inline_action()
        else:
            self.show_license_list()

    def show_license_list(self) -> None:
        """Return to the persistent license list without opening another window."""
        if getattr(self, "_active_action_dialog", None) is not None:
            self.cancel_inline_action()
        for panel in (
            self.activation_panel, self.details_panel, self.reissue_panel,
            self.inline_action_panel, self.renew_panel, self.revoke_panel,
        ):
            panel.hide()
        self.issue_toggle_button.setText("Generar licencia")
        self.activation_code_input.clear()
        self.activation_copy_status.clear()
        self.tabs.setCurrentIndex(0)
        self.license_views.setCurrentWidget(self.license_list_page)
    def update_action_state(self) -> None:
        selected = self.selected_license()
        enabled = selected is not None
        active = enabled and selected.get("status") == "active"
        blocked = enabled and selected.get("status") == "revoked"
        self.details_button.setEnabled(enabled)
        self.release_button.setEnabled(bool(active))
        self.block_button.setEnabled(bool(active))
        self.reissue_key_button.setEnabled(bool(enabled and not blocked))
        self.renew_button.setEnabled(bool(enabled and not blocked))
        self.delete_blocked_button.setEnabled(bool(blocked))
        if not enabled:
            self.details_panel.hide()
            self.inline_action_panel.hide()
            self.reissue_panel.hide()
            self.renew_panel.hide()
            self.revoke_panel.hide()

    def toggle_issue_form(self) -> None:
        if not any(product.get("status") == "active" for product in self.products):
            self.tabs.setCurrentIndex(2)
            self._set_feedback(
                "Registra primero un producto activo en la pestaña Productos.",
                error=True,
            )
            return
        self.issue_form_error.clear()
        self.issue_form_error.hide()
        self.issue_subject_input.clear()
        self.issue_device_code_input.clear()
        self.issue_sale_note_input.clear()
        self.issue_payment_confirmed_input.setChecked(False)
        if str(self.issue_product_input.currentData() or "").lower() == "eshokfix":
            self.issue_type_input.setCurrentIndex(0)
            self.update_license_mode()
        self.license_views.setCurrentWidget(self.issue_form_page)
        self.issue_subject_input.setFocus()
    def create_product(self) -> None:
        code = self.product_code_input.text().strip()
        name = self.product_name_input.text().strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]+", code):
            self._set_feedback(
                "El código debe tener al menos 2 caracteres y solo usar letras, "
                "números, punto, guion o guion bajo.",
                error=True,
            )
            self.product_code_input.setFocus()
            return
        if not name:
            self._set_feedback("Escribe el nombre del producto.", error=True)
            self.product_name_input.setFocus()
            return

        self.create_product_button.setEnabled(False)
        try:
            self.client.create_product(
                self.token,
                code,
                name,
                self.grace_days_input.value(),
            )
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
        else:
            self.product_code_input.clear()
            self.product_name_input.clear()
            self.refresh_all(silent=True)
            self._set_feedback("Producto registrado correctamente.")
        finally:
            self.create_product_button.setEnabled(True)

    def issue_license(self) -> None:
        product_code = str(self.issue_product_input.currentData() or "").strip()
        subject = self.issue_subject_input.text().strip()
        if not product_code:
            self.issue_form_error.setText("Selecciona un producto activo.")
            self.issue_form_error.show()
            return
        if not subject:
            self.issue_form_error.setText("Escribe el nombre del taller, local o empresa.")
            self.issue_form_error.show()
            self.issue_subject_input.setFocus()
            return

        enterprise_product = product_code.lower() == "eshokfix"
        device_code = self.issue_device_code_input.text().strip().upper() if enterprise_product else ""
        if enterprise_product and not re.fullmatch(r"EQ-[A-F0-9]{10}-[A-F0-9]{10}", device_code):
            self.issue_form_error.setText(
                "Introduce el ID EQ que muestra eShokFix en el teléfono antes de generar la licencia."
            )
            self.issue_form_error.show()
            self.issue_device_code_input.setFocus()
            return

        permissions: list[str] = []
        profile_configuration: dict[str, Any] | None = None
        profile_id: str | None = None
        max_activations = self.issue_activations_input.value()
        branch_limit = 1
        devices_per_branch = 1
        selected_preset = self._selected_issue_preset() if enterprise_product else None

        if enterprise_product:
            if self.issue_type_input.currentData() == "predefined" and selected_preset is None:
                self.issue_form_error.setText("Selecciona una de las licencias predefinidas disponibles.")
                self.issue_form_error.show()
                return
            branch_limit = self.issue_branch_limit_input.value()
            devices_per_branch = self.issue_devices_per_branch_input.value()
            if branch_limit < 1 or devices_per_branch < 1:
                self.issue_form_error.setText("Define al menos una sucursal y un dispositivo por sucursal.")
                self.issue_form_error.show()
                return
            max_activations = branch_limit * devices_per_branch
            if max_activations > 100:
                self.issue_form_error.setText("La capacidad total no puede superar los 100 dispositivos.")
                self.issue_form_error.show()
                return
            if self.issue_permission_use_input.isChecked():
                permissions.append("use")
            if self.issue_permission_updates_input.isChecked():
                permissions.append("updates")
            features = ["lectura.sync"] if self.issue_feature_sync_input.isChecked() else []
            if self.issue_feature_experience_input.isChecked():
                features.append("experience")
            if not permissions:
                self.issue_form_error.setText("Selecciona al menos un permiso para la licencia.")
                self.issue_form_error.show()
                return
            license_mode = (
                "multi_branch" if branch_limit > 1
                else "multi_device" if max_activations > 1
                else "single_device"
            )
            profile_configuration = {
                "license_mode": license_mode,
                "max_branches": branch_limit,
                "max_devices_total": max_activations,
                "max_devices_per_branch": devices_per_branch,
                "permissions": permissions,
                "features": features,
            }
            selected_id = self.issue_profile_input.currentData()
            if (
                self.issue_type_input.currentData() == "predefined"
                and isinstance(selected_id, str)
                and not selected_id.startswith("preset:")
            ):
                profile_id = selected_id
        else:
            device_code = ""
            if self.issue_permission_use_input.isChecked():
                permissions.append("use")
            if self.issue_permission_updates_input.isChecked():
                permissions.append("updates")
            if not permissions:
                self.issue_form_error.setText("Selecciona al menos un permiso para la licencia.")
                self.issue_form_error.show()
                return

        if not self.issue_payment_confirmed_input.isChecked():
            self.issue_form_error.setText(
                "Confirma que recibiste el pago antes de emitir la licencia."
            )
            self.issue_form_error.show()
            self.issue_payment_confirmed_input.setFocus()
            return

        sale_note = self.issue_sale_note_input.toPlainText().strip()
        if (
            enterprise_product
            and self.issue_type_input.currentData() == "predefined"
            and selected_preset
            and str(selected_preset.get("code")) == "eshok-experience"
            and not self.issue_expiry_enabled_input.isChecked()
        ):
            support_until = _add_months(date.today(), 12).strftime("%d/%m/%Y")
            sale_note = (
                f"{sale_note}\neShok Experience permanente. Soporte incluido hasta "
                f"{support_until}; extensión mediante acuerdo comercial."
            ).strip()
        expires_at = (
            _expiry_from_date(self.issue_expiry_input.date())
            if self.issue_expiry_enabled_input.isChecked()
            else None
        )
        confirmation = QMessageBox.question(
            self,
            "Confirmar emisión",
            f"¿Confirmas la recepción del pago y autorizas emitir la licencia para {subject}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return

        self.issue_button.setEnabled(False)
        self.issue_form_error.clear()
        self.issue_form_error.hide()
        try:
            issued = self.client.create_license(
                self.token, product_code, subject, max_activations, permissions,
                expires_at=expires_at,
                branch_limit=branch_limit,
                devices_per_branch=devices_per_branch,
                sale_note=sale_note,
                payment_confirmed=True,
                device_code=device_code or None,
                license_profile_id=profile_id,
                profile_configuration=profile_configuration,
            )
        except APIError as exc:
            self.issue_form_error.setText(str(exc))
            self.issue_form_error.show()
            self._set_feedback(str(exc), error=True)
            return
        finally:
            self.issue_button.setEnabled(True)

        activation_code = issued.get("license_key") or issued.get("activation_code")
        if isinstance(activation_code, str) and activation_code:
            activation_code = format_license_key(activation_code)
        self.refresh_all(silent=True)
        self.issue_subject_input.clear()
        self.issue_device_code_input.clear()
        self.issue_sale_note_input.clear()
        self.issue_payment_confirmed_input.setChecked(False)
        if isinstance(activation_code, str) and activation_code:
            self.activation_code_input.setText(activation_code)
            self.activation_device_code_label.setText(
                f"Equipo vinculado: {device_code}" if device_code else ""
            )
            self.activation_copy_status.clear()
            self.activation_panel.show()
            self.license_views.setCurrentWidget(self.activation_page)
            self._set_feedback(
                "Licencia emitida. La clave quedó resguardada cifrada en App Manager. Copia y entrégala al cliente."
            )
        else:
            self._set_feedback(
                "La licencia se emitió, pero el servidor no devolvió la clave. "
                "Busca la licencia y utiliza Consultar número de serie.",
                error=True,
            )
    def copy_activation_code(self) -> None:
        code = self.activation_code_input.text()
        if not code:
            self._set_feedback("No hay una clave de licencia visible.", error=True)
            return
        QApplication.clipboard().setText(code)
        self.activation_copy_status.setText("Clave copiada al portapapeles.")

    def hide_activation_code(self) -> None:
        self.activation_code_input.clear()
        self.activation_copy_status.clear()
        self.activation_panel.hide()
        if self.license_views.currentWidget() is self.activation_page:
            self.license_views.setCurrentWidget(self.license_list_page)

    def show_license_details(self) -> None:
        selected = self.selected_license()
        if selected is None:
            return
        try:
            details = self.client.get_license(self.token, str(selected["id"]))
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            return

        document = details.get("license_document")
        if not isinstance(document, dict):
            document = {}
        self.current_license_id = str(details.get("id") or selected.get("id") or "")
        self.current_details = details
        self.enterprise_branches = details.get("enterprise_branches", [])
        primary_branch = next(
            (branch for branch in self.enterprise_branches
             if branch.get("role") == "primary" and branch.get("status") == "active"),
            None,
        )
        primary_device = next(
            (device for device in (primary_branch or {}).get("devices", [])
             if device.get("revoked_at") is None),
            None,
        )
        status = str(details.get("status", "unknown"))
        is_eshokfix = str(details.get("product_code", "")).lower() == "eshokfix"
        payment_confirmed = details.get("payment_confirmed") is True
        raw_device_metadata = (primary_device or {}).get("device_metadata")
        device_metadata = raw_device_metadata if isinstance(raw_device_metadata, dict) else {}
        device_info_parts = [
            str(device_metadata.get(key) or "").strip()
            for key in ("manufacturer", "model", "os_version")
        ]
        device_info_parts = [part for part in device_info_parts if part]
        device_info = " · ".join(device_info_parts) or (
            "Metadatos no disponibles" if primary_device else "Pendiente de vinculación"
        )
        values = {
            "license_id": str(details.get("id") or selected.get("id") or "—"),
            "product": (
                f"{details.get('product_name', '—')} "
                f"({details.get('product_code', '—')})"
            ),
            "subject": str(details.get("subject", "—")),
            "status": _STATUS_LABELS.get(status, status.capitalize()),
            "issued": _format_datetime(details.get("issued_at")),
            "starts": _format_datetime(details.get("not_before")),
            "expires": _format_datetime(details.get("expires_at")),
            "activations": (
                f"{details.get('active_devices', 0)} / "
                f"{details.get('branch_limit', 1) * details.get('devices_per_branch', 1)} equipos"
                if is_eshokfix
                else f"{details.get('active_activations', 0)} / {details.get('max_activations', 1)}"
            ),
            "branches": (
                f"{details.get('active_branches', 0)} / {details.get('branch_limit', 1)}"
                if is_eshokfix else "No aplica"
            ),
            "branch_capacity": (
                f"{details.get('devices_per_branch', 1)} equipos por sucursal"
                if is_eshokfix else "No aplica"
            ),
            "branch_names": (
                ", ".join(
                    str(branch.get("name", "Sucursal"))
                    + (" (pendiente)" if branch.get("status") == "pending" else "")
                    + (" (deshabilitada)" if branch.get("status") == "disabled" else "")
                    for branch in self.enterprise_branches
                ) or "Sin sucursales"
                if is_eshokfix else "No aplica"
            ),
            "permissions": ", ".join(
                str(value) for value in document.get("permissions", [])
            ) or "—",
            "key_id": str(details.get("key_id", "—")),
            "revocation_reason": str(details.get("revocation_reason") or "—"),
            "sale_note": str(details.get("sale_note") or "—"),
            "payment": (
                str(details.get("payment_confirmed_by") or "No registrado")
                + " · " + _format_datetime(details.get("payment_confirmed_at"))
                if payment_confirmed else "No confirmado"
            ),
            "device": (
                str(primary_device.get("device_label") or "Equipo principal")
                if primary_device else "Pendiente de vinculación"
            ),
            "device_info": device_info,
            "fingerprint": str(
                primary_device.get("device_fingerprint") or "Identidad pendiente"
                if primary_device else "Sin vincular"
            ),
            "last_validated": _format_datetime(
                primary_device.get("last_validated_at") if primary_device else None
            ),
        }
        for key, value in values.items():
            self.detail_labels[key].setText(value)
        self.copy_license_id_button.setEnabled(values["license_id"] != "—")
        self.reveal_key_button.setEnabled(True)

        events = details.get("events", [])
        self.events_table.setRowCount(len(events))
        for row, event in enumerate(events):
            event_values = (
                _format_datetime(event.get("created_at")),
                str(event.get("event_type", "—")).replace(".", " ").capitalize(),
                str(event.get("actor", "—")),
                str(event.get("detail") or ""),
            )
            for column, value in enumerate(event_values):
                self.events_table.setItem(row, column, QTableWidgetItem(value))
        self.events_table.setFixedHeight(max(52, min(180, 30 + len(events) * 28)))

        self.enterprise_management_panel.setVisible(is_eshokfix)
        self.branch_table.blockSignals(True)
        self.branch_table.setRowCount(len(self.enterprise_branches) if is_eshokfix else 0)
        for row, branch in enumerate(self.enterprise_branches if is_eshokfix else []):
            active_devices = sum(
                1 for device in branch.get("devices", [])
                if device.get("revoked_at") is None
            )
            state = {
                "active": "Activa",
                "pending": "Pendiente",
                "disabled": "Deshabilitada",
                "expired": "Vencida",
            }.get(str(branch.get("status")), str(branch.get("status", "—")))
            values_for_row = (
                str(branch.get("name", "Sucursal")),
                str(branch.get("branch_code", "—")),
                state,
                f"{active_devices} / {details.get('devices_per_branch', 1)}",
            )
            for column, value in enumerate(values_for_row):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, branch.get("id"))
                self.branch_table.setItem(row, column, item)
        self.branch_table.blockSignals(False)
        if is_eshokfix and self.enterprise_branches:
            self.branch_table.selectRow(0)
        else:
            self.device_table.setRowCount(0)
        self.populate_enterprise_devices()
        self.details_panel.show()
        self.renew_panel.hide()
        self.revoke_panel.hide()
        self.license_views.setCurrentWidget(self.details_page)
        self._set_feedback("Detalles de licencia cargados.")

    def populate_enterprise_devices(self) -> None:
        branch_row = self.branch_table.currentRow()
        selected_branch = None
        if branch_row >= 0:
            first = self.branch_table.item(branch_row, 0)
            branch_id = first.data(Qt.ItemDataRole.UserRole) if first else None
            selected_branch = next(
                (branch for branch in self.enterprise_branches if branch.get("id") == branch_id),
                None,
            )

        self.device_table.blockSignals(True)
        devices = selected_branch.get("devices", []) if selected_branch else []
        self.device_table.setRowCount(len(devices))
        for row, device in enumerate(devices):
            status = "Revocado" if device.get("revoked_at") else "Activo"
            fingerprint = str(device.get("device_fingerprint") or "")
            fingerprint_short = (
                fingerprint[:16] + ("…" if len(fingerprint) > 16 else "")
                if fingerprint else "Sin huella criptográfica"
            )
            values = (
                str(device.get("device_label") or "Dispositivo"),
                status,
                fingerprint_short,
                _format_datetime(device.get("activated_at")),
                _format_datetime(device.get("last_validated_at")),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, device.get("id"))
                    metadata = device.get("device_metadata")
                    if isinstance(metadata, dict):
                        item.setToolTip(" · ".join(
                            str(metadata[key]) for key in ("manufacturer", "model", "os_version")
                            if metadata.get(key)
                        ))
                if column == 2:
                    item.setToolTip(
                        fingerprint or "Este equipo todavía no tiene identidad criptográfica."
                    )
                self.device_table.setItem(row, column, item)
        self.device_table.blockSignals(False)
        self.update_enterprise_action_state()

    def update_enterprise_action_state(self) -> None:
        branch_row = self.branch_table.currentRow()
        branch = None
        if branch_row >= 0:
            first = self.branch_table.item(branch_row, 0)
            branch_id = first.data(Qt.ItemDataRole.UserRole) if first else None
            branch = next(
                (item for item in self.enterprise_branches if item.get("id") == branch_id),
                None,
            )
        branch_can_be_disabled = bool(
            branch
            and branch.get("role") != "primary"
            and branch.get("status") in {"active", "pending"}
        )
        self.revoke_branch_button.setEnabled(branch_can_be_disabled)

        device_row = self.device_table.currentRow()
        selected_device = None
        if device_row >= 0:
            first = self.device_table.item(device_row, 0)
            device_id = first.data(Qt.ItemDataRole.UserRole) if first else None
            if branch and device_id:
                selected_device = next(
                    (
                        item for item in branch.get("devices", [])
                        if item.get("id") == device_id
                    ),
                    None,
                )
        device_active = bool(
            selected_device is not None and selected_device.get("revoked_at") is None
        )
        is_primary_device = bool(
            device_active and selected_device.get("is_primary_device")
        )
        self.revoke_device_button.setEnabled(device_active and not is_primary_device)
        self.release_primary_device_button.setEnabled(
            device_active and is_primary_device
        )

    def revoke_selected_enterprise_branch(self) -> None:
        branch_row = self.branch_table.currentRow()
        if branch_row < 0 or not self.current_license_id:
            return
        first = self.branch_table.item(branch_row, 0)
        branch_id = first.data(Qt.ItemDataRole.UserRole) if first else None
        branch = next(
            (item for item in self.enterprise_branches if item.get("id") == branch_id),
            None,
        )
        if branch is None or branch.get("role") == "primary":
            self._set_feedback(
                "La sucursal principal está protegida. Libera un dispositivo o bloquea la licencia empresarial completa.",
                error=True,
            )
            return
        self.begin_inline_action(
            "branch",
            str(branch_id),
            str(branch.get("name", "la sucursal")),
            "Escribe el motivo. Se deshabilitará la sucursal y se revocarán sus dispositivos e invitaciones pendientes.",
        )

    def revoke_selected_enterprise_device(self) -> None:
        branch_row = self.branch_table.currentRow()
        device_row = self.device_table.currentRow()
        if branch_row < 0 or device_row < 0 or not self.current_license_id:
            return
        device_item = self.device_table.item(device_row, 0)
        device_id = device_item.data(Qt.ItemDataRole.UserRole) if device_item else None
        device_label = device_item.text() if device_item else "dispositivo"
        if not device_id:
            return
        selected_device = next(
            (
                device for branch in self.enterprise_branches
                for device in branch.get("devices", [])
                if device.get("id") == device_id
            ),
            None,
        )
        if selected_device and selected_device.get("is_primary_device"):
            self._set_feedback(
                "El principal requiere el procedimiento de liberación con pago y PIN administrativo.",
                error=True,
            )
            return
        self.begin_inline_action(
            "device",
            str(device_id),
            device_label,
            "Escribe el motivo. El dispositivo secundario perderá esta autorización y tendrá que solicitar acceso de nuevo.",
        )

    def release_selected_primary_device(self) -> None:
        branch_row = self.branch_table.currentRow()
        device_row = self.device_table.currentRow()
        if branch_row < 0 or device_row < 0 or not self.current_license_id:
            return
        branch_item = self.branch_table.item(branch_row, 0)
        branch_id = branch_item.data(Qt.ItemDataRole.UserRole) if branch_item else None
        branch = next(
            (item for item in self.enterprise_branches if item.get("id") == branch_id),
            None,
        )
        device_item = self.device_table.item(device_row, 0)
        device_id = device_item.data(Qt.ItemDataRole.UserRole) if device_item else None
        device = next(
            (
                item for item in (branch or {}).get("devices", [])
                if item.get("id") == device_id
            ),
            None,
        )
        if (
            device is None
            or device.get("revoked_at") is not None
            or not device.get("is_primary_device")
        ):
            self._set_feedback(
                "Selecciona el dispositivo principal activo para liberar esta plaza.",
                error=True,
            )
            return
        self.begin_inline_action(
            "primary_device_release",
            str(device_id),
            str(device.get("device_label") or "Dispositivo principal"),
            "Esta operación libera la plaza principal para vincular otro teléfono. Requiere pago recibido, referencia verificable y PIN de administrador. La acción quedará registrada en auditoría.",
        )

    def reveal_selected_license_key(self) -> None:
        selected = self.selected_license()
        if selected is None:
            return
        pin = self.reveal_key_pin_input.text().strip()
        if len(pin) != 6 or not pin.isdigit():
            self._set_feedback("Introduce tu PIN de administrador de seis dígitos.", error=True)
            self.reveal_key_pin_input.setFocus()
            return
        self.reveal_key_button.setEnabled(False)
        try:
            result = self.client.reveal_license_key(
                self.token,
                str(selected["id"]),
                pin,
            )
        except APIError as exc:
            if exc.status_code == 409 and "reconstruir" in str(exc).lower():
                answer = QMessageBox.question(
                    self,
                    "Serie anterior no recuperable",
                    "Esta licencia se creó antes del resguardo cifrado. No se puede reconstruir la clave antigua. ¿Deseas generar una nueva clave para esta misma licencia?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if answer == QMessageBox.StandardButton.Yes:
                    self.reissue_license_key()
                else:
                    self._set_feedback(str(exc), error=True)
                return
            self._set_feedback(str(exc), error=True)
            return
        finally:
            self.reveal_key_button.setEnabled(True)
        serial = result.get("license_key")
        if not isinstance(serial, str) or not serial:
            self._set_feedback("App Manager no devolvió un número de serie.", error=True)
            return
        self.reveal_key_pin_input.clear()
        self.activation_code_input.setText(format_license_key(serial))
        self.activation_copy_status.clear()
        self.activation_panel.show()
        self.license_views.setCurrentWidget(self.activation_page)
        self._set_feedback("Número de serie consultado. La acción quedó registrada en auditoría.")

    def begin_inline_action(
        self,
        action: str,
        target_id: str,
        target_label: str,
        description: str,
    ) -> None:
        """Open a compact modal for destructive or access-changing actions."""
        self.cancel_inline_action()
        self.pending_inline_action = (action, target_id, target_label)
        self._action_return_page = self.license_views.currentWidget()

        titles = {
            "release": "Liberar licencia",
            "revoke": "Bloquear licencia",
            "branch": "Liberar sucursal secundaria",
            "device": "Liberar dispositivo secundario",
            "primary_device_release": "Liberar dispositivo principal",
            "delete": "Eliminar licencia bloqueada",
        }
        confirm_labels = {
            "release": "Confirmar liberación",
            "revoke": "Confirmar bloqueo",
            "branch": "Confirmar liberación",
            "device": "Confirmar liberación",
            "primary_device_release": "Confirmar liberación principal",
            "delete": "Confirmar eliminación",
        }

        dialog = QDialog(self)
        dialog.setWindowTitle(titles.get(action, "Confirmar operación"))
        dialog.setModal(True)
        dialog.setMinimumWidth(460)
        dialog.setMaximumWidth(560)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        root = QVBoxLayout(dialog)
        root.setContentsMargins(22, 20, 22, 18)
        root.setSpacing(12)

        description_label = QLabel(description)
        description_label.setWordWrap(True)
        description_label.setObjectName("mutedText")
        root.addWidget(description_label)

        self.inline_action_reason_input = QLineEdit(dialog)
        self.inline_action_reason_input.setMaxLength(500)
        self.inline_action_reason_input.setPlaceholderText(
            "Motivo (mínimo cinco caracteres)"
        )
        root.addWidget(QLabel("Motivo de la operación"))
        root.addWidget(self.inline_action_reason_input)

        self.primary_release_controls = QWidget(dialog)
        primary_layout = QVBoxLayout(self.primary_release_controls)
        primary_layout.setContentsMargins(0, 0, 0, 0)
        primary_layout.setSpacing(8)
        self.primary_release_pin_input = QLineEdit(self.primary_release_controls)
        self.primary_release_pin_input.setMaxLength(6)
        self.primary_release_pin_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.primary_release_pin_input.setInputMethodHints(
            Qt.InputMethodHint.ImhDigitsOnly
        )
        self.primary_release_pin_input.setPlaceholderText("PIN de administrador (6 dígitos)")
        self.primary_release_payment_reference_input = QLineEdit(
            self.primary_release_controls
        )
        self.primary_release_payment_reference_input.setMaxLength(160)
        self.primary_release_payment_reference_input.setPlaceholderText(
            "Referencia de pago / recibo"
        )
        self.primary_release_payment_confirmed = QCheckBox(
            "Confirmo que el pago de liberación fue recibido",
            self.primary_release_controls,
        )
        primary_layout.addWidget(self.primary_release_pin_input)
        primary_layout.addWidget(self.primary_release_payment_reference_input)
        primary_layout.addWidget(self.primary_release_payment_confirmed)
        self.primary_release_controls.setVisible(action == "primary_device_release")
        root.addWidget(self.primary_release_controls)

        self._action_error_label = QLabel("", dialog)
        self._action_error_label.setWordWrap(True)
        self._action_error_label.setStyleSheet("color: #A22B37;")
        self._action_error_label.hide()
        root.addWidget(self._action_error_label)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel_button = QPushButton("Cancelar", dialog)
        self.inline_action_confirm_button = QPushButton(
            confirm_labels.get(action, "Confirmar"), dialog
        )
        self.inline_action_confirm_button.setObjectName("primaryButton")
        cancel_button.clicked.connect(self.cancel_inline_action)
        self.inline_action_confirm_button.clicked.connect(self.confirm_inline_action)
        buttons.addWidget(cancel_button)
        buttons.addWidget(self.inline_action_confirm_button)
        root.addLayout(buttons)

        self._active_action_dialog = dialog
        dialog.finished.connect(self._on_action_dialog_finished)
        dialog.open()
        self.inline_action_reason_input.setFocus()

    def _on_action_dialog_finished(self, _result: int) -> None:
        self.pending_inline_action = None
        self._active_action_dialog = None

    def cancel_inline_action(self) -> None:
        dialog = getattr(self, "_active_action_dialog", None)
        self.pending_inline_action = None
        self._active_action_dialog = None
        if dialog is not None:
            dialog.close()

    def confirm_inline_action(self) -> None:
        pending = self.pending_inline_action
        dialog = getattr(self, "_active_action_dialog", None)
        if pending is None or dialog is None:
            return
        action, target_id, _target_label = pending
        reason = self.inline_action_reason_input.text().strip()
        if len(reason) < 5:
            self._action_error_label.setText(
                "El motivo debe tener al menos cinco caracteres."
            )
            self._action_error_label.show()
            self.inline_action_reason_input.setFocus()
            return

        self.inline_action_confirm_button.setEnabled(False)
        try:
            if action == "release":
                result = self.client.release_license(self.token, target_id, reason)
                feedback = (
                    f"Licencia liberada. Se liberaron "
                    f"{result.get('released_activations', 0)} activaciones."
                )
            elif action == "revoke":
                self.client.revoke_license(self.token, target_id, reason)
                feedback = "Licencia bloqueada correctamente."
            elif action == "branch":
                if not self.current_license_id:
                    raise APIError("No hay una licencia seleccionada.")
                self.client.revoke_enterprise_branch(
                    self.token, self.current_license_id, target_id, reason
                )
                feedback = (
                    "Sucursal liberada; sus equipos e invitaciones quedaron revocados."
                )
            elif action == "device":
                if not self.current_license_id:
                    raise APIError("No hay una licencia seleccionada.")
                self.client.revoke_enterprise_device(
                    self.token, self.current_license_id, target_id, reason
                )
                feedback = "Dispositivo secundario liberado correctamente."
            elif action == "primary_device_release":
                if not self.current_license_id:
                    raise APIError("No hay una licencia seleccionada.")
                pin = self.primary_release_pin_input.text().strip()
                payment_reference = (
                    self.primary_release_payment_reference_input.text().strip()
                )
                if len(pin) != 6 or not pin.isdigit():
                    raise APIError("Introduce el PIN administrativo de seis dígitos.")
                if len(payment_reference) < 3:
                    raise APIError("Introduce la referencia del pago recibido.")
                if not self.primary_release_payment_confirmed.isChecked():
                    raise APIError("Confirma que el pago de liberación fue recibido.")
                result = self.client.release_primary_device(
                    self.token,
                    self.current_license_id,
                    target_id,
                    reason,
                    payment_reference,
                    pin,
                )
                feedback = (
                    "Plaza principal liberada y registrada en auditoría. "
                    f"Referencia: {result.get('payment_reference', payment_reference)}."
                )
            elif action == "delete":
                self.client.delete_license(self.token, target_id, reason)
                feedback = (
                    "Licencia bloqueada eliminada. El evento permanece en auditoría."
                )
            else:
                raise APIError("La operación solicitada no es válida.")
        except APIError as exc:
            self._action_error_label.setText(str(exc))
            self._action_error_label.show()
            return
        finally:
            self.inline_action_confirm_button.setEnabled(True)

        dialog.accept()
        self.refresh_all(silent=True)
        if action in {"branch", "device", "primary_device_release"}:
            self.show_license_details()
        else:
            self.show_license_list()
        self._set_feedback(feedback)

    def release_selected(self) -> None:
        selected = self.selected_license()
        if selected is None:
            return
        if str(selected.get("product_code", "")).lower() == "eshokfix":
            self.show_license_details()
            self._set_feedback(
                "Selecciona una sucursal secundaria o un dispositivo en los detalles para liberar solo ese acceso."
            )
            return
        self.begin_inline_action(
            "release",
            str(selected["id"]),
            str(selected.get("subject") or "Sin etiqueta"),
            "Escribe el motivo. Se liberarán las activaciones actuales y la clave podrá usarse en otro equipo.",
        )

    def delete_selected(self) -> None:
        selected = self.selected_license()
        if selected is None or selected.get("status") != "revoked":
            self._set_feedback("Solo se pueden eliminar licencias bloqueadas.", error=True)
            return
        self.begin_inline_action(
            "delete",
            str(selected["id"]),
            str(selected.get("subject") or "Sin etiqueta"),
            "Esta licencia bloqueada se eliminará permanentemente. El evento de auditoría conservará su referencia y el motivo.",
        )

    def copy_license_id(self) -> None:
        license_id = self.detail_labels["license_id"].text().strip()
        if not license_id or license_id == "—":
            self._set_feedback("No hay un ID de licencia disponible para copiar.", error=True)
            return
        QApplication.clipboard().setText(license_id)
        self._set_feedback("ID de licencia copiado al portapapeles.")

    def show_reissue_key_form(self) -> None:
        selected = self.selected_license()
        if selected is None or selected.get("status") == "revoked":
            return
        self.reissue_panel.show()
        self.details_panel.hide()
        self.renew_panel.hide()
        self.revoke_panel.hide()
        self.license_views.setCurrentWidget(self.reissue_page)

    def reissue_license_key(self) -> None:
        selected = self.selected_license()
        if selected is None or selected.get("status") == "revoked":
            return
        self.reissue_confirm_button.setEnabled(False)
        try:
            issued = self.client.reissue_license_key(
                self.token,
                str(selected["id"]),
            )
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
        else:
            key = issued.get("license_key") or issued.get("activation_code")
            if isinstance(key, str) and key:
                key = format_license_key(key)
            if not isinstance(key, str) or not key:
                self._set_feedback(
                    "El servidor no devolvió la nueva clave. No repitas la operación hasta revisar el detalle.",
                    error=True,
                )
            else:
                self.reissue_panel.hide()
                self.refresh_all(silent=True)
                self.activation_code_input.setText(key)
                self.activation_copy_status.clear()
                self.activation_panel.show()
                self.license_views.setCurrentWidget(self.activation_page)
                self._set_feedback(
                    "Nueva clave generada. La clave anterior quedó invalidada; copia y resguarda esta antes de ocultarla."
                )
        finally:
            self.reissue_confirm_button.setEnabled(True)

    def show_renew_form(self) -> None:
        selected = self.selected_license()
        if selected is None or selected.get("status") == "revoked":
            return
        base_date = date.today()
        expiry = selected.get("expires_at")
        if isinstance(expiry, str) and expiry:
            try:
                base_date = max(base_date, datetime.fromisoformat(expiry).date())
            except ValueError:
                pass
        new_date = base_date + timedelta(days=365)
        self.renew_expiry_input.setDate(
            QDate.fromString(new_date.isoformat(), Qt.DateFormat.ISODate)
        )
        self.renew_panel.show()
        self.details_panel.hide()
        self.revoke_panel.hide()
        self.license_views.setCurrentWidget(self.renew_page)

    def renew_license(self) -> None:
        selected = self.selected_license()
        if selected is None or selected.get("status") == "revoked":
            return
        new_expiry = _expiry_from_date(self.renew_expiry_input.date())
        self.renew_confirm_button.setEnabled(False)
        try:
            self.client.renew_license(
                self.token,
                str(selected["id"]),
                new_expiry,
            )
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
        else:
            self.renew_panel.hide()
            self.refresh_all(silent=True)
            self.show_license_list()
            self._set_feedback(
                "Licencia renovada. El documento quedó firmado nuevamente."
            )
        finally:
            self.renew_confirm_button.setEnabled(True)

    def show_revoke_form(self) -> None:
        selected = self.selected_license()
        if selected is None or selected.get("status") == "revoked":
            return
        self.begin_inline_action(
            "revoke",
            str(selected["id"]),
            str(selected.get("subject") or "Sin etiqueta"),
            "La licencia quedará revocada. Los dispositivos perderán autorización en su siguiente validación online. Esta acción impide nuevas activaciones.",
        )

    def revoke_license(self) -> None:
        selected = self.selected_license()
        if selected is None or selected.get("status") == "revoked":
            return
        reason = self.revoke_reason_input.text().strip()
        if not reason:
            self._set_feedback("Escribe un motivo para la revocación.", error=True)
            self.revoke_reason_input.setFocus()
            return
        confirmation = QMessageBox.question(
            self,
            "Confirmar bloqueo",
            "La licencia quedará revocada. Los clientes conocerán el cambio "
            "cuando vuelvan a conectarse. ¿Deseas continuar?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return

        self.revoke_confirm_button.setEnabled(False)
        try:
            self.client.revoke_license(
                self.token,
                str(selected["id"]),
                reason,
            )
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
        else:
            self.revoke_panel.hide()
            self.refresh_all(silent=True)
            self.show_license_list()
            self._set_feedback("Licencia bloqueada correctamente.")
        finally:
            self.revoke_confirm_button.setEnabled(True)
