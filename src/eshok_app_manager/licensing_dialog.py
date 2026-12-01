from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Any

from PySide6.QtCore import QDate, Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDateEdit,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .client import APIError, AppManagerClient


_STATUS_LABELS = {
    "active": "Activa",
    "pending": "Pendiente",
    "expired": "Vencida",
    "revoked": "Revocada",
    "suspended": "Suspendida",
}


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


class ActivationCodeDialog(QDialog):
    """Display an issuance secret once and keep it only in memory."""

    def __init__(self, activation_code: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Código de activación")
        self.setMinimumWidth(560)

        layout = QVBoxLayout(self)
        title = QLabel("Licencia emitida correctamente")
        title.setObjectName("sectionTitle")
        description = QLabel(
            "Este código se muestra únicamente al emitir la licencia. "
            "Cópialo y entrégalo al cliente por un canal privado."
        )
        description.setWordWrap(True)
        self.code_input = QLineEdit(activation_code)
        self.code_input.setReadOnly(True)
        self.code_input.setCursorPosition(0)
        self.copy_button = QPushButton("Copiar código")
        self.copy_button.setObjectName("primaryButton")
        self.copy_button.clicked.connect(self.copy_code)
        self.copy_status = QLabel("")
        self.copy_status.setObjectName("mutedText")
        close_button = QPushButton("Listo")
        close_button.clicked.connect(self.accept)

        layout.addWidget(title)
        layout.addWidget(description)
        layout.addWidget(self.code_input)
        layout.addWidget(self.copy_button)
        layout.addWidget(self.copy_status)
        layout.addWidget(close_button)

    def copy_code(self) -> None:
        QApplication.clipboard().setText(self.code_input.text())
        self.copy_status.setText("Código copiado al portapapeles.")


class LicenseIssueDialog(QDialog):
    def __init__(
        self,
        products: list[dict[str, Any]],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Emitir licencia")
        self.setMinimumWidth(520)
        self.payload: dict[str, Any] | None = None

        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.product_input = QComboBox()
        for product in products:
            if product.get("status") == "active":
                label = f"{product.get('name', product.get('code'))} ({product.get('code')})"
                self.product_input.addItem(label, product.get("code"))
        self.subject_input = QLineEdit()
        self.subject_input.setMaxLength(160)
        self.subject_input.setPlaceholderText("Nombre del cliente o empresa")
        self.activations_input = QSpinBox()
        self.activations_input.setRange(1, 100)
        self.activations_input.setValue(1)
        self.permissions_input = QLineEdit("use,updates")
        self.permissions_input.setPlaceholderText("use,updates")
        self.no_expiry_input = QCheckBox("La licencia no tendrá fecha de vencimiento")
        self.expiry_input = QDateEdit(QDate.currentDate().addYears(1))
        self.expiry_input.setCalendarPopup(True)
        self.expiry_input.setDisplayFormat("dd/MM/yyyy")
        self.expiry_input.setMinimumDate(QDate.currentDate().addDays(1))
        self.no_expiry_input.toggled.connect(self.expiry_input.setDisabled)

        form.addRow("Producto", self.product_input)
        form.addRow("Titular", self.subject_input)
        form.addRow("Activaciones permitidas", self.activations_input)
        form.addRow("Permisos (separados por coma)", self.permissions_input)
        form.addRow(self.no_expiry_input)
        form.addRow("Válida hasta", self.expiry_input)
        layout.addLayout(form)

        self.error_label = QLabel("")
        self.error_label.setObjectName("errorText")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Emitir licencia")
        buttons.accepted.connect(self.validate_and_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        if not self.product_input.count():
            self.product_input.setEnabled(False)
            self.error_label.setText("Primero registra un producto activo en la pestaña Productos.")
            buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(False)

    def validate_and_accept(self) -> None:
        product_code = self.product_input.currentData()
        subject = self.subject_input.text().strip()
        permissions = [
            permission.strip()
            for permission in self.permissions_input.text().split(",")
            if permission.strip()
        ]
        if not product_code:
            self.error_label.setText("Selecciona un producto activo.")
            return
        if not subject:
            self.error_label.setText("Escribe el titular de la licencia.")
            self.subject_input.setFocus()
            return
        if not permissions:
            self.error_label.setText("Indica al menos un permiso, por ejemplo: use.")
            self.permissions_input.setFocus()
            return

        self.payload = {
            "product_code": str(product_code),
            "subject": subject,
            "max_activations": self.activations_input.value(),
            "permissions": permissions,
            "expires_at": None if self.no_expiry_input.isChecked()
            else _expiry_from_date(self.expiry_input.date()),
        }
        self.accept()


class LicenseRenewDialog(QDialog):
    def __init__(
        self,
        current_expiry: str | None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Renovar licencia")
        self.setMinimumWidth(420)
        base_date = date.today()
        if current_expiry:
            try:
                base_date = max(base_date, datetime.fromisoformat(current_expiry).date())
            except ValueError:
                pass
        default_date = base_date + timedelta(days=365)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Selecciona la nueva fecha de vencimiento."))
        self.expiry_input = QDateEdit(
            QDate.fromString(default_date.isoformat(), Qt.DateFormat.ISODate)
        )
        self.expiry_input.setCalendarPopup(True)
        self.expiry_input.setDisplayFormat("dd/MM/yyyy")
        self.expiry_input.setMinimumDate(QDate.currentDate().addDays(1))
        layout.addWidget(self.expiry_input)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Confirmar renovación")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def expiry_value(self) -> str:
        return _expiry_from_date(self.expiry_input.date())


class LicenseManagerDialog(QDialog):
    """Administrative product and license screens backed by the local API."""

    def __init__(
        self,
        client: AppManagerClient,
        token: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.client = client
        self.token = token
        self.products: list[dict[str, Any]] = []
        self.licenses: list[dict[str, Any]] = []

        self.setWindowTitle("Administración de licencias | eShok App Manager")
        self.setMinimumSize(900, 640)
        self.resize(1080, 720)

        layout = QVBoxLayout(self)
        header = QHBoxLayout()
        title = QLabel("Productos y licencias")
        title.setObjectName("pageTitle")
        subtitle = QLabel("Administración local de productos, emisión y vigencias")
        subtitle.setObjectName("mutedText")
        header_text = QVBoxLayout()
        header_text.addWidget(title)
        header_text.addWidget(subtitle)
        header.addLayout(header_text)
        header.addStretch(1)
        close_button = QPushButton("Cerrar")
        close_button.clicked.connect(self.accept)
        header.addWidget(close_button)
        layout.addLayout(header)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_licenses_tab(), "Licencias")
        self.tabs.addTab(self._build_products_tab(), "Productos")
        layout.addWidget(self.tabs)

        self.refresh_all(silent=True)

    def _build_licenses_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        toolbar = QHBoxLayout()
        self.license_search = QLineEdit()
        self.license_search.setPlaceholderText("Buscar por producto, titular o estado...")
        self.license_search.textChanged.connect(self.filter_licenses)
        toolbar.addWidget(self.license_search, 1)

        refresh_button = QPushButton("Actualizar")
        refresh_button.clicked.connect(self.refresh_all)
        issue_button = QPushButton("Nueva licencia")
        issue_button.setObjectName("primaryButton")
        issue_button.clicked.connect(self.issue_license)
        toolbar.addWidget(refresh_button)
        toolbar.addWidget(issue_button)
        layout.addLayout(toolbar)

        self.license_table = QTableWidget(0, 6)
        self.license_table.setHorizontalHeaderLabels(
            ["Producto", "Titular", "Estado", "Activaciones", "Emitida", "Vencimiento"]
        )
        self.license_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.license_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.license_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.license_table.verticalHeader().setVisible(False)
        self.license_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.license_table.itemSelectionChanged.connect(self.update_action_state)
        layout.addWidget(self.license_table, 1)

        actions = QHBoxLayout()
        self.details_button = QPushButton("Ver detalles")
        self.details_button.clicked.connect(self.show_license_details)
        self.renew_button = QPushButton("Renovar")
        self.renew_button.clicked.connect(self.renew_license)
        self.revoke_button = QPushButton("Revocar")
        self.revoke_button.clicked.connect(self.revoke_license)
        for button in (self.details_button, self.renew_button, self.revoke_button):
            button.setEnabled(False)
            actions.addWidget(button)
        actions.addStretch(1)
        layout.addLayout(actions)
        return page

    def _build_products_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        heading = QLabel("Registrar producto")
        heading.setObjectName("sectionTitle")
        description = QLabel(
            "Cada producto define el nombre comercial y los días de gracia offline "
            "que heredarán sus nuevas licencias."
        )
        description.setObjectName("mutedText")
        description.setWordWrap(True)
        layout.addWidget(heading)
        layout.addWidget(description)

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
        form.addWidget(self.product_code_input, 1, 0)
        form.addWidget(QLabel("Nombre"), 0, 1)
        form.addWidget(self.product_name_input, 1, 1)
        form.addWidget(QLabel("Gracia offline (días)"), 0, 2)
        form.addWidget(self.grace_days_input, 1, 2)
        form.addWidget(self.create_product_button, 1, 3)
        layout.addLayout(form)

        products_title = QLabel("Productos registrados")
        products_title.setObjectName("sectionTitle")
        layout.addWidget(products_title)
        self.product_table = QTableWidget(0, 4)
        self.product_table.setHorizontalHeaderLabels(
            ["Código", "Nombre", "Gracia offline", "Estado"]
        )
        self.product_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.product_table.verticalHeader().setVisible(False)
        self.product_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        layout.addWidget(self.product_table, 1)
        return page

    def refresh_all(self, checked: bool = False, silent: bool = False) -> None:
        try:
            self.products = self.client.list_products(self.token)
            self.licenses = self.client.list_licenses(self.token)
        except APIError as exc:
            if not silent:
                QMessageBox.warning(self, "No se pudo actualizar", str(exc))
            return

        self.populate_products()
        self.populate_licenses()
        self.update_action_state()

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

    def populate_licenses(self) -> None:
        self.license_table.setRowCount(len(self.licenses))
        for row, license_data in enumerate(self.licenses):
            status = str(license_data.get("status", "unknown"))
            values = (
                str(license_data.get("product_name", license_data.get("product_code", "—"))),
                str(license_data.get("subject", "—")),
                _STATUS_LABELS.get(status, status.capitalize()),
                (
                    f"{license_data.get('active_activations', 0)} / "
                    f"{license_data.get('max_activations', 1)}"
                ),
                _format_datetime(license_data.get("issued_at")),
                _format_datetime(license_data.get("expires_at")),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, license_data.get("id"))
                self.license_table.setItem(row, column, item)
        self.filter_licenses(self.license_search.text())

    def filter_licenses(self, query: str) -> None:
        normalized = query.strip().casefold()
        for row in range(self.license_table.rowCount()):
            values = [
                self.license_table.item(row, column).text()
                for column in range(self.license_table.columnCount())
                if self.license_table.item(row, column) is not None
            ]
            self.license_table.setRowHidden(
                row,
                bool(normalized) and normalized not in " ".join(values).casefold(),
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

    def update_action_state(self) -> None:
        selected = self.selected_license()
        enabled = selected is not None
        self.details_button.setEnabled(enabled)
        self.renew_button.setEnabled(
            enabled and selected.get("status") != "revoked"
        )
        self.revoke_button.setEnabled(
            enabled and selected.get("status") != "revoked"
        )

    def create_product(self) -> None:
        code = self.product_code_input.text().strip()
        name = self.product_name_input.text().strip()
        if not code or not name:
            QMessageBox.warning(
                self,
                "Datos incompletos",
                "Escribe el código y el nombre del producto.",
            )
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
            QMessageBox.warning(self, "No se pudo registrar el producto", str(exc))
        else:
            self.product_code_input.clear()
            self.product_name_input.clear()
            self.refresh_all(silent=True)
            QMessageBox.information(self, "Producto registrado", "El producto quedó registrado.")
        finally:
            self.create_product_button.setEnabled(True)

    def issue_license(self) -> None:
        if not any(product.get("status") == "active" for product in self.products):
            QMessageBox.information(
                self,
                "Falta un producto",
                "Registra primero un producto activo en la pestaña Productos.",
            )
            self.tabs.setCurrentIndex(1)
            return

        dialog = LicenseIssueDialog(self.products, self)
        if dialog.exec() != QDialog.DialogCode.Accepted or dialog.payload is None:
            return

        payload = dialog.payload
        try:
            issued = self.client.create_license(
                self.token,
                payload["product_code"],
                payload["subject"],
                payload["max_activations"],
                payload["permissions"],
                expires_at=payload["expires_at"],
            )
        except APIError as exc:
            QMessageBox.warning(self, "No se pudo emitir la licencia", str(exc))
            return

        activation_code = issued.get("activation_code")
        self.refresh_all(silent=True)
        if isinstance(activation_code, str) and activation_code:
            ActivationCodeDialog(activation_code, self).exec()
        else:
            QMessageBox.warning(
                self,
                "Licencia emitida",
                "La licencia se creó, pero el servidor no devolvió el código de activación. "
                "No emitas otra licencia hasta revisar el registro de la operación.",
            )

    def show_license_details(self) -> None:
        selected = self.selected_license()
        if selected is None:
            return
        try:
            details = self.client.get_license(self.token, str(selected["id"]))
        except APIError as exc:
            QMessageBox.warning(self, "No se pudieron consultar los detalles", str(exc))
            return

        document = details.get("license_document")
        if not isinstance(document, dict):
            document = {}
        permissions = ", ".join(str(value) for value in document.get("permissions", []))
        lines = [
            f"Producto: {details.get('product_name', '—')} ({details.get('product_code', '—')})",
            f"Titular: {details.get('subject', '—')}",
            f"Estado: {_STATUS_LABELS.get(str(details.get('status')), 'Desconocido')}",
            f"Emitida: {_format_datetime(details.get('issued_at'))}",
            f"Válida desde: {_format_datetime(details.get('not_before'))}",
            f"Vencimiento: {_format_datetime(details.get('expires_at'))}",
            (
                f"Activaciones: {details.get('active_activations', 0)} / "
                f"{details.get('max_activations', 1)}"
            ),
            f"Permisos: {permissions or '—'}",
            f"Identificador de firma: {details.get('key_id', '—')}",
        ]
        reason = details.get("revocation_reason")
        if reason:
            lines.append(f"Motivo de revocación: {reason}")
        QMessageBox.information(self, "Detalles de licencia", "\n".join(lines))

    def renew_license(self) -> None:
        selected = self.selected_license()
        if selected is None or selected.get("status") == "revoked":
            return
        dialog = LicenseRenewDialog(selected.get("expires_at"), self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            self.client.renew_license(
                self.token,
                str(selected["id"]),
                dialog.expiry_value(),
            )
        except APIError as exc:
            QMessageBox.warning(self, "No se pudo renovar la licencia", str(exc))
            return
        self.refresh_all(silent=True)
        QMessageBox.information(
            self,
            "Licencia renovada",
            "La vigencia se actualizó y el documento fue firmado nuevamente.",
        )

    def revoke_license(self) -> None:
        selected = self.selected_license()
        if selected is None or selected.get("status") == "revoked":
            return
        reason, accepted = QInputDialog.getMultiLineText(
            self,
            "Revocar licencia",
            "Indica el motivo de la revocación:",
        )
        if not accepted:
            return
        if not reason.strip():
            QMessageBox.warning(
                self,
                "Motivo obligatorio",
                "Escribe un motivo para registrar la revocación.",
            )
            return
        confirmation = QMessageBox.question(
            self,
            "Confirmar revocación",
            "La licencia quedará revocada. Los clientes conocerán el cambio "
            "cuando vuelvan a conectarse. ¿Deseas continuar?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return
        try:
            self.client.revoke_license(
                self.token,
                str(selected["id"]),
                reason.strip(),
            )
        except APIError as exc:
            QMessageBox.warning(self, "No se pudo revocar la licencia", str(exc))
            return
        self.refresh_all(silent=True)
        QMessageBox.information(self, "Licencia revocada", "La revocación quedó registrada.")
