from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .client import APIError, AppManagerClient


def _card(title: str) -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("adminCard")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(16, 14, 16, 14)
    layout.setSpacing(9)
    heading = QLabel(title)
    heading.setObjectName("sectionTitle")
    layout.addWidget(heading)
    return frame, layout


class UpdatesPage(QWidget):
    """Manage imported mobile releases, scoped assignments and device groups."""

    def __init__(
        self,
        client: AppManagerClient,
        token: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.client = client
        self.token = token
        self.releases: list[dict[str, Any]] = []
        self.sources: list[dict[str, Any]] = []
        self.targets: dict[str, Any] = {}

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 18)
        root.setSpacing(11)

        title = QLabel("Actualizaciones")
        title.setObjectName("pageTitle")
        subtitle = QLabel(
            "Importa versiones desde GitHub y decide qué dispositivos reciben cada APK. "
            "Las asignaciones e historial quedan bajo control de App Manager."
        )
        subtitle.setObjectName("mutedText")
        subtitle.setWordWrap(True)
        root.addWidget(title)
        root.addWidget(subtitle)

        actions = QHBoxLayout()
        self.source_combo = QComboBox()
        self.import_selected_button = QPushButton("Importar versión seleccionada")
        self.import_selected_button.clicked.connect(self.import_selected_source)
        self.import_button = QPushButton("Importar última versión")
        self.import_button.setObjectName("primaryButton")
        self.import_button.clicked.connect(self.import_latest)
        self.refresh_button = QPushButton("Actualizar catálogo")
        self.refresh_button.clicked.connect(self.refresh)
        self.archive_button = QPushButton("Archivar versión seleccionada")
        self.archive_button.clicked.connect(self.archive_selected_release)
        self.restore_button = QPushButton("Reactivar versión archivada")
        self.restore_button.clicked.connect(self.restore_selected_release)
        actions.addWidget(self.source_combo, 2)
        actions.addWidget(self.import_selected_button)
        actions.addWidget(self.import_button)
        actions.addWidget(self.refresh_button)
        actions.addStretch(1)
        actions.addWidget(self.restore_button)
        actions.addWidget(self.archive_button)
        root.addLayout(actions)

        release_card, release_layout = _card("Catálogo de versiones")
        self.release_table = QTableWidget(0, 6)
        self.release_table.setHorizontalHeaderLabels(
            ["Versión", "Release", "Build", "Estado", "Asignaciones", "SHA-256"]
        )
        self.release_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.release_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.release_table.setAlternatingRowColors(True)
        self.release_table.horizontalHeader().setStretchLastSection(True)
        release_layout.addWidget(self.release_table)
        root.addWidget(release_card, 2)

        assign_card, assign_layout = _card("Asignar una versión")
        form = QHBoxLayout()
        self.release_combo = QComboBox()
        self.target_type_combo = QComboBox()
        self.target_type_combo.addItem("Todos los dispositivos", "global")
        self.target_type_combo.addItem("Licencia", "license")
        self.target_type_combo.addItem("Dispositivo", "device")
        self.target_type_combo.addItem("Grupo", "group")
        self.target_combo = QComboBox()
        self.assign_button = QPushButton("Asignar versión")
        self.assign_button.setObjectName("primaryButton")
        self.assign_button.clicked.connect(self.assign_release)
        self.target_type_combo.currentIndexChanged.connect(self._refresh_target_choices)
        form.addWidget(self.release_combo, 2)
        form.addWidget(self.target_type_combo, 1)
        form.addWidget(self.target_combo, 2)
        form.addWidget(self.assign_button)
        assign_layout.addLayout(form)
        self.assignment_table = QTableWidget(0, 5)
        self.assignment_table.setHorizontalHeaderLabels(
            ["Versión", "Destino", "Tipo", "Estado", "Creada"]
        )
        self.assignment_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.assignment_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.assignment_table.setAlternatingRowColors(True)
        self.assignment_table.horizontalHeader().setStretchLastSection(True)
        assign_layout.addWidget(self.assignment_table)
        retire_row = QHBoxLayout()
        self.retire_button = QPushButton("Retirar asignación seleccionada")
        self.retire_button.clicked.connect(self.retire_selected_assignment)
        retire_row.addStretch(1)
        retire_row.addWidget(self.retire_button)
        assign_layout.addLayout(retire_row)
        root.addWidget(assign_card, 2)

        groups_card, groups_layout = _card("Grupos de dispositivos")
        group_row = QHBoxLayout()
        self.group_combo = QComboBox()
        self.device_combo = QComboBox()
        self.create_group_button = QPushButton("Crear grupo")
        self.create_group_button.clicked.connect(self.create_group)
        self.add_group_device_button = QPushButton("Agregar dispositivo al grupo")
        self.add_group_device_button.clicked.connect(self.add_device_to_group)
        group_row.addWidget(self.group_combo, 1)
        group_row.addWidget(self.device_combo, 2)
        group_row.addWidget(self.create_group_button)
        group_row.addWidget(self.add_group_device_button)
        groups_layout.addLayout(group_row)
        root.addWidget(groups_card)

        self.feedback = QLabel("Las actualizaciones se consultan a través del gateway de App Manager.")
        self.feedback.setObjectName("mutedText")
        self.feedback.setWordWrap(True)
        root.addWidget(self.feedback)
        self.refresh()

    def _set_feedback(self, message: str, error: bool = False) -> None:
        self.feedback.setText(message)
        self.feedback.setStyleSheet(
            "color: #A23D4B;" if error else "color: #777184;"
        )

    def refresh(self) -> None:
        try:
            self.releases = self.client.list_update_releases(self.token)
            self.targets = self.client.list_update_targets(self.token)
            assignments = self.client.list_update_assignments(self.token)
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            return

        source_error = ""
        try:
            self.sources = self.client.list_source_update_releases(self.token)
        except APIError as exc:
            self.sources = []
            source_error = str(exc)

        self.source_combo.clear()
        for source in self.sources:
            self.source_combo.addItem(
                f"{source.get('version')} · {source.get('tag_name')} · build {source.get('version_code')}",
                source.get("tag_name"),
            )

        self.release_table.setRowCount(len(self.releases))
        self.release_combo.clear()
        for row, release in enumerate(self.releases):
            values = (
                str(release.get("version", "—")),
                str(release.get("tag_name", "—")),
                str(release.get("version_code", "—")),
                str(release.get("status", "—")).upper(),
                str(release.get("active_assignments", 0)),
                str(release.get("sha256", "—")),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, release.get("id"))
                if column == 5:
                    item.setToolTip(value)
                self.release_table.setItem(row, column, item)
            if release.get("status") == "active":
                self.release_combo.addItem(
                    f"{release.get('version')} · {release.get('tag_name')}",
                    release.get("id"),
                )

        self.assignment_table.setRowCount(len(assignments))
        for row, assignment in enumerate(assignments):
            values = (
                str(assignment.get("version", "—")),
                str(assignment.get("target_label", "—")),
                str(assignment.get("target_type", "—")).upper(),
                "ACTIVA" if assignment.get("is_active") else "RETIRADA",
                str(assignment.get("created_at", "—")),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, assignment.get("id"))
                self.assignment_table.setItem(row, column, item)

        self.group_combo.clear()
        for group in self.targets.get("groups", []):
            self.group_combo.addItem(str(group.get("name")), group.get("id"))
        self.device_combo.clear()
        for device in self.targets.get("devices", []):
            label = (
                f"{device.get('subject', 'Empresa')} · "
                f"{device.get('branch_name', 'Sucursal')} · "
                f"{device.get('device_label') or device.get('id')}"
            )
            self.device_combo.addItem(label, device.get("id"))
        self._refresh_target_choices()
        message = (
            f"{len(self.releases)} versión(es) en historial · "
            f"{len(assignments)} asignación(es), incluidas las retiradas."
        )
        if source_error:
            message += f" No se pudo consultar GitHub: {source_error}"
        self._set_feedback(message, error=bool(source_error))

    def _refresh_target_choices(self) -> None:
        target_type = self.target_type_combo.currentData()
        self.target_combo.clear()
        if target_type == "global":
            self.target_combo.addItem("Todos los dispositivos", "")
        elif target_type == "license":
            for license_item in self.targets.get("licenses", []):
                self.target_combo.addItem(
                    str(license_item.get("subject") or license_item.get("id")),
                    license_item.get("id"),
                )
        elif target_type == "device":
            for device in self.targets.get("devices", []):
                label = (
                    f"{device.get('subject', 'Empresa')} · "
                    f"{device.get('branch_name', 'Sucursal')} · "
                    f"{device.get('device_label') or device.get('id')}"
                )
                self.target_combo.addItem(label, device.get("id"))
        elif target_type == "group":
            for group in self.targets.get("groups", []):
                self.target_combo.addItem(str(group.get("name")), group.get("id"))

    def import_selected_source(self) -> None:
        tag_name = self.source_combo.currentData()
        if not tag_name:
            self._set_feedback("Selecciona una publicación de GitHub para importar.", error=True)
            return
        try:
            release = self.client.import_update_release(self.token, str(tag_name))
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            return
        self._set_feedback(
            f"Versión {release.get('version')} ({tag_name}) importada y almacenada en App Manager."
        )
        self.refresh()

    def import_latest(self) -> None:
        self.import_button.setEnabled(False)
        try:
            release = self.client.import_latest_update_release(self.token)
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
        else:
            self._set_feedback(
                f"Versión {release.get('version')} importada y almacenada en App Manager. "
                "Se conserva su SHA-256 para futuras verificaciones."
            )
        finally:
            self.import_button.setEnabled(True)
        self.refresh()

    def assign_release(self) -> None:
        release_id = self.release_combo.currentData()
        target_type = self.target_type_combo.currentData()
        target_id = self.target_combo.currentData()
        if not release_id:
            self._set_feedback("Importa o selecciona una versión activa antes de asignar.", error=True)
            return
        if target_type != "global" and not target_id:
            self._set_feedback("Selecciona el destino de la asignación.", error=True)
            return
        try:
            self.client.create_update_assignment(
                self.token,
                release_id=str(release_id),
                target_type=str(target_type),
                target_id=str(target_id or ""),
            )
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            return
        self._set_feedback("Asignación guardada. La nueva versión solo se ofrecerá al destino elegido.")
        self.refresh()

    def retire_selected_assignment(self) -> None:
        rows = self.assignment_table.selectionModel().selectedRows()
        if not rows:
            self._set_feedback("Selecciona una asignación activa para retirarla.", error=True)
            return
        item = self.assignment_table.item(rows[0].row(), 0)
        assignment_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        state = self.assignment_table.item(rows[0].row(), 3)
        if not assignment_id or state is None or state.text() != "ACTIVA":
            self._set_feedback("La fila seleccionada ya está retirada.", error=True)
            return
        try:
            self.client.retire_update_assignment(self.token, str(assignment_id))
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            return
        self._set_feedback("Asignación retirada. El APK y su registro histórico se conservaron.")
        self.refresh()

    def archive_selected_release(self) -> None:
        rows = self.release_table.selectionModel().selectedRows()
        if not rows:
            self._set_feedback("Selecciona una versión del catálogo.", error=True)
            return
        item = self.release_table.item(rows[0].row(), 0)
        release_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not release_id:
            return
        answer = QMessageBox.question(
            self,
            "Archivar versión",
            "La versión dejará de estar disponible para nuevas asignaciones. "
            "Se conservará el APK y el historial existente. ¿Continuar?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.client.archive_update_release(self.token, str(release_id))
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            return
        self._set_feedback("Versión archivada. El registro y el archivo permanecen para auditoría.")
        self.refresh()

    def restore_selected_release(self) -> None:
        rows = self.release_table.selectionModel().selectedRows()
        if not rows:
            self._set_feedback("Selecciona una versión archivada para reactivarla.", error=True)
            return
        item = self.release_table.item(rows[0].row(), 0)
        release_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        state = self.release_table.item(rows[0].row(), 3)
        if not release_id or state is None or state.text() != "ARCHIVED":
            self._set_feedback("La versión seleccionada no está archivada.", error=True)
            return
        answer = QMessageBox.question(
            self,
            "Reactivar versión",
            "La versión volverá al catálogo de versiones asignables. "
            "No se asignará a ningún dispositivo hasta que elijas un destino. ¿Continuar?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.client.restore_update_release(self.token, str(release_id))
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            return
        self._set_feedback("Versión reactivada. Ya puedes asignarla al dispositivo o grupo deseado.")
        self.refresh()

    def create_group(self) -> None:
        name, accepted = QInputDialog.getText(self, "Nuevo grupo", "Nombre del grupo:")
        if not accepted:
            return
        try:
            self.client.create_update_group(self.token, name.strip())
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            return
        self._set_feedback(f"Grupo «{name.strip()}» creado.")
        self.refresh()

    def add_device_to_group(self) -> None:
        group_id = self.group_combo.currentData()
        device_id = self.device_combo.currentData()
        if not group_id or not device_id:
            self._set_feedback("Selecciona un grupo y un dispositivo activo.", error=True)
            return
        try:
            self.client.add_device_to_update_group(
                self.token,
                str(group_id),
                str(device_id),
            )
        except APIError as exc:
            self._set_feedback(str(exc), error=True)
            return
        self._set_feedback("Dispositivo agregado al grupo de distribución.")
        self.refresh()
