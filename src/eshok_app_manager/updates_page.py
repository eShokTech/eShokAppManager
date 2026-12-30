from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .background import run_background
from .client import APIError, AppManagerClient


def _card(title: str, description: str = "") -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("adminCard")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(16, 14, 16, 14)
    layout.setSpacing(9)
    heading = QLabel(title)
    heading.setObjectName("sectionTitle")
    layout.addWidget(heading)
    if description:
        subtitle = QLabel(description)
        subtitle.setObjectName("mutedText")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)
    return frame, layout


def _configure_table(table: QTableWidget) -> None:
    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setAlternatingRowColors(True)
    table.setShowGrid(False)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(34)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)


class UpdatesPage(QWidget):
    """Simple, non-blocking mobile update distribution workflow."""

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
        self.assignments: list[dict[str, Any]] = []
        self._busy = False

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 18)
        root.setSpacing(12)

        title = QLabel("Actualizaciones")
        title.setObjectName("pageTitle")
        subtitle = QLabel(
            "Publica una versión y decide qué equipos la reciben. "
            "El APK queda guardado en App Manager y se entrega desde aquí."
        )
        subtitle.setObjectName("mutedText")
        subtitle.setWordWrap(True)
        root.addWidget(title)
        root.addWidget(subtitle)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_distribution_tab(), "Distribuir")
        self.tabs.addTab(self._build_history_tab(), "Historial")
        self.tabs.addTab(self._build_groups_tab(), "Grupos")
        root.addWidget(self.tabs, 1)

        self.feedback = QLabel("Conectando con App Manager…")
        self.feedback.setObjectName("mutedText")
        self.feedback.setWordWrap(True)
        root.addWidget(self.feedback)

        self.refresh()

    def _build_distribution_tab(self) -> QWidget:
        page = QWidget()
        root = QVBoxLayout(page)
        root.setContentsMargins(0, 12, 0, 0)
        root.setSpacing(12)

        source_card, source_layout = _card(
            "1. Importar versión",
            "La publicación más reciente aparece primero. Importarla guarda el APK y su SHA-256 en este App Manager.",
        )
        source_row = QHBoxLayout()
        self.source_combo = QComboBox()
        self.source_combo.setMinimumWidth(220)
        self.source_combo.setPlaceholderText("No hay publicaciones disponibles")
        self.import_button = QPushButton("Importar versión seleccionada")
        self.import_button.setObjectName("primaryButton")
        self.import_button.clicked.connect(self.import_selected_source)
        self.refresh_sources_button = QPushButton("Actualizar publicaciones")
        self.refresh_sources_button.clicked.connect(self.refresh)
        source_row.addWidget(self.source_combo, 1)
        source_row.addWidget(self.import_button)
        source_row.addWidget(self.refresh_sources_button)
        source_layout.addLayout(source_row)
        root.addWidget(source_card)

        assign_card, assign_layout = _card(
            "2. Elegir quién recibe la actualización",
            "Selecciona una versión guardada y un destino. «Todos los dispositivos» distribuye la versión a todos los equipos autorizados.",
        )
        form = QHBoxLayout()
        self.release_combo = QComboBox()
        self.release_combo.setMinimumWidth(200)
        self.target_type_combo = QComboBox()
        self.target_type_combo.addItem("Todos los dispositivos", "global")
        self.target_type_combo.addItem("Una licencia / empresa", "license")
        self.target_type_combo.addItem("Un dispositivo", "device")
        self.target_type_combo.addItem("Un grupo", "group")
        self.target_combo = QComboBox()
        self.target_combo.setMinimumWidth(200)
        self.assign_button = QPushButton("Asignar actualización")
        self.assign_button.setObjectName("primaryButton")
        self.assign_button.clicked.connect(self.assign_release)
        self.target_type_combo.currentIndexChanged.connect(self._refresh_target_choices)
        form.addWidget(self.release_combo, 2)
        form.addWidget(self.target_type_combo, 1)
        form.addWidget(self.target_combo, 2)
        form.addWidget(self.assign_button)
        assign_layout.addLayout(form)
        root.addWidget(assign_card)

        assignments_card, assignments_layout = _card(
            "3. Distribución actual",
            "Aquí puedes comprobar a quién se le ofrece cada versión y retirar una asignación cuando sea necesario.",
        )
        self.assignment_table = QTableWidget(0, 5)
        self.assignment_table.setHorizontalHeaderLabels(
            ["Versión", "Destino", "Alcance", "Estado", "Creada"]
        )
        _configure_table(self.assignment_table)
        assignments_layout.addWidget(self.assignment_table, 1)
        actions = QHBoxLayout()
        self.assignment_summary = QLabel("Sin asignaciones.")
        self.assignment_summary.setObjectName("mutedText")
        actions.addWidget(self.assignment_summary, 1)
        self.retire_button = QPushButton("Retirar asignación")
        self.retire_button.clicked.connect(self.retire_selected_assignment)
        actions.addWidget(self.retire_button)
        assignments_layout.addLayout(actions)
        root.addWidget(assignments_card, 1)
        return page

    def _build_history_tab(self) -> QWidget:
        page = QWidget()
        root = QVBoxLayout(page)
        root.setContentsMargins(0, 12, 0, 0)
        root.setSpacing(12)

        card, layout = _card(
            "Versiones guardadas",
            "El historial conserva los APK importados. Archivar evita nuevas asignaciones; reactivar permite volver a distribuir una versión anterior.",
        )
        self.release_table = QTableWidget(0, 6)
        self.release_table.setHorizontalHeaderLabels(
            ["Versión", "Release", "Build", "Estado", "Asignaciones", "SHA-256"]
        )
        _configure_table(self.release_table)
        layout.addWidget(self.release_table, 1)

        actions = QHBoxLayout()
        self.history_summary = QLabel("Sin versiones guardadas.")
        self.history_summary.setObjectName("mutedText")
        actions.addWidget(self.history_summary, 1)
        self.restore_button = QPushButton("Reactivar seleccionada")
        self.restore_button.clicked.connect(self.restore_selected_release)
        self.archive_button = QPushButton("Archivar seleccionada")
        self.archive_button.clicked.connect(self.archive_selected_release)
        actions.addWidget(self.restore_button)
        actions.addWidget(self.archive_button)
        layout.addLayout(actions)
        root.addWidget(card, 1)
        return page

    def _build_groups_tab(self) -> QWidget:
        page = QWidget()
        root = QVBoxLayout(page)
        root.setContentsMargins(0, 12, 0, 0)
        root.setSpacing(12)

        card, layout = _card(
            "Grupos de dispositivos",
            "Los grupos permiten distribuir una versión a varios equipos concretos sin tener que asignarlos uno por uno.",
        )
        group_row = QHBoxLayout()
        self.group_combo = QComboBox()
        self.device_combo = QComboBox()
        self.create_group_button = QPushButton("Crear grupo")
        self.create_group_button.clicked.connect(self.create_group)
        self.add_group_device_button = QPushButton("Agregar dispositivo")
        self.add_group_device_button.setObjectName("primaryButton")
        self.add_group_device_button.clicked.connect(self.add_device_to_group)
        group_row.addWidget(self.group_combo, 1)
        group_row.addWidget(self.device_combo, 2)
        group_row.addWidget(self.create_group_button)
        group_row.addWidget(self.add_group_device_button)
        layout.addLayout(group_row)
        help_text = QLabel(
            "Primero crea un grupo. Después selecciona el grupo y el dispositivo que deseas incluir. "
            "Cuando distribuyas una versión, elige «Un grupo» como destino."
        )
        help_text.setObjectName("mutedText")
        help_text.setWordWrap(True)
        layout.addWidget(help_text)
        root.addWidget(card)
        return page

    def _set_feedback(self, message: str, error: bool = False) -> None:
        self.feedback.setText(message)
        self.feedback.setStyleSheet(
            "color: #A23D4B;" if error else "color: #777184;"
        )

    def _set_busy(self, busy: bool, message: str | None = None) -> None:
        self._busy = busy
        for button in (
            self.import_button,
            self.refresh_sources_button,
            self.assign_button,
            self.retire_button,
            self.restore_button,
            self.archive_button,
            self.create_group_button,
            self.add_group_device_button,
        ):
            button.setEnabled(not busy)
        if message:
            self._set_feedback(message)

    def refresh(self) -> None:
        if self._busy:
            return
        self._set_busy(True, "Actualizando catálogo y consultando publicaciones…")

        def load() -> dict[str, Any]:
            releases = self.client.list_update_releases(self.token)
            targets = self.client.list_update_targets(self.token)
            assignments = self.client.list_update_assignments(self.token)
            source_error = ""
            try:
                sources = self.client.list_source_update_releases(self.token)
            except APIError as exc:
                sources = []
                source_error = str(exc)
            return {
                "releases": releases,
                "targets": targets,
                "assignments": assignments,
                "sources": sources,
                "source_error": source_error,
            }

        def loaded(data: dict[str, Any]) -> None:
            self._set_busy(False)
            self.releases = data["releases"]
            self.targets = data["targets"]
            self.assignments = data["assignments"]
            self.sources = data["sources"]
            self._populate_sources()
            self._populate_releases()
            self._populate_assignments()
            self._populate_groups()
            if data["source_error"]:
                self._set_feedback(
                    f"Catálogo local actualizado. No se pudieron consultar publicaciones de GitHub: {data['source_error']}",
                    error=True,
                )
            else:
                self._set_feedback(
                    f"Listo: {len(self.releases)} versión(es) guardadas y "
                    f"{len(self.assignments)} asignación(es)."
                )

        def failed(exc: Exception) -> None:
            self._set_busy(False)
            self._set_feedback(str(exc), error=True)

        run_background(self, load, loaded, failed)

    def _populate_sources(self) -> None:
        self.source_combo.clear()
        for source in self.sources:
            self.source_combo.addItem(
                f"{source.get('version')}  ·  {source.get('tag_name')}  ·  build {source.get('version_code')}",
                source.get("tag_name"),
            )
        if self.source_combo.count():
            self.source_combo.setCurrentIndex(0)
        self.import_button.setEnabled(not self._busy and self.source_combo.count() > 0)

    def _populate_releases(self) -> None:
        self.release_table.setRowCount(len(self.releases))
        self.release_combo.clear()
        active_count = 0
        for row, release in enumerate(self.releases):
            status = str(release.get("status", "—")).lower()
            values = (
                str(release.get("version", "—")),
                str(release.get("tag_name", "—")),
                str(release.get("version_code", "—")),
                status.upper(),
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
            if status == "active":
                active_count += 1
                self.release_combo.addItem(
                    f"{release.get('version')}  ·  {release.get('tag_name')}",
                    release.get("id"),
                )
        if not active_count:
            self.release_combo.addItem("Primero importa una versión", None)
        self.history_summary.setText(
            f"{len(self.releases)} versión(es) guardadas · {active_count} activa(s)."
        )

    def _populate_assignments(self) -> None:
        self.assignment_table.setRowCount(len(self.assignments))
        for row, assignment in enumerate(self.assignments):
            is_active = bool(assignment.get("is_active"))
            values = (
                str(assignment.get("version", "—")),
                str(assignment.get("target_label", "—")),
                str(assignment.get("target_type", "—")).upper(),
                "ACTIVA" if is_active else "RETIRADA",
                str(assignment.get("created_at", "—")),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, assignment.get("id"))
                self.assignment_table.setItem(row, column, item)
        active = sum(1 for item in self.assignments if item.get("is_active"))
        self.assignment_summary.setText(
            f"{active} asignación(es) activa(s) · {len(self.assignments)} en el historial."
        )

    def _populate_groups(self) -> None:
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
        needs_selection = target_type != "global"
        self.target_combo.setEnabled(target_type == "global" or self.target_combo.count() > 0)

    def _perform_action(
        self,
        operation: Callable[[], Any],
        busy_message: str,
        success_message: Callable[[Any], str],
    ) -> None:
        if self._busy:
            return
        self._set_busy(True, busy_message)

        def succeeded(result: Any) -> None:
            self._set_busy(False)
            self._set_feedback(success_message(result))
            self.refresh()

        def failed(exc: Exception) -> None:
            self._set_busy(False)
            self._set_feedback(str(exc), error=True)

        run_background(self, operation, succeeded, failed)

    def import_selected_source(self) -> None:
        tag_name = self.source_combo.currentData()
        if not tag_name:
            self._set_feedback("No hay publicaciones disponibles para importar.", error=True)
            return
        self._perform_action(
            lambda: self.client.import_update_release(self.token, str(tag_name)),
            f"Importando {tag_name} y descargando el APK en segundo plano…",
            lambda release: (
                f"Versión {release.get('version')} importada. El APK quedó guardado "
                "en App Manager y listo para asignarse."
            ),
        )

    def import_latest(self) -> None:
        if self.source_combo.count():
            self.source_combo.setCurrentIndex(0)
            self.import_selected_source()
            return
        self._set_feedback("Actualiza las publicaciones de GitHub antes de importar.", error=True)

    def assign_release(self) -> None:
        release_id = self.release_combo.currentData()
        target_type = self.target_type_combo.currentData()
        target_id = self.target_combo.currentData()
        if not release_id:
            self._set_feedback("Primero importa una versión para poder distribuirla.", error=True)
            return
        if target_type != "global" and not target_id:
            self._set_feedback("Selecciona el destino de la actualización.", error=True)
            return
        self._perform_action(
            lambda: self.client.create_update_assignment(
                self.token,
                release_id=str(release_id),
                target_type=str(target_type),
                target_id=str(target_id or ""),
            ),
            "Guardando la distribución…",
            lambda _result: "Actualización asignada correctamente al destino elegido.",
        )

    def retire_selected_assignment(self) -> None:
        rows = self.assignment_table.selectionModel().selectedRows()
        if not rows:
            self._set_feedback("Selecciona una asignación activa para retirarla.", error=True)
            return
        row = rows[0].row()
        item = self.assignment_table.item(row, 0)
        assignment_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        state = self.assignment_table.item(row, 3)
        if not assignment_id or state is None or state.text() != "ACTIVA":
            self._set_feedback("La asignación seleccionada ya está retirada.", error=True)
            return
        self._perform_action(
            lambda: self.client.retire_update_assignment(self.token, str(assignment_id)),
            "Retirando asignación…",
            lambda _result: "Asignación retirada. El APK y el historial se conservaron.",
        )

    def archive_selected_release(self) -> None:
        rows = self.release_table.selectionModel().selectedRows()
        if not rows:
            self._set_feedback("Selecciona una versión del historial.", error=True)
            return
        item = self.release_table.item(rows[0].row(), 0)
        release_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not release_id:
            return
        answer = QMessageBox.question(
            self,
            "Archivar versión",
            "La versión dejará de estar disponible para nuevas asignaciones. "
            "El APK y el historial existente se conservarán. ¿Continuar?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._perform_action(
            lambda: self.client.archive_update_release(self.token, str(release_id)),
            "Archivando versión…",
            lambda _result: "Versión archivada. Se conserva para auditoría y rollback.",
        )

    def restore_selected_release(self) -> None:
        rows = self.release_table.selectionModel().selectedRows()
        if not rows:
            self._set_feedback("Selecciona una versión archivada.", error=True)
            return
        row = rows[0].row()
        item = self.release_table.item(row, 0)
        release_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        state = self.release_table.item(row, 3)
        if not release_id or state is None or state.text() != "ARCHIVED":
            self._set_feedback("La versión seleccionada no está archivada.", error=True)
            return
        answer = QMessageBox.question(
            self,
            "Reactivar versión",
            "La versión volverá al catálogo de versiones asignables. "
            "No se enviará a ningún equipo hasta que la asignes. ¿Continuar?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._perform_action(
            lambda: self.client.restore_update_release(self.token, str(release_id)),
            "Reactivando versión…",
            lambda _result: "Versión reactivada. Ya puedes distribuirla.",
        )

    def create_group(self) -> None:
        name, accepted = QInputDialog.getText(self, "Nuevo grupo", "Nombre del grupo:")
        if not accepted:
            return
        name = name.strip()
        if not name:
            self._set_feedback("Escribe un nombre para el grupo.", error=True)
            return
        self._perform_action(
            lambda: self.client.create_update_group(self.token, name),
            f"Creando grupo «{name}»…",
            lambda _result: f"Grupo «{name}» creado.",
        )

    def add_device_to_group(self) -> None:
        group_id = self.group_combo.currentData()
        device_id = self.device_combo.currentData()
        if not group_id or not device_id:
            self._set_feedback("Selecciona un grupo y un dispositivo.", error=True)
            return
        self._perform_action(
            lambda: self.client.add_device_to_update_group(
                self.token,
                str(group_id),
                str(device_id),
            ),
            "Agregando dispositivo al grupo…",
            lambda _result: "Dispositivo agregado al grupo.",
        )
