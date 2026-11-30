from __future__ import annotations

import sys
import threading

import uvicorn
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QLabel, QMainWindow, QPushButton, QVBoxLayout, QWidget

from .api import create_app
from .config import Settings


class DesktopWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.settings = Settings.from_env()
        self.server: uvicorn.Server | None = None
        self.server_thread: threading.Thread | None = None
        self.setWindowTitle("eShok App Manager")
        self.resize(520, 300)

        self.status = QLabel("Servidor detenido")
        self.status.setObjectName("serverStatus")
        self.start_button = QPushButton("Iniciar servidor")
        self.stop_button = QPushButton("Detener servidor")
        self.stop_button.setEnabled(False)
        self.start_button.clicked.connect(self.start_server)
        self.stop_button.clicked.connect(self.stop_server)

        layout = QVBoxLayout()
        layout.addWidget(QLabel("eShok App Manager | Consola local"))
        layout.addWidget(self.status)
        layout.addWidget(QLabel(f"API local: http://{self.settings.host}:{self.settings.port}"))
        layout.addWidget(self.start_button)
        layout.addWidget(self.stop_button)
        container = QWidget()
        container.setLayout(layout)
        self.setCentralWidget(container)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self.refresh_status)
        self._timer.start(1000)

    def start_server(self) -> None:
        if self.server_thread and self.server_thread.is_alive():
            return
        config = uvicorn.Config(create_app(self.settings), host=self.settings.host,
                                port=self.settings.port, log_level="warning")
        self.server = uvicorn.Server(config)
        self.server_thread = threading.Thread(target=self.server.run, daemon=True)
        self.server_thread.start()
        self.status.setText("Iniciando servidor...")
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)

    def stop_server(self) -> None:
        if self.server:
            self.server.should_exit = True
        self.status.setText("Deteniendo servidor...")
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)

    def refresh_status(self) -> None:
        running = bool(self.server_thread and self.server_thread.is_alive()
                       and self.server and not self.server.should_exit)
        if running:
            self.status.setText("Servidor iniciado")
        elif self.server_thread and not self.server_thread.is_alive():
            self.status.setText("Servidor detenido")

    def closeEvent(self, event) -> None:  # noqa: N802
        if self.server:
            self.server.should_exit = True
        if self.server_thread and self.server_thread.is_alive():
            self.server_thread.join(timeout=3)
        event.accept()


def main() -> None:
    app = QApplication(sys.argv)
    window = DesktopWindow()
    window.show()
    raise SystemExit(app.exec())


if __name__ == "__main__":
    main()
