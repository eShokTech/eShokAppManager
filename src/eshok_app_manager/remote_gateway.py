from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path

import uvicorn

from .config import Settings
from .key_store import Ed25519KeyStore
from .public_license_gateway import create_public_license_app

PUBLIC_GATEWAY_HOST = "127.0.0.1"
PUBLIC_GATEWAY_PORT = 8788
TUNNEL_URL_PATTERN = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com")


def find_cloudflared(data_dir: Path) -> str | None:
    """Find cloudflared independently of the interactive user's PATH."""
    candidates = [
        data_dir / "bin" / "cloudflared.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "cloudflared"
        / "cloudflared.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "Cloudflare"
        / "cloudflared.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "cloudflared"
        / "cloudflared.exe",
        Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        / "chocolatey"
        / "bin"
        / "cloudflared.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return shutil.which("cloudflared.exe") or shutil.which("cloudflared")


class RemoteGatewayRuntime:
    """Own the restricted license API and its outbound HTTPS tunnel.

    This runtime is started and stopped by the existing Windows service. It
    never exposes the administrative App Manager API through the tunnel.
    """

    def __init__(
        self,
        settings: Settings,
        key_store: Ed25519KeyStore | None = None,
        log: Callable[[str], None] | None = None,
        cloudflared_path: str | None = None,
    ) -> None:
        self.settings = settings
        self.key_store = key_store
        self.log = log or (lambda _message: None)
        self.cloudflared_path = cloudflared_path
        self.server: uvicorn.Server | None = None
        self.server_thread: threading.Thread | None = None
        self.tunnel_process: subprocess.Popen[str] | None = None
        self.tunnel_thread: threading.Thread | None = None
        self.url_file = settings.data_dir / "public_license_gateway_url.txt"
        self._stop = threading.Event()
        self._url_lock = threading.Lock()
        self.public_url: str | None = None
        self.tunnel_status = "stopped"

    def start(self) -> None:
        self.settings.data_dir.mkdir(parents=True, exist_ok=True)
        self.url_file.unlink(missing_ok=True)
        app = create_public_license_app(self.settings, key_store=self.key_store)
        config = uvicorn.Config(
            app,
            host=PUBLIC_GATEWAY_HOST,
            port=PUBLIC_GATEWAY_PORT,
            log_level="warning",
            log_config=None,
            access_log=False,
            loop="asyncio:SelectorEventLoop" if os.name == "nt" else "auto",
        )
        self.server = uvicorn.Server(config)
        self.server_thread = threading.Thread(
            target=self.server.run,
            name="eShok-public-license-gateway",
            daemon=True,
        )
        self.server_thread.start()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if self.server.started:
                break
            if self.server_thread and not self.server_thread.is_alive():
                raise RuntimeError("El gateway de licencias terminó durante el arranque.")
            time.sleep(0.1)
        else:
            self.stop()
            raise TimeoutError("El gateway de licencias no abrió 127.0.0.1:8788.")

        executable = self.cloudflared_path or find_cloudflared(self.settings.data_dir)
        if not executable:
            self.tunnel_status = "cloudflared_missing"
            self.log(
                "Gateway empresarial local activo en 127.0.0.1:8788; "
                "no se encontró cloudflared.exe. Instálalo en Program Files "
                "o en la carpeta de datos eShok\\AppManager\\bin para habilitar acceso remoto."
            )
            return

        self._start_tunnel(executable)

    def _start_tunnel(self, executable: str) -> None:
        self.tunnel_status = "starting"
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.tunnel_process = subprocess.Popen(
            [
                executable,
                "tunnel",
                "--no-autoupdate",
                "--url",
                f"http://{PUBLIC_GATEWAY_HOST}:{PUBLIC_GATEWAY_PORT}",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            creationflags=creation_flags,
        )
        self.tunnel_thread = threading.Thread(
            target=self._read_tunnel_output,
            name="eShok-cloudflared-output",
            daemon=True,
        )
        self.tunnel_thread.start()
        self.log("Túnel remoto de eShok App Manager iniciado.")

    def _read_tunnel_output(self) -> None:
        process = self.tunnel_process
        if process is None or process.stdout is None:
            return
        try:
            for raw_line in process.stdout:
                if self._stop.is_set():
                    break
                line = raw_line.strip()
                match = TUNNEL_URL_PATTERN.search(line)
                if match:
                    url = match.group(0)
                    with self._url_lock:
                        self.public_url = url
                        temporary = self.url_file.with_suffix(".tmp")
                        temporary.write_text(url, encoding="utf-8")
                        temporary.replace(self.url_file)
                    self.tunnel_status = "connected"
                    self.log(f"Gateway remoto disponible: {url}")
                elif "ERR" in line.upper():
                    self.log(f"cloudflared: {line[:500]}")
        except (OSError, ValueError) as exc:
            self.log(f"No se pudo leer la salida de cloudflared: {exc!r}")
        finally:
            if not self._stop.is_set() and self.tunnel_status != "connected":
                self.tunnel_status = "disconnected"
                self.log("El proceso cloudflared terminó sin publicar una URL HTTPS.")

    def stop(self) -> None:
        self._stop.set()
        process = self.tunnel_process
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        if self.server is not None:
            self.server.should_exit = True
        if self.server_thread is not None:
            self.server_thread.join(timeout=10)
        if self.tunnel_thread is not None:
            self.tunnel_thread.join(timeout=2)
        self.url_file.unlink(missing_ok=True)
        self.public_url = None
        self.tunnel_status = "stopped"
