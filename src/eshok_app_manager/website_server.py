from __future__ import annotations

import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

WEBSITE_HOST = "0.0.0.0"
WEBSITE_PORT = 8790


class _WebsiteHandler(SimpleHTTPRequestHandler):
    server_version = "eShokWeb"
    sys_version = ""

    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".apk": "application/vnd.android.package-archive",
        ".exe": "application/octet-stream",
    }

    def list_directory(self, path: str):
        self.send_error(404, "Directory listing is disabled")
        return None

    def log_message(self, format: str, *args: object) -> None:
        # The static site is intentionally quiet; service lifecycle is logged
        # by Windows Event Log, while access logs are not needed for marketing.
        return


class WebsiteServerRuntime:
    """Serve the local eShok marketing site on its own HTTP port.

    The server exposes only files inside the website directory. It does not
    share App Manager API routes, license data, configuration, or credentials.
    """

    def __init__(
        self,
        website_directory: Path,
        host: str = WEBSITE_HOST,
        port: int = WEBSITE_PORT,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.website_directory = Path(website_directory).resolve()
        self.host = host
        self.port = port
        self.log = log or (lambda _message: None)
        self.server: ThreadingHTTPServer | None = None
        self.server_thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int] | None:
        if self.server is None:
            return None
        host, port = self.server.server_address[:2]
        return str(host), int(port)

    def start(self) -> None:
        if self.server is not None:
            return
        self.website_directory.mkdir(parents=True, exist_ok=True)
        handler = partial(_WebsiteHandler, directory=str(self.website_directory))
        server = ThreadingHTTPServer((self.host, self.port), handler)
        server.daemon_threads = True
        server.block_on_close = False
        self.server = server
        self.server_thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.25},
            name="eShok-marketing-website",
            daemon=True,
        )
        self.server_thread.start()
        address = self.address
        if address is not None:
            self.log(
                "Sitio eShok activo en "
                f"http://{address[0]}:{address[1]}/ "
                f"(contenido: {self.website_directory})."
            )

    def stop(self) -> None:
        server = self.server
        thread = self.server_thread
        if server is None:
            return
        if thread is not None and thread.is_alive():
            server.shutdown()
            thread.join(timeout=5)
        server.server_close()
        self.server = None
        self.server_thread = None
        self.log("Servidor del sitio eShok detenido.")
