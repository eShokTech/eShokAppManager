from __future__ import annotations

import filecmp
import importlib
import os
import shutil
import subprocess
import sys
import sysconfig
import threading
import winreg
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path

from .website_server import WebsiteServerRuntime

_DLL_DIRECTORY_HANDLES: list[object] = []
SERVICE_PARAMETERS_KEY = (
    r"SYSTEM\CurrentControlSet\Services\eShokAppManager\Parameters"
)
SERVICE_DATA_DIRECTORY_VALUE = "DataDirectory"


def configure_service_dll_search_path() -> None:
    """Expose Python/pywin32 native DLL folders to embedded service Python.

    Python 3.8+ does not use arbitrary PATH entries when resolving dependent
    DLLs for extension modules. A Windows service also runs with the machine
    PATH rather than the interactive user's PATH. Keep AddDllDirectory handles
    alive for the entire process, before importing native extensions.
    """
    if sys.platform != "win32":
        return

    venv = Path(sys.prefix)
    base = Path(sys.base_prefix)
    scripts = Path(sys.executable).resolve().parent
    purelib = Path(sysconfig.get_path("purelib"))
    platlib = Path(sysconfig.get_path("platlib"))
    candidates = (
        scripts,
        venv / "Scripts",
        base,
        base / "DLLs",
        purelib,
        platlib,
        purelib / "pywin32_system32",
        platlib / "pywin32_system32",
        purelib / "cryptography" / "hazmat" / "bindings",
        platlib / "cryptography" / "hazmat" / "bindings",
        purelib / "_argon2_cffi_bindings",
        platlib / "_argon2_cffi_bindings",
    )
    seen: set[str] = set()
    for directory in candidates:
        if not directory.is_dir():
            continue
        normalized = os.path.normcase(str(directory.resolve()))
        if normalized in seen:
            continue
        seen.add(normalized)
        _DLL_DIRECTORY_HANDLES.append(os.add_dll_directory(str(directory)))


# Must run before importing pywin32 modules or application modules that load
# native extensions (argon2-cffi / cffi).
configure_service_dll_search_path()

# Load application modules only after registering native DLL directories.
# remote_access imports key_store, which loads cryptography's Rust extension.
# The embedded pythonservice.exe host does not inherit the same DLL search
# behavior as an interactive python.exe process.
_config_module = importlib.import_module(".config", __package__)
_remote_access_module = importlib.import_module(".remote_access", __package__)
Settings = _config_module.Settings
RemoteTunnelConfig = _remote_access_module.RemoteTunnelConfig
read_remote_tunnel_configuration = _remote_access_module.read_remote_tunnel_configuration
read_tailscale_funnel_url = _remote_access_module.read_tailscale_funnel_url

# Import PyWin32 dynamically only after the DLL search directories are active.
servicemanager = importlib.import_module("servicemanager")
uvicorn = importlib.import_module("uvicorn")
win32event = importlib.import_module("win32event")
win32service = importlib.import_module("win32service")
win32serviceutil = importlib.import_module("win32serviceutil")


class ServiceUvicornServer(uvicorn.Server):
    """Uvicorn server controlled by the Windows Service Control Manager.

    SCM stop requests arrive through SvcStop(), not console signals. Uvicorn's
    signal capture attempts signal.signal() from its service thread on some
    Windows/PyWin32 configurations, which raises ValueError. Returning a
    no-op context manager leaves lifecycle control to the SCM.
    """

    def capture_signals(self):
        return nullcontext()


def prepare_service_host() -> None:
    """Keep the PyWin32 host and its dependent DLLs inside the active venv.

    PyWin32's default installer moves pythonservice.exe to sys.exec_prefix.
    In a venv that places the embedded host beside pyvenv.cfg instead of under
    Scripts, so CPython resolves the wrong sys.prefix. Keeping the host under
    Scripts matches python.exe and lets CPython detect the venv.
    """
    if sys.prefix == sys.base_prefix:
        return

    venv = Path(sys.prefix)
    scripts = venv / "Scripts"
    scripts.mkdir(parents=True, exist_ok=True)

    host_target = scripts / "pythonservice.exe"
    host_sources = (
        venv / "pythonservice.exe",
        Path(win32service.__file__).resolve().parent / "pythonservice.exe",
    )
    if not host_target.is_file():
        host_source = next((path for path in host_sources if path.is_file()), None)
        if host_source is None:
            raise FileNotFoundError(
                "No se encontró pythonservice.exe en el entorno virtual. "
                "Reinstala pywin32 dentro de .venv y vuelve a intentarlo."
            )
        shutil.copy2(host_source, host_target)

    version = f"{sys.version_info.major}{sys.version_info.minor}"
    pywintypes_source = (
        venv
        / "Lib"
        / "site-packages"
        / "pywin32_system32"
        / f"pywintypes{version}.dll"
    )
    if not pywintypes_source.is_file():
        raise FileNotFoundError(
            f"No se encontró {pywintypes_source.name} en pywin32_system32."
        )
    pywintypes_target = scripts / pywintypes_source.name
    if not pywintypes_target.is_file() or not filecmp.cmp(
        pywintypes_source, pywintypes_target, shallow=False
    ):
        shutil.copy2(pywintypes_source, pywintypes_target)

    python_dll_source = Path(sys.base_prefix) / f"python{version}.dll"
    if not python_dll_source.is_file():
        raise FileNotFoundError(
            f"No se encontró {python_dll_source.name} en la instalación base de Python."
        )
    python_dll_target = scripts / python_dll_source.name
    if not python_dll_target.is_file() or not filecmp.cmp(
        python_dll_source, python_dll_target, shallow=False
    ):
        shutil.copy2(python_dll_source, python_dll_target)


def persist_service_data_directory(*_options: object) -> None:
    """Persist the installer's selected data directory for the LocalSystem service.

    The SCM service process inherits its environment from services.exe, which
    can retain an older machine environment block until Windows restarts.
    A service-local registry value avoids silently selecting LocalSystem's
    profile directory instead of the database initialized by the owner.
    """
    settings = Settings.from_env()
    if "ESHOK_APP_MANAGER_DATA" in os.environ:
        selected_data_dir = settings.data_dir
    else:
        selected_data_dir = read_service_data_directory()
        if selected_data_dir is None:
            raise ValueError(
                "Define ESHOK_APP_MANAGER_DATA antes de instalar el servicio "
                "para fijar la carpeta de datos."
            )
    data_dir = selected_data_dir.resolve()
    database_path = data_dir / "data" / "app-manager.sqlite3"
    if not database_path.is_file():
        raise ValueError(
            f"No existe la base de datos esperada: {database_path}. "
            "Ejecuta eshok-manager init-db con esta carpeta de datos antes "
            "de instalar o actualizar el servicio."
        )
    key = winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE,
        SERVICE_PARAMETERS_KEY,
        0,
        winreg.KEY_SET_VALUE,
    )
    try:
        winreg.SetValueEx(
            key,
            SERVICE_DATA_DIRECTORY_VALUE,
            0,
            winreg.REG_SZ,
            str(data_dir),
        )
    finally:
        winreg.CloseKey(key)


def read_service_data_directory() -> Path | None:
    """Read the explicitly configured service data directory."""
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            SERVICE_PARAMETERS_KEY,
            0,
            winreg.KEY_QUERY_VALUE,
        )
    except FileNotFoundError:
        return None

    try:
        try:
            value, value_type = winreg.QueryValueEx(
                key,
                SERVICE_DATA_DIRECTORY_VALUE,
            )
        except FileNotFoundError:
            return None
    finally:
        winreg.CloseKey(key)

    if value_type != winreg.REG_SZ or not isinstance(value, str) or not value.strip():
        raise RuntimeError("La configuración DataDirectory del servicio no es válida.")

    directory = Path(value)
    if not directory.is_absolute():
        raise RuntimeError("La configuración DataDirectory debe ser una ruta absoluta.")
    return directory


def remove_service_data_directory() -> None:
    """Remove only the service-specific data path after the service is removed."""
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            SERVICE_PARAMETERS_KEY,
            0,
            winreg.KEY_SET_VALUE,
        )
    except FileNotFoundError:
        return

    try:
        try:
            winreg.DeleteValue(key, SERVICE_DATA_DIRECTORY_VALUE)
        except FileNotFoundError:
            pass
    finally:
        winreg.CloseKey(key)

    try:
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, SERVICE_PARAMETERS_KEY)
    except OSError:
        # Keep the Parameters key if another setting has been added later.
        pass


class EShokAppManagerService(win32serviceutil.ServiceFramework):
    _svc_name_ = "eShokAppManager"
    _svc_display_name_ = "eShok App Manager"
    _svc_description_ = "Servidor local central del ecosistema eShok."
    _exe_name_ = (
        str(Path(sys.prefix) / "Scripts" / "pythonservice.exe")
        if sys.prefix != sys.base_prefix
        else None
    )

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self.server: uvicorn.Server | None = None
        self.remote_server: uvicorn.Server | None = None
        self.remote_thread: threading.Thread | None = None
        self.tunnel_process: subprocess.Popen | None = None
        self.tunnel_thread: threading.Thread | None = None
        self.tunnel_stop = threading.Event()
        self.website_runtime: WebsiteServerRuntime | None = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        server = getattr(self, "server", None)
        if server is not None:
            server.should_exit = True
        remote_server = getattr(self, "remote_server", None)
        if remote_server is not None:
            remote_server.should_exit = True
        website_runtime = getattr(self, "website_runtime", None)
        if website_runtime is not None:
            website_runtime.stop()
        tunnel_stop = getattr(self, "tunnel_stop", None)
        if tunnel_stop is not None:
            tunnel_stop.set()
        tunnel_process = getattr(self, "tunnel_process", None)
        if tunnel_process is not None and tunnel_process.poll() is None:
            try:
                tunnel_process.terminate()
            except OSError:
                pass
        win32event.SetEvent(self.stop_event)

    def _start_tunnel_supervisor(
        self,
        remote: RemoteTunnelConfig,
        data_directory: Path,
    ) -> None:
        log_directory = data_directory / "logs"
        log_directory.mkdir(parents=True, exist_ok=True)
        log_path = log_directory / "cloudflared.log"

        def supervise() -> None:
            while not self.tunnel_stop.is_set():
                process = None
                try:
                    with log_path.open("a", encoding="utf-8") as log:
                        creation_flags = (
                            getattr(subprocess, "CREATE_NO_WINDOW", 0)
                            if sys.platform == "win32"
                            else 0
                        )
                        tunnel_environment = os.environ.copy()
                        tunnel_environment["TUNNEL_TOKEN"] = remote.token
                        process = subprocess.Popen(
                            [
                                str(remote.cloudflared_path),
                                "tunnel",
                                "--no-autoupdate",
                                "run",
                            ],
                            stdin=subprocess.DEVNULL,
                            stdout=log,
                            stderr=subprocess.STDOUT,
                            cwd=str(data_directory),
                            env=tunnel_environment,
                            creationflags=creation_flags,
                        )
                        self.tunnel_process = process
                        servicemanager.LogInfoMsg(
                            "eShok App Manager: conector Cloudflare iniciado; "
                            f"URL={remote.public_url}"
                        )
                        while process.poll() is None and not self.tunnel_stop.wait(2):
                            pass
                        if self.tunnel_stop.is_set() and process.poll() is None:
                            process.terminate()
                            try:
                                process.wait(timeout=10)
                            except subprocess.TimeoutExpired:
                                process.kill()
                                process.wait(timeout=5)
                        elif process.returncode not in (None, 0):
                            servicemanager.LogErrorMsg(
                                "eShok App Manager: cloudflared terminó con código "
                                f"{process.returncode}; se reintentará automáticamente."
                            )
                except OSError as exc:
                    servicemanager.LogErrorMsg(
                        f"eShok App Manager: no se pudo iniciar cloudflared: {exc!r}"
                    )
                finally:
                    if self.tunnel_process is process:
                        self.tunnel_process = None
                if not self.tunnel_stop.is_set():
                    self.tunnel_stop.wait(10)

        self.tunnel_thread = threading.Thread(
            target=supervise,
            name="eShok-AppManager-Cloudflare-Tunnel",
            daemon=True,
        )
        self.tunnel_thread.start()

    def SvcDoRun(self):
        try:
            from .api import create_app

            settings = Settings.from_env()
            service_data_dir = read_service_data_directory()
            if service_data_dir is None:
                raise RuntimeError(
                    "El servicio no tiene DataDirectory configurado. "
                    "Ejecuta eshok-manager-service --startup auto update "
                    "con ESHOK_APP_MANAGER_DATA definido."
                )
            settings = replace(settings, data_dir=service_data_dir)
            if not settings.database_path.is_file():
                raise FileNotFoundError(
                    f"No existe la base de datos del propietario: "
                    f"{settings.database_path}. El servicio no creará una "
                    "base de datos alternativa."
                )
            config = uvicorn.Config(
                create_app(settings),
                host=settings.host,
                port=settings.port,
                log_level="info",
                # A Windows service has no interactive console. Uvicorn's
                # default dictConfig formatter assumes console-capable streams
                # and can fail before the server starts under the SCM.
                # Service lifecycle and failures are reported to the Windows
                # Event Log through servicemanager above.
                log_config=None,
                access_log=False,
                # Uvicorn's default Windows factory explicitly creates a
                # ProactorEventLoop, which calls set_wakeup_fd from the SCM
                # service thread and fails. Select the socket-capable selector
                # loop directly; this service does not spawn subprocesses.
                loop=(
                    "asyncio:SelectorEventLoop"
                    if sys.platform == "win32"
                    else "auto"
                ),
            )
            self.server = ServiceUvicornServer(config)

            remote = read_remote_tunnel_configuration()
            tailscale_public_url = read_tailscale_funnel_url(settings.data_dir)
            public_url_file = settings.data_dir / "public_license_gateway_url.txt"

            if tailscale_public_url is not None:
                # Prefer the new no-domain Tailscale mode if an older Cloudflare
                # configuration is still present on this PC.
                public_url = tailscale_public_url
                public_url_file.parent.mkdir(parents=True, exist_ok=True)
                public_url_file.write_text(public_url, encoding="utf-8")
            elif remote is not None:
                # Keep compatibility with an existing named Cloudflare Tunnel.
                # Its GitHub token is protected separately with machine DPAPI.
                settings = replace(settings, github_token=remote.github_token)
                public_url = remote.public_url
                public_url_file.parent.mkdir(parents=True, exist_ok=True)
                public_url_file.write_text(public_url, encoding="utf-8")
                self._start_tunnel_supervisor(remote, settings.data_dir)
            else:
                public_url = None
                # Do not advertise an expired or disabled URL in invitations.
                public_url_file.unlink(missing_ok=True)

            # Always keep this deliberately restricted gateway bound to loopback.
            # It is harmless while no Funnel/Tunnel is configured and means that
            # enabling remote access from the desktop takes effect immediately,
            # without restarting the Windows service.
            from .public_license_gateway import (
                PUBLIC_GATEWAY_HOST,
                PUBLIC_GATEWAY_PORT,
                create_public_license_app,
            )

            public_config = uvicorn.Config(
                create_public_license_app(settings),
                host=PUBLIC_GATEWAY_HOST,
                port=PUBLIC_GATEWAY_PORT,
                log_level="warning",
                log_config=None,
                access_log=False,
                loop=(
                    "asyncio:SelectorEventLoop"
                    if sys.platform == "win32"
                    else "auto"
                ),
            )
            self.remote_server = ServiceUvicornServer(public_config)
            self.remote_thread = threading.Thread(
                target=self.remote_server.run,
                name="eShok-AppManager-Public-Gateway",
                daemon=True,
            )
            self.remote_thread.start()

            # The marketing website is a separate static-only listener. It does
            # not share the administrative API (8787) or license gateway (8788).
            self.website_runtime = WebsiteServerRuntime(
                settings.data_dir / "website",
                log=lambda message: servicemanager.LogInfoMsg(
                    f"eShok App Manager: {message}"
                ),
            )
            try:
                self.website_runtime.start()
            except OSError as exc:
                servicemanager.LogErrorMsg(
                    "eShok App Manager: no se pudo abrir el sitio web en "
                    f"0.0.0.0:8790: {exc!r}"
                )
                self.website_runtime = None

            if public_url is not None:
                servicemanager.LogInfoMsg(
                    "eShok App Manager: gateway remoto activo en "
                    f"{public_url}; sin ADB ni ventana interactiva."
                )
            else:
                servicemanager.LogInfoMsg(
                    "eShok App Manager: gateway restringido activo solo en loopback; "
                    "sin URL pública configurada."
                )

            self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            servicemanager.LogInfoMsg(
                f"eShok App Manager: servicio iniciado; datos={settings.data_dir}"
            )
            self.server.run()
            website_runtime = getattr(self, "website_runtime", None)
            if website_runtime is not None:
                website_runtime.stop()
            tunnel_stop = getattr(self, "tunnel_stop", None)
            if tunnel_stop is not None:
                tunnel_stop.set()
            tunnel_process = getattr(self, "tunnel_process", None)
            if tunnel_process is not None and tunnel_process.poll() is None:
                tunnel_process.terminate()
            remote_server = getattr(self, "remote_server", None)
            if remote_server is not None:
                remote_server.should_exit = True
            remote_thread = getattr(self, "remote_thread", None)
            if remote_thread is not None and remote_thread.is_alive():
                remote_thread.join(timeout=10)
            tunnel_thread = getattr(self, "tunnel_thread", None)
            if tunnel_thread is not None and tunnel_thread.is_alive():
                tunnel_thread.join(timeout=10)
            servicemanager.LogInfoMsg("eShok App Manager: servicio detenido")
        except Exception as exc:
            servicemanager.LogErrorMsg(
                f"eShok App Manager: error en el servicio: {exc!r}"
            )
            raise


def service_command_from_argv(arguments: list[str]) -> str | None:
    """Return the first positional PyWin32 command, skipping option values."""
    options_with_values = {
        "--username",
        "--password",
        "--startup",
        "--perfmonini",
        "--perfmondll",
        "--wait",
    }
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument.startswith("--"):
            option = argument.split("=", 1)[0].lower()
            index += 1
            if "=" not in argument and option in options_with_values:
                index += 1
            continue
        return argument.lower()
    return None


def main():
    command = service_command_from_argv(sys.argv[1:])
    # Stop/remove are control-plane operations; touching pythonservice.dll
    # before asking the SCM to stop a running process can fail with WinError 32.
    # The host files are prepared during install/update and checked on start.
    if command in {"install", "update", "start", "restart", "debug"}:
        prepare_service_host()
    result = win32serviceutil.HandleCommandLine(
        EShokAppManagerService,
        customOptionHandler=persist_service_data_directory,
    )
    if command == "remove" and result == 0:
        remove_service_data_directory()
    return result


if __name__ == "__main__":
    main()
