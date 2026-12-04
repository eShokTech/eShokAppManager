from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .key_store import WindowsDPAPIProtector

SERVICE_PARAMETERS_KEY = (
    r"SYSTEM\CurrentControlSet\Services\eShokAppManager\Parameters"
)
REMOTE_TUNNEL_TOKEN_VALUE = "RemoteTunnelTokenDpapi"
GITHUB_READ_TOKEN_VALUE = "GitHubReadTokenDpapi"
REMOTE_PUBLIC_URL_VALUE = "RemotePublicUrl"
CLOUDFLARED_PATH_VALUE = "CloudflaredPath"


class RemoteAccessError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class RemoteTunnelConfig:
    public_url: str
    token: str
    cloudflared_path: Path
    github_token: str


def normalize_public_url(value: str) -> str:
    """Require a stable HTTPS origin, not a temporary tunnel or an API path."""
    parsed = urlsplit(value.strip())
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise RemoteAccessError(
            "La URL pública debe ser un origen HTTPS, por ejemplo "
            "https://app-manager.tudominio.com, sin rutas ni credenciales."
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise RemoteAccessError("El puerto de la URL pública no es válido.") from exc
    if port is not None and not 1 <= port <= 65535:
        raise RemoteAccessError("El puerto de la URL pública no es válido.")
    hostname = parsed.hostname.lower()
    netloc = hostname if port in (None, 443) else f"{hostname}:{port}"
    return urlunsplit(("https", netloc, "", "", ""))


def resolve_cloudflared(path: str | Path) -> Path:
    candidate = Path(path).expanduser()
    if candidate.is_file():
        return candidate.resolve()
    found = shutil.which(str(path)) or shutil.which("cloudflared.exe")
    if found:
        return Path(found).resolve()
    raise RemoteAccessError(
        "No se encontró cloudflared.exe. Instálalo para Windows y usa una ruta "
        "accesible para la cuenta LocalSystem del servicio."
    )


def save_remote_tunnel_configuration(
    *,
    public_url: str,
    token: str,
    cloudflared_path: str | Path,
    github_token: str,
    protector: object | None = None,
) -> None:
    """Persist a Cloudflare connector token encrypted with machine DPAPI."""
    if os.name != "nt":
        raise RemoteAccessError("La configuración del túnel persistente requiere Windows.")
    normalized_url = normalize_public_url(public_url)
    if not token or len(token.strip()) < 40:
        raise RemoteAccessError("El token del túnel Cloudflare está vacío o incompleto.")
    if not github_token or len(github_token.strip()) < 20:
        raise RemoteAccessError("El token de lectura de GitHub está vacío o incompleto.")
    executable = resolve_cloudflared(cloudflared_path)
    data_protector = protector or WindowsDPAPIProtector()
    protected_token = data_protector.protect(token.strip().encode("utf-8"))
    protected_github_token = data_protector.protect(
        github_token.strip().encode("utf-8")
    )

    import winreg

    key = winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE,
        SERVICE_PARAMETERS_KEY,
        0,
        winreg.KEY_SET_VALUE,
    )
    try:
        winreg.SetValueEx(
            key, REMOTE_TUNNEL_TOKEN_VALUE, 0, winreg.REG_BINARY, protected_token
        )
        winreg.SetValueEx(
            key, GITHUB_READ_TOKEN_VALUE, 0, winreg.REG_BINARY,
            protected_github_token
        )
        winreg.SetValueEx(
            key, REMOTE_PUBLIC_URL_VALUE, 0, winreg.REG_SZ, normalized_url
        )
        winreg.SetValueEx(
            key, CLOUDFLARED_PATH_VALUE, 0, winreg.REG_SZ, str(executable)
        )
    finally:
        winreg.CloseKey(key)


def read_remote_tunnel_configuration(
    *, protector: object | None = None
) -> RemoteTunnelConfig | None:
    """Read and decrypt the service-owned connector configuration."""
    if os.name != "nt":
        return None
    import winreg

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
        token_blob, token_type = winreg.QueryValueEx(key, REMOTE_TUNNEL_TOKEN_VALUE)
        github_blob, github_type = winreg.QueryValueEx(key, GITHUB_READ_TOKEN_VALUE)
        public_url, url_type = winreg.QueryValueEx(key, REMOTE_PUBLIC_URL_VALUE)
        executable, executable_type = winreg.QueryValueEx(key, CLOUDFLARED_PATH_VALUE)
    except FileNotFoundError:
        return None
    finally:
        winreg.CloseKey(key)

    if (
        token_type != winreg.REG_BINARY
        or not isinstance(token_blob, bytes)
        or github_type != winreg.REG_BINARY
        or not isinstance(github_blob, bytes)
        or url_type != winreg.REG_SZ
        or executable_type != winreg.REG_SZ
        or not isinstance(public_url, str)
        or not isinstance(executable, str)
    ):
        raise RemoteAccessError("La configuración remota de App Manager está incompleta.")
    try:
        data_protector = protector or WindowsDPAPIProtector()
        token = data_protector.unprotect(token_blob).decode("utf-8")
        github_token = data_protector.unprotect(github_blob).decode("utf-8")
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        raise RemoteAccessError(
            "Windows no pudo descifrar el token DPAPI del túnel remoto."
        ) from exc
    if not token:
        raise RemoteAccessError("El token del túnel remoto está vacío.")
    return RemoteTunnelConfig(
        public_url=normalize_public_url(public_url),
        token=token,
        cloudflared_path=Path(executable),
        github_token=github_token,
    )

TAILSCALE_WINDOWS_DOWNLOAD_URL = "https://tailscale.com/download/windows"
TAILSCALE_FUNNEL_TARGET_PORT = 8788
TAILSCALE_CONFIG_FILENAME = "remote_access.json"
TAILSCALE_URL_PATTERN = re.compile(
    r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)+\.ts\.net",
    re.IGNORECASE,
)


def resolve_tailscale(path: str | Path | None = None) -> Path:
    """Find the installed Windows Tailscale CLI without requiring it on PATH."""
    if path is not None:
        candidate = Path(path).expanduser()
        if candidate.is_file():
            return candidate.resolve()
        found = shutil.which(str(path))
        if found:
            return Path(found).resolve()

    for environment_name in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
        root = os.environ.get(environment_name)
        if root:
            candidate = Path(root) / "Tailscale" / "tailscale.exe"
            if candidate.is_file():
                return candidate.resolve()

    found = shutil.which("tailscale.exe") or shutil.which("tailscale")
    if found:
        return Path(found).resolve()
    raise RemoteAccessError(
        "No se encontró Tailscale para Windows. Instálalo desde "
        "https://tailscale.com/download/windows e inicia sesión una sola vez."
    )


def _run_tailscale(
    executable: Path,
    arguments: list[str],
    *,
    runner=subprocess.run,
    timeout: int = 45,
):
    command = [str(executable), *arguments]
    creation_flags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if os.name == "nt"
        else 0
    )
    try:
        return runner(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            creationflags=creation_flags,
        )
    except subprocess.TimeoutExpired as exc:
        command_name = "tailscale " + " ".join(arguments)
        raise RemoteAccessError(
            f"El comando {command_name!r} no respondió en {timeout} segundos. "
            "Comprueba que el servicio de Windows \"Tailscale\" esté iniciado "
            "y que el cliente de Tailscale aparezca conectado."
        ) from exc
    except OSError as exc:
        raise RemoteAccessError(
            f"No se pudo ejecutar Tailscale: {exc}"
        ) from exc


def _tailscale_self_dns(executable: Path, *, runner=subprocess.run) -> str | None:
    result = _run_tailscale(executable, ["status", "--json"], runner=runner)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise RemoteAccessError(
            "Tailscale no está conectado. Inicia sesión en Tailscale para esta PC."
            + (f" Detalle: {detail}" if detail else "")
        )
    try:
        payload = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError):
        return None
    if isinstance(payload, dict) and payload.get("BackendState") not in (None, "Running"):
        raise RemoteAccessError(
            "Tailscale está instalado, pero este equipo no aparece conectado. "
            "Abre Tailscale, inicia sesión y vuelve a comprobar."
        )
    self_data = payload.get("Self") if isinstance(payload, dict) else None
    if not isinstance(self_data, dict):
        return None
    dns_name = self_data.get("DNSName")
    if not isinstance(dns_name, str):
        return None
    return dns_name.strip().rstrip(".")


def _funnel_url_from_output(value: str) -> str | None:
    match = TAILSCALE_URL_PATTERN.search(value or "")
    if not match:
        return None
    try:
        return normalize_public_url(match.group(0))
    except RemoteAccessError:
        return None


def _write_tailscale_funnel_configuration(data_directory: str | Path, public_url: str) -> Path:
    normalized = normalize_public_url(public_url)
    hostname = urlsplit(normalized).hostname or ""
    if not hostname.endswith(".ts.net"):
        raise RemoteAccessError("Tailscale Funnel debe publicar un hostname HTTPS *.ts.net.")

    directory = Path(data_directory).expanduser().resolve()
    directory.mkdir(parents=True, exist_ok=True)
    configuration = directory / TAILSCALE_CONFIG_FILENAME
    configuration.write_text(
        json.dumps(
            {"provider": "tailscale-funnel", "public_url": normalized},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    # This file is also consumed by enterprise invitation generation.
    (directory / "public_license_gateway_url.txt").write_text(
        normalized,
        encoding="utf-8",
    )
    return configuration


def read_tailscale_funnel_url(data_directory: str | Path) -> str | None:
    """Read the stable public URL configured by Tailscale Funnel."""
    configuration = Path(data_directory) / TAILSCALE_CONFIG_FILENAME
    try:
        payload = json.loads(configuration.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, json.JSONDecodeError) as exc:
        raise RemoteAccessError("No se pudo leer la configuración de Tailscale Funnel.") from exc

    if not isinstance(payload, dict) or payload.get("provider") != "tailscale-funnel":
        return None
    value = payload.get("public_url")
    if not isinstance(value, str):
        raise RemoteAccessError("La URL pública de Tailscale Funnel no está configurada.")
    normalized = normalize_public_url(value)
    if not (urlsplit(normalized).hostname or "").endswith(".ts.net"):
        raise RemoteAccessError("La URL guardada no pertenece a Tailscale Funnel.")
    return normalized


def configure_tailscale_funnel(
    data_directory: str | Path,
    *,
    tailscale_path: str | Path | None = None,
    runner=subprocess.run,
) -> str:
    """Publish only the restricted gateway on a stable public Tailscale HTTPS URL.

    Tailscale itself maintains Funnel in its Windows service after --bg returns.
    The eShok Windows service only has to keep the restricted gateway on loopback
    port 8788 alive; no USB, ADB, router port-forwarding, or shell window is used
    for normal operation.
    """
    executable = resolve_tailscale(tailscale_path)
    dns_name = _tailscale_self_dns(executable, runner=runner)
    if not dns_name:
        raise RemoteAccessError(
            "Tailscale no devolvió el nombre DNS de esta PC. Inicia sesión y espera "
            "a que el equipo aparezca como conectado en el panel de Tailscale."
        )

    configured = _run_tailscale(
        executable,
        ["funnel", "--bg", str(TAILSCALE_FUNNEL_TARGET_PORT)],
        runner=runner,
        timeout=75,
    )
    if configured.returncode != 0:
        detail = (configured.stderr or configured.stdout or "").strip()
        raise RemoteAccessError(
            "No se pudo activar Tailscale Funnel. Abre el panel de Tailscale, "
            "habilita HTTPS y Funnel para este equipo, y vuelve a intentarlo."
            + (f" Detalle: {detail}" if detail else "")
        )

    status = _run_tailscale(
        executable,
        ["funnel", "status"],
        runner=runner,
        timeout=30,
    )
    status_text = "\n".join(
        part for part in (configured.stdout, configured.stderr, status.stdout, status.stderr)
        if isinstance(part, str) and part
    )
    if status.returncode != 0:
        detail = (status.stderr or status.stdout or "").strip()
        raise RemoteAccessError(
            "Tailscale no pudo confirmar el estado de Funnel."
            + (f" Detalle: {detail}" if detail else "")
        )
    expected_origin = f"http://127.0.0.1:{TAILSCALE_FUNNEL_TARGET_PORT}"
    if expected_origin not in status_text:
        raise RemoteAccessError(
            "Tailscale Funnel no confirma que la URL pública apunte exactamente "
            f"al gateway restringido {expected_origin}."
        )

    public_url = _funnel_url_from_output(status_text)
    if public_url is None:
        public_url = normalize_public_url(f"https://{dns_name}")
    _write_tailscale_funnel_configuration(data_directory, public_url)
    return public_url


def tailscale_funnel_status(
    data_directory: str | Path,
    *,
    tailscale_path: str | Path | None = None,
    runner=subprocess.run,
) -> dict[str, object]:
    """Return a safe status document for the desktop settings page."""
    try:
        saved_url = read_tailscale_funnel_url(data_directory)
    except RemoteAccessError as exc:
        return {
            "installed": False,
            "configured": False,
            "online": False,
            "public_url": None,
            "message": str(exc),
        }
    try:
        executable = resolve_tailscale(tailscale_path)
    except RemoteAccessError as exc:
        return {
            "installed": False,
            "configured": saved_url is not None,
            "online": False,
            "public_url": saved_url,
            "message": str(exc),
        }

    try:
        dns_name = _tailscale_self_dns(executable, runner=runner)
        status = _run_tailscale(
            executable,
            ["funnel", "status"],
            runner=runner,
            timeout=20,
        )
        output = "\n".join(
            part for part in (status.stdout, status.stderr)
            if isinstance(part, str) and part
        )
        discovered_url = _funnel_url_from_output(output)
        online = (
            status.returncode == 0
            and f"http://127.0.0.1:{TAILSCALE_FUNNEL_TARGET_PORT}" in output
            and discovered_url is not None
        )
        return {
            "installed": True,
            "configured": saved_url is not None,
            "online": online,
            # A node's MagicDNS name is not proof that Funnel is public.
            # Advertise a discovered URL only after the CLI confirms the route.
            "public_url": saved_url or (discovered_url if online else None),
            "message": (
                "Funnel activo y publicando el gateway eShok."
                if online
                else "Tailscale está instalado, pero Funnel aún no publica el gateway."
            ),
        }
    except RemoteAccessError as exc:
        return {
            "installed": True,
            "configured": saved_url is not None,
            "online": False,
            "public_url": saved_url,
            "message": str(exc),
        }


def disable_tailscale_funnel(
    data_directory: str | Path,
    *,
    tailscale_path: str | Path | None = None,
    runner=subprocess.run,
) -> None:
    """Disable only the Funnel configuration and remove its advertised URL."""
    executable = resolve_tailscale(tailscale_path)
    result = _run_tailscale(
        executable,
        ["funnel", "reset"],
        runner=runner,
        timeout=30,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise RemoteAccessError(
            "No se pudo desactivar Tailscale Funnel."
            + (f" Detalle: {detail}" if detail else "")
        )
    directory = Path(data_directory)
    configuration = directory / TAILSCALE_CONFIG_FILENAME
    configuration.unlink(missing_ok=True)
    (directory / "public_license_gateway_url.txt").unlink(missing_ok=True)

