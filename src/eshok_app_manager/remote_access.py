from __future__ import annotations

import os
import shutil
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
