from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from .config import is_loopback_host


class APIError(RuntimeError):
    """A safe, user-displayable error returned by the local API client."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True, slots=True)
class AuthSession:
    access_token: str
    expires_at: str
    username: str
    role: str


class AppManagerClient:
    """Small HTTP client restricted to the local eShok App Manager API."""

    def __init__(self, base_url: str, timeout: float = 3.0) -> None:
        parsed = urlsplit(base_url)
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("La dirección local del servidor no es válida.") from exc

        if (
            parsed.scheme != "http"
            or not parsed.hostname
            or not is_loopback_host(parsed.hostname)
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ValueError(
                "La consola solo puede conectarse a una dirección HTTP local "
                "(localhost o loopback)."
            )
        if timeout <= 0:
            raise ValueError("El tiempo de espera debe ser mayor que cero.")

        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        # PINs and session tokens must never be routed through a system proxy.
        self._opener = build_opener(ProxyHandler({}))

    def _request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> Any:
        headers = {"Accept": "application/json"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if token:
            headers["Authorization"] = f"Bearer {token}"

        request = Request(
            f"{self.base_url}{path}",
            data=body,
            headers=headers,
            method=method,
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read()
        except HTTPError as exc:
            raw = exc.read()
            message = f"Error HTTP {exc.code}."
            if raw:
                try:
                    error_body = json.loads(raw.decode("utf-8"))
                    detail = error_body.get("detail")
                    if isinstance(detail, str) and detail.strip():
                        message = detail
                    elif isinstance(detail, dict):
                        message = str(detail.get("message") or message)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pass
            raise APIError(message, status_code=exc.code) from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise APIError(
                "No se pudo conectar con el servicio local. "
                "Comprueba que eShok App Manager esté iniciado."
            ) from exc

        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise APIError("El servicio devolvió una respuesta no válida.") from exc

    def health(self) -> dict[str, Any]:
        result = self._request("GET", "/healthz")
        if not isinstance(result, dict) or result.get("status") != "ok":
            raise APIError("El servicio local no respondió correctamente.")
        return result

    def login(self, username: str, pin: str) -> AuthSession:
        result = self._request(
            "POST",
            "/api/v1/auth/session",
            payload={"username": username, "pin": pin},
        )
        if not isinstance(result, dict):
            raise APIError("El servicio devolvió una sesión no válida.")
        account = result.get("account")
        if not isinstance(account, dict):
            raise APIError("La respuesta de autenticación está incompleta.")
        token = result.get("access_token")
        expires_at = result.get("expires_at")
        account_name = account.get("username")
        role = account.get("role")
        if not all(isinstance(value, str) and value for value in (
            token,
            expires_at,
            account_name,
            role,
        )):
            raise APIError("La respuesta de autenticación está incompleta.")
        return AuthSession(
            access_token=token,
            expires_at=expires_at,
            username=account_name,
            role=role,
        )

    def me(self, token: str) -> dict[str, Any]:
        result = self._request("GET", "/api/v1/auth/me", token=token)
        if not isinstance(result, dict):
            raise APIError("No se pudo verificar la sesión actual.")
        return result

    def server_status(self, token: str) -> dict[str, Any]:
        result = self._request("GET", "/api/v1/server/status", token=token)
        if not isinstance(result, dict):
            raise APIError("El servicio devolvió un estado no válido.")
        return result

    def logout(self, token: str) -> None:
        self._request("DELETE", "/api/v1/auth/session", token=token)
