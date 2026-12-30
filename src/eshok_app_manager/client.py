from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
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
        request_timeout: float | None = None,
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
            with self._opener.open(
                request,
                timeout=self.timeout if request_timeout is None else request_timeout,
            ) as response:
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


    @staticmethod
    def _expect_object(result: Any, description: str) -> dict[str, Any]:
        if not isinstance(result, dict):
            raise APIError(f"El servicio devolvió {description} no válidos.")
        return result

    @staticmethod
    def _expect_list(result: Any, description: str) -> list[dict[str, Any]]:
        if not isinstance(result, list) or any(not isinstance(item, dict) for item in result):
            raise APIError(f"El servicio devolvió una lista de {description} no válida.")
        return result

    def list_products(self, token: str) -> list[dict[str, Any]]:
        result = self._request("GET", "/api/v1/products", token=token)
        return self._expect_list(result, "productos")

    def create_product(
        self,
        token: str,
        code: str,
        name: str,
        offline_grace_days: int = 7,
    ) -> dict[str, Any]:
        result = self._request(
            "POST",
            "/api/v1/products",
            payload={
                "code": code,
                "name": name,
                "offline_grace_days": offline_grace_days,
            },
            token=token,
        )
        return self._expect_object(result, "producto")

    def list_licenses(
        self,
        token: str,
        limit: int = 500,
        offset: int = 0,
        status_filter: str | None = None,
    ) -> list[dict[str, Any]]:
        from urllib.parse import urlencode

        query: dict[str, Any] = {"limit": limit, "offset": offset}
        if status_filter:
            query["status_filter"] = status_filter
        path = (
            "/api/v1/licenses"
            if limit == 500 and offset == 0 and not status_filter
            else f"/api/v1/licenses?{urlencode(query)}"
        )
        result = self._request("GET", path, token=token)
        return self._expect_list(result, "licencias")

    def list_device_registrations(
        self,
        token: str,
        status_filter: str = "pending",
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        from urllib.parse import urlencode

        query = urlencode({"status_filter": status_filter, "limit": limit})
        result = self._request(
            "GET",
            f"/api/v1/device-registrations?{query}",
            token=token,
        )
        return self._expect_list(result, "registros de dispositivos")

    def reject_device_registration(
        self,
        token: str,
        registration_id: str,
        reason: str,
    ) -> None:
        self._request(
            "POST",
            f"/api/v1/device-registrations/{quote(registration_id, safe='')}/reject",
            payload={"reason": reason},
            token=token,
        )

    def admin_dashboard(self, token: str) -> dict[str, Any]:
        result = self._request("GET", "/api/v1/admin/dashboard", token=token)
        return self._expect_object(result, "resumen administrativo")

    def lectura_overview(
        self,
        token: str,
        *,
        license_id: str | None = None,
    ) -> dict[str, Any]:
        from urllib.parse import urlencode

        query = f"?{urlencode({'license_id': license_id})}" if license_id else ""
        result = self._request(
            "GET",
            f"/api/v1/lectura/overview{query}",
            token=token,
        )
        return self._expect_object(result, "estado de Lectura eShok")

    def list_lectura_operations(
        self,
        token: str,
        *,
        limit: int = 100,
        offset: int = 0,
        license_id: str | None = None,
        branch_id: str | None = None,
        device_id: str | None = None,
        entity_type: str | None = None,
    ) -> list[dict[str, Any]]:
        from urllib.parse import urlencode

        query: dict[str, Any] = {"limit": limit, "offset": offset}
        for key, value in (
            ("license_id", license_id),
            ("branch_id", branch_id),
            ("device_id", device_id),
            ("entity_type", entity_type),
        ):
            if value and value.strip():
                query[key] = value.strip()
        result = self._request(
            "GET",
            f"/api/v1/lectura/operations?{urlencode(query)}",
            token=token,
        )
        return self._expect_list(result, "operaciones de Lectura")

    def list_admin_events(self, token: str, limit: int = 200) -> list[dict[str, Any]]:
        from urllib.parse import urlencode

        result = self._request(
            "GET",
            f"/api/v1/admin/events?{urlencode({'limit': limit})}",
            token=token,
        )
        return self._expect_list(result, "eventos administrativos")

    def reveal_license_key(self, token: str, license_id: str, pin: str) -> dict[str, Any]:
        result = self._request(
            "POST",
            f"/api/v1/licenses/{quote(license_id, safe='')}/reveal-key",
            payload={"pin": pin},
            token=token,
        )
        return self._expect_object(result, "clave de licencia")

    def release_license(self, token: str, license_id: str, reason: str) -> dict[str, Any]:
        result = self._request(
            "POST",
            f"/api/v1/licenses/{quote(license_id, safe='')}/release",
            payload={"reason": reason},
            token=token,
        )
        return self._expect_object(result, "liberación de licencia")

    def release_enterprise_branch(
        self,
        token: str,
        license_id: str,
        branch_id: str,
        reason: str,
    ) -> None:
        self._request(
            "POST",
            f"/api/v1/licenses/{quote(license_id, safe='')}/branches/{quote(branch_id, safe='')}/revoke",
            payload={},
            token=token,
        )

    def delete_license(self, token: str, license_id: str, reason: str) -> None:
        self._request(
            "DELETE",
            f"/api/v1/licenses/{quote(license_id, safe='')}",
            payload={"confirm": True, "reason": reason},
            token=token,
        )

    def change_pin(self, token: str, current_pin: str, new_pin: str) -> None:
        self._request(
            "POST",
            "/api/v1/auth/change-pin",
            payload={"current_pin": current_pin, "new_pin": new_pin},
            token=token,
        )

    def create_license(
        self,
        token: str,
        product_code: str,
        subject: str,
        max_activations: int = 1,
        permissions: list[str] | None = None,
        not_before: str | None = None,
        expires_at: str | None = None,
        branch_limit: int = 1,
        devices_per_branch: int = 1,
        sale_note: str = "",
        payment_confirmed: bool = False,
        device_code: str | None = None,
        license_profile_id: str | None = None,
        profile_configuration: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "product_code": product_code,
            "subject": subject,
            "max_activations": max_activations,
            "permissions": permissions if permissions is not None else ["use"],
        }
        if sale_note.strip() or payment_confirmed:
            payload["sale_note"] = sale_note
            payload["payment_confirmed"] = payment_confirmed
        if product_code.strip().lower() == "eshokfix":
            payload["branch_limit"] = branch_limit
            payload["devices_per_branch"] = devices_per_branch
            if device_code is not None:
                payload["device_code"] = device_code.strip().upper()
            if license_profile_id:
                payload["license_profile_id"] = license_profile_id
            if profile_configuration is not None:
                payload["profile_configuration"] = profile_configuration
        if not_before is not None:
            payload["not_before"] = not_before
        if expires_at is not None:
            payload["expires_at"] = expires_at
        result = self._request(
            "POST",
            "/api/v1/licenses",
            payload=payload,
            token=token,
        )
        return self._expect_object(result, "licencia")

    def list_license_profiles(
        self,
        token: str,
        product_code: str | None = None,
        *,
        include_disabled: bool = True,
    ) -> list[dict[str, Any]]:
        from urllib.parse import urlencode

        query: dict[str, Any] = {"include_disabled": str(include_disabled).lower()}
        if product_code and product_code.strip():
            query["product_code"] = product_code.strip()
        result = self._request(
            "GET",
            f"/api/v1/license-profiles?{urlencode(query)}",
            token=token,
        )
        return self._expect_list(result, "perfiles de licencia")

    def create_license_profile(
        self,
        token: str,
        *,
        product_code: str,
        code: str,
        name: str,
        description: str,
        license_mode: str,
        max_branches: int,
        max_devices_total: int,
        max_devices_per_branch: int,
        permissions: list[str],
        features: list[str],
    ) -> dict[str, Any]:
        result = self._request(
            "POST",
            "/api/v1/license-profiles",
            payload={
                "product_code": product_code,
                "code": code,
                "name": name,
                "description": description,
                "license_mode": license_mode,
                "max_branches": max_branches,
                "max_devices_total": max_devices_total,
                "max_devices_per_branch": max_devices_per_branch,
                "permissions": permissions,
                "features": features,
            },
            token=token,
        )
        return self._expect_object(result, "perfil de licencia")

    def update_license_profile(
        self,
        token: str,
        profile_id: str,
        *,
        name: str,
        description: str,
        license_mode: str,
        max_branches: int,
        max_devices_total: int,
        max_devices_per_branch: int,
        permissions: list[str],
        features: list[str],
        status: str,
    ) -> dict[str, Any]:
        result = self._request(
            "PUT",
            f"/api/v1/license-profiles/{quote(profile_id, safe='')}",
            payload={
                "name": name,
                "description": description,
                "license_mode": license_mode,
                "max_branches": max_branches,
                "max_devices_total": max_devices_total,
                "max_devices_per_branch": max_devices_per_branch,
                "permissions": permissions,
                "features": features,
                "status": status,
            },
            token=token,
        )
        return self._expect_object(result, "perfil de licencia")

    def get_license(self, token: str, license_id: str) -> dict[str, Any]:
        result = self._request(
            "GET",
            f"/api/v1/licenses/{quote(license_id, safe='')}",
            token=token,
        )
        return self._expect_object(result, "detalle de licencia")

    def reissue_license_key(self, token: str, license_id: str) -> dict[str, Any]:
        result = self._request(
            "POST",
            f"/api/v1/licenses/{quote(license_id, safe='')}/reissue-key",
            payload={},
            token=token,
        )
        return self._expect_object(result, "nueva clave de licencia")

    def renew_license(
        self,
        token: str,
        license_id: str,
        expires_at: str,
    ) -> dict[str, Any]:
        result = self._request(
            "POST",
            f"/api/v1/licenses/{quote(license_id, safe='')}/renew",
            payload={"expires_at": expires_at},
            token=token,
        )
        return self._expect_object(result, "renovación de licencia")

    def revoke_license(
        self,
        token: str,
        license_id: str,
        reason: str,
    ) -> dict[str, Any]:
        result = self._request(
            "POST",
            f"/api/v1/licenses/{quote(license_id, safe='')}/revoke",
            payload={"reason": reason},
            token=token,
        )
        return self._expect_object(result, "revocación de licencia")

    def revoke_enterprise_branch(
        self,
        token: str,
        license_id: str,
        branch_id: str,
        reason: str = "",
    ) -> None:
        self._request(
            "POST",
            f"/api/v1/licenses/{quote(license_id, safe='')}/branches/{quote(branch_id, safe='')}/revoke",
            payload={"reason": reason} if reason else {},
            token=token,
        )

    def revoke_enterprise_device(
        self,
        token: str,
        license_id: str,
        device_id: str,
        reason: str = "",
    ) -> None:
        self._request(
            "POST",
            f"/api/v1/licenses/{quote(license_id, safe='')}/devices/{quote(device_id, safe='')}/revoke",
            payload={"reason": reason} if reason else {},
            token=token,
        )


    def release_primary_device(
        self,
        token: str,
        license_id: str,
        device_id: str,
        reason: str,
        payment_reference: str,
        pin: str,
    ) -> dict[str, Any]:
        result = self._request(
            "POST",
            (
                f"/api/v1/licenses/{quote(license_id, safe='')}"
                f"/devices/{quote(device_id, safe='')}/release-primary"
            ),
            payload={
                "payment_confirmed": True,
                "payment_reference": payment_reference,
                "reason": reason,
                "pin": pin,
            },
            token=token,
        )
        return self._expect_object(result, "liberación del dispositivo principal")


    def list_source_update_releases(self, token: str) -> list[dict[str, Any]]:
        """List eligible eShokFix Mobile releases available from GitHub."""
        result = self._request(
            "GET",
            "/api/v1/apps/eshokfix/updates/releases/sources",
            token=token,
            # The API checks GitHub on this request. Its upstream timeout is 25s,
            # so the desktop client must allow a little more than that.
            request_timeout=35.0,
        )
        return self._expect_list(result, "publicaciones de origen de eShokFix")

    def list_update_releases(self, token: str) -> list[dict[str, Any]]:
        result = self._request(
            "GET",
            "/api/v1/apps/eshokfix/updates/releases",
            token=token,
        )
        return self._expect_list(result, "versiones de eShokFix")

    def import_latest_update_release(self, token: str) -> dict[str, Any]:
        result = self._request(
            "POST",
            "/api/v1/apps/eshokfix/updates/releases/import-latest",
            payload={},
            token=token,
            # Importing downloads the APK server-side and can take longer than
            # an ordinary local API request.
            request_timeout=120.0,
        )
        return self._expect_object(result, "versión importada")

    def list_update_targets(self, token: str) -> dict[str, Any]:
        result = self._request(
            "GET",
            "/api/v1/apps/eshokfix/updates/targets",
            token=token,
        )
        return self._expect_object(result, "destinos de actualización")

    def list_update_assignments(self, token: str) -> list[dict[str, Any]]:
        result = self._request(
            "GET",
            "/api/v1/apps/eshokfix/updates/assignments",
            token=token,
        )
        return self._expect_list(result, "asignaciones de actualización")

    def create_update_assignment(
        self,
        token: str,
        *,
        release_id: str,
        target_type: str,
        target_id: str = "",
    ) -> dict[str, Any]:
        result = self._request(
            "POST",
            "/api/v1/apps/eshokfix/updates/assignments",
            payload={
                "release_id": release_id,
                "target_type": target_type,
                "target_id": target_id,
            },
            token=token,
        )
        return self._expect_object(result, "asignación de actualización")

    def retire_update_assignment(self, token: str, assignment_id: str) -> None:
        self._request(
            "DELETE",
            f"/api/v1/apps/eshokfix/updates/assignments/{quote(assignment_id, safe='')}",
            token=token,
        )

    def archive_update_release(self, token: str, release_id: str) -> dict[str, Any]:
        result = self._request(
            "POST",
            f"/api/v1/apps/eshokfix/updates/releases/{quote(release_id, safe='')}/archive",
            payload={},
            token=token,
        )
        return self._expect_object(result, "versión archivada")

    def create_update_group(self, token: str, name: str) -> dict[str, Any]:
        result = self._request(
            "POST",
            "/api/v1/apps/eshokfix/updates/groups",
            payload={"name": name},
            token=token,
        )
        return self._expect_object(result, "grupo de actualización")

    def add_device_to_update_group(
        self,
        token: str,
        group_id: str,
        device_id: str,
    ) -> dict[str, Any]:
        result = self._request(
            "POST",
            f"/api/v1/apps/eshokfix/updates/groups/{quote(group_id, safe='')}/devices",
            payload={"device_id": device_id},
            token=token,
        )
        return self._expect_object(result, "dispositivo agregado al grupo")


    def import_update_release(self, token: str, tag_name: str) -> dict[str, Any]:
        result = self._request(
            "POST",
            "/api/v1/apps/eshokfix/updates/releases/import",
            payload={"tag_name": tag_name},
            token=token,
            request_timeout=120.0,
        )
        return self._expect_object(result, "versión importada")


    def restore_update_release(self, token: str, release_id: str) -> dict[str, Any]:
        result = self._request(
            "POST",
            f"/api/v1/apps/eshokfix/updates/releases/{quote(release_id, safe='')}/restore",
            payload={},
            token=token,
        )
        return self._expect_object(result, "versión reactivada")
