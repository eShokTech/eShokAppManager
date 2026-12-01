from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

GITHUB_RELEASE_URL = (
    "https://api.github.com/repos/eShokTech/eShokFixMobile/releases/latest"
)
APK_ASSET_NAME = "eShokFix-Mobile-release.apk"
USER_AGENT = "eShok-App-Manager-Updater"


class AppUpdateError(RuntimeError):
    pass


def _github_request(url: str, token: str, accept: str) -> urllib.request.Request:
    request = urllib.request.Request(url)
    request.add_header("Accept", accept)
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("X-GitHub-Api-Version", "2022-11-28")
    request.add_header("User-Agent", USER_AGENT)
    return request


def latest_mobile_release(token: str) -> dict[str, Any]:
    if not token.strip():
        raise AppUpdateError("Falta configurar el token de lectura de GitHub.")
    request = _github_request(
        GITHUB_RELEASE_URL,
        token.strip(),
        "application/vnd.github+json",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise AppUpdateError(
                "GitHub no encontró una publicación accesible para eShokFix Mobile."
            ) from exc
        raise AppUpdateError(f"GitHub respondió HTTP {exc.code} al consultar releases.") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise AppUpdateError("No se pudo consultar GitHub para buscar actualizaciones.") from exc

    if not isinstance(payload, dict):
        raise AppUpdateError("La respuesta de GitHub no tiene el formato esperado.")
    tag = payload.get("tag_name")
    match = re.fullmatch(r"mobile-(\d+)", tag if isinstance(tag, str) else "")
    if match is None:
        raise AppUpdateError("La publicación más reciente tiene una etiqueta inválida.")

    assets = payload.get("assets")
    if not isinstance(assets, list):
        raise AppUpdateError("La publicación no contiene archivos.")
    asset = next(
        (
            item
            for item in assets
            if isinstance(item, dict) and item.get("name") == APK_ASSET_NAME
        ),
        None,
    )
    if asset is None:
        raise AppUpdateError(f"La publicación no contiene {APK_ASSET_NAME}.")
    asset_url = asset.get("url")
    browser_url = asset.get("browser_download_url")
    size = asset.get("size")
    if (
        not isinstance(asset_url, str)
        or not asset_url.startswith("https://api.github.com/")
        or not isinstance(browser_url, str)
        or not browser_url.startswith("https://github.com/")
        or not isinstance(size, int)
        or size <= 1024
    ):
        raise AppUpdateError("El APK publicado tiene metadatos incompletos.")

    body = payload.get("body")
    version_match = re.search(
        r"^Version:\s*([^\r\n]+)",
        body if isinstance(body, str) else "",
        re.IGNORECASE | re.MULTILINE,
    )
    version = version_match.group(1).strip() if version_match else tag
    return {
        "version": version,
        "version_code": int(match.group(1)),
        "asset_size": size,
        "download_url": "/api/v1/apps/eshokfix/updates/latest/apk",
    }


def download_latest_mobile_apk(token: str, destination: Path) -> Path:
    metadata = latest_mobile_release(token)
    # Re-fetch the release to obtain the API asset URL without trusting a URL
    # supplied by the mobile client.
    request = _github_request(
        GITHUB_RELEASE_URL,
        token.strip(),
        "application/vnd.github+json",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError) as exc:
        raise AppUpdateError("No se pudo recuperar la publicación para descargar el APK.") from exc

    assets = payload.get("assets") if isinstance(payload, dict) else None
    asset = next(
        (
            item
            for item in assets or []
            if isinstance(item, dict) and item.get("name") == APK_ASSET_NAME
        ),
        None,
    )
    if not isinstance(asset, dict) or not isinstance(asset.get("url"), str):
        raise AppUpdateError("No se encontró el APK de la publicación más reciente.")

    request = _github_request(
        asset["url"],
        token.strip(),
        "application/octet-stream",
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    try:
        with urllib.request.urlopen(request, timeout=60) as response, temporary.open("wb") as stream:
            first = b""
            total = 0
            while chunk := response.read(1024 * 1024):
                if not first:
                    first = chunk[:4]
                stream.write(chunk)
                total += len(chunk)
            stream.flush()
            os.fsync(stream.fileno())
        if first[:2] != b"PK" or total != metadata["asset_size"]:
            raise AppUpdateError("El APK descargado está incompleto o no es válido.")
        temporary.replace(destination)
        return destination
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        temporary.unlink(missing_ok=True)
        if isinstance(exc, AppUpdateError):
            raise
        raise AppUpdateError("No se pudo descargar el APK desde GitHub.") from exc
    except AppUpdateError:
        temporary.unlink(missing_ok=True)
        raise
