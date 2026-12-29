import io
import json
from pathlib import Path

import pytest

from eshok_app_manager import app_updates


class FakeResponse:
    def __init__(self, payload: bytes):
        self.stream = io.BytesIO(payload)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size: int = -1) -> bytes:
        return self.stream.read(size)


def release_payload(apk: bytes) -> dict:
    return {
        "tag_name": "mobile-422",
        "body": "Version: 0.0.1.008\nRelease notes",
        "assets": [
            {
                "name": app_updates.APK_ASSET_NAME,
                "url": "https://api.github.com/repos/eShokTech/eShokFixMobile/releases/assets/1",
                "browser_download_url": "https://github.com/eShokTech/eShokFixMobile/releases/download/mobile-422/eShokFix-Mobile-release.apk",
                "size": len(apk),
            }
        ],
    }


def test_latest_release_returns_mobile_update_metadata(monkeypatch: pytest.MonkeyPatch):
    apk = b"PK" + b"x" * 2048
    payload = json.dumps(release_payload(apk)).encode()
    monkeypatch.setattr(app_updates.urllib.request, "urlopen", lambda *_a, **_k: FakeResponse(payload))

    result = app_updates.latest_mobile_release("read-only-token")

    assert result == {
        "version": "0.0.1.008",
        "version_code": 422,
        "asset_size": len(apk),
        "asset_api_url": "https://api.github.com/repos/eShokTech/eShokFixMobile/releases/assets/1",
        "download_url": "/api/v1/apps/eshokfix/updates/latest/apk",
    }


def test_latest_release_rejects_invalid_tag(monkeypatch: pytest.MonkeyPatch):
    payload = release_payload(b"PK" + b"x" * 2048)
    payload["tag_name"] = "latest"
    encoded = json.dumps(payload).encode()
    monkeypatch.setattr(app_updates.urllib.request, "urlopen", lambda *_a, **_k: FakeResponse(encoded))

    with pytest.raises(app_updates.AppUpdateError, match="etiqueta inválida"):
        app_updates.latest_mobile_release("read-only-token")


def test_latest_release_requires_token():
    with pytest.raises(app_updates.AppUpdateError, match="token"):
        app_updates.latest_mobile_release("")


def test_download_verifies_and_caches_apk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    apk = b"PK" + b"x" * 2048
    payload = json.dumps(release_payload(apk)).encode()
    responses = iter((FakeResponse(payload), FakeResponse(apk)))
    monkeypatch.setattr(
        app_updates.urllib.request,
        "urlopen",
        lambda *_a, **_k: next(responses),
    )

    destination = tmp_path / "updates" / "latest.apk"
    result = app_updates.download_latest_mobile_apk("read-only-token", destination)

    assert result == destination
    assert destination.read_bytes() == apk
    assert not destination.with_suffix(".apk.part").exists()


def test_mobile_release_history_ignores_invalid_assets(monkeypatch: pytest.MonkeyPatch):
    apk = b"PK" + b"x" * 2048
    valid = release_payload(apk)
    invalid = {
        **release_payload(apk),
        "tag_name": "draft-build",
    }
    payload = json.dumps([valid, invalid]).encode()
    monkeypatch.setattr(
        app_updates.urllib.request,
        "urlopen",
        lambda *_a, **_k: FakeResponse(payload),
    )

    releases = app_updates.list_mobile_releases("read-only-token")

    assert len(releases) == 1
    assert releases[0]["tag_name"] == "mobile-422"
    assert releases[0]["version"] == "0.0.1.008"
    assert releases[0]["version_code"] == 422
    assert releases[0]["asset_size"] == len(apk)


def test_mobile_release_history_requires_a_read_token():
    with pytest.raises(app_updates.AppUpdateError, match="token"):
        app_updates.list_mobile_releases("")


def test_download_selected_mobile_release_checks_size_and_zip_header(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    apk = b"PK" + b"x" * 2048
    responses = iter((FakeResponse(apk),))
    monkeypatch.setattr(
        app_updates.urllib.request,
        "urlopen",
        lambda *_a, **_k: next(responses),
    )
    destination = tmp_path / "releases" / "mobile-422.apk"

    result = app_updates.download_mobile_release_apk(
        "read-only-token",
        "https://api.github.com/repos/eShokTech/eShokFixMobile/releases/assets/1",
        len(apk),
        destination,
    )

    assert result == destination
    assert destination.read_bytes() == apk
    assert not destination.with_suffix(".apk.part").exists()


def test_download_selected_mobile_release_rejects_untrusted_asset_url(
    tmp_path: Path,
):
    with pytest.raises(app_updates.AppUpdateError, match="dirección"):
        app_updates.download_mobile_release_apk(
            "read-only-token",
            "https://attacker.example/payload.apk",
            4096,
            tmp_path / "payload.apk",
        )
