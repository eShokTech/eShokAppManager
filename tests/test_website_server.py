from __future__ import annotations

import urllib.error
import urllib.request
from pathlib import Path

from eshok_app_manager.website_server import WebsiteServerRuntime


def test_website_server_serves_site_and_direct_downloads(tmp_path: Path):
    (tmp_path / "index.html").write_text(
        "<!doctype html><title>eShok</title>",
        encoding="utf-8",
    )
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    apk_bytes = b"test-apk"
    (downloads / "eShokFix.apk").write_bytes(apk_bytes)

    runtime = WebsiteServerRuntime(
        tmp_path,
        host="127.0.0.1",
        port=0,
    )
    runtime.start()
    try:
        address = runtime.address
        assert address is not None
        base_url = f"http://127.0.0.1:{address[1]}"

        with urllib.request.urlopen(base_url + "/", timeout=5) as response:
            assert response.status == 200
            assert "eShok" in response.read().decode("utf-8")

        with urllib.request.urlopen(
            base_url + "/downloads/eShokFix.apk",
            timeout=5,
        ) as response:
            assert response.status == 200
            assert response.read() == apk_bytes
            assert response.headers.get_content_type() == (
                "application/vnd.android.package-archive"
            )
    finally:
        runtime.stop()

    assert runtime.address is None


def test_website_server_disables_directory_listing(tmp_path: Path):
    (tmp_path / "index.html").write_text("site", encoding="utf-8")
    (tmp_path / "downloads").mkdir()
    (tmp_path / "downloads" / "private-name.apk").write_bytes(b"apk")

    runtime = WebsiteServerRuntime(tmp_path, host="127.0.0.1", port=0)
    runtime.start()
    try:
        address = runtime.address
        assert address is not None
        request = urllib.request.Request(
            f"http://127.0.0.1:{address[1]}/downloads/",
            method="GET",
        )
        try:
            urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
        else:
            raise AssertionError("Directory listing must not be exposed")
    finally:
        runtime.stop()



def test_website_server_reports_missing_deployment_clearly(tmp_path: Path):
    runtime = WebsiteServerRuntime(tmp_path, host="127.0.0.1", port=0)
    runtime.start()
    try:
        address = runtime.address
        assert address is not None
        try:
            urllib.request.urlopen(
                f"http://127.0.0.1:{address[1]}/",
                timeout=5,
            )
        except urllib.error.HTTPError as exc:
            assert exc.code == 503
            assert "index.html is missing" in exc.read().decode("utf-8")
        else:
            raise AssertionError("Missing website deployment must return HTTP 503")
    finally:
        runtime.stop()
