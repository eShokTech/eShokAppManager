from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import Mock

from eshok_app_manager import remote_gateway
from eshok_app_manager.config import Settings


def test_find_cloudflared_prefers_machine_managed_app_manager_binary(tmp_path, monkeypatch):
    executable = tmp_path / "bin" / "cloudflared.exe"
    executable.parent.mkdir()
    executable.write_bytes(b"binary")
    monkeypatch.setattr(remote_gateway.shutil, "which", lambda _name: None)

    assert remote_gateway.find_cloudflared(tmp_path) == str(executable)


def test_tunnel_url_pattern_matches_quick_tunnel_hostnames():
    assert remote_gateway.TUNNEL_URL_PATTERN.search(
        "INF Registered tunnel connection https://silver-wolf.trycloudflare.com"
    )
    assert not remote_gateway.TUNNEL_URL_PATTERN.search(
        "https://example.com"
    )


def test_runtime_starts_gateway_and_publishes_tunnel_url(tmp_path, monkeypatch):
    settings = Settings(data_dir=tmp_path)
    logs = []
    fake_server = Mock()
    fake_server.started = True
    monkeypatch.setattr(remote_gateway, "create_public_license_app", lambda *_a, **_k: object())
    monkeypatch.setattr(remote_gateway.uvicorn, "Config", lambda *_a, **_k: object())
    monkeypatch.setattr(remote_gateway.uvicorn, "Server", lambda _config: fake_server)
    monkeypatch.setattr(remote_gateway, "find_cloudflared", lambda _directory: "cloudflared.exe")

    class FakeProcess:
        stdout = io.StringIO(
            "2026-12-03T00:00:00Z INF Registered tunnel connection "
            "url=https://silver-wolf.trycloudflare.com\\n"
        )

        def __init__(self):
            self.terminated = False

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

        def terminate(self):
            self.terminated = True

        def kill(self):
            self.terminated = True

    process = FakeProcess()
    popen = Mock(return_value=process)
    monkeypatch.setattr(remote_gateway.subprocess, "Popen", popen)

    runtime = remote_gateway.RemoteGatewayRuntime(settings, log=logs.append)
    runtime.start()
    assert runtime.server is fake_server
    assert runtime.server_thread is not None
    assert runtime.server_thread.daemon
    assert popen.call_args.args[0][-2:] == ["--url", "http://127.0.0.1:8788"]

    assert runtime.tunnel_thread is not None
    runtime.tunnel_thread.join(timeout=2)
    assert runtime.public_url == "https://silver-wolf.trycloudflare.com"
    assert runtime.url_file.read_text(encoding="utf-8") == runtime.public_url
    assert runtime.tunnel_status == "connected"

    runtime.stop()
    assert fake_server.should_exit is True
    assert not runtime.url_file.exists()
    assert runtime.tunnel_status == "stopped"
