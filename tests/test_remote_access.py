import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from eshok_app_manager import remote_access
from eshok_app_manager.remote_access import RemoteAccessError, normalize_public_url


def test_normalize_public_url_accepts_stable_https_host():
    assert normalize_public_url("https://App-Manager.example.com/") == (
        "https://app-manager.example.com"
    )


def test_normalize_public_url_preserves_non_default_port():
    assert normalize_public_url("https://manager.example.com:8443") == (
        "https://manager.example.com:8443"
    )


@pytest.mark.parametrize(
    "value",
    [
        "http://manager.example.com",
        "https://manager.example.com/api/v1",
        "https://user:pass@manager.example.com",
        "https://manager.example.com?token=secret",
        "https://manager.example.com#fragment",
        "not-a-url",
        "https://",
    ],
)
def test_normalize_public_url_rejects_unsafe_or_non_origin_urls(value):
    with pytest.raises(RemoteAccessError):
        normalize_public_url(value)


def _command_result(returncode=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def test_configure_tailscale_funnel_publishes_only_gateway_and_persists_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    executable = tmp_path / "tailscale.exe"
    executable.write_bytes(b"fake")
    monkeypatch.setattr(remote_access, "resolve_tailscale", lambda _path=None: executable)
    results = iter(
        (
            _command_result(
                stdout=json.dumps({
                    "BackendState": "Running",
                    "Self": {"DNSName": "computech.tailnet.ts.net."},
                })
            ),
            _command_result(stdout="Funnel started in background"),
            _command_result(
                stdout=(
                    "https://computech.tailnet.ts.net (Funnel on)\n"
                    "|-- / proxy http://127.0.0.1:8788"
                )
            ),
        )
    )
    commands = []

    def runner(command, **kwargs):
        commands.append(command)
        return next(results)

    url = remote_access.configure_tailscale_funnel(
        tmp_path / "app-manager-data",
        runner=runner,
    )

    assert url == "https://computech.tailnet.ts.net"
    assert commands == [
        [str(executable), "status", "--json"],
        [str(executable), "funnel", "--bg", "8788"],
        [str(executable), "funnel", "status"],
    ]
    assert remote_access.read_tailscale_funnel_url(
        tmp_path / "app-manager-data"
    ) == url
    assert (
        tmp_path / "app-manager-data" / "public_license_gateway_url.txt"
    ).read_text(encoding="utf-8") == url


def test_configure_tailscale_funnel_rejects_when_funnel_is_not_authorized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    executable = tmp_path / "tailscale.exe"
    executable.write_bytes(b"fake")
    monkeypatch.setattr(remote_access, "resolve_tailscale", lambda _path=None: executable)
    results = iter(
        (
            _command_result(
                stdout=json.dumps({"Self": {"DNSName": "computech.tailnet.ts.net."}})
            ),
            _command_result(
                returncode=1,
                stderr="Funnel is not enabled for this node",
            ),
        )
    )
    with pytest.raises(RemoteAccessError, match="habilita HTTPS y Funnel"):
        remote_access.configure_tailscale_funnel(
            tmp_path / "app-manager-data",
            runner=lambda *_args, **_kwargs: next(results),
        )
    assert not (tmp_path / "app-manager-data" / "remote_access.json").exists()


def test_tailscale_funnel_status_reports_online_from_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    executable = tmp_path / "tailscale.exe"
    executable.write_bytes(b"fake")
    monkeypatch.setattr(remote_access, "resolve_tailscale", lambda _path=None: executable)
    remote_access._write_tailscale_funnel_configuration(
        tmp_path,
        "https://computech.tailnet.ts.net",
    )
    results = iter(
        (
            _command_result(
                stdout=json.dumps({"Self": {"DNSName": "computech.tailnet.ts.net."}})
            ),
            _command_result(
                stdout=(
                    "https://computech.tailnet.ts.net (Funnel on)\n"
                    "|-- / proxy http://127.0.0.1:8788"
                )
            ),
        )
    )
    status = remote_access.tailscale_funnel_status(
        tmp_path,
        runner=lambda *_args, **_kwargs: next(results),
    )
    assert status["installed"] is True
    assert status["configured"] is True
    assert status["online"] is True
    assert status["public_url"] == "https://computech.tailnet.ts.net"


def test_tailscale_status_does_not_advertise_magicdns_when_funnel_is_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    executable = tmp_path / "tailscale.exe"
    executable.write_bytes(b"fake")
    monkeypatch.setattr(remote_access, "resolve_tailscale", lambda _path=None: executable)
    results = iter(
        (
            _command_result(
                stdout=json.dumps({
                    "BackendState": "Running",
                    "Self": {"DNSName": "desktop-example.tailnet.ts.net."},
                })
            ),
            _command_result(
                returncode=1,
                stderr="no Funnel configured",
            ),
        )
    )

    status = remote_access.tailscale_funnel_status(
        tmp_path,
        runner=lambda *_args, **_kwargs: next(results),
    )

    assert status["installed"] is True
    assert status["configured"] is False
    assert status["online"] is False
    assert status["public_url"] is None


def test_tailscale_timeout_identifies_the_command_that_stalled(tmp_path: Path):
    executable = tmp_path / "tailscale.exe"
    executable.write_bytes(b"fake")

    def timeout_runner(command, **kwargs):
        raise remote_access.subprocess.TimeoutExpired(
            command,
            kwargs["timeout"],
        )

    with pytest.raises(RemoteAccessError, match="tailscale status --json"):
        remote_access._run_tailscale(
            executable,
            ["status", "--json"],
            runner=timeout_runner,
            timeout=7,
        )
