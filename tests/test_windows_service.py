import asyncio
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import pytest

from eshok_app_manager import api, config, windows_service
from eshok_app_manager.config import Settings


def create_database_file(settings: Settings) -> Path:
    database_path = settings.database_path
    database_path.parent.mkdir(parents=True, exist_ok=True)
    database_path.touch()
    return database_path


def test_service_reports_running_and_uses_persisted_database(tmp_path):
    service = object.__new__(windows_service.EShokAppManagerService)
    service.server = None

    settings = Settings(data_dir=tmp_path)
    create_database_file(settings)
    lifecycle = Mock()
    report_status = Mock()
    fake_server = Mock()
    fake_gateway_server = Mock()
    fake_website_runtime = Mock()
    create_app = Mock(return_value=object())
    create_public_app = Mock(return_value=object())
    config_builder = Mock(side_effect=[object(), object()])
    lifecycle.attach_mock(report_status, "report_status")
    lifecycle.attach_mock(fake_server.run, "run_server")
    service.ReportServiceStatus = report_status

    with (
        patch.object(config.Settings, "from_env", return_value=settings),
        patch.object(
            windows_service,
            "read_service_data_directory",
            return_value=settings.data_dir,
        ),
        patch.object(api, "create_app", create_app),
        patch(
            "eshok_app_manager.public_license_gateway.create_public_license_app",
            create_public_app,
        ),
        patch.object(windows_service.uvicorn, "Config", config_builder),
        patch.object(
            windows_service,
            "WebsiteServerRuntime",
            return_value=fake_website_runtime,
        ) as website_builder,
        patch.object(
            windows_service,
            "ServiceUvicornServer",
            side_effect=[fake_server, fake_gateway_server],
        ) as server_builder,
        patch.object(windows_service.servicemanager, "LogInfoMsg"),
        patch.object(windows_service.servicemanager, "LogErrorMsg"),
    ):
        service.SvcDoRun()

    assert lifecycle.mock_calls == [
        call.report_status(windows_service.win32service.SERVICE_RUNNING),
        call.run_server(),
    ]
    assert server_builder.call_count == 2
    assert service.server is fake_server
    assert service.remote_server is fake_gateway_server
    create_app.assert_called_once()
    create_public_app.assert_called_once()
    assert create_app.call_args.args[0].database_path == settings.database_path
    assert create_public_app.call_args.args[0].database_path == settings.database_path
    assert config_builder.call_count == 2
    assert all(
        builder_call.kwargs["log_config"] is None
        and builder_call.kwargs["access_log"] is False
        for builder_call in config_builder.call_args_list
    )
    expected_loop = (
        "asyncio:SelectorEventLoop" if windows_service.sys.platform == "win32" else "auto"
    )
    assert all(
        builder_call.kwargs["loop"] == expected_loop
        for builder_call in config_builder.call_args_list
    )
    fake_gateway_server.run.assert_called_once()
    website_builder.assert_called_once_with(
        settings.data_dir / "website",
        log=pytest.ANY if hasattr(pytest, "ANY") else website_builder.call_args.kwargs["log"],
    )
    fake_website_runtime.start.assert_called_once()
    fake_website_runtime.stop.assert_called_once()

def test_uvicorn_resolves_selector_event_loop_factory():
    config = windows_service.uvicorn.Config(
        app=lambda scope, receive, send: None,
        loop="asyncio:SelectorEventLoop",
        log_config=None,
    )

    assert config.get_loop_factory() is asyncio.SelectorEventLoop


def test_service_refuses_to_create_database_when_registry_path_is_missing(tmp_path):
    service = object.__new__(windows_service.EShokAppManagerService)
    service.server = None
    settings = Settings(data_dir=tmp_path)

    with (
        patch.object(config.Settings, "from_env", return_value=settings),
        patch.object(windows_service, "read_service_data_directory", return_value=None),
        patch.object(api, "create_app") as create_app,
        patch.object(windows_service.servicemanager, "LogErrorMsg"),
        pytest.raises(RuntimeError, match="DataDirectory configurado"),
    ):
        service.SvcDoRun()

    create_app.assert_not_called()
    assert not settings.database_path.exists()


def test_service_refuses_to_create_missing_owner_database(tmp_path):
    service = object.__new__(windows_service.EShokAppManagerService)
    service.server = None
    settings = Settings(data_dir=tmp_path)

    with (
        patch.object(config.Settings, "from_env", return_value=settings),
        patch.object(
            windows_service,
            "read_service_data_directory",
            return_value=settings.data_dir,
        ),
        patch.object(api, "create_app") as create_app,
        patch.object(windows_service.servicemanager, "LogErrorMsg"),
        pytest.raises(FileNotFoundError, match="no creará una base de datos"),
    ):
        service.SvcDoRun()

    create_app.assert_not_called()
    assert not settings.database_path.exists()


def test_service_stop_uses_scm_event_to_stop_uvicorn():
    service = object.__new__(windows_service.EShokAppManagerService)
    service.server = SimpleNamespace(should_exit=False)
    service.website_runtime = Mock()
    service.stop_event = object()

    with (
        patch.object(service, "ReportServiceStatus") as report_status,
        patch.object(windows_service.win32event, "SetEvent") as set_event,
    ):
        service.SvcStop()

    assert service.server.should_exit is True
    service.website_runtime.stop.assert_called_once()
    report_status.assert_called_once_with(windows_service.win32service.SERVICE_STOP_PENDING)
    set_event.assert_called_once_with(service.stop_event)


def test_service_uvicorn_server_skips_process_signal_registration_in_worker_thread(
    monkeypatch,
):
    signal_registration = Mock(
        side_effect=AssertionError("Windows service must not register console signals")
    )
    monkeypatch.setattr(signal, "signal", signal_registration)
    server = windows_service.ServiceUvicornServer(config=Mock())
    worker_errors = []
    monkeypatch.setattr(
        threading,
        "excepthook",
        lambda args: worker_errors.append(args.exc_value),
    )

    def run_capture_context():
        with server.capture_signals():
            pass

    worker = threading.Thread(target=run_capture_context)
    worker.start()
    worker.join(timeout=5)

    assert not worker.is_alive(), "Signal capture context did not exit in worker thread"
    assert worker_errors == []
    signal_registration.assert_not_called()


def test_prepare_service_host_copies_executable_and_matching_dlls(tmp_path, monkeypatch):
    venv = tmp_path / ".venv"
    base_python = tmp_path / "Python312"
    root_host = venv / "pythonservice.exe"
    pywintypes_dir = venv / "Lib" / "site-packages" / "pywin32_system32"
    root_host.parent.mkdir(parents=True)
    pywintypes_dir.mkdir(parents=True)
    base_python.mkdir(parents=True)

    root_host.write_bytes(b"service-host")
    pywintypes_source = pywintypes_dir / "pywintypes312.dll"
    pywintypes_source.write_bytes(b"pywintypes")
    python_dll_source = base_python / "python312.dll"
    python_dll_source.write_bytes(b"python-runtime")

    monkeypatch.setattr(windows_service.sys, "prefix", str(venv))
    monkeypatch.setattr(windows_service.sys, "base_prefix", str(base_python))
    monkeypatch.setattr(
        windows_service.sys,
        "version_info",
        SimpleNamespace(major=3, minor=12),
    )

    windows_service.prepare_service_host()

    scripts = venv / "Scripts"
    assert (scripts / "pythonservice.exe").read_bytes() == b"service-host"
    assert (scripts / "pywintypes312.dll").read_bytes() == b"pywintypes"
    assert (scripts / "python312.dll").read_bytes() == b"python-runtime"


def test_configure_service_dll_search_path_adds_existing_native_directories(
    tmp_path, monkeypatch
):
    venv = tmp_path / ".venv"
    base = tmp_path / "Python312"
    scripts = venv / "Scripts"
    purelib = venv / "Lib" / "site-packages"
    candidates = [
        scripts,
        base,
        base / "DLLs",
        purelib,
        purelib / "pywin32_system32",
        purelib / "cryptography" / "hazmat" / "bindings",
        purelib / "_argon2_cffi_bindings",
    ]
    for path in candidates:
        path.mkdir(parents=True, exist_ok=True)

    added = []
    fake_handles = [object() for _ in candidates]
    monkeypatch.setattr(windows_service, "_DLL_DIRECTORY_HANDLES", [])
    monkeypatch.setattr(windows_service.sys, "platform", "win32")
    monkeypatch.setattr(windows_service.sys, "prefix", str(venv))
    monkeypatch.setattr(windows_service.sys, "base_prefix", str(base))
    monkeypatch.setattr(windows_service.sys, "executable", str(scripts / "python.exe"))
    monkeypatch.setattr(
        windows_service.sysconfig,
        "get_path",
        lambda key: str(purelib) if key in {"purelib", "platlib"} else None,
    )
    monkeypatch.setattr(
        windows_service.os,
        "add_dll_directory",
        lambda path: added.append(path) or fake_handles[len(added) - 1],
    )

    windows_service.configure_service_dll_search_path()

    assert len(added) == len(candidates)
    assert len(windows_service._DLL_DIRECTORY_HANDLES) == len(candidates)


def test_service_module_loads_argon2_without_user_path_on_windows():
    if sys.platform != "win32":
        pytest.skip("Windows DLL loader behavior is Windows-specific")

    code = """
from eshok_app_manager import windows_service
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
encoded = hasher.hash("service-dll-smoke-test")
assert hasher.verify(encoded, "service-dll-smoke-test")

private_key = Ed25519PrivateKey.generate()
message = b"service-dll-smoke-test"
signature = private_key.sign(message)
private_key.public_key().verify(signature, message)

assert windows_service._DLL_DIRECTORY_HANDLES
"""
    environment = os.environ.copy()
    system_root = environment.get("SystemRoot", r"C:\Windows")
    environment["PATH"] = str(Path(system_root) / "System32")
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=environment,
        timeout=45,
        check=False,
    )
    assert result.returncode == 0, (
        f"Service native DLL smoke test failed.\n"
        f"stdout:\n{result.stdout}\n"
        f"stderr:\n{result.stderr}"
    )


def test_persist_service_data_directory_writes_resolved_existing_path(
    tmp_path, monkeypatch
):
    settings = Settings(data_dir=tmp_path / "app-data")
    database_path = create_database_file(settings)
    key = object()
    create_key = Mock(return_value=key)
    set_value = Mock()
    close_key = Mock()

    monkeypatch.setenv("ESHOK_APP_MANAGER_DATA", str(settings.data_dir))
    monkeypatch.setattr(config.Settings, "from_env", Mock(return_value=settings))
    monkeypatch.setattr(windows_service.winreg, "CreateKeyEx", create_key)
    monkeypatch.setattr(windows_service.winreg, "SetValueEx", set_value)
    monkeypatch.setattr(windows_service.winreg, "CloseKey", close_key)

    windows_service.persist_service_data_directory(("--startup", "auto"))

    create_key.assert_called_once_with(
        windows_service.winreg.HKEY_LOCAL_MACHINE,
        windows_service.SERVICE_PARAMETERS_KEY,
        0,
        windows_service.winreg.KEY_SET_VALUE,
    )
    set_value.assert_called_once_with(
        key,
        windows_service.SERVICE_DATA_DIRECTORY_VALUE,
        0,
        windows_service.winreg.REG_SZ,
        str(settings.data_dir.resolve()),
    )
    close_key.assert_called_once_with(key)
    assert database_path.is_file()


def test_persist_service_data_directory_rejects_missing_database(tmp_path, monkeypatch):
    settings = Settings(data_dir=tmp_path / "app-data")
    monkeypatch.setenv("ESHOK_APP_MANAGER_DATA", str(settings.data_dir))
    monkeypatch.setattr(config.Settings, "from_env", Mock(return_value=settings))
    create_key = Mock()
    monkeypatch.setattr(windows_service.winreg, "CreateKeyEx", create_key)

    with pytest.raises(ValueError, match="No existe la base de datos esperada"):
        windows_service.persist_service_data_directory()

    create_key.assert_not_called()


def test_read_service_data_directory_uses_persisted_absolute_path(
    tmp_path, monkeypatch
):
    key = object()
    stored = tmp_path / "owner-data"
    close_key = Mock()

    monkeypatch.setattr(
        windows_service.winreg,
        "OpenKey",
        Mock(return_value=key),
    )
    monkeypatch.setattr(
        windows_service.winreg,
        "QueryValueEx",
        Mock(return_value=(str(stored), windows_service.winreg.REG_SZ)),
    )
    monkeypatch.setattr(windows_service.winreg, "CloseKey", close_key)

    assert windows_service.read_service_data_directory() == stored
    close_key.assert_called_once_with(key)


def test_read_service_data_directory_returns_none_when_not_configured(monkeypatch):
    monkeypatch.setattr(
        windows_service.winreg,
        "OpenKey",
        Mock(side_effect=FileNotFoundError),
    )

    assert windows_service.read_service_data_directory() is None


def test_read_service_data_directory_rejects_relative_registry_value(
    tmp_path, monkeypatch
):
    key = object()
    monkeypatch.setattr(
        windows_service.winreg,
        "OpenKey",
        Mock(return_value=key),
    )
    monkeypatch.setattr(
        windows_service.winreg,
        "QueryValueEx",
        Mock(return_value=("relative\\path", windows_service.winreg.REG_SZ)),
    )
    monkeypatch.setattr(windows_service.winreg, "CloseKey", Mock())

    with pytest.raises(RuntimeError, match="ruta absoluta"):
        windows_service.read_service_data_directory()


def test_persist_service_data_directory_preserves_existing_path_on_update(
    tmp_path, monkeypatch
):
    existing_settings = Settings(data_dir=tmp_path / "existing-owner-data")
    create_database_file(existing_settings)
    fallback = tmp_path / "user-default"
    settings = Settings(data_dir=fallback)
    key = object()
    set_value = Mock()

    monkeypatch.delenv("ESHOK_APP_MANAGER_DATA", raising=False)
    monkeypatch.setattr(config.Settings, "from_env", Mock(return_value=settings))
    monkeypatch.setattr(
        windows_service,
        "read_service_data_directory",
        Mock(return_value=existing_settings.data_dir),
    )
    monkeypatch.setattr(
        windows_service.winreg,
        "CreateKeyEx",
        Mock(return_value=key),
    )
    monkeypatch.setattr(windows_service.winreg, "SetValueEx", set_value)
    monkeypatch.setattr(windows_service.winreg, "CloseKey", Mock())

    windows_service.persist_service_data_directory()

    assert set_value.call_args.args[-1] == str(existing_settings.data_dir.resolve())


def test_persist_service_data_directory_requires_explicit_path_on_first_install(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("ESHOK_APP_MANAGER_DATA", raising=False)
    monkeypatch.setattr(
        config.Settings,
        "from_env",
        Mock(return_value=Settings(data_dir=tmp_path / "user-default")),
    )
    monkeypatch.setattr(
        windows_service,
        "read_service_data_directory",
        Mock(return_value=None),
    )

    with pytest.raises(ValueError, match="Define ESHOK_APP_MANAGER_DATA"):
        windows_service.persist_service_data_directory()


def test_remove_service_data_directory_deletes_only_its_value(monkeypatch):
    key = object()
    monkeypatch.setattr(
        windows_service.winreg,
        "OpenKey",
        Mock(return_value=key),
    )
    delete_value = Mock()
    close_key = Mock()
    delete_key = Mock()
    monkeypatch.setattr(windows_service.winreg, "DeleteValue", delete_value)
    monkeypatch.setattr(windows_service.winreg, "CloseKey", close_key)
    monkeypatch.setattr(windows_service.winreg, "DeleteKey", delete_key)

    windows_service.remove_service_data_directory()

    delete_value.assert_called_once_with(key, windows_service.SERVICE_DATA_DIRECTORY_VALUE)
    delete_key.assert_called_once_with(
        windows_service.winreg.HKEY_LOCAL_MACHINE,
        windows_service.SERVICE_PARAMETERS_KEY,
    )
    assert close_key.call_count == 1



@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (["--startup", "auto", "install"], "install"),
        (["--wait", "30", "start"], "start"),
        (["--username", "DOMAIN\\remove", "update"], "update"),
        (["--password", "remove", "install"], "install"),
        (["--interactive", "remove"], "remove"),
        (["--startup=auto", "update"], "update"),
        (["--username=DOMAIN\\install", "remove"], "remove"),
        ([], None),
    ],
)
def test_service_command_parser_skips_option_values(arguments, expected):
    assert windows_service.service_command_from_argv(arguments) == expected



def test_service_stop_does_not_prepare_or_copy_host_dlls(monkeypatch):
    monkeypatch.setattr(
        windows_service.sys,
        "argv",
        ["eshok-manager-service.exe", "stop"],
    )
    prepare_host = Mock()
    monkeypatch.setattr(windows_service, "prepare_service_host", prepare_host)
    handle = Mock(return_value=0)
    monkeypatch.setattr(windows_service.win32serviceutil, "HandleCommandLine", handle)

    assert windows_service.main() == 0

    prepare_host.assert_not_called()
    handle.assert_called_once_with(
        windows_service.EShokAppManagerService,
        customOptionHandler=windows_service.persist_service_data_directory,
    )


@pytest.mark.parametrize("command", ["install", "update", "start", "restart", "debug"])
def test_service_setup_commands_prepare_host_before_handling(monkeypatch, command):
    monkeypatch.setattr(
        windows_service.sys,
        "argv",
        ["eshok-manager-service.exe", command],
    )
    calls = []
    monkeypatch.setattr(
        windows_service,
        "prepare_service_host",
        lambda: calls.append("prepare"),
    )
    monkeypatch.setattr(
        windows_service.win32serviceutil,
        "HandleCommandLine",
        lambda *_args, **_kwargs: calls.append("handle") or 0,
    )

    assert windows_service.main() == 0
    assert calls == ["prepare", "handle"]
