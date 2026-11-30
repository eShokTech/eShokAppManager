from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from eshok_app_manager import windows_service
from eshok_app_manager.config import Settings


def test_service_reports_running_before_entering_uvicorn(tmp_path):
    service = object.__new__(windows_service.EShokAppManagerService)
    service.server = None

    settings = Settings(data_dir=tmp_path)
    lifecycle = Mock()
    report_status = Mock()
    fake_server = Mock()
    lifecycle.attach_mock(report_status, "report_status")
    lifecycle.attach_mock(fake_server.run, "run_server")
    service.ReportServiceStatus = report_status

    with (
        patch.object(windows_service.Settings, "from_env", return_value=settings),
        patch.object(windows_service, "create_app", return_value=object()),
        patch.object(windows_service.uvicorn, "Config", return_value=object()),
        patch.object(windows_service.uvicorn, "Server", return_value=fake_server),
        patch.object(windows_service.servicemanager, "LogInfoMsg"),
        patch.object(windows_service.servicemanager, "LogErrorMsg"),
    ):
        service.SvcDoRun()

    assert lifecycle.mock_calls == [
        call.report_status(windows_service.win32service.SERVICE_RUNNING),
        call.run_server(),
    ]
    assert service.server is fake_server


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
    candidates = [
        venv / "Scripts",
        base,
        base / "DLLs",
        venv / "Lib" / "site-packages",
        venv / "Lib" / "site-packages" / "pywin32_system32",
    ]
    for path in candidates:
        path.mkdir(parents=True, exist_ok=True)

    added = []
    fake_handles = [object() for _ in candidates]
    windows_service._DLL_DIRECTORY_HANDLES.clear()

    monkeypatch.setattr(windows_service.sys, "platform", "win32")
    monkeypatch.setattr(windows_service.sys, "prefix", str(venv))
    monkeypatch.setattr(windows_service.sys, "base_prefix", str(base))
    monkeypatch.setattr(
        windows_service.os,
        "add_dll_directory",
        lambda path: added.append(path) or fake_handles[len(added) - 1],
    )

    windows_service.configure_service_dll_search_path()

    assert len(added) == len(candidates)
    assert len(windows_service._DLL_DIRECTORY_HANDLES) == len(candidates)
    windows_service._DLL_DIRECTORY_HANDLES.clear()
