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
