from __future__ import annotations

import servicemanager
import uvicorn
import win32event
import win32service
import win32serviceutil

from .api import create_app
from .config import Settings


class EShokAppManagerService(win32serviceutil.ServiceFramework):
    _svc_name_ = "eShokAppManager"
    _svc_display_name_ = "eShok App Manager"
    _svc_description_ = "Servidor local central del ecosistema eShok."

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self.server: uvicorn.Server | None = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        if self.server:
            self.server.should_exit = True
        win32event.SetEvent(self.stop_event)

    def SvcDoRun(self):
        try:
            settings = Settings.from_env()
            config = uvicorn.Config(
                create_app(settings),
                host=settings.host,
                port=settings.port,
                log_level="info",
            )
            self.server = uvicorn.Server(config)

            # The Service Control Manager waits for this status before considering
            # the service started. Without it, Windows eventually times out.
            self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            servicemanager.LogInfoMsg("eShok App Manager: servicio iniciado")
            self.server.run()
            servicemanager.LogInfoMsg("eShok App Manager: servicio detenido")
        except Exception as exc:
            servicemanager.LogErrorMsg(
                f"eShok App Manager: error en el servicio: {exc!r}"
            )
            raise


def main():
    win32serviceutil.HandleCommandLine(EShokAppManagerService)


if __name__ == "__main__":
    main()
