from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QThread, Signal


class BackgroundTask(QThread):
    """Run blocking service calls without freezing the desktop event loop."""

    succeeded = Signal(object)
    failed = Signal(object)

    def __init__(self, operation: Callable[[], Any]) -> None:
        super().__init__()
        self._operation = operation

    def run(self) -> None:
        try:
            result = self._operation()
        except Exception as exc:  # noqa: BLE001 - errors are forwarded to the UI.
            self.failed.emit(exc)
        else:
            self.succeeded.emit(result)


def run_background(
    owner: Any,
    operation: Callable[[], Any],
    on_success: Callable[[Any], None],
    on_error: Callable[[Exception], None],
) -> BackgroundTask:
    """Start a task and keep it alive until its QThread has finished."""
    workers = getattr(owner, "_background_tasks", None)
    if workers is None:
        workers = set()
        setattr(owner, "_background_tasks", workers)

    worker = BackgroundTask(operation)
    workers.add(worker)
    worker.succeeded.connect(on_success)
    worker.failed.connect(on_error)
    worker.finished.connect(lambda task=worker: workers.discard(task))
    worker.finished.connect(worker.deleteLater)
    worker.start()
    return worker
