import asyncio
import threading
from collections.abc import Callable
from typing import Final, TypeVar

_Token = TypeVar("_Token")


def _on_an_event_loop() -> bool:
    try:
        _ = asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


class OneLoginAtATime:
    def __init__(self, wait_seconds: float) -> None:
        self._lock: Final = threading.Lock()
        self._wait_seconds: Final = wait_seconds

    def log_in(self, log_in: Callable[[], _Token]) -> _Token:
        """Runs `log_in` once the login already running finishes, or after `wait_seconds` when that login hangs. On an
        event loop it never waits, and runs `log_in` at once when another login is running."""
        acquired: Final = (
            self._lock.acquire(blocking=False)
            if _on_an_event_loop()
            else self._lock.acquire(timeout=self._wait_seconds)
        )
        try:
            return log_in()
        finally:
            if acquired:
                self._lock.release()
