import threading
from collections.abc import Callable
from typing import Final, TypeVar

_Token = TypeVar("_Token")


class OneLoginAtATime:
    """Lets one thread at a time log in, so threads that find no cached token log in once between them."""

    def __init__(self, wait_seconds: float) -> None:
        self._lock: Final = threading.Lock()
        self._wait_seconds: Final = wait_seconds

    def log_in(self, log_in: Callable[[], _Token]) -> _Token:
        """Runs `log_in` once the login already running finishes, or after `wait_seconds` when that login hangs."""
        acquired: Final = self._lock.acquire(timeout=self._wait_seconds)
        try:
            return log_in()
        finally:
            if acquired:
                self._lock.release()
