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

    def log_in(self, login: Callable[[], _Token], cached_token: Callable[[], _Token | None]) -> _Token:
        """The token `cached_token` gives, or else runs `login` once the login already running finishes, or after
        `wait_seconds` when that login hangs. On an event loop it never waits, and runs `login` at once when another
        login is running."""
        token: Final = cached_token()
        if token is not None:
            return token
        acquired: Final = (
            self._lock.acquire(blocking=False)
            if _on_an_event_loop()
            else self._lock.acquire(timeout=self._wait_seconds)
        )
        try:
            return login()
        finally:
            if acquired:
                self._lock.release()
