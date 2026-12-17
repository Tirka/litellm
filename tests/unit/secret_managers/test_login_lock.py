import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Final

import pytest

from litellm.secret_managers.login_lock import OneLoginAtATime


def _no_cached_token() -> None:
    return None


def test_a_login_that_hangs_holds_up_another_login_only_for_the_wait() -> None:
    logins: Final = OneLoginAtATime(wait_seconds=0.2)
    hanging: Final = threading.Event()
    release: Final = threading.Event()

    def hang() -> str:
        hanging.set()
        assert release.wait(timeout=30), "The test did not release the hung login"
        return "hung-token"

    threads: Final = ThreadPoolExecutor(max_workers=2)
    hung: Final = threads.submit(logins.log_in, hang, _no_cached_token)
    try:
        assert hanging.wait(timeout=5)
        other: Final = threads.submit(logins.log_in, lambda: "other-token", _no_cached_token).result(timeout=5)
    finally:
        release.set()
        threads.shutdown()
    assert (other, hung.result()) == ("other-token", "hung-token")


def test_a_login_waits_for_the_login_already_running() -> None:
    logins: Final = OneLoginAtATime(wait_seconds=30)
    running: Final = threading.Event()
    release: Final = threading.Event()
    order: Final[list[str]] = []

    def first() -> None:
        running.set()
        assert release.wait(timeout=30), "The test did not release the first login"
        order.append("first")

    threads: Final = ThreadPoolExecutor(max_workers=2)
    started: Final = threads.submit(logins.log_in, first, _no_cached_token)
    try:
        assert running.wait(timeout=5)
        waiting: Final = threads.submit(logins.log_in, lambda: order.append("second"), _no_cached_token)
        assert not waiting.done()
        release.set()
        waiting.result(timeout=5)
    finally:
        release.set()
        threads.shutdown()
    started.result()
    assert order == ["first", "second"]


@pytest.mark.asyncio
async def test_a_login_on_the_event_loop_never_waits_for_a_login_on_another_thread() -> None:
    logins: Final = OneLoginAtATime(wait_seconds=30)
    hanging: Final = threading.Event()
    release: Final = threading.Event()

    def hang() -> str:
        hanging.set()
        assert release.wait(timeout=30), "The test did not release the hung login"
        return "hung-token"

    threads: Final = ThreadPoolExecutor(max_workers=1)
    hung: Final = threads.submit(logins.log_in, hang, _no_cached_token)
    try:
        assert hanging.wait(timeout=5)
        on_the_loop: Final = logins.log_in(lambda: "loop-token", _no_cached_token)
        still_hung: Final = not hung.done()
    finally:
        release.set()
        threads.shutdown()
    assert (on_the_loop, still_hung, hung.result()) == ("loop-token", True, "hung-token")


def test_a_cached_token_is_used_without_waiting_for_a_login_that_hangs() -> None:
    logins: Final = OneLoginAtATime(wait_seconds=30)
    hanging: Final = threading.Event()
    release: Final = threading.Event()

    def hang() -> str:
        hanging.set()
        assert release.wait(timeout=30), "The test did not release the hung login"
        return "hung-token"

    threads: Final = ThreadPoolExecutor(max_workers=2)
    hung: Final = threads.submit(logins.log_in, hang, _no_cached_token)
    try:
        assert hanging.wait(timeout=5)
        cached: Final = threads.submit(logins.log_in, lambda: "a-second-login", lambda: "cached-token").result(
            timeout=5
        )
        still_hung: Final = not hung.done()
    finally:
        release.set()
        threads.shutdown()
    assert (cached, still_hung) == ("cached-token", True)
