import asyncio
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import httpx

import google.auth
import pytest
from google.auth.credentials import Credentials
from pydantic import BaseModel, ConfigDict

import litellm
import litellm.proxy.proxy_server
from litellm.constants import CREDENTIAL_REFERENCE_LOAD_SECONDS, HTTP_HANDLER_CONNECT_TIMEOUT_SECONDS
from litellm.secret_managers import cyberark_secret_manager, hashicorp_secret_manager, secret_manager_handler
from litellm.secret_managers.cyberark_secret_manager import CyberArkSecretManager
from litellm.secret_managers.google_secret_manager import GoogleSecretManager
from litellm.secret_managers.hashicorp_secret_manager import HashicorpSecretManager
from litellm.secret_managers.secret_manager_handler import async_get_secret_from_manager, get_secret_from_manager
from litellm.types.secret_managers.main import KeyManagementSystem


def _azure_exception_types() -> tuple[type[Exception], type[Exception]]:
    try:
        from azure.core.exceptions import (
            HttpResponseError,
            ResourceNotFoundError,
        )
    except ImportError:
        return Exception, Exception
    return HttpResponseError, ResourceNotFoundError


_AZURE_EXCEPTION_TYPES: Final[tuple[type[Exception], type[Exception]]] = _azure_exception_types()
AzureHttpResponseError: Final[type[Exception]] = _AZURE_EXCEPTION_TYPES[0]
AzureResourceNotFoundError: Final[type[Exception]] = _AZURE_EXCEPTION_TYPES[1]


class FixtureResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    status: int
    body: dict[str, object]


class FixtureExpected(BaseModel):
    model_config = ConfigDict(frozen=True)

    value: str | None = None
    missing: bool = False
    error: bool = False


class FixtureCase(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    secret_name: str
    response: FixtureResponse
    expected: FixtureExpected


class Fixture(BaseModel):
    model_config = ConfigDict(frozen=True)

    cases: tuple[FixtureCase, ...]


@dataclass(frozen=True, slots=True)
class FakeSecret:
    value: str | None


@dataclass(frozen=True, slots=True)
class FakeAzureKeyVaultClient:
    status: int
    value: str | None

    def get_secret(self, name: str) -> FakeSecret:
        if self.status == 404:
            raise AzureResourceNotFoundError()
        if self.status != 200:
            raise AzureHttpResponseError()
        return FakeSecret(value=self.value)


FIXTURE_PATH: Path = (
    Path(__file__).parents[3] / "litellm/rust/crates/secrets-azure/tests/fixtures/key_vault_parity.json"
)


def test_azure_key_vault_matches_rust_parity_fixture() -> None:
    fixture: Fixture = Fixture.model_validate_json(FIXTURE_PATH.read_text())
    for case in fixture.cases:
        value: object = case.response.body.get("value")
        secret: str | None = value if isinstance(value, str) else None
        client: FakeAzureKeyVaultClient = FakeAzureKeyVaultClient(
            status=case.response.status,
            value=secret,
        )
        if case.expected.missing or case.expected.error:
            with pytest.raises(AzureResourceNotFoundError if case.expected.missing else AzureHttpResponseError):
                get_secret_from_manager(
                    secret_name=case.secret_name,
                    key_manager=KeyManagementSystem.AZURE_KEY_VAULT.value,
                    client=client,
                )
            continue

        result: str | None = get_secret_from_manager(
            secret_name=case.secret_name,
            key_manager=KeyManagementSystem.AZURE_KEY_VAULT.value,
            client=client,
        )
        assert result == case.expected.value


@pytest.mark.asyncio
async def test_google_secret_manager_reads_can_finish_while_vault_is_busy() -> None:
    vault_started: Final = threading.Event()
    release_vault: Final = threading.Event()

    class VaultClient:
        def sync_read_secret(self, secret_name: str) -> str:
            vault_started.set()
            assert release_vault.wait(timeout=10), "The test did not release the Vault read"
            return "vault value"

    class GoogleSecretManagerClient:
        def get_secret_from_google_secret_manager(self, secret_name: str) -> str:
            return "google value"

    pending_vault: Final = asyncio.create_task(
        async_get_secret_from_manager(VaultClient(), KeyManagementSystem.HASHICORP_VAULT.value, "example")
    )
    try:
        assert await asyncio.to_thread(vault_started.wait, 5)
        assert (
            await asyncio.wait_for(
                async_get_secret_from_manager(
                    GoogleSecretManagerClient(), KeyManagementSystem.GOOGLE_SECRET_MANAGER.value, "example"
                ),
                timeout=5,
            )
            == "google value"
        )
    finally:
        release_vault.set()
        assert await pending_vault == "vault value"


class _UnusedCredentials(Credentials):
    def refresh(self, request: object) -> None:
        self.token = "unused"


def _vault_holding(monkeypatch: pytest.MonkeyPatch, secret_name: str, value: str) -> HashicorpSecretManager:
    monkeypatch.setenv("HCP_VAULT_TOKEN", "handler-test-token")
    manager: Final = HashicorpSecretManager()
    manager.cache.set_cache(manager._build_secret_target(secret_name, None)["url"], {"data": {"data": {"key": value}}})
    return manager


def _cyberark_holding(monkeypatch: pytest.MonkeyPatch, secret_name: str, value: str) -> CyberArkSecretManager:
    for name, setting in {
        "CYBERARK_API_BASE": "https://conjur.handler-test",
        "CYBERARK_ACCOUNT": "handler-test",
        "CYBERARK_USERNAME": "handler-test",
        "CYBERARK_API_KEY": "handler-test",
    }.items():
        monkeypatch.setenv(name, setting)
    manager: Final = CyberArkSecretManager()
    manager.cache.set_cache(secret_name, value)
    return manager


def _google_holding(monkeypatch: pytest.MonkeyPatch, secret_name: str, value: str) -> GoogleSecretManager:
    monkeypatch.setattr(google.auth, "default", lambda scopes=None: (_UnusedCredentials(), "handler-test"))
    monkeypatch.setenv("GOOGLE_SECRET_MANAGER_PROJECT_ID", "handler-test")
    monkeypatch.delenv("GOOGLE_SECRET_MANAGER_ALWAYS_READ_SECRET_MANAGER", raising=False)
    manager: Final = GoogleSecretManager()
    manager.cache.set_cache(secret_name, value)
    return manager


@pytest.mark.parametrize(
    ("holding", "key_manager", "busy"),
    [
        (_vault_holding, KeyManagementSystem.HASHICORP_VAULT, secret_manager_handler._SYNC_SECRET_MANAGER_LOCK),
        (_cyberark_holding, KeyManagementSystem.CYBERARK, secret_manager_handler._SYNC_SECRET_MANAGER_LOCK),
        (
            _google_holding,
            KeyManagementSystem.GOOGLE_SECRET_MANAGER,
            secret_manager_handler._GOOGLE_SECRET_MANAGER_LOCK,
        ),
    ],
    ids=["vault", "cyberark", "google"],
)
@pytest.mark.parametrize(
    "stored",
    ["cached-value", '{"type": "service_account", "project_id": "handler-test"}', "12345"],
    ids=["text", "json", "digits"],
)
def test_a_cached_secret_is_read_as_stored_while_another_thread_waits_on_the_secret_manager(
    holding: Callable[[pytest.MonkeyPatch, str, str], object],
    key_manager: KeyManagementSystem,
    busy: AbstractContextManager[bool],
    stored: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(litellm.proxy.proxy_server, "premium_user", True)
    monkeypatch.setattr(litellm, "secret_manager_client", None)
    monkeypatch.setattr(litellm, "_key_management_system", None)
    client: Final = holding(monkeypatch, "HANDLER_TEST_CACHED", stored)
    held: Final = threading.Event()
    release: Final = threading.Event()

    def wait_on_the_secret_manager() -> None:
        with busy:
            held.set()
            assert release.wait(timeout=30), "The test did not release the secret manager"

    readers: Final = ThreadPoolExecutor(max_workers=2)
    waiting: Final = readers.submit(wait_on_the_secret_manager)
    try:
        assert held.wait(timeout=5)
        cached: Final = readers.submit(get_secret_from_manager, client, key_manager.value, "HANDLER_TEST_CACHED")
        value: Final = cached.result(timeout=5)
    finally:
        release.set()
        readers.shutdown()
    waiting.result()
    assert value == stored


@pytest.mark.parametrize(
    ("holding", "key_manager", "read"),
    [
        (_vault_holding, KeyManagementSystem.HASHICORP_VAULT, "sync_read_secret"),
        (_cyberark_holding, KeyManagementSystem.CYBERARK, "sync_read_secret"),
        (_google_holding, KeyManagementSystem.GOOGLE_SECRET_MANAGER, "get_secret_from_google_secret_manager"),
    ],
    ids=["vault", "cyberark", "google"],
)
def test_a_background_read_that_hangs_never_holds_up_a_read_outside_it(
    holding: Callable[[pytest.MonkeyPatch, str, str], object],
    key_manager: KeyManagementSystem,
    read: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(litellm.proxy.proxy_server, "premium_user", True)
    monkeypatch.setattr(litellm, "secret_manager_client", None)
    monkeypatch.setattr(litellm, "_key_management_system", None)
    client: Final = holding(monkeypatch, "HANDLER_TEST_CACHED", "cached-value")
    hung: Final = threading.Event()
    release: Final = threading.Event()

    def answer(secret_name: str, **_: object) -> str:
        if secret_name == "HANDLER_TEST_HUNG":
            hung.set()
            assert release.wait(timeout=30), "The test did not release the hung read"
        return f"{secret_name}-value"

    monkeypatch.setattr(client, read, answer)

    def read_in_background() -> str | None:
        with secret_manager_handler.reading_in_background():
            return get_secret_from_manager(client, key_manager.value, "HANDLER_TEST_HUNG")

    readers: Final = ThreadPoolExecutor(max_workers=2)
    background: Final = readers.submit(read_in_background)
    try:
        assert hung.wait(timeout=5)
        outside: Final = readers.submit(get_secret_from_manager, client, key_manager.value, "HANDLER_TEST_UNCACHED")
        value: Final = outside.result(timeout=5)
    finally:
        release.set()
        readers.shutdown()
    assert (background.result(), value) == ("HANDLER_TEST_HUNG-value", "HANDLER_TEST_UNCACHED-value")


@dataclass
class _SecretManagerWire:
    """Stands in for the HTTP client a secret manager reads and logs in with."""

    body: Callable[[str], httpx.Response]
    logging_in: threading.Event
    release_login: threading.Event
    logins: list[str]
    read_timeouts: list[float | httpx.Timeout | None]

    def post(self, url: str, **_: object) -> httpx.Response:
        self.logins.append(url)
        self.logging_in.set()
        assert self.release_login.wait(timeout=30), "The test did not release the login"
        if "/authn/" in url:
            return httpx.Response(200, text='{"protected": "conjur"}', request=httpx.Request("POST", url))
        auth: Final = {"auth": {"client_token": f"vault-token-{len(self.logins)}", "lease_duration": 3600}}
        return httpx.Response(200, json=auth, request=httpx.Request("POST", url))

    def get(
        self, url: str, headers: object = None, timeout: float | httpx.Timeout | None = None, **_: object
    ) -> httpx.Response:
        self.read_timeouts.append(timeout)
        return self.body(url)

    @property
    def client(self) -> "_SecretManagerWire":
        return self


def _wire(body: Callable[[str], httpx.Response]) -> _SecretManagerWire:
    return _SecretManagerWire(body, threading.Event(), threading.Event(), [], [])


def _vault_approle(monkeypatch: pytest.MonkeyPatch, wire: _SecretManagerWire) -> HashicorpSecretManager:
    monkeypatch.delenv("HCP_VAULT_TOKEN", raising=False)
    monkeypatch.setenv("HCP_VAULT_APPROLE_ROLE_ID", "handler-test-role")
    monkeypatch.setenv("HCP_VAULT_APPROLE_SECRET_ID", "handler-test-secret")
    monkeypatch.setattr(hashicorp_secret_manager, "get_httpx_client", lambda *_, **__: wire)
    return HashicorpSecretManager()


def _cyberark_wired(monkeypatch: pytest.MonkeyPatch, wire: _SecretManagerWire) -> CyberArkSecretManager:
    manager: Final = _cyberark_holding(monkeypatch, "HANDLER_TEST_UNUSED", "unused")
    monkeypatch.setattr(cyberark_secret_manager, "get_httpx_client", lambda *_, **__: wire)
    return manager


@pytest.mark.parametrize("wired", [_vault_approle, _cyberark_wired], ids=["vault", "cyberark"])
def test_threads_that_find_no_cached_token_log_in_once(
    wired: Callable[[pytest.MonkeyPatch, _SecretManagerWire], HashicorpSecretManager | CyberArkSecretManager],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(litellm.proxy.proxy_server, "premium_user", True)
    wire: Final = _wire(lambda url: httpx.Response(404, request=httpx.Request("GET", url)))
    manager: Final = wired(monkeypatch, wire)
    threads: Final = ThreadPoolExecutor(max_workers=2)
    first: Final = threads.submit(manager._get_request_headers)
    try:
        assert wire.logging_in.wait(timeout=5)
        second: Final = threads.submit(manager._get_request_headers)
        wire.release_login.set()
        headers: Final = (first.result(timeout=5), second.result(timeout=5))
    finally:
        wire.release_login.set()
        threads.shutdown()
    assert (len(wire.logins), headers[0] == headers[1]) == (1, True)


def _vault_body(url: str) -> httpx.Response:
    return httpx.Response(200, json={"data": {"data": {"key": "vault-value"}}}, request=httpx.Request("GET", url))


def _cyberark_body(url: str) -> httpx.Response:
    return httpx.Response(200, text="cyberark-value", request=httpx.Request("GET", url))


def _google_body(url: str) -> httpx.Response:
    payload: Final = {"payload": {"data": "Z29vZ2xlLXZhbHVl"}}
    return httpx.Response(200, json=payload, request=httpx.Request("GET", url))


def _vault_reading(monkeypatch: pytest.MonkeyPatch, wire: _SecretManagerWire) -> HashicorpSecretManager:
    monkeypatch.setenv("HCP_VAULT_TOKEN", "handler-test-token")
    monkeypatch.setattr(hashicorp_secret_manager, "get_httpx_client", lambda *_, **__: wire)
    return HashicorpSecretManager()


def _cyberark_reading(monkeypatch: pytest.MonkeyPatch, wire: _SecretManagerWire) -> CyberArkSecretManager:
    manager: Final = _cyberark_wired(monkeypatch, wire)
    monkeypatch.setattr(manager, "_authenticate", lambda: "conjur-token")
    return manager


def _google_reading(monkeypatch: pytest.MonkeyPatch, wire: _SecretManagerWire) -> GoogleSecretManager:
    manager: Final = _google_holding(monkeypatch, "HANDLER_TEST_UNUSED", "unused")
    monkeypatch.setattr(manager, "sync_httpx_client", wire)
    monkeypatch.setattr(manager, "sync_construct_request_headers", dict)
    return manager


@pytest.mark.parametrize(
    ("reading", "key_manager", "body", "value"),
    [
        (_vault_reading, KeyManagementSystem.HASHICORP_VAULT, _vault_body, "vault-value"),
        (_cyberark_reading, KeyManagementSystem.CYBERARK, _cyberark_body, "cyberark-value"),
        (_google_reading, KeyManagementSystem.GOOGLE_SECRET_MANAGER, _google_body, "google-value"),
    ],
    ids=["vault", "cyberark", "google"],
)
def test_a_background_read_gives_up_at_the_load_cap_keeping_the_connect_limit_and_a_read_outside_it_keeps_the_client_default(
    reading: Callable[[pytest.MonkeyPatch, _SecretManagerWire], object],
    key_manager: KeyManagementSystem,
    body: Callable[[str], httpx.Response],
    value: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(litellm.proxy.proxy_server, "premium_user", True)
    monkeypatch.setattr(litellm, "secret_manager_client", None)
    monkeypatch.setattr(litellm, "_key_management_system", None)
    wire: Final = _wire(body)
    client: Final = reading(monkeypatch, wire)
    with secret_manager_handler.reading_in_background():
        background: Final = get_secret_from_manager(client, key_manager.value, "HANDLER_TEST_BACKGROUND")
    outside: Final = get_secret_from_manager(client, key_manager.value, "HANDLER_TEST_OUTSIDE")
    assert (background, outside, wire.read_timeouts) == (
        value,
        value,
        [httpx.Timeout(CREDENTIAL_REFERENCE_LOAD_SECONDS, connect=HTTP_HANDLER_CONNECT_TIMEOUT_SECONDS), None],
    )


@pytest.mark.parametrize(
    ("holding", "read"),
    [(_cyberark_holding, "sync_read_secret"), (_google_holding, "get_secret_from_google_secret_manager")],
    ids=["cyberark", "google"],
)
def test_the_clients_own_read_returns_a_cached_secret_as_stored(
    holding: Callable[[pytest.MonkeyPatch, str, str], object], read: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(litellm.proxy.proxy_server, "premium_user", True)
    stored: Final = '{"type": "service_account", "project_id": "handler-test"}'
    client: Final = holding(monkeypatch, "HANDLER_TEST_CACHED", stored)
    assert getattr(client, read)("HANDLER_TEST_CACHED") == stored


@pytest.mark.parametrize(
    ("holding", "read"),
    [(_cyberark_holding, "sync_read_secret"), (_google_holding, "get_secret_from_google_secret_manager")],
    ids=["cyberark", "google"],
)
def test_a_cached_json_string_secret_reads_as_its_value_as_on_main(
    holding: Callable[[pytest.MonkeyPatch, str, str], object], read: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(litellm.proxy.proxy_server, "premium_user", True)
    client: Final = holding(monkeypatch, "HANDLER_TEST_CACHED_STRING", '"sk-cached"')
    assert (
        getattr(client, read)("HANDLER_TEST_CACHED_STRING"),
        getattr(client, "cached_secret")("HANDLER_TEST_CACHED_STRING"),
    ) == ("sk-cached", "sk-cached")


def test_a_credential_read_asks_google_again_after_a_remembered_miss_and_other_reads_keep_the_miss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(litellm.proxy.proxy_server, "premium_user", True)
    monkeypatch.setattr(litellm, "secret_manager_client", None)
    monkeypatch.setattr(litellm, "_key_management_system", None)
    wire: Final = _wire(_google_body)
    client: Final = _google_reading(monkeypatch, wire)
    client.cache.set_cache("HANDLER_TEST_MISSED", None)
    with pytest.raises(ValueError, match="No secret found in Google Secret Manager"):
        get_secret_from_manager(client, KeyManagementSystem.GOOGLE_SECRET_MANAGER.value, "HANDLER_TEST_MISSED")
    asked_before: Final = len(wire.read_timeouts)
    with secret_manager_handler.reading_in_background():
        background: Final = get_secret_from_manager(
            client, KeyManagementSystem.GOOGLE_SECRET_MANAGER.value, "HANDLER_TEST_MISSED"
        )
    assert (asked_before, background, len(wire.read_timeouts)) == (0, "google-value", 1)


def test_a_vault_read_with_a_cached_token_never_waits_for_a_login_that_hangs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(litellm.proxy.proxy_server, "premium_user", True)
    wire: Final = _wire(_vault_body)
    monkeypatch.setenv("HCP_VAULT_APPROLE_ROLE_ID", "handler-test-role")
    monkeypatch.setenv("HCP_VAULT_APPROLE_SECRET_ID", "handler-test-secret")
    monkeypatch.setattr(hashicorp_secret_manager, "get_httpx_client", lambda *_, **__: wire)
    client: Final = HashicorpSecretManager()
    threads: Final = ThreadPoolExecutor(max_workers=2)
    logging_in: Final = threads.submit(client._get_request_headers)
    try:
        assert wire.logging_in.wait(timeout=5)
        client.cache.set_cache(key="hcp_vault_approle_token", value="cached-vault-token")
        headers: Final = threads.submit(client._get_request_headers).result(timeout=2)
        still_logging_in: Final = not logging_in.done()
    finally:
        wire.release_login.set()
        threads.shutdown()
    assert (headers, still_logging_in) == ({"X-Vault-Token": "cached-vault-token"}, True)
