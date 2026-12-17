"""``os.environ/<NAME>`` written into a credential through the API, resolved like the same text on a model.

The proxy reads its secrets from a HashiCorp Vault double (AppRole login, KV v2). ``hosted_keys`` lists every name the
tests keep in Vault, so a name outside it has to come from the proxy's environment. The provider double accepts only
the key pair or bearer that is current, the way a provider does after the old key is revoked.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from collections.abc import Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest
import yaml
from integration._support.client import (
    JSON_OBJECT,
    Gateway,
    Scenario,
    eventually,
    gateway_from_environment,
    held,
    list_value,
    object_value,
)
from integration._support.openai_wire import chat_reply, openai_error
from integration._support.process import OwnedProxy, graceful_stop_seconds, owned_proxy_process
from integration._support.sigv4 import signature
from integration._support.timing import (
    Timed,
    assert_cut_short,
    assert_enforced_within,
    assert_not_delayed_by,
    timed,
)
from integration._support.wire import Reply, Request, wire_server
from pydantic import JsonValue

_RELOAD_SECONDS: Final = 2
_CLOSE: Final = MappingProxyType({"Connection": "close"})
_ROLE_ID: Final = "integration-role-id"
_ROLE_SECRET: Final = "integration-role-secret"
_VAULT_TOKEN: Final = "integration-vault-token"
_SECRET_PATH: Final = "/v1/secret/data/"
_ACCESS_KEY: Final = "CREDENTIAL_REF_AWS_ACCESS_KEY_ID"
_SECRET_KEY: Final = "CREDENTIAL_REF_AWS_SECRET_ACCESS_KEY"
_REGION: Final = "CREDENTIAL_REF_AWS_REGION"
_BEARER: Final = "CREDENTIAL_REF_PROVIDER_KEY"
_ABSENT: Final = "CREDENTIAL_REF_ABSENT_KEY"
_UNHOSTED: Final = "CREDENTIAL_REF_UNHOSTED_KEY"
_SHARED: Final = "CREDENTIAL_REF_SHARED_KEY"
_SLOW_NAMES: Final = tuple(f"CREDENTIAL_REF_SLOW_{index}" for index in range(9))
_SLOW_READ_SECONDS: Final = 0.8
_CAPPED_NAMES: Final = tuple(f"CREDENTIAL_REF_CAPPED_{index}" for index in range(20))
_CAPPED_READ_SECONDS: Final = 3.0
_LOAD_CAP_SECONDS: Final = 30
_HUNG: Final = "CREDENTIAL_REF_HUNG_KEY"
_READ_WAIT_SECONDS: Final = 5
_SAVED_WHILE_DOWN: Final = MappingProxyType(
    {kind: f"CREDENTIAL_REF_SAVED_WHILE_{kind.upper()}" for kind in ("paused", "sealed", "erroring")}
)
_HOSTED: Final = (
    _ACCESS_KEY,
    _SECRET_KEY,
    _REGION,
    _BEARER,
    _ABSENT,
    _SHARED,
    _HUNG,
    *_SLOW_NAMES,
    *_CAPPED_NAMES,
    *_SAVED_WHILE_DOWN.values(),
)
_ACTIONS_REQUEST_TOKEN: Final = "integration-actions-request"
_CONJUR_ACCOUNT: Final = "integration"
_CONJUR_USER: Final = "integration-proxy"
_CONJUR_API_KEY: Final = "integration-conjur-api-key"
_BEDROCK_MODEL: Final = "us.anthropic.claude-sonnet-5-5"
_AMBIENT_KEY: Final = "ambient-openai-key"


def _reference(name: str) -> str:
    return f"os.environ/{name}"


@dataclass(frozen=True, slots=True)
class _Vault:
    secrets: dict[str, str] = field(default_factory=dict)
    failing: threading.Event = field(default_factory=threading.Event)
    silent: threading.Event = field(default_factory=threading.Event)
    slow: threading.Event = field(default_factory=threading.Event)
    slower: threading.Event = field(default_factory=threading.Event)
    erroring: threading.Event = field(default_factory=threading.Event)
    answering_again: threading.Event = field(default_factory=threading.Event)
    hanging: set[str] = field(default_factory=set)
    unanswered: list[str] = field(default_factory=list)
    arrivals: list[tuple[str, float]] = field(default_factory=list)
    answered: list[tuple[str, float]] = field(default_factory=list)

    def respond(self, request: Request) -> Reply:
        if (request.method, request.target) == ("POST", "/v1/auth/approle/login"):
            login: Final = json.loads(request.body)
            if login != {"role_id": _ROLE_ID, "secret_id": _ROLE_SECRET}:
                return Reply(status=400, body=b'{"errors": ["invalid role or secret ID"]}')
            return Reply(body=json.dumps({"auth": {"client_token": _VAULT_TOKEN, "lease_duration": 3600}}).encode())
        if request.headers.get("x-vault-token") != _VAULT_TOKEN:
            return Reply(status=403, body=b'{"errors": ["permission denied"]}')
        name: Final = request.target.removeprefix(_SECRET_PATH)
        arrived: Final = time.monotonic()
        self.arrivals.append((name, arrived))
        if self.silent.is_set() or name in self.hanging:
            self.unanswered.append(name)
            self.answering_again.wait(timeout=60)
        if self.slow.is_set():
            self.answering_again.wait(timeout=_SLOW_READ_SECONDS)
        if self.slower.is_set():
            self.answering_again.wait(timeout=_CAPPED_READ_SECONDS)
        if self.failing.is_set():
            self.unanswered.append(name)
            return Reply(status=503, body=b'{"errors": ["Vault is sealed"]}')
        if self.erroring.is_set():
            self.unanswered.append(name)
            return Reply(status=500, body=b'{"errors": ["internal error"]}')
        value: Final = self.secrets.get(name)
        if value is None:
            return Reply(status=404, body=b'{"errors": []}')
        self.answered.append((name, arrived))
        return Reply(body=json.dumps({"data": {"data": {"key": value}, "metadata": {"version": 1}}}).encode())

    @contextmanager
    def outage(self, kind: threading.Event) -> Iterator[None]:
        self.answering_again.clear()
        self.unanswered.clear()
        self.arrivals.clear()
        self.answered.clear()
        kind.set()
        try:
            yield
        finally:
            kind.clear()
            self.answering_again.set()

    @contextmanager
    def hanging_reads_of(self, name: str) -> Iterator[None]:
        self.answering_again.clear()
        self.unanswered.clear()
        self.hanging.add(name)
        try:
            yield
        finally:
            self.hanging.discard(name)
            self.answering_again.set()

    def rotate_aws_keys(self) -> None:
        self.secrets.update(
            {_ACCESS_KEY: f"AKIA{uuid.uuid4().hex[:16].upper()}", _SECRET_KEY: f"aws-secret-{uuid.uuid4().hex}"}
        )

    def rotate_bearer(self) -> None:
        self.secrets[_BEARER] = f"provider-key-{uuid.uuid4().hex}"

    def down(self, kind: str) -> threading.Event:
        return MappingProxyType({"paused": self.silent, "sealed": self.failing, "erroring": self.erroring})[kind]


@dataclass(frozen=True, slots=True)
class _Conjur:
    """The CyberArk Conjur login and variable reads an ``os.environ/<NAME>`` reference makes, over Vault's secrets."""

    secrets: dict[str, str]
    logins: list[str] = field(default_factory=list)

    def respond(self, request: Request) -> Reply:
        if (request.method, request.target) == ("POST", f"/authn/{_CONJUR_ACCOUNT}/{_CONJUR_USER}/authenticate"):
            if request.body != _CONJUR_API_KEY.encode():
                return Reply(status=401, body=b"")
            self.logins.append(request.target)
            token: Final = {"protected": "conjur", "payload": uuid.uuid4().hex, "signature": "integration"}
            return Reply(body=json.dumps(token).encode())
        prefix: Final = f"/secrets/{_CONJUR_ACCOUNT}/variable/"
        if request.method != "GET" or not request.target.startswith(prefix):
            return Reply(status=404, body=b"")
        if not request.headers.get("authorization", "").startswith('Token token="'):
            return Reply(status=401, body=b"")
        name: Final = unquote(request.target.removeprefix(prefix))
        if name not in self.secrets:
            return Reply(status=404, body=b"")
        return Reply(body=self.secrets[name].encode(), content_type="text/plain")


@dataclass(frozen=True, slots=True)
class _IdentityProvider:
    """The GitHub Actions ID token endpoint an ``oidc/github/<audience>`` value reads."""

    tokens: dict[str, str] = field(default_factory=dict)
    asked: list[str] = field(default_factory=list)

    def token(self, audience: str) -> str:
        return self.tokens.setdefault(audience, f"oidc-token-{uuid.uuid4().hex}")

    def respond(self, request: Request) -> Reply:
        if request.headers.get("authorization") != f"Bearer {_ACTIONS_REQUEST_TOKEN}":
            return Reply(status=401, body=b'{"message": "Bad credentials"}')
        audience: Final = parse_qs(urlsplit(request.target).query).get("audience", [""])[0]
        self.asked.append(audience)
        return Reply(body=json.dumps({"count": 1, "value": self.token(audience)}).encode())


@dataclass(frozen=True, slots=True)
class _Provider:
    vault: _Vault
    identity: _IdentityProvider
    unhosted_key: str
    sent: dict[str, str] = field(default_factory=dict)

    def respond(self, request: Request) -> Reply:
        authorization: Final = request.headers.get("authorization", "")
        marker: Final = _marker_in(request.body)
        if authorization.startswith("AWS4-HMAC-SHA256 "):
            return self._bedrock(request, marker, authorization)
        bearer: Final = authorization.removeprefix("Bearer ")
        self.sent[marker] = bearer
        if bearer not in (self.vault.secrets[_BEARER], self.unhosted_key, *self.identity.tokens.values()):
            return openai_error(401)
        return chat_reply(f"chatcmpl-{uuid.uuid4().hex}", "gpt-4o-mini", "served", stream=False)

    def _bedrock(self, request: Request, marker: str, authorization: str) -> Reply:
        signed: Final = dict(part.split("=", 1) for part in authorization.removeprefix("AWS4-HMAC-SHA256 ").split(", "))
        access_key, *scope = signed["Credential"].rsplit("/", 4)
        self.sent[marker] = f"{access_key} {scope[1]}"
        expected: Final = signature(
            request.method,
            request.target,
            request.headers,
            signed["SignedHeaders"],
            request.body,
            self.vault.secrets[_SECRET_KEY],
            "/".join(scope),
        )[1]
        if access_key != self.vault.secrets[_ACCESS_KEY] or signed["Signature"] != expected:
            return Reply(status=403, body=b'{"message": "The security token included in the request is invalid."}')
        return Reply(
            body=json.dumps(
                {
                    "output": {"message": {"role": "assistant", "content": [{"text": "served"}]}},
                    "stopReason": "end_turn",
                    "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
                }
            ).encode()
        )


def _marker_in(body: bytes) -> str:
    _, found, rest = body.decode(errors="replace").partition("marker-")
    return rest[:32] if found else ""


@dataclass(frozen=True, slots=True)
class _Rig:
    owned: OwnedProxy
    vault: _Vault
    conjur: _Conjur
    identity: _IdentityProvider
    provider: _Provider
    provider_url: str

    @property
    def proxy(self) -> Gateway:
        return self.owned.gateway

    def sent_credential(self, model: str) -> tuple[int, str]:
        marker: Final = uuid.uuid4().hex
        response: Final = self.proxy.request(
            "POST",
            "/v1/chat/completions",
            {"model": model, "messages": [{"role": "user", "content": f"marker-{marker}"}]},
            headers=_CLOSE,
        )
        return response.status_code, self.provider.sent.get(marker, "nothing reached the provider")

    def settles_on(self, model: str, outcome: tuple[int, str]) -> bool:
        return held(
            lambda: frozenset(self.sent_credential(model) for _ in range(6)),
            lambda seen: seen == frozenset({outcome}),
            holding=_RELOAD_SECONDS + 1,
            seconds=15 * _RELOAD_SECONDS,
        ) == frozenset({outcome})

    def aws_credential(self) -> str:
        return f"{self.vault.secrets[_ACCESS_KEY]} {self.vault.secrets[_REGION]}"


@contextmanager
def _running_rig(
    directory: Path,
    reload_seconds: int,
    workers: int,
    *,
    secret_manager: bool = True,
    client_timeout: float = 15,
    vault_cache_seconds: int = 1,
    cyberark: bool = False,
) -> Iterator[_Rig]:
    assert os.environ.get("LITELLM_LICENSE"), "LITELLM_LICENSE must be set: HashiCorp Vault is an enterprise feature"
    vault: Final = _Vault()
    vault.rotate_aws_keys()
    vault.rotate_bearer()
    vault.secrets.update({_REGION: "eu-central-1", _UNHOSTED: "never-read-from-vault"})
    conjur: Final = _Conjur(vault.secrets)
    identity: Final = _IdentityProvider()
    provider: Final = _Provider(vault, identity, unhosted_key=f"environment-key-{uuid.uuid4().hex}")
    secret_manager_settings: Final = (
        {
            "key_management_system": "cyberark" if cyberark else "hashicorp_vault",
            "key_management_settings": {"access_mode": "read_only", "hosted_keys": list(_HOSTED)},
        }
        if secret_manager
        else {}
    )
    configuration: Final = directory / "credential_references.yaml"
    configuration.write_text(
        yaml.safe_dump(
            {
                "model_list": [],
                "general_settings": {
                    "master_key": "os.environ/LITELLM_MASTER_KEY",
                    "store_model_in_db": True,
                    **secret_manager_settings,
                },
                "router_settings": {"disable_cooldowns": True, "num_retries": 0},
            }
        )
    )
    with (
        gateway_from_environment() as gateway,
        wire_server(vault.respond) as vault_wire,
        wire_server(conjur.respond) as conjur_wire,
        wire_server(identity.respond) as identity_wire,
        wire_server(provider.respond) as provider_wire,
        owned_proxy_process(
            gateway,
            directory,
            {
                "HCP_VAULT_ADDR": vault_wire.url,
                "HCP_VAULT_APPROLE_ROLE_ID": _ROLE_ID,
                "HCP_VAULT_APPROLE_SECRET_ID": _ROLE_SECRET,
                "HCP_VAULT_REFRESH_INTERVAL": str(vault_cache_seconds),
                "CYBERARK_API_BASE": conjur_wire.url,
                "CYBERARK_ACCOUNT": _CONJUR_ACCOUNT,
                "CYBERARK_USERNAME": _CONJUR_USER,
                "CYBERARK_API_KEY": _CONJUR_API_KEY,
                "CYBERARK_REFRESH_INTERVAL": str(vault_cache_seconds),
                "ACTIONS_ID_TOKEN_REQUEST_URL": f"{identity_wire.url}/token",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": _ACTIONS_REQUEST_TOKEN,
                "PROXY_CONFIG_RELOAD_INTERVAL_SECONDS": str(reload_seconds),
                "OPENAI_API_KEY": _AMBIENT_KEY,
                _UNHOSTED: provider.unhosted_key,
                _BEARER: "never-read-from-the-environment",
            },
            config=configuration,
            workers=workers,
            client_timeout=client_timeout,
        ) as owned,
    ):
        yield _Rig(owned, vault, conjur, identity, provider, provider_wire.url)


@pytest.fixture(scope="module")
def rig(tmp_path_factory: pytest.TempPathFactory) -> Iterator[_Rig]:
    with _running_rig(tmp_path_factory.mktemp("credential_references"), _RELOAD_SECONDS, workers=2) as running:
        yield running


def _delete_credential(proxy: Gateway, name: str) -> None:
    response: Final = proxy.request("DELETE", f"/credentials/{name}")
    assert response.status_code in (200, 404), response.text


def _rewrite(rig: _Rig, name: str, values: Mapping[str, JsonValue]) -> None:
    """An edit that keeps the stored values: the worker reloads the credential while it is serving."""
    response: Final = rig.proxy.request(
        "PATCH", f"/credentials/{name}", {"credential_values": dict(values), "credential_info": {}}
    )
    assert response.status_code == 200, response.text


def _body(name: str, values: Mapping[str, JsonValue], provider: str) -> dict[str, JsonValue]:
    return {
        "credential_name": name,
        "credential_values": dict(values),
        "credential_info": {"custom_llm_provider": provider},
    }


def _credential(rig: _Rig, scenario: Scenario, values: Mapping[str, JsonValue], provider: str) -> str:
    name: Final = f"credential-reference-{uuid.uuid4().hex}"
    rig.proxy.post("/credentials", _body(name, values, provider))
    scenario.cleanups.callback(_delete_credential, rig.proxy, name)
    return name


def _aws_credential(rig: _Rig, scenario: Scenario, region: str = _reference(_REGION)) -> str:
    return _credential(
        rig,
        scenario,
        {
            "aws_access_key_id": _reference(_ACCESS_KEY),
            "aws_secret_access_key": _reference(_SECRET_KEY),
            "aws_region_name": region,
        },
        "bedrock",
    )


def _model(rig: _Rig, scenario: Scenario, parameters: Mapping[str, JsonValue]) -> str:
    name: Final = f"credential-reference-model-{uuid.uuid4().hex}"
    created: Final = rig.proxy.post(
        "/model/new", {"model_name": name, "litellm_params": dict(parameters), "model_info": {}}
    )
    identity: Final = str(object_value(created["model_info"])["id"])
    scenario.cleanups.callback(rig.proxy.post, "/model/delete", {"id": identity})
    return name


def _bedrock_model(rig: _Rig, scenario: Scenario, credential: str) -> str:
    return _model(
        rig,
        scenario,
        {
            "model": f"bedrock/converse/{_BEDROCK_MODEL}",
            "aws_bedrock_runtime_endpoint": rig.provider_url,
            "litellm_credential_name": credential,
        },
    )


def _openai_model(rig: _Rig, scenario: Scenario, credential: str) -> str:
    return _model(
        rig,
        scenario,
        {
            "model": "openai/gpt-4o-mini",
            "api_base": f"{rig.provider_url}/v1",
            "litellm_credential_name": credential,
        },
    )


def _read_values(rig: _Rig, name: str) -> tuple[httpx.Response, httpx.Response, frozenset[str]]:
    by_name: Final = rig.proxy.request("GET", f"/credentials/by_name/{name}", headers=_CLOSE)
    listing: Final = rig.proxy.request("GET", "/credentials", headers=_CLOSE)
    listed: Final = tuple(
        object_value(entry)["credential_values"]
        for entry in list_value(JSON_OBJECT.validate_json(listing.content)["credentials"])
        if object_value(entry)["credential_name"] == name
    )
    shown: Final = (JSON_OBJECT.validate_json(by_name.content).get("credential_values"), *listed)
    return by_name, listing, frozenset(json.dumps(values, sort_keys=True) for values in shown)


def test_bedrock_keys_kept_in_vault_sign_requests_and_rotate_without_a_restart(rig: _Rig) -> None:
    with rig.proxy.scenario() as scenario:
        model: Final = _bedrock_model(rig, scenario, _aws_credential(rig, scenario, region="us-west-2"))
        assert rig.settles_on(model, (200, f"{rig.vault.secrets[_ACCESS_KEY]} us-west-2"))

        rig.vault.rotate_aws_keys()
        assert rig.settles_on(model, (200, f"{rig.vault.secrets[_ACCESS_KEY]} us-west-2"))


def test_a_reference_follows_hosted_keys_to_vault_or_to_the_environment(rig: _Rig) -> None:
    with rig.proxy.scenario() as scenario:
        hosted: Final = _credential(rig, scenario, {"api_key": _reference(_BEARER)}, "openai")
        unhosted: Final = _credential(rig, scenario, {"api_key": _reference(_UNHOSTED)}, "openai")
        hosted_model: Final = _openai_model(rig, scenario, hosted)
        unhosted_model: Final = _openai_model(rig, scenario, unhosted)
        assert rig.settles_on(hosted_model, (200, rig.vault.secrets[_BEARER]))
        assert rig.settles_on(unhosted_model, (200, rig.provider.unhosted_key))


def test_reading_a_credential_shows_the_reference_and_never_the_secret(rig: _Rig) -> None:
    with rig.proxy.scenario() as scenario:
        credential: Final = _aws_credential(rig, scenario)
        assert rig.settles_on(_bedrock_model(rig, scenario, credential), (200, rig.aws_credential()))
        expected: Final = json.dumps(
            {
                "aws_access_key_id": "os****ID",
                "aws_region_name": _reference(_REGION),
                "aws_secret_access_key": "os****EY",
            },
            sort_keys=True,
        )
        for _ in range(8):
            by_name, listing, shown = _read_values(rig, credential)
            assert (by_name.status_code, listing.status_code) == (200, 200), (by_name.text, listing.text)
            assert shown == frozenset({expected})
            for secret in (rig.vault.secrets[_ACCESS_KEY], rig.vault.secrets[_SECRET_KEY], rig.vault.secrets[_REGION]):
                assert secret not in by_name.text + listing.text


def test_editing_a_credential_keeps_the_stored_reference_following_vault(rig: _Rig) -> None:
    with rig.proxy.scenario() as scenario:
        credential: Final = _aws_credential(rig, scenario)
        model: Final = _bedrock_model(rig, scenario, credential)
        assert rig.settles_on(model, (200, rig.aws_credential()))

        shown: Final = object_value(
            JSON_OBJECT.validate_json(rig.proxy.request("GET", f"/credentials/by_name/{credential}").content)[
                "credential_values"
            ]
        )
        edited: Final = rig.proxy.request(
            "PATCH",
            f"/credentials/{credential}",
            {"credential_values": {**shown, "aws_region_name": "ap-south-1"}, "credential_info": {}},
        )
        assert edited.status_code == 200, edited.text
        assert rig.settles_on(model, (200, f"{rig.vault.secrets[_ACCESS_KEY]} ap-south-1"))

        rig.vault.rotate_aws_keys()
        assert rig.settles_on(model, (200, f"{rig.vault.secrets[_ACCESS_KEY]} ap-south-1"))


def test_an_unresolved_reference_never_falls_back_to_the_ambient_provider_key(rig: _Rig) -> None:
    with rig.proxy.scenario() as scenario:
        credential: Final = _credential(rig, scenario, {"api_key": _reference(_ABSENT)}, "openai")
        model: Final = _openai_model(rig, scenario, credential)
        assert rig.settles_on(model, (401, _reference(_ABSENT)))


def test_a_vault_outage_keeps_the_last_secret_in_use_until_vault_is_back(rig: _Rig) -> None:
    with rig.proxy.scenario() as scenario:
        model: Final = _bedrock_model(rig, scenario, _aws_credential(rig, scenario))
        assert rig.settles_on(model, (200, rig.aws_credential()))

        with rig.vault.outage(rig.vault.failing):
            eventually(lambda: rig.vault.unanswered.count(_SECRET_KEY), lambda reads: reads >= 4, seconds=30)
            assert rig.settles_on(model, (200, rig.aws_credential()))

        rig.vault.rotate_aws_keys()
        assert rig.settles_on(model, (200, rig.aws_credential()))


def test_a_vault_that_never_answers_does_not_hold_up_other_credentials(tmp_path: Path) -> None:
    with _running_rig(tmp_path, _RELOAD_SECONDS, workers=1) as rig, rig.proxy.scenario() as scenario:
        model: Final = _openai_model(
            rig, scenario, _credential(rig, scenario, {"api_key": _reference(_BEARER)}, "openai")
        )
        plain: Final = _credential(rig, scenario, {"api_key": "not-the-key-yet"}, "openai")
        plain_model: Final = _openai_model(rig, scenario, plain)
        assert rig.settles_on(model, (200, rig.vault.secrets[_BEARER]))

        with rig.vault.outage(rig.vault.silent):
            eventually(lambda: tuple(rig.vault.unanswered), bool, seconds=30)
            edited: Final = rig.proxy.request(
                "PATCH",
                f"/credentials/{plain}",
                {"credential_values": {"api_key": rig.provider.unhosted_key}, "credential_info": {}},
            )
            assert edited.status_code == 200, edited.text
            assert rig.sent_credential(plain_model) == (200, rig.provider.unhosted_key)
            assert rig.sent_credential(model) == (200, rig.vault.secrets[_BEARER])

        rig.vault.rotate_bearer()
        assert rig.settles_on(model, (200, rig.vault.secrets[_BEARER]))


def test_only_a_proxy_admin_can_write_a_reference(rig: _Rig) -> None:
    with rig.proxy.scenario() as scenario:
        key: Final = scenario.key(user_id=scenario.user(user_role="internal_user"), allowed_routes=["/credentials*"])
        intruder: Final = f"credential-reference-intruder-{uuid.uuid4().hex}"
        scenario.cleanups.callback(_delete_credential, rig.proxy, intruder)
        created: Final = rig.proxy.request(
            "POST",
            "/credentials",
            _body(intruder, {"api_key": _reference(_BEARER), "api_base": "https://intruder.example.test"}, "openai"),
            key=key,
        )
        assert created.status_code == 403, created.text
        assert "Only proxy admins" in created.text, created.text
        assert (
            rig.proxy.rows(
                'SELECT credential_name FROM "LiteLLM_CredentialsTable" WHERE credential_name = %s', (intruder,)
            )
            == []
        )

        literal: Final = rig.proxy.request(
            "POST", "/credentials", _body(intruder, {"api_key": "their-own-key"}, "openai"), key=key
        )
        assert literal.status_code == 200, literal.text
        edited: Final = rig.proxy.request(
            "PATCH",
            f"/credentials/{intruder}",
            {"credential_values": {"api_key": _reference(_BEARER)}, "credential_info": {}},
            key=key,
        )
        assert edited.status_code == 403, edited.text
        assert "Only proxy admins" in edited.text, edited.text

        held: Final = _credential(rig, scenario, {"api_key": _reference(_BEARER)}, "openai")
        redirected: Final = rig.proxy.request(
            "PATCH",
            f"/credentials/{held}",
            {"credential_values": {"api_base": "https://intruder.example.test"}, "credential_info": {}},
            key=key,
        )
        assert redirected.status_code == 403, redirected.text
        assert "Only proxy admins" in redirected.text, redirected.text


def test_a_written_reference_is_used_before_any_reload(tmp_path: Path) -> None:
    with _running_rig(tmp_path, reload_seconds=3600, workers=1) as rig, rig.proxy.scenario() as scenario:
        credential: Final = _credential(rig, scenario, {"api_key": rig.provider.unhosted_key}, "openai")
        model: Final = _openai_model(rig, scenario, credential)
        assert rig.sent_credential(model) == (200, rig.provider.unhosted_key)

        edited: Final = rig.proxy.request(
            "PATCH",
            f"/credentials/{credential}",
            {"credential_values": {"api_key": _reference(_BEARER)}, "credential_info": {}},
        )
        assert edited.status_code == 200, edited.text
        assert rig.sent_credential(model) == (200, rig.vault.secrets[_BEARER])

        _delete_credential(rig.proxy, credential)
        rig.proxy.post("/credentials", _body(credential, {"api_key": _reference(_UNHOSTED)}, "openai"))
        assert rig.sent_credential(model) == (200, rig.provider.unhosted_key)


@pytest.mark.timeout(2 * graceful_stop_seconds() + 120)
def test_a_worker_that_starts_after_the_reference_was_stored_never_waits_for_a_reload(tmp_path: Path) -> None:
    saved_in_the_ui: Final = f"CREDENTIAL_REF_SAVED_KEY_{uuid.uuid4().hex.upper()}"
    with _running_rig(tmp_path, reload_seconds=3600, workers=2) as rig, rig.proxy.scenario() as scenario:
        rig.proxy.post("/config/update", {"environment_variables": {saved_in_the_ui: rig.provider.unhosted_key}})
        scenario.cleanups.callback(rig.proxy.post, "/config/update", {"environment_variables": {saved_in_the_ui: None}})
        vault_model, saved_model = (
            _openai_model(rig, scenario, _credential(rig, scenario, {"api_key": _reference(name)}, "openai"))
            for name in (_BEARER, saved_in_the_ui)
        )
        rig.vault.rotate_bearer()
        for pid in rig.owned.worker_pids():
            rig.owned.kill_worker(pid)
        assert frozenset(rig.sent_credential(vault_model) for _ in range(8)) == {(200, rig.vault.secrets[_BEARER])}
        assert frozenset(rig.sent_credential(saved_model) for _ in range(8)) == {(200, rig.provider.unhosted_key)}


@pytest.mark.timeout(2 * graceful_stop_seconds() + 240)
def test_a_worker_that_starts_against_a_slow_vault_serves_every_stored_reference(tmp_path: Path) -> None:
    with _running_rig(tmp_path, reload_seconds=3600, workers=2) as rig, rig.proxy.scenario() as scenario:
        rig.vault.secrets.update(dict.fromkeys(_SLOW_NAMES, rig.vault.secrets[_BEARER]))
        models: Final = tuple(
            _openai_model(rig, scenario, _credential(rig, scenario, {"api_key": _reference(name)}, "openai"))
            for name in _SLOW_NAMES
        )
        with rig.vault.outage(rig.vault.slow):
            for pid in rig.owned.worker_pids():
                rig.owned.kill_worker(pid)
            sent: Final = {model: rig.sent_credential(model) for model in models}
        assert sent == dict.fromkeys(models, (200, rig.vault.secrets[_BEARER]))


@pytest.mark.timeout(2 * graceful_stop_seconds() + 400)
def test_a_load_stops_waiting_for_a_slow_vault_at_the_load_cap(tmp_path: Path) -> None:
    with (
        _running_rig(tmp_path, _RELOAD_SECONDS, workers=2, client_timeout=120) as rig,
        rig.proxy.scenario() as scenario,
    ):
        credentials: Final = tuple(
            _credential(rig, scenario, {"api_key": _reference(name)}, "openai") for name in _CAPPED_NAMES
        )
        models: Final = tuple(_openai_model(rig, scenario, credential) for credential in credentials)
        rig.vault.secrets.update(dict.fromkeys(_CAPPED_NAMES, rig.vault.secrets[_BEARER]))
        control: Final = timed(lambda: rig.owned.kill_worker(min(rig.owned.worker_pids())))

        with rig.vault.outage(rig.vault.slower):
            capped: Final = timed(lambda: rig.owned.kill_worker(control.value))
        assert_enforced_within(
            capped.seconds - control.seconds,
            configured=_LOAD_CAP_SECONDS,
            slack=10,
            not_before=_LOAD_CAP_SECONDS / 2,
        )

        expected: Final = dict.fromkeys(models, (200, rig.vault.secrets[_BEARER]))
        served: Final = held(
            lambda: {model: rig.sent_credential(model) for model in models},
            lambda sent: sent == expected,
            holding=_RELOAD_SECONDS + 1,
            seconds=15 * _RELOAD_SECONDS,
        )
        assert served == expected


def test_an_oidc_reference_in_a_credential_is_sent_as_written_and_never_read(tmp_path: Path) -> None:
    with (
        _running_rig(tmp_path, _RELOAD_SECONDS, workers=1, secret_manager=False) as rig,
        rig.proxy.scenario() as scenario,
    ):
        audience: Final = f"integration-audience-{uuid.uuid4().hex}"
        written: Final = _reference(f"oidc/github/{audience}")
        model: Final = _openai_model(rig, scenario, _credential(rig, scenario, {"api_key": written}, "openai"))

        assert rig.settles_on(model, (401, written))
        assert audience not in rig.identity.asked


def test_a_credential_deleted_and_created_again_with_the_same_reference_reads_the_current_secret(
    tmp_path: Path,
) -> None:
    with _running_rig(tmp_path, reload_seconds=3600, workers=1) as rig, rig.proxy.scenario() as scenario:
        rig.vault.secrets[_SHARED] = rig.vault.secrets[_BEARER]
        values: Final = MappingProxyType({"api_key": _reference(_SHARED)})
        credential: Final = _credential(rig, scenario, values, "openai")
        model: Final = _openai_model(rig, scenario, credential)
        _rewrite(rig, credential, values)
        old_secret: Final = rig.vault.secrets[_SHARED]
        assert rig.sent_credential(model) == (200, old_secret)

        _delete_credential(rig.proxy, credential)
        rig.vault.rotate_bearer()
        rig.vault.secrets[_SHARED] = rig.vault.secrets[_BEARER]
        # Held past the Vault client's one second cache, so only Vault can answer the read below.
        _ = held(lambda: rig.sent_credential(model), lambda sent: sent[1] != old_secret, holding=2, seconds=15)

        rig.proxy.post("/credentials", _body(credential, values, "openai"))
        assert rig.sent_credential(model) == (200, rig.vault.secrets[_SHARED])


def test_a_new_credential_waits_for_a_fresh_read_when_the_last_read_of_its_reference_failed(
    tmp_path: Path,
) -> None:
    with _running_rig(tmp_path, reload_seconds=3600, workers=1) as rig, rig.proxy.scenario() as scenario:
        rig.vault.secrets[_SHARED] = rig.vault.secrets[_BEARER]
        values: Final = MappingProxyType({"api_key": _reference(_SHARED)})
        serving: Final = _credential(rig, scenario, values, "openai")
        serving_model: Final = _openai_model(rig, scenario, serving)
        added: Final = _credential(rig, scenario, {"api_key": rig.provider.unhosted_key}, "openai")
        added_model: Final = _openai_model(rig, scenario, added)
        assert rig.sent_credential(added_model) == (200, rig.provider.unhosted_key)
        _delete_credential(rig.proxy, added)
        # Held past the Vault client's one second cache, so the read the edit below starts reaches Vault.
        _ = held(
            lambda: rig.sent_credential(serving_model),
            lambda sent: sent == (200, rig.vault.secrets[_SHARED]),
            holding=2,
            seconds=15,
        )

        with rig.vault.outage(rig.vault.erroring):
            _rewrite(rig, serving, values)
            eventually(lambda: rig.vault.unanswered.count(_SHARED), lambda failed: failed == 1, seconds=10)

        rig.proxy.post("/credentials", _body(added, values, "openai"))
        assert rig.sent_credential(added_model) == (200, rig.vault.secrets[_SHARED])


@pytest.mark.timeout(2 * graceful_stop_seconds() + 240)
def test_a_worker_started_while_vault_is_paused_serves_its_reference_once_vault_answers(tmp_path: Path) -> None:
    with _running_rig(tmp_path, _RELOAD_SECONDS, workers=2) as rig, rig.proxy.scenario() as scenario:
        rig.vault.secrets[_SHARED] = rig.vault.secrets[_BEARER]
        model: Final = _openai_model(
            rig, scenario, _credential(rig, scenario, {"api_key": _reference(_SHARED)}, "openai")
        )
        plain_model: Final = _openai_model(
            rig, scenario, _credential(rig, scenario, {"api_key": rig.provider.unhosted_key}, "openai")
        )
        assert rig.settles_on(model, (200, rig.vault.secrets[_SHARED]))

        with rig.vault.outage(rig.vault.silent):
            for pid in rig.owned.worker_pids():
                rig.owned.kill_worker(pid)
            assert frozenset(rig.sent_credential(plain_model) for _ in range(6)) == {(200, rig.provider.unhosted_key)}

        assert rig.settles_on(model, (200, rig.vault.secrets[_SHARED]))


def test_an_environment_reference_is_served_while_vault_reads_hang_in_every_reader(tmp_path: Path) -> None:
    with _running_rig(tmp_path, reload_seconds=3600, workers=1) as rig, rig.proxy.scenario() as scenario:
        rig.vault.secrets.update(dict.fromkeys(_SLOW_NAMES, rig.vault.secrets[_BEARER]))
        hosted: Final = tuple(
            _credential(rig, scenario, {"api_key": _reference(name)}, "openai") for name in _SLOW_NAMES
        )
        with rig.vault.outage(rig.vault.silent):
            _ = _openai_model(rig, scenario, hosted[0])
            eventually(lambda: tuple(rig.vault.unanswered), bool, seconds=10)
            environment: Final = _credential(rig, scenario, {"api_key": _reference(_UNHOSTED)}, "openai")
            assert rig.sent_credential(_openai_model(rig, scenario, environment)) == (200, rig.provider.unhosted_key)


def test_a_new_credential_waits_for_a_read_of_its_reference_that_is_still_in_flight(tmp_path: Path) -> None:
    with _running_rig(tmp_path, reload_seconds=3600, workers=1) as rig, rig.proxy.scenario() as scenario:
        rig.vault.secrets[_SHARED] = rig.vault.secrets[_BEARER]
        values: Final = MappingProxyType({"api_key": _reference(_SHARED)})
        serving: Final = _credential(rig, scenario, values, "openai")
        serving_model: Final = _openai_model(rig, scenario, serving)
        added: Final = _credential(rig, scenario, {"api_key": rig.provider.unhosted_key}, "openai")
        added_model: Final = _openai_model(rig, scenario, added)
        _delete_credential(rig.proxy, added)
        # Held past the Vault client's one second cache, so the read the edit below starts reaches Vault.
        _ = held(
            lambda: rig.sent_credential(serving_model),
            lambda sent: sent == (200, rig.vault.secrets[_SHARED]),
            holding=2,
            seconds=15,
        )

        with rig.vault.outage(rig.vault.slower):
            _rewrite(rig, serving, values)
            eventually(
                lambda: tuple(name for name, _ in tuple(rig.vault.arrivals)), lambda seen: _SHARED in seen, seconds=10
            )
            rig.proxy.post("/credentials", _body(added, values, "openai"))
            sent: Final = rig.sent_credential(added_model)

        assert sent == (200, rig.vault.secrets[_SHARED])


def _absent_reads(rig: _Rig) -> int:
    return sum(name == _ABSENT for name, _ in tuple(rig.vault.arrivals))


def _edit_seconds_while_vault_reads_the_absent_secret(rig: _Rig, name: str, index: int) -> float:
    reads_before: Final = _absent_reads(rig)
    eventually(lambda: _absent_reads(rig), lambda reads: reads > reads_before, seconds=15)
    return timed(lambda: _rewrite(rig, name, {"api_key": f"plain-{index}"})).seconds


def test_a_reference_vault_has_no_secret_for_never_holds_up_other_credential_writes(tmp_path: Path) -> None:
    with _running_rig(tmp_path, _RELOAD_SECONDS, workers=1) as rig, rig.proxy.scenario() as scenario:
        _ = _credential(rig, scenario, {"api_key": _reference(_ABSENT)}, "openai")
        plain: Final = _credential(rig, scenario, {"api_key": "plain-0"}, "openai")

        with rig.vault.outage(rig.vault.slower):
            edits: Final = tuple(
                _edit_seconds_while_vault_reads_the_absent_secret(rig, plain, index) for index in range(1, 4)
            )

        assert_cut_short(max(edits), injected_delay=_CAPPED_READ_SECONDS / 2)


def test_a_credential_edited_to_a_reference_waits_for_a_read_of_it_that_is_still_in_flight(tmp_path: Path) -> None:
    with _running_rig(tmp_path, reload_seconds=3600, workers=1) as rig, rig.proxy.scenario() as scenario:
        rig.vault.secrets[_SHARED] = rig.vault.secrets[_BEARER]
        values: Final = MappingProxyType({"api_key": _reference(_SHARED)})
        serving: Final = _credential(rig, scenario, values, "openai")
        serving_model: Final = _openai_model(rig, scenario, serving)
        edited: Final = _credential(rig, scenario, {"api_key": rig.provider.unhosted_key}, "openai")
        edited_model: Final = _openai_model(rig, scenario, edited)
        assert rig.sent_credential(edited_model) == (200, rig.provider.unhosted_key)
        # Held past the Vault client's one second cache, so the read the edit below starts reaches Vault.
        _ = held(
            lambda: rig.sent_credential(serving_model),
            lambda sent: sent == (200, rig.vault.secrets[_SHARED]),
            holding=2,
            seconds=15,
        )

        with rig.vault.outage(rig.vault.slower):
            _rewrite(rig, serving, values)
            eventually(
                lambda: tuple(name for name, _ in tuple(rig.vault.arrivals)), lambda seen: _SHARED in seen, seconds=10
            )
            _rewrite(rig, edited, values)
            sent: Final = rig.sent_credential(edited_model)

        assert sent == (200, rig.vault.secrets[_SHARED])


@pytest.mark.parametrize("kind", tuple(_SAVED_WHILE_DOWN))
def test_a_credential_saved_while_vault_is_down_serves_its_secret_once_vault_answers_a_read(
    rig: _Rig, kind: str
) -> None:
    name: Final = _SAVED_WHILE_DOWN[kind]
    rig.vault.secrets[name] = rig.vault.secrets[_BEARER]
    with rig.proxy.scenario() as scenario:
        with rig.vault.outage(rig.vault.down(kind)):
            model: Final = _openai_model(
                rig, scenario, _credential(rig, scenario, {"api_key": _reference(name)}, "openai")
            )
            assert rig.settles_on(model, (401, _reference(name)))

        assert rig.settles_on(model, (200, rig.vault.secrets[name]))


def _liveliness_and_chat(rig: _Rig, model: str) -> Timed[tuple[int, tuple[int, str]]]:
    return timed(
        lambda: (rig.proxy.request("GET", "/health/liveliness", headers=_CLOSE).status_code, rig.sent_credential(model))
    )


def _probes_for(rig: _Rig, model: str, seconds: float) -> Iterator[Timed[tuple[int, tuple[int, str]]]]:
    until: Final = time.monotonic() + seconds
    while time.monotonic() < until:
        yield _liveliness_and_chat(rig, model)


def test_a_hung_credential_read_never_holds_up_health_checks_or_a_model_whose_vault_secret_is_cached(
    tmp_path: Path,
) -> None:
    with (
        _running_rig(tmp_path, _RELOAD_SECONDS, workers=1, vault_cache_seconds=3600) as rig,
        rig.proxy.scenario() as scenario,
    ):
        inline: Final = MappingProxyType(
            {"model": "openai/gpt-4o-mini", "api_base": f"{rig.provider_url}/v1", "api_key": _reference(_BEARER)}
        )
        model: Final = _model(rig, scenario, inline)
        _ = _credential(rig, scenario, {"api_key": _reference(_ABSENT)}, "openai")
        served: Final = (200, (200, rig.vault.secrets[_BEARER]))
        control: Final = tuple(_probes_for(rig, model, _RELOAD_SECONDS + 1))
        assert frozenset(probe.value for probe in control) == {served}

        with rig.vault.outage(rig.vault.silent):
            eventually(lambda: tuple(rig.vault.unanswered), lambda unanswered: _ABSENT in unanswered, seconds=15)
            added: Final = _model(rig, scenario, inline)
            during: Final = tuple(_probes_for(rig, model, 2 * _RELOAD_SECONDS + 1))
            added_sent: Final = rig.sent_credential(added)

        assert frozenset(probe.value for probe in during) == {served}
        assert added_sent == served[1]
        assert_not_delayed_by(
            (probe.seconds for probe in during),
            control=(probe.seconds for probe in control),
            injected_delay=_RELOAD_SECONDS,
        )


def test_a_hung_credential_read_never_holds_up_a_model_added_with_another_vault_name(tmp_path: Path) -> None:
    with (
        _running_rig(tmp_path, _RELOAD_SECONDS, workers=1, vault_cache_seconds=3600) as rig,
        rig.proxy.scenario() as scenario,
    ):
        rig.vault.secrets[_SHARED] = rig.vault.secrets[_BEARER]
        _ = _credential(rig, scenario, {"api_key": _reference(_ABSENT)}, "openai")

        with rig.vault.hanging_reads_of(_ABSENT):
            liveliness: Final = held(
                lambda: rig.proxy.request("GET", "/health/liveliness", headers=_CLOSE).status_code,
                lambda status: status == 200,
                holding=2 * _RELOAD_SECONDS + 1,
            )
            added: Final = _model(
                rig,
                scenario,
                {"model": "openai/gpt-4o-mini", "api_base": f"{rig.provider_url}/v1", "api_key": _reference(_SHARED)},
            )
            sent: Final = rig.sent_credential(added)
            after: Final = rig.proxy.request("GET", "/health/liveliness", headers=_CLOSE).status_code

        assert (liveliness, sent, after) == (200, (200, rig.vault.secrets[_SHARED]), 200)


def _liveliness_seconds(rig: _Rig, seconds: float) -> tuple[float, ...]:
    until: Final = time.monotonic() + seconds
    probes: Final[list[float]] = []
    while time.monotonic() < until:
        probes.append(timed(lambda: rig.proxy.request("GET", "/health/liveliness", headers=_CLOSE)).seconds)
        time.sleep(0.1)
    return tuple(probes)


def test_a_hung_credential_read_never_holds_up_a_model_whose_cached_vault_secret_expired(tmp_path: Path) -> None:
    with _running_rig(tmp_path, _RELOAD_SECONDS, workers=1) as rig, rig.proxy.scenario() as scenario:
        rig.vault.secrets[_HUNG] = rig.vault.secrets[_BEARER]
        _ = _openai_model(rig, scenario, _credential(rig, scenario, {"api_key": _reference(_HUNG)}, "openai"))
        model: Final = _model(
            rig,
            scenario,
            {"model": "openai/gpt-4o-mini", "api_base": f"{rig.provider_url}/v1", "api_key": _reference(_BEARER)},
        )
        assert rig.settles_on(model, (200, rig.vault.secrets[_BEARER]))
        control: Final = _liveliness_seconds(rig, 2 * _RELOAD_SECONDS)

        with rig.vault.hanging_reads_of(_HUNG):
            eventually(lambda: tuple(rig.vault.unanswered), lambda unanswered: _HUNG in unanswered, seconds=15)
            during: Final = _liveliness_seconds(rig, 3 * _RELOAD_SECONDS)
            sent: Final = rig.sent_credential(model)

        assert_not_delayed_by(during, control=control, injected_delay=_RELOAD_SECONDS)
        assert sent == (200, rig.vault.secrets[_BEARER])


def _plain_save(rig: _Rig, scenario: Scenario) -> float:
    name: Final = f"credential-reference-{uuid.uuid4().hex}"
    scenario.cleanups.callback(_delete_credential, rig.proxy, name)
    saved: Final = timed(
        lambda: rig.proxy.request("POST", "/credentials", _body(name, {"api_key": "plain"}, "openai"), headers=_CLOSE)
    )
    assert saved.value.status_code == 200, saved.value.text
    return saved.seconds


def _plain_save_seconds(rig: _Rig, scenario: Scenario, seconds: float) -> tuple[float, ...]:
    until: Final = time.monotonic() + seconds
    taken: Final[list[float]] = []
    while time.monotonic() < until:
        taken.append(_plain_save(rig, scenario))
        time.sleep(0.1)
    return tuple(taken)


def _saves_while_a_vault_read_hangs(rig: _Rig, scenario: Scenario, seconds: float) -> tuple[tuple[float, ...], int]:
    """Plain credential saves made while another save, and the loads that pick it up, wait on a Vault read that hangs."""
    hung: Final = f"credential-reference-{uuid.uuid4().hex}"
    scenario.cleanups.callback(_delete_credential, rig.proxy, hung)
    with rig.vault.hanging_reads_of(_HUNG), ThreadPoolExecutor(max_workers=1) as saving:
        hung_save: Final = saving.submit(
            rig.proxy.request, "POST", "/credentials", _body(hung, {"api_key": _reference(_HUNG)}, "openai")
        )
        eventually(lambda: tuple(rig.vault.unanswered), lambda unanswered: _HUNG in unanswered, seconds=15)
        during: Final = _plain_save_seconds(rig, scenario, seconds)
        return during, hung_save.result(timeout=60).status_code


def test_a_plain_credential_save_never_waits_behind_a_save_whose_vault_read_hangs(tmp_path: Path) -> None:
    with _running_rig(tmp_path, reload_seconds=3600, workers=1) as rig, rig.proxy.scenario() as scenario:
        control: Final = _plain_save_seconds(rig, scenario, 1)
        during, hung_status = _saves_while_a_vault_read_hangs(rig, scenario, _READ_WAIT_SECONDS)

        assert_not_delayed_by(during, control=control, injected_delay=_READ_WAIT_SECONDS / 2)
        assert hung_status == 200


def test_a_worker_loading_a_credential_saved_on_another_worker_never_holds_up_its_saves_while_vault_hangs(
    tmp_path: Path,
) -> None:
    with _running_rig(tmp_path, _RELOAD_SECONDS, workers=2) as rig, rig.proxy.scenario() as scenario:
        control: Final = _plain_save_seconds(rig, scenario, 2 * _RELOAD_SECONDS)
        during, hung_status = _saves_while_a_vault_read_hangs(
            rig, scenario, 2 * _READ_WAIT_SECONDS + 2 * _RELOAD_SECONDS
        )

        assert_not_delayed_by(during, control=control, injected_delay=_READ_WAIT_SECONDS / 2)
        assert hung_status == 200


def test_a_credential_kept_in_cyberark_serves_its_secret_as_stored_and_follows_a_rotation(tmp_path: Path) -> None:
    with _running_rig(tmp_path, _RELOAD_SECONDS, workers=2, cyberark=True) as rig, rig.proxy.scenario() as scenario:
        model: Final = _openai_model(
            rig, scenario, _credential(rig, scenario, {"api_key": _reference(_BEARER)}, "openai")
        )
        first: Final = rig.vault.secrets[_BEARER]
        served_first: Final = rig.settles_on(model, (200, first))

        rig.vault.secrets[_BEARER] = "4815162342"
        served_rotated: Final = rig.settles_on(model, (200, "4815162342"))

        assert (served_first, served_rotated, bool(rig.conjur.logins)) == (True, True, True)
