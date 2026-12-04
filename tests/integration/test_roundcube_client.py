"""Integration tests for RoundcubeClient against MockRoundcubeServer."""

from __future__ import annotations

import pytest

from roundcube_managesieve_bridge.config import BridgeConfig
from roundcube_managesieve_bridge.roundcube.client import RoundcubeClient
from roundcube_managesieve_bridge.roundcube.errors import (
    RawEditorDisabledError,
    RoundcubeAuthError,
    RoundcubeUpstreamSieveError,
    ScriptActiveError,
    ScriptAlreadyExistsError,
    ScriptNotFoundError,
    SieveSyntaxError,
)
from roundcube_managesieve_bridge.roundcube.models import ScriptSet
from roundcube_managesieve_bridge.security import SecretCredentials
from tests.fixtures.mock_roundcube import MockRoundcubeServer


def _make_client(
    mock: MockRoundcubeServer,
    url: str = "https://roundcube.example.test",
) -> RoundcubeClient:
    cfg = BridgeConfig(roundcube_url=url, allow_insecure_upstream_http=True)
    return RoundcubeClient(cfg, transport=mock.make_transport())


def _alice_creds() -> SecretCredentials:
    return SecretCredentials(
        username="alice@example.test",
        password_bytes=bytearray(b"alice-pass"),
    )


async def test_auth_and_secure_urls_lifecycle() -> None:
    mock = MockRoundcubeServer(use_secure_urls=True, required_host="mail.local")
    client = RoundcubeClient(
        BridgeConfig(
            roundcube_url="https://roundcube.example.test",
            roundcube_host="mail.local",
        ),
        transport=mock.make_transport(),
    )
    try:
        await client.authenticate(_alice_creds())
        assert await client.list_scripts() == []

        valid_script = 'require ["fileinto"];\nfileinto "INBOX";\n'
        await client.put_script("main", valid_script)
        assert await client.list_scripts() == [ScriptSet("main", False)]

        assert await client.get_script("main") == valid_script
        await client.set_active("main")
        assert await client.list_scripts() == [ScriptSet("main", True)]

        # Active script cannot be deleted
        with pytest.raises(ScriptActiveError):
            await client.delete_script("main")
        assert await client.list_scripts() == [ScriptSet("main", True)]

        # Rename active script preserves active status
        await client.rename_script("main", "primary")
        assert await client.list_scripts() == [ScriptSet("primary", True)]

        # Deactivate all and delete
        await client.set_active("")
        assert await client.list_scripts() == [ScriptSet("primary", False)]
        await client.delete_script("primary")
        assert await client.list_scripts() == []
    finally:
        await client.logout()


async def test_put_script_rollback_and_check_script() -> None:
    mock = MockRoundcubeServer()
    client = _make_client(mock)
    try:
        await client.authenticate(_alice_creds())

        # Invalid syntax on new script must roll back cleanly
        with pytest.raises(SieveSyntaxError):
            await client.put_script("bad", "this is not valid sieve;")
        assert await client.list_scripts() == []

        # CHECKSCRIPT valid & invalid leaves zero temp scripts
        await client.check_script('require ["reject"];\nreject "nope";\n')
        assert await client.list_scripts() == []

        with pytest.raises(SieveSyntaxError):
            await client.check_script("invalid sieve syntax;")
        assert await client.list_scripts() == []
    finally:
        await client.logout()


async def test_transparent_relogin_on_session_expiry() -> None:
    mock = MockRoundcubeServer()
    client = _make_client(mock)
    try:
        await client.authenticate(_alice_creds())
        await client.put_script("s1", 'require ["fileinto"];\n')

        mock.expire_all_sessions()
        # Next operation should transparently re-authenticate and succeed
        sets = await client.list_scripts()
        assert sets == [ScriptSet("s1", False)]
    finally:
        await client.logout()


async def test_error_conditions_and_fallback_download() -> None:
    mock = MockRoundcubeServer(disabled_actions=["download_set"])
    mock.scripts["alice@example.test"]["saved"] = 'require ["copy"];\n'
    client = _make_client(mock)
    try:
        await client.authenticate(_alice_creds())
        body = await client.get_script("saved")
        assert body == 'require ["copy"];\n'

        with pytest.raises(ScriptNotFoundError):
            await client.get_script("missing")

        with pytest.raises(ScriptAlreadyExistsError):
            await client.rename_script("saved", "saved")

        exts = await client.probe_extensions()
        assert {"fileinto", "reject", "vacation"}.issubset(exts)
    finally:
        await client.logout()


async def test_bad_credentials_and_fault_flags() -> None:
    mock = MockRoundcubeServer()
    client = _make_client(mock)
    try:
        bad = SecretCredentials("alice@example.test", bytearray(b"wrong"))
        with pytest.raises(RoundcubeAuthError):
            await client.authenticate(bad)
    finally:
        await client.close()

    mock_err = MockRoundcubeServer(filter_conn_error=True)
    client_err = _make_client(mock_err)
    try:
        with pytest.raises(RoundcubeUpstreamSieveError):
            await client_err.authenticate(_alice_creds())
    finally:
        await client_err.close()

    mock_noraw = MockRoundcubeServer(raw_sieve_editor=False)
    client_noraw = _make_client(mock_noraw)
    try:
        await client_noraw.authenticate(_alice_creds())
        with pytest.raises(RawEditorDisabledError):
            await client_noraw.put_script("s1", 'require ["fileinto"];\n')
    finally:
        await client_noraw.close()
