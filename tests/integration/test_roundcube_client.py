"""Integration tests for RoundcubeClient against MockRoundcubeServer."""

from __future__ import annotations

import httpx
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
    cfg_disabled = BridgeConfig(
        roundcube_url=mock_noraw.base_url,
        raw_editor_fallback="disabled",
    )
    client_noraw = RoundcubeClient(
        cfg_disabled, transport=mock_noraw.make_transport()
    )
    try:
        await client_noraw.authenticate(_alice_creds())
        with pytest.raises(RawEditorDisabledError):
            await client_noraw.put_script("s1", 'require ["fileinto"];\n')
        with pytest.raises(RawEditorDisabledError):
            await client_noraw.check_script('require ["fileinto"];\n')
    finally:
        await client_noraw.close()


async def test_client_validation_and_missing_targets() -> None:
    mock = MockRoundcubeServer(disabled_actions=["new_set"])
    client = _make_client(mock)
    try:
        await client.authenticate(_alice_creds())
        with pytest.raises(ScriptNotFoundError):
            await client.set_active("missing")
        with pytest.raises(ScriptNotFoundError):
            await client.delete_script("missing")
        with pytest.raises(ScriptNotFoundError):
            await client.rename_script("missing", "new")
        with pytest.raises(Exception, match="disabled"):
            await client.check_script('require ["fileinto"];\n')
        with pytest.raises(Exception, match="length"):
            await client.have_space("", 10)
        with pytest.raises(Exception, match="size"):
            await client.have_space("ok", -1)
    finally:
        await client.close()


async def test_client_http_error_and_redirect_branches() -> None:
    def err_handler(request: httpx.Request) -> httpx.Response:
        if "login" in str(request.url) and request.method == "GET":
            return httpx.Response(500, text="Server Error")
        return httpx.Response(500, text="Server Error")

    client = RoundcubeClient(
        BridgeConfig(roundcube_url="https://roundcube.example.test"),
        transport=httpx.MockTransport(err_handler),
    )
    try:
        with pytest.raises(Exception, match="login page"):
            await client.authenticate(_alice_creds())
    finally:
        await client.close()

    def mid_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "_task=login" in url and request.method == "GET":
            return httpx.Response(
                200,
                text='<form><input name="_token" value="t1"></form>',
                headers={"Set-Cookie": "roundcube_sessid=s1; Path=/"},
            )
        if "_task=login" in url and request.method == "POST":
            return httpx.Response(302, headers={"Location": "/?_task=mail"})
        if "plugin.managesieve" in url and request.method == "GET":
            return httpx.Response(
                200,
                text='<script>rcmail.set_env({"request_token":"t2"});</script>',
            )
        if "_action=keep-alive" in url:
            return httpx.Response(500, text="Internal Error")
        if "_action=unauth" in url:
            return httpx.Response(401, text="Unauthorised")
        if "_action=plugin.managesieve" in url and request.method == "POST":
            return httpx.Response(
                302, headers={"Location": "/?_task=login&_err=session"}
            )
        return httpx.Response(404)

    client2 = RoundcubeClient(
        BridgeConfig(roundcube_url="https://roundcube.example.test"),
        transport=httpx.MockTransport(mid_handler),
    )
    try:
        await client2.authenticate(_alice_creds())
        with pytest.raises(Exception, match="HTTP 500"):
            await client2.keep_alive()
        with pytest.raises(Exception, match="redirected to login"):
            await client2._post_json("plugin.managesieve", {})
        with pytest.raises(Exception, match="unauthorised"):
            await client2._get_html({"_action": "unauth"})
        with pytest.raises(Exception, match="rejected"):
            await client2._post_json("unauth", {})
        with pytest.raises(Exception, match="HTTP 404"):
            await client2._get_html({"_task": "settings"})
    finally:
        await client2.close()
