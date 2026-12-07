"""Integration tests for rule-based raw Sieve editor emulation."""

from __future__ import annotations

import pytest
from sievelib.managesieve import Client as SieveClient

from roundcube_managesieve_bridge.config import BridgeConfig
from roundcube_managesieve_bridge.roundcube.client import RoundcubeClient
from roundcube_managesieve_bridge.roundcube.errors import SieveSyntaxError
from roundcube_managesieve_bridge.security import SecretCredentials
from roundcube_managesieve_bridge.server import ManageSieveServer
from tests.fixtures.mock_roundcube import MockRoundcubeServer


def _creds() -> SecretCredentials:
    return SecretCredentials("alice@example.test", bytearray(b"alice-pass"))


async def test_emulation_put_check_get_and_capability_filtering() -> None:
    mock = MockRoundcubeServer(raw_sieve_editor=False)
    cfg = BridgeConfig(
        roundcube_url=mock.base_url,
        listen_host="127.0.0.1",
        listen_port=0,
        tls_mode="disabled",
        allow_insecure_auth=True,
    )
    server = ManageSieveServer(
        config=cfg,
        backend_factory=lambda c: RoundcubeClient(
            c, transport=mock.make_transport()
        ),
    )
    await server.start()
    try:
        import asyncio

        def _run_client() -> None:
            cli = SieveClient("127.0.0.1", server.bound_port)
            try:
                assert cli.connect("alice@example.test", "alice-pass")
                caps = cli.capability()
                assert caps is not None
                caps_text = (
                    caps.decode("utf-8")
                    if isinstance(caps, bytes)
                    else str(caps)
                )
                sieve_line = next(
                    (
                        ln
                        for ln in caps_text.splitlines()
                        if ln.startswith('"SIEVE"')
                    ),
                    "",
                )
                assert "fileinto" in sieve_line
                assert "include" not in sieve_line
                assert "mailbox" not in sieve_line

                script = (
                    'require ["fileinto"];\n'
                    "# rule:[Work]\n"
                    'if header :contains "Subject" "Work" {\n'
                    '  fileinto "Büro & Co";\n'
                    "}\n"
                    "else {\n"
                    "  keep;\n"
                    "}\n"
                )
                assert cli.checkscript(script) is True
                assert cli.putscript("main", script) is True
                assert cli.setactive("main") is True

                # Overwrite active script atomically
                updated = (
                    'require ["fileinto"];\n'
                    "# rule:[Updated]\n"
                    'if header :is "From" "boss@example.test" {\n'
                    '  fileinto "VIP";\n'
                    "}\n"
                )
                assert cli.putscript("main", updated) is True
                active, others = cli.listscripts()
                assert active == "main"
                assert others == []

                downloaded = cli.getscript("main")
                assert downloaded is not None
                assert 'fileinto "VIP";' in downloaded

                # Invalid construct rejected cleanly
                assert (
                    cli.checkscript('require ["include"]; include "x";')
                    is False
                )
            finally:
                cli.logout()

        await asyncio.to_thread(_run_client)
    finally:
        await server.stop()


async def test_emulation_in_place_sync_and_name_swap_collision() -> None:
    mock = MockRoundcubeServer(
        raw_sieve_editor=False,
        disabled_actions=["new_set", "delete_set"],
    )
    mock.scripts["alice@example.test"]["main"] = (
        'require ["fileinto"];\n'
        "# rule:[Alpha]\n"
        'if header :is "Subject" "a" { fileinto "A"; }\n'
        "# rule:[Beta]\n"
        'if header :is "Subject" "b" { fileinto "B"; }\n'
        "# rule:[Gamma]\n"
        'if header :is "Subject" "c" { fileinto "C"; }\n'
    )
    mock.active_scripts["alice@example.test"] = "main"

    cfg = BridgeConfig(roundcube_url=mock.base_url)
    client = RoundcubeClient(cfg, transport=mock.make_transport())
    try:
        await client.authenticate(_creds())
        # Swap Alpha <-> Beta and drop Gamma
        new_script = (
            'require ["fileinto"];\n'
            "# rule:[Beta]\n"
            'if header :is "Subject" "b2" { fileinto "B2"; }\n'
            "# rule:[Alpha]\n"
            'if header :is "Subject" "a2" { fileinto "A2"; }\n'
        )
        await client.put_script("main", new_script)
        stored = mock.scripts["alice@example.test"]["main"]
        assert "B2" in stored
        assert "A2" in stored
        assert "Gamma" not in stored
    finally:
        await client.close()


async def test_emulation_quota_fallback_to_in_place_sync() -> None:
    mock = MockRoundcubeServer(raw_sieve_editor=False, max_sets=1)
    mock.scripts["alice@example.test"]["main"] = (
        'require ["fileinto"];\n'
        "# rule:[Old]\n"
        'if header :is "Subject" "old" { fileinto "Old"; }\n'
    )
    mock.active_scripts["alice@example.test"] = "main"

    cfg = BridgeConfig(roundcube_url=mock.base_url)
    client = RoundcubeClient(cfg, transport=mock.make_transport())
    try:
        await client.authenticate(_creds())
        await client.put_script(
            "main",
            'require ["fileinto"];\n'
            "# rule:[New]\n"
            'if header :is "Subject" "new" { fileinto "New"; }\n',
        )
        assert "New" in mock.scripts["alice@example.test"]["main"]
        assert mock.active_scripts["alice@example.test"] == "main"
    finally:
        await client.close()


async def test_emulation_getscript_when_download_disabled() -> None:
    mock = MockRoundcubeServer(
        raw_sieve_editor=False,
        disabled_actions=["download_set"],
    )
    mock.scripts["alice@example.test"]["main"] = (
        'require ["fileinto"];\n'
        "# rule:[Office]\n"
        'if header :contains "Subject" "office" {\n'
        '\tfileinto "Büro & Co";\n'
        "}\n"
    )
    mock.active_scripts["alice@example.test"] = "main"

    cfg = BridgeConfig(roundcube_url=mock.base_url)
    client = RoundcubeClient(cfg, transport=mock.make_transport())
    try:
        await client.authenticate(_creds())
        reconstructed = await client.get_script("main")
        assert 'require ["fileinto"];' in reconstructed
        assert "# rule:[Office]" in reconstructed
        assert 'fileinto "Büro & Co";' in reconstructed
    finally:
        await client.close()


async def test_emulation_syntax_error_raises_sieve_syntax_error() -> None:
    mock = MockRoundcubeServer(raw_sieve_editor=False)
    cfg = BridgeConfig(roundcube_url=mock.base_url)
    client = RoundcubeClient(cfg, transport=mock.make_transport())
    try:
        await client.authenticate(_creds())
        with pytest.raises(SieveSyntaxError, match="line 2"):
            await client.put_script(
                "s1",
                'require ["fileinto"];\n'
                'if header :is "Subject" " a " { keep; }',
            )
    finally:
        await client.close()
