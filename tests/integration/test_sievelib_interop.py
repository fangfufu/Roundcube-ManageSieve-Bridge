"""Integration tests using genuine sievelib.managesieve.Client."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from sievelib.managesieve import Client as SieveClient

from roundcube_managesieve_bridge.config import BridgeConfig
from roundcube_managesieve_bridge.roundcube.client import RoundcubeClient
from roundcube_managesieve_bridge.server import ManageSieveServer
from tests.fixtures.mock_roundcube import MockRoundcubeServer


def _run_sievelib_flow(port: int) -> None:
    client = SieveClient("127.0.0.1", port)
    connected = False
    try:
        connected = client.connect(
            "alice@example.test", "alice-pass", starttls=True
        )
        assert connected
        assert client.listscripts() == (None, [])

        script = 'require ["fileinto"];\nfileinto "Work";\n'
        assert client.putscript("work", script) is True
        assert client.checkscript(script) is True
        assert client.checkscript("broken sieve syntax;") is False

        assert client.setactive("work") is True
        active, others = client.listscripts()
        assert active == "work"
        assert others == []

        downloaded = client.getscript("work")
        assert downloaded is not None
        assert 'fileinto "Work";' in downloaded

        assert client.renamescript("work", "office") is True
        active2, _ = client.listscripts()
        assert active2 == "office"

        # Active script cannot be deleted
        assert client.deletescript("office") is False

        assert client.setactive("") is True
        assert client.deletescript("office") is True
        assert client.havespace("new", 512) is True
    finally:
        if connected:
            client.logout()


async def test_sievelib_client_interop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "starttls-cert.pem"))
    mock = MockRoundcubeServer()
    config = BridgeConfig(
        roundcube_url="https://roundcube.example.test",
        listen_host="127.0.0.1",
        listen_port=0,
        tls_mode="auto",
        state_dir=tmp_path,
    )
    server = ManageSieveServer(
        config=config,
        backend_factory=lambda cfg: RoundcubeClient(
            cfg, transport=mock.make_transport()
        ),
    )
    await server.start()
    try:
        await asyncio.to_thread(_run_sievelib_flow, server.bound_port)
    finally:
        await server.stop()
