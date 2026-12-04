"""Integration test exercising host sieve-connect CLI if installed."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from pathlib import Path

import pytest

from roundcube_managesieve_bridge.config import BridgeConfig
from roundcube_managesieve_bridge.roundcube.client import RoundcubeClient
from roundcube_managesieve_bridge.server import ManageSieveServer
from tests.fixtures.mock_roundcube import MockRoundcubeServer


async def test_sieve_connect_cli_interop(tmp_path: Path) -> None:
    sieve_connect = shutil.which("sieve-connect")
    if sieve_connect is None:
        pytest.skip("host sieve-connect binary not installed")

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
        local_sieve = tmp_path / "filter.sieve"
        local_sieve.write_text(
            'require ["fileinto"];\nfileinto "Alerts";\n',
            encoding="utf-8",
        )
        cert_path = tmp_path / "starttls-cert.pem"

        def run_cli(extra_args: list[str]) -> subprocess.CompletedProcess[str]:
            cmd = [
                sieve_connect,
                "--server",
                "localhost",
                "--port",
                str(server.bound_port),
                "--user",
                "alice@example.test",
                "--passwordfd",
                "0",
                "--sslcacert",
                str(cert_path),
                *extra_args,
            ]
            return subprocess.run(  # noqa: S603
                cmd,
                input="alice-pass\n",
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
            )

        await asyncio.to_thread(
            run_cli,
            [
                "--remotesieve",
                "main",
                "--localsieve",
                str(local_sieve),
                "--upload",
            ],
        )
        listed = await asyncio.to_thread(run_cli, ["--list"])
        assert "main" in listed.stdout
    finally:
        await server.stop()
