"""Unit tests for CLI entrypoint and daemon logging setup."""

from __future__ import annotations

import asyncio
import logging
import os
import signal
from pathlib import Path

from roundcube_managesieve_bridge.cli import (
    _configure_logging,
    _run_daemon,
    main,
)
from roundcube_managesieve_bridge.config import BridgeConfig


def test_cli_returns_2_on_invalid_config() -> None:
    assert main([]) == 2


def test_cli_returns_1_on_tls_error(tmp_path: Path) -> None:
    rc = main(
        [
            "--roundcube-url",
            "https://mail.example.test",
            "--tls-mode",
            "custom",
            "--tls-cert",
            str(tmp_path / "missing-cert.pem"),
            "--tls-key",
            str(tmp_path / "missing-key.pem"),
        ]
    )
    assert rc == 1


def test_configure_logging_attaches_redacting_filter() -> None:
    _configure_logging("DEBUG")
    root = logging.getLogger()
    assert root.level == logging.DEBUG
    assert len(root.handlers) == 1
    assert len(root.handlers[0].filters) == 1


async def test_run_daemon_handles_sigint_cleanly(tmp_path: Path) -> None:
    cfg = BridgeConfig(
        roundcube_url="https://mail.example.test",
        listen_host="127.0.0.1",
        listen_port=0,
        tls_mode="disabled",
        allow_insecure_auth=True,
        state_dir=tmp_path,
    )

    async def send_sigint() -> None:
        await asyncio.sleep(0.05)
        os.kill(os.getpid(), signal.SIGINT)

    trigger = asyncio.create_task(send_sigint())
    await _run_daemon(cfg)
    await trigger
