"""Command-line entrypoint for Roundcube-ManageSieve-Bridge."""

from __future__ import annotations

import asyncio
import logging
import signal
import sys
from collections.abc import Sequence

from roundcube_managesieve_bridge.config import (
    BridgeConfig,
    ConfigError,
    load_config,
)
from roundcube_managesieve_bridge.security import RedactingFilter
from roundcube_managesieve_bridge.server import ManageSieveServer
from roundcube_managesieve_bridge.tls import TlsError

_LOGGER = logging.getLogger(__name__)


def _configure_logging(level: str) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    handler.addFilter(RedactingFilter())

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level))


async def _run_daemon(config: BridgeConfig) -> None:
    server = ManageSieveServer(config)
    await server.start()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    try:
        await stop_event.wait()
    finally:
        _LOGGER.info("Shutting down ManageSieve bridge...")
        await server.stop()


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for ``roundcube-managesieve-bridge``."""
    try:
        config = load_config(argv)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    _configure_logging(config.log_level)
    if config.allow_insecure_upstream_http:
        _LOGGER.warning(
            "Upstream HTTP (without TLS) is enabled; "
            "use only for local testing."
        )

    try:
        asyncio.run(_run_daemon(config))
    except (TlsError, OSError) as exc:
        _LOGGER.error("Daemon failed to start: %s", exc)
        return 1
    return 0
