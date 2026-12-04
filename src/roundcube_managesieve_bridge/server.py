"""Asyncio ManageSieve TCP/STARTTLS server lifecycle management."""

from __future__ import annotations

import asyncio
import logging
import ssl

from roundcube_managesieve_bridge.config import BridgeConfig
from roundcube_managesieve_bridge.protocol.formatter import format_bye
from roundcube_managesieve_bridge.protocol.session import (
    BackendFactory,
    ManageSieveSession,
)
from roundcube_managesieve_bridge.tls import initialise_tls_context

_LOGGER = logging.getLogger(__name__)


class ManageSieveServer:
    """Manages the listening TCP socket and active ManageSieve sessions."""

    def __init__(
        self,
        config: BridgeConfig,
        backend_factory: BackendFactory | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._config = config
        self._backend_factory = backend_factory
        self._ssl_context = (
            ssl_context
            if ssl_context is not None or config.tls_mode == "disabled"
            else initialise_tls_context(config)
        )
        self._server: asyncio.Server | None = None
        self._active_tasks: set[asyncio.Task[None]] = set()

    @property
    def bound_port(self) -> int:
        """Return the TCP port the server is currently listening on."""
        if self._server is None or not self._server.sockets:
            raise RuntimeError("Server is not started")
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self) -> None:
        """Bind and start accepting ManageSieve TCP connections."""
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self._config.listen_host,
            port=self._config.listen_port,
        )
        _LOGGER.info(
            "Listening on %s:%d (tls_mode=%s)",
            self._config.listen_host,
            self.bound_port,
            self._config.tls_mode,
        )

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if len(self._active_tasks) >= self._config.max_connections:
            writer.write(
                format_bye(code="TRYLATER", message="Too many connections")
            )
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        session = ManageSieveSession(
            reader=reader,
            writer=writer,
            config=self._config,
            ssl_context=self._ssl_context,
            backend_factory=self._backend_factory,
        )
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        try:
            await session.run()
        finally:
            if task is not None:
                self._active_tasks.discard(task)

    async def serve_forever(self) -> None:
        """Start the server if needed and serve until cancelled."""
        if self._server is None:
            await self.start()
        if self._server is None:
            raise RuntimeError("Server failed to start")
        async with self._server:
            await self._server.serve_forever()

    async def stop(self) -> None:
        """Stop accepting new connections and wait for active sessions."""
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self._active_tasks:
            for task in list(self._active_tasks):
                task.cancel()
            await asyncio.gather(*self._active_tasks, return_exceptions=True)
            self._active_tasks.clear()
