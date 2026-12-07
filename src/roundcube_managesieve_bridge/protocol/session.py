"""RFC 5804 ManageSieve per-connection session state machine."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import ssl
from collections.abc import Callable
from enum import Enum

from roundcube_managesieve_bridge.config import BridgeConfig
from roundcube_managesieve_bridge.protocol.errors import (
    ProtocolError,
    SaslError,
)
from roundcube_managesieve_bridge.protocol.formatter import (
    format_bye,
    format_listscripts,
    format_no,
    format_ok,
    format_script_response,
    serialise_capabilities,
)
from roundcube_managesieve_bridge.protocol.lexer import (
    CommandReader,
    ParsedCommand,
)
from roundcube_managesieve_bridge.protocol.sasl import decode_sasl_plain
from roundcube_managesieve_bridge.roundcube.client import (
    RoundcubeClient,
    UpstreamBackend,
)
from roundcube_managesieve_bridge.roundcube.errors import (
    RawEditorDisabledError,
    RoundcubeAuthError,
    RoundcubeError,
    RoundcubeSessionExpiredError,
    RoundcubeUpstreamSieveError,
    ScriptActiveError,
    ScriptAlreadyExistsError,
    ScriptNotFoundError,
    SieveSyntaxError,
)
from roundcube_managesieve_bridge.security import SecretCredentials
from roundcube_managesieve_bridge.sieve.lowering import (
    ROUNDCUBE_FORM_EXTENSIONS,
)

_LOGGER = logging.getLogger(__name__)

BackendFactory = Callable[[BridgeConfig], UpstreamBackend]


class SessionState(Enum):
    """RFC 5804 ManageSieve connection lifecycle states."""

    NON_AUTHENTICATED = "NON_AUTHENTICATED"
    STARTTLS_UPGRADING = "STARTTLS_UPGRADING"
    AUTHENTICATING = "AUTHENTICATING"
    AUTHENTICATED = "AUTHENTICATED"
    LOGOUT = "LOGOUT"


class ManageSieveSession:
    """Drives one ManageSieve TCP/TLS client connection end-to-end."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        config: BridgeConfig,
        ssl_context: ssl.SSLContext | None,
        backend_factory: BackendFactory | None = None,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._config = config
        self._ssl_context = ssl_context
        self._backend_factory: BackendFactory = backend_factory or (
            lambda cfg: RoundcubeClient(cfg)
        )
        self._cmd_reader = CommandReader(
            reader, max_script_size=config.max_script_size
        )
        self._state = SessionState.NON_AUTHENTICATED
        self._tls_active = False
        self._extensions: list[str] = list(config.sieve_extensions)
        self._backend: UpstreamBackend | None = None
        self._credentials: SecretCredentials | None = None

    def _sasl_plain_allowed(self) -> bool:
        return self._tls_active or self._config.allow_insecure_auth

    def _starttls_available(self) -> bool:
        return self._ssl_context is not None and not self._tls_active

    async def _send(self, data: bytes) -> None:
        self._writer.write(data)
        await self._writer.drain()

    async def _send_capabilities(self) -> None:
        banner = serialise_capabilities(
            sieve_extensions=self._extensions,
            starttls_available=self._starttls_available(),
            sasl_plain_allowed=self._sasl_plain_allowed(),
        )
        await self._send(banner)

    async def _cleanup_auth_state(self) -> None:
        if self._backend is not None:
            try:
                await self._backend.logout()
            except Exception:
                _LOGGER.debug("Backend logout error", exc_info=True)
            self._backend = None
        if self._credentials is not None:
            self._credentials.wipe()
            self._credentials = None

    async def run(self) -> None:
        """Execute the session loop until LOGOUT, EOF, or fatal error."""
        try:
            await self._send_capabilities()
            while self._state != SessionState.LOGOUT:
                try:
                    cmd = await asyncio.wait_for(
                        self._cmd_reader.read_command(),
                        timeout=self._config.idle_timeout,
                    )
                except TimeoutError:
                    await self._send(
                        format_bye(code="TRYLATER", message="Idle timeout")
                    )
                    break
                except ProtocolError as exc:
                    if exc.fatal:
                        await self._send(
                            format_bye(code=exc.code, message=exc.message)
                        )
                        break
                    await self._send(
                        format_no(code=exc.code, message=exc.message)
                    )
                    continue

                if cmd is None:
                    break
                await self._dispatch(cmd)
        except (ConnectionResetError, BrokenPipeError):
            _LOGGER.debug("Client disconnected abruptly")
        finally:
            await self._cleanup_auth_state()
            if not self._writer.is_closing():
                self._writer.close()
                with contextlib.suppress(Exception):
                    await self._writer.wait_closed()

    async def _dispatch(self, cmd: ParsedCommand) -> None:
        name = cmd.name
        if name == "CAPABILITY":
            if cmd.args:
                await self._send(format_no(message="Syntax error"))
                return
            await self._send_capabilities()
            return

        if name == "NOOP":
            await self._handle_noop(cmd.args)
            return

        if name == "LOGOUT":
            if cmd.args:
                await self._send(format_no(message="Syntax error"))
                return
            await self._cleanup_auth_state()
            self._state = SessionState.LOGOUT
            await self._send(format_ok(message="Logout completed"))
            return

        if name == "STARTTLS":
            await self._handle_starttls(cmd.args)
            return

        if name == "AUTHENTICATE":
            await self._handle_authenticate(cmd.args)
            return

        if name == "UNAUTHENTICATE":
            await self._handle_unauthenticate(cmd.args)
            return

        if self._state != SessionState.AUTHENTICATED or self._backend is None:
            await self._send(format_no(message="Authenticate first"))
            return

        await self._dispatch_authenticated(cmd)

    async def _handle_noop(self, args: list[str]) -> None:
        if len(args) > 1:
            await self._send(format_no(message="Syntax error"))
            return
        if args:
            escaped = args[0].replace("\\", "\\\\").replace('"', '\\"')
            await self._send(
                format_ok(code=f'TAG "{escaped}"', message="NOOP completed")
            )
            return
        await self._send(format_ok(message="NOOP completed"))

    async def _handle_starttls(self, args: list[str]) -> None:
        if (
            self._state != SessionState.NON_AUTHENTICATED
            or not self._starttls_available()
            or self._ssl_context is None
        ):
            await self._send(format_no(message="STARTTLS not available"))
            return
        if args:
            await self._send(format_no(message="Syntax error"))
            return
        if self._cmd_reader.has_buffered_bytes():
            await self._send(
                format_bye(
                    message="Command pipelining across STARTTLS forbidden"
                )
            )
            self._state = SessionState.LOGOUT
            return

        self._state = SessionState.STARTTLS_UPGRADING
        await self._send(format_ok(message="Begin TLS negotiation now"))
        try:
            await self._writer.start_tls(
                self._ssl_context,
                ssl_handshake_timeout=15.0,
            )
        except (ssl.SSLError, TimeoutError, OSError) as exc:
            _LOGGER.warning("STARTTLS handshake failed: %s", exc)
            self._state = SessionState.LOGOUT
            return

        self._tls_active = True
        self._state = SessionState.NON_AUTHENTICATED
        await self._send_capabilities()

    async def _handle_authenticate(self, args: list[str]) -> None:
        if self._state != SessionState.NON_AUTHENTICATED:
            await self._send(format_no(message="Already authenticated"))
            return
        if not self._sasl_plain_allowed():
            await self._send(
                format_no(
                    code="ENCRYPT-NEEDED",
                    message="TLS required before authentication",
                )
            )
            return
        if not args or len(args) > 2:
            await self._send(format_no(message="Syntax error"))
            return

        mechanism = args[0].upper()
        if mechanism != "PLAIN":
            await self._send(format_no(message="Unsupported SASL mechanism"))
            return

        if len(args) == 2:
            b64_payload = args[1]
        else:
            self._state = SessionState.AUTHENTICATING
            await self._send(b'""\r\n')
            try:
                cont = await asyncio.wait_for(
                    self._cmd_reader.read_sasl_line(),
                    timeout=self._config.idle_timeout,
                )
            except TimeoutError:
                self._state = SessionState.LOGOUT
                await self._send(
                    format_bye(code="TRYLATER", message="Idle timeout")
                )
                return
            except ProtocolError as exc:
                self._state = SessionState.NON_AUTHENTICATED
                await self._send(format_no(code=exc.code, message=exc.message))
                return

            if cont is None:
                self._state = SessionState.LOGOUT
                return
            if cont == "*":
                self._state = SessionState.NON_AUTHENTICATED
                await self._send(format_no(message="Authentication cancelled"))
                return
            b64_payload = cont

        try:
            identity = decode_sasl_plain(b64_payload)
        except SaslError as exc:
            self._state = SessionState.NON_AUTHENTICATED
            await self._send(format_no(message=exc.message))
            return

        creds = SecretCredentials(
            username=identity.authcid,
            password_bytes=identity.password,
        )
        backend = self._backend_factory(self._config)
        try:
            await backend.authenticate(creds)
            probed: set[str] | None = None
            if self._config.probe_extensions:
                try:
                    probed = await backend.probe_extensions()
                    merged = list(
                        dict.fromkeys(
                            [*self._config.sieve_extensions, *sorted(probed)]
                        )
                    )
                    self._extensions = merged
                except RoundcubeError:
                    _LOGGER.debug(
                        "Extension probing failed; keeping baseline",
                        exc_info=True,
                    )
            if (
                not backend.env.raw_sieve_editor
                and self._config.raw_editor_fallback == "rules"
            ):
                allowed = ROUNDCUBE_FORM_EXTENSIONS
                if probed is not None:
                    allowed = allowed & frozenset(probed)
                self._extensions = [
                    ext for ext in self._extensions if ext.lower() in allowed
                ]
        except RoundcubeAuthError:
            creds.wipe()
            await backend.close()
            self._state = SessionState.NON_AUTHENTICATED
            await self._send(format_no(message="Authentication failed"))
            return
        except RoundcubeUpstreamSieveError as exc:
            creds.wipe()
            await backend.close()
            self._state = SessionState.NON_AUTHENTICATED
            await self._send(format_no(code="TRYLATER", message=str(exc)))
            return
        except RoundcubeError as exc:
            creds.wipe()
            await backend.close()
            self._state = SessionState.NON_AUTHENTICATED
            await self._send(format_no(code="TRYLATER", message=str(exc)))
            return

        self._credentials = creds
        self._backend = backend
        self._state = SessionState.AUTHENTICATED
        await self._send(format_ok(message="Authenticated"))

    async def _handle_unauthenticate(self, args: list[str]) -> None:
        if self._state != SessionState.AUTHENTICATED:
            await self._send(format_no(message="Not authenticated"))
            return
        if args:
            await self._send(format_no(message="Syntax error"))
            return
        await self._cleanup_auth_state()
        self._extensions = list(self._config.sieve_extensions)
        self._state = SessionState.NON_AUTHENTICATED
        await self._send(format_ok(message="Unauthenticated"))

    async def _dispatch_authenticated(self, cmd: ParsedCommand) -> None:
        if self._backend is None:
            raise RuntimeError("Session backend not initialised")
        name = cmd.name
        args = cmd.args
        try:
            if name == "LISTSCRIPTS":
                if args:
                    await self._send(format_no(message="Syntax error"))
                    return
                scripts = await self._backend.list_scripts()
                await self._send(format_listscripts(scripts))
                return

            if name == "GETSCRIPT":
                if len(args) != 1:
                    await self._send(format_no(message="Syntax error"))
                    return
                body = await self._backend.get_script(args[0])
                await self._send(format_script_response(body))
                return

            if name == "PUTSCRIPT":
                if len(args) != 2:
                    await self._send(format_no(message="Syntax error"))
                    return
                if len(args[1].encode("utf-8")) > self._config.max_script_size:
                    await self._send(
                        format_no(
                            code="QUOTA",
                            message="Script exceeds maximum size",
                        )
                    )
                    return
                await self._backend.put_script(args[0], args[1])
                await self._send(format_ok(message="Putscript completed"))
                return

            if name == "CHECKSCRIPT":
                if len(args) != 1:
                    await self._send(format_no(message="Syntax error"))
                    return
                await self._backend.check_script(args[0])
                await self._send(format_ok(message="Script syntax valid"))
                return

            if name == "SETACTIVE":
                if len(args) != 1:
                    await self._send(format_no(message="Syntax error"))
                    return
                await self._backend.set_active(args[0])
                await self._send(format_ok(message="Setactive completed"))
                return

            if name == "DELETESCRIPT":
                if len(args) != 1:
                    await self._send(format_no(message="Syntax error"))
                    return
                await self._backend.delete_script(args[0])
                await self._send(format_ok(message="Deletescript completed"))
                return

            if name == "RENAMESCRIPT":
                if len(args) != 2:
                    await self._send(format_no(message="Syntax error"))
                    return
                await self._backend.rename_script(args[0], args[1])
                await self._send(format_ok(message="Renamescript completed"))
                return

            if name == "HAVESPACE":
                if len(args) != 2 or not args[1].isdigit():
                    await self._send(format_no(message="Syntax error"))
                    return
                size = int(args[1])
                if size > self._config.max_script_size:
                    await self._send(
                        format_no(
                            code="QUOTA",
                            message="Script exceeds maximum allowed size",
                        )
                    )
                    return
                await self._backend.have_space(args[0], size)
                await self._send(format_ok(message="Space available"))
                return

            await self._send(format_no(message=f"Unknown command {name}"))
        except RoundcubeSessionExpiredError:
            await self._send(
                format_bye(
                    code="TRYLATER",
                    message="Upstream Roundcube session expired",
                )
            )
            self._state = SessionState.LOGOUT
        except ScriptNotFoundError as exc:
            await self._send(format_no(code="NONEXISTENT", message=str(exc)))
        except ScriptAlreadyExistsError as exc:
            await self._send(format_no(code="ALREADYEXISTS", message=str(exc)))
        except ScriptActiveError as exc:
            await self._send(format_no(code="ACTIVE", message=str(exc)))
        except SieveSyntaxError as exc:
            await self._send(format_no(message=str(exc)))
        except RawEditorDisabledError as exc:
            await self._send(format_no(message=str(exc)))
        except RoundcubeUpstreamSieveError as exc:
            await self._send(format_no(code="TRYLATER", message=str(exc)))
        except RoundcubeError as exc:
            await self._send(format_no(message=str(exc)))
