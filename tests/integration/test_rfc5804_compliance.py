"""End-to-end RFC 5804 compliance tests using a raw asyncio TCP/TLS client."""

from __future__ import annotations

import asyncio
import base64
import ssl
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from roundcube_managesieve_bridge.config import BridgeConfig
from roundcube_managesieve_bridge.roundcube.client import RoundcubeClient
from roundcube_managesieve_bridge.server import ManageSieveServer
from tests.fixtures.mock_roundcube import MockRoundcubeServer


async def _read_until_status(
    reader: asyncio.StreamReader,
) -> list[bytes]:
    lines: list[bytes] = []
    while True:
        line = await reader.readline()
        if not line:
            break
        lines.append(line)
        if (
            line.startswith(b"OK")
            or line.startswith(b"NO")
            or line.startswith(b"BYE")
        ):
            # Handle literal-s2c on NO {N}
            stripped = line.rstrip(b"\r\n")
            if stripped.endswith(b"}") and b"{" in stripped:
                n_str = stripped.rsplit(b"{", 1)[1][:-1]
                if n_str.isdigit():
                    lit = await reader.readexactly(int(n_str))
                    crlf = await reader.readexactly(2)
                    lines.append(lit + crlf)
            break
    return lines


def _sasl_plain(user: str, password: str) -> str:
    raw = f"\x00{user}\x00{password}".encode()
    return base64.b64encode(raw).decode("ascii")


@pytest.fixture
async def bridge_server(
    tmp_path: Path,
) -> AsyncIterator[tuple[ManageSieveServer, MockRoundcubeServer]]:
    mock = MockRoundcubeServer()
    config = BridgeConfig(
        roundcube_url="https://roundcube.example.test",
        listen_host="127.0.0.1",
        listen_port=0,
        tls_mode="auto",
        state_dir=tmp_path,
        max_script_size=4096,
    )
    server = ManageSieveServer(
        config=config,
        backend_factory=lambda cfg: RoundcubeClient(
            cfg, transport=mock.make_transport()
        ),
    )
    await server.start()
    try:
        yield server, mock
    finally:
        await server.stop()


async def test_pre_tls_guard_starttls_and_sasl_flows(
    bridge_server: tuple[ManageSieveServer, MockRoundcubeServer],
    tmp_path: Path,
) -> None:
    server, _ = bridge_server
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", server.bound_port
    )
    try:
        banner = b"".join(await _read_until_status(reader))
        assert b'"STARTTLS"' in banner
        assert b'"SASL" ""' in banner

        # Reject AUTHENTICATE before STARTTLS
        tok = _sasl_plain("alice@example.test", "alice-pass")
        writer.write(f'AUTHENTICATE "PLAIN" "{tok}"\r\n'.encode("ascii"))
        await writer.drain()
        resp = b"".join(await _read_until_status(reader))
        assert resp.startswith(b"NO (ENCRYPT-NEEDED)")

        # STARTTLS upgrade
        writer.write(b"STARTTLS\r\n")
        await writer.drain()
        tls_ok = await reader.readline()
        assert tls_ok.startswith(b"OK")

        client_ctx = ssl.create_default_context(
            cafile=str(tmp_path / "starttls-cert.pem")
        )
        await writer.start_tls(client_ctx, server_hostname="localhost")

        post_tls_banner = b"".join(await _read_until_status(reader))
        assert b'"STARTTLS"' not in post_tls_banner
        assert b'"SASL" "PLAIN"' in post_tls_banner

        # 2-RTT SASL cancellation with "*"
        writer.write(b'AUTHENTICATE "PLAIN"\r\n')
        await writer.drain()
        challenge = await reader.readline()
        assert challenge == b'""\r\n'
        writer.write(b'"*"\r\n')
        await writer.drain()
        cancel_resp = await reader.readline()
        assert cancel_resp.startswith(b'NO "Authentication cancelled"')

        # 2-RTT SASL success
        writer.write(b'AUTHENTICATE "PLAIN"\r\n')
        await writer.drain()
        assert await reader.readline() == b'""\r\n'
        writer.write(f'"{tok}"\r\n'.encode("ascii"))
        await writer.drain()
        auth_ok = await reader.readline()
        assert auth_ok.startswith(b"OK")

        # UNAUTHENTICATE resets state
        writer.write(b"UNAUTHENTICATE\r\n")
        await writer.drain()
        assert (await reader.readline()).startswith(b"OK")

        writer.write(b"LISTSCRIPTS\r\n")
        await writer.drain()
        assert (await reader.readline()).startswith(b"NO")

        writer.write(b"LOGOUT\r\n")
        await writer.drain()
        assert (await reader.readline()).startswith(b"OK")
    finally:
        writer.close()
        await writer.wait_closed()


async def test_starttls_pipelining_injection_rejected(
    bridge_server: tuple[ManageSieveServer, MockRoundcubeServer],
) -> None:
    server, _ = bridge_server
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", server.bound_port
    )
    try:
        await _read_until_status(reader)
        writer.write(b"STARTTLS\r\nNOOP\r\n")
        await writer.drain()
        resp = await reader.readline()
        assert resp.startswith(b"BYE")
    finally:
        writer.close()
        await writer.wait_closed()


async def test_full_script_lifecycle_and_concurrent_isolation(
    bridge_server: tuple[ManageSieveServer, MockRoundcubeServer],
    tmp_path: Path,
) -> None:
    server, mock = bridge_server
    client_ctx = ssl.create_default_context(
        cafile=str(tmp_path / "starttls-cert.pem")
    )

    async def connect_and_auth(
        user: str, pw: str
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        r, w = await asyncio.open_connection("127.0.0.1", server.bound_port)
        await _read_until_status(r)
        w.write(b"STARTTLS\r\n")
        await w.drain()
        await r.readline()
        await w.start_tls(client_ctx, server_hostname="localhost")
        await _read_until_status(r)
        tok = _sasl_plain(user, pw)
        w.write(f'AUTHENTICATE "PLAIN" "{tok}"\r\n'.encode("ascii"))
        await w.drain()
        ok = await r.readline()
        assert ok.startswith(b"OK")
        return r, w

    r_alice, w_alice = await connect_and_auth(
        "alice@example.test", "alice-pass"
    )
    r_bob, w_bob = await connect_and_auth("bob@example.test", "bob-pass")
    try:
        script = 'require ["fileinto"];\n# £\nfileinto "INBOX";\n'
        raw = script.encode("utf-8")
        w_alice.write(
            f'PUTSCRIPT "main" {{{len(raw)}+}}\r\n'.encode("ascii")
            + raw
            + b"\r\n"
        )
        await w_alice.drain()
        assert (await r_alice.readline()).startswith(b"OK")

        # Bob must not see Alice's script
        w_bob.write(b"LISTSCRIPTS\r\n")
        await w_bob.drain()
        bob_list = b"".join(await _read_until_status(r_bob))
        assert b'"main"' not in bob_list

        # Activate, then verify DELETESCRIPT guard
        w_alice.write(b'SETACTIVE "main"\r\n')
        await w_alice.drain()
        assert (await r_alice.readline()).startswith(b"OK")

        w_alice.write(b'DELETESCRIPT "main"\r\n')
        await w_alice.drain()
        assert (await r_alice.readline()).startswith(b"NO (ACTIVE)")

        # Rename active script
        w_alice.write(b'RENAMESCRIPT "main" "primary"\r\n')
        await w_alice.drain()
        assert (await r_alice.readline()).startswith(b"OK")

        # Transparent re-login after mid-session Roundcube expiry
        mock.expire_all_sessions()
        w_alice.write(b'GETSCRIPT "primary"\r\n')
        await w_alice.drain()
        header = await r_alice.readline()
        assert header.startswith(b"{")
        lit_len = int(header.strip()[1:-1])
        body = await r_alice.readexactly(lit_len)
        assert await r_alice.readexactly(2) == b"\r\n"
        assert (await r_alice.readline()).startswith(b"OK")
        assert b"\r\n# \xc2\xa3\r\n" in body

        # HAVESPACE valid & quota, CHECKSCRIPT, PUTSCRIPT quota, & NOOP TAG
        w_alice.write(b'HAVESPACE "x" 100\r\n')
        await w_alice.drain()
        assert (await r_alice.readline()).startswith(b"OK")

        w_alice.write(b'HAVESPACE "x" 999999\r\n')
        await w_alice.drain()
        assert (await r_alice.readline()).startswith(b"NO (QUOTA)")

        w_alice.write(b'CHECKSCRIPT "require [\\"fileinto\\"];"\r\n')
        await w_alice.drain()
        assert (await r_alice.readline()).startswith(b"OK")

        big_body = "x" * 5000
        w_alice.write(f'PUTSCRIPT "big" "{big_body}"\r\n'.encode("ascii"))
        await w_alice.drain()
        assert (await r_alice.readline()).startswith(b"NO (QUOTA)")

        w_alice.write(b'PUTSCRIPT "bad" "broken;"\r\n')
        await w_alice.drain()
        assert b"".join(await _read_until_status(r_alice)).startswith(b"NO")

        w_alice.write(b'NOOP "tag-1"\r\n')
        await w_alice.drain()
        assert (await r_alice.readline()).startswith(b'OK (TAG "tag-1")')

        # CAPABILITY, syntax errors, unknown command, and oversized literal
        w_alice.write(b"CAPABILITY\r\n")
        await w_alice.drain()
        caps = b"".join(await _read_until_status(r_alice))
        assert b'"VERSION" "1.0"' in caps

        for bad_cmd in (
            b'CAPABILITY "extra"\r\n',
            b'NOOP "a" "b"\r\n',
            b'LOGOUT "extra"\r\n',
            b"STARTTLS\r\n",
            b'AUTHENTICATE "PLAIN" "x"\r\n',
            b'UNAUTHENTICATE "extra"\r\n',
            b'LISTSCRIPTS "extra"\r\n',
            b"GETSCRIPT\r\n",
            b"PUTSCRIPT\r\n",
            b"CHECKSCRIPT\r\n",
            b"SETACTIVE\r\n",
            b"DELETESCRIPT\r\n",
            b"RENAMESCRIPT\r\n",
            b'HAVESPACE "x" "notint"\r\n',
            b"UNKNOWNCMD\r\n",
        ):
            w_alice.write(bad_cmd)
            await w_alice.drain()
            assert (await r_alice.readline()).startswith(b"NO")

        # Oversized literal triggers fatal BYE (QUOTA)
        w_alice.write(b'PUTSCRIPT "big" {99999+}\r\n')
        await w_alice.drain()
        assert (await r_alice.readline()).startswith(b"BYE (QUOTA)")
    finally:
        w_alice.close()
        w_bob.close()
        await w_alice.wait_closed()
        await w_bob.wait_closed()


async def test_auth_failure_branches_and_unauthenticated_errors(
    bridge_server: tuple[ManageSieveServer, MockRoundcubeServer],
    tmp_path: Path,
) -> None:
    server, _ = bridge_server
    client_ctx = ssl.create_default_context(
        cafile=str(tmp_path / "starttls-cert.pem")
    )
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", server.bound_port
    )
    try:
        await _read_until_status(reader)
        writer.write(b"STARTTLS\r\n")
        await writer.drain()
        await reader.readline()
        await writer.start_tls(client_ctx, server_hostname="localhost")
        await _read_until_status(reader)

        # UNAUTHENTICATE when not authenticated
        writer.write(b"UNAUTHENTICATE\r\n")
        await writer.drain()
        assert (await reader.readline()).startswith(b"NO")

        # Unsupported SASL mechanism, bad Base64, wrong credentials
        writer.write(b'AUTHENTICATE "LOGIN"\r\n')
        await writer.drain()
        assert (await reader.readline()).startswith(b"NO")

        writer.write(b'AUTHENTICATE "PLAIN" "!!!"\r\n')
        await writer.drain()
        assert (await reader.readline()).startswith(b"NO")

        bad_tok = _sasl_plain("alice@example.test", "wrong-pass")
        writer.write(f'AUTHENTICATE "PLAIN" "{bad_tok}"\r\n'.encode("ascii"))
        await writer.drain()
        assert (await reader.readline()).startswith(
            b'NO "Authentication failed"'
        )

        writer.write(b'AUTHENTICATE "PLAIN" "a" "b"\r\n')
        await writer.drain()
        assert (await reader.readline()).startswith(b"NO")

        # 2-RTT SASL followed by immediate EOF
        writer.write(b'AUTHENTICATE "PLAIN"\r\n')
        await writer.drain()
        assert await reader.readline() == b'""\r\n'
    finally:
        writer.close()
        await writer.wait_closed()


async def test_session_error_mappings_from_backend(tmp_path: Path) -> None:
    mock_err = MockRoundcubeServer(filter_conn_error=True)
    cfg = BridgeConfig(
        roundcube_url="https://roundcube.example.test",
        listen_host="127.0.0.1",
        listen_port=0,
        tls_mode="disabled",
        allow_insecure_auth=True,
        state_dir=tmp_path,
    )
    server_err = ManageSieveServer(
        config=cfg,
        backend_factory=lambda c: RoundcubeClient(
            c, transport=mock_err.make_transport()
        ),
    )
    await server_err.start()
    try:
        r, w = await asyncio.open_connection("127.0.0.1", server_err.bound_port)
        await _read_until_status(r)
        tok = _sasl_plain("alice@example.test", "alice-pass")
        w.write(f'AUTHENTICATE "PLAIN" "{tok}"\r\n'.encode("ascii"))
        await w.drain()
        assert (await r.readline()).startswith(b"NO (TRYLATER)")
        w.close()
        await w.wait_closed()
    finally:
        await server_err.stop()

    mock_noraw = MockRoundcubeServer(raw_sieve_editor=False)
    cfg_disabled = BridgeConfig(
        roundcube_url=mock_noraw.base_url,
        listen_host="127.0.0.1",
        listen_port=0,
        tls_mode="disabled",
        allow_insecure_auth=True,
        raw_editor_fallback="disabled",
    )
    server_noraw = ManageSieveServer(
        config=cfg_disabled,
        backend_factory=lambda c: RoundcubeClient(
            c, transport=mock_noraw.make_transport()
        ),
    )
    await server_noraw.start()
    try:
        r, w = await asyncio.open_connection(
            "127.0.0.1", server_noraw.bound_port
        )
        await _read_until_status(r)
        tok = _sasl_plain("alice@example.test", "alice-pass")
        w.write(f'AUTHENTICATE "PLAIN" "{tok}"\r\n'.encode("ascii"))
        await w.drain()
        assert (await r.readline()).startswith(b"OK")

        w.write(b'DELETESCRIPT "missing"\r\n')
        await w.drain()
        assert (await r.readline()).startswith(b"NO (NONEXISTENT)")

        w.write(b'PUTSCRIPT "s1" "require [\\"fileinto\\"];"\r\n')
        await w.drain()
        assert (await r.readline()).startswith(b"NO")

        # Expired session where re-auth also fails triggers BYE (TRYLATER)
        mock_noraw.users["alice@example.test"] = "changed-pass"
        mock_noraw.expire_all_sessions()
        w.write(b"LISTSCRIPTS\r\n")
        await w.drain()
        assert (await r.readline()).startswith(b"BYE (TRYLATER)")
        w.close()
        await w.wait_closed()
    finally:
        await server_noraw.stop()


async def test_max_connections_and_idle_timeout(tmp_path: Path) -> None:
    mock = MockRoundcubeServer()
    config = BridgeConfig(
        roundcube_url="https://roundcube.example.test",
        listen_host="127.0.0.1",
        listen_port=0,
        tls_mode="disabled",
        allow_insecure_auth=True,
        idle_timeout=0.1,
        max_connections=1,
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
        r1, w1 = await asyncio.open_connection("127.0.0.1", server.bound_port)
        await _read_until_status(r1)

        # Second connection exceeds max_connections=1
        r2, w2 = await asyncio.open_connection("127.0.0.1", server.bound_port)
        resp2 = await r2.readline()
        assert resp2.startswith(b"BYE (TRYLATER)")
        w2.close()
        await w2.wait_closed()

        # First connection hits idle_timeout=0.1
        bye1 = await r1.readline()
        assert bye1.startswith(b"BYE (TRYLATER)")
        w1.close()
        await w1.wait_closed()
    finally:
        await server.stop()
