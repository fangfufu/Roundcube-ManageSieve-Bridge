"""Live Docker E2E tests against Roundcube 1.6 and Dovecot Pigeonhole."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from sievelib.managesieve import Client as SieveClient

from roundcube_managesieve_bridge.config import BridgeConfig
from roundcube_managesieve_bridge.server import ManageSieveServer

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO_ROOT / "docker-compose.test.yml"
SIEVE_CONNECT_DIR = REPO_ROOT / "tests" / "docker" / "sieve-connect"
SIEVE_CONNECT_IMAGE = "rcbridge-sieve-connect:test"

pytestmark = pytest.mark.docker


def _wait_for_roundcube(url: str, timeout: float = 90.0) -> None:
    deadline = time.monotonic() + timeout
    with httpx.Client(trust_env=False, timeout=3.0) as client:
        while time.monotonic() < deadline:
            try:
                resp = client.get(url, params={"_task": "login"})
                if resp.status_code == 200 and "_token" in resp.text:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(1.0)
    raise TimeoutError("Roundcube container did not become ready in time")


@pytest.fixture(scope="module")
def docker_stack() -> Iterator[tuple[str, str]]:
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        pytest.skip("docker binary not available")

    subprocess.run(  # noqa: S603
        [
            docker_bin,
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "up",
            "-d",
            "--build",
        ],
        check=True,
        cwd=REPO_ROOT,
    )
    subprocess.run(  # noqa: S603
        [
            docker_bin,
            "build",
            "-t",
            SIEVE_CONNECT_IMAGE,
            str(SIEVE_CONNECT_DIR),
        ],
        check=True,
        cwd=REPO_ROOT,
    )
    try:
        port_res = subprocess.run(  # noqa: S603
            [
                docker_bin,
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "port",
                "roundcube",
                "80",
            ],
            check=True,
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
        )
        roundcube_addr = port_res.stdout.strip().splitlines()[0]
        roundcube_url = f"http://{roundcube_addr}/"
        _wait_for_roundcube(roundcube_url)
        yield docker_bin, roundcube_url
    finally:
        subprocess.run(  # noqa: S603
            [docker_bin, "compose", "-f", str(COMPOSE_FILE), "down", "-v"],
            check=False,
            cwd=REPO_ROOT,
        )


@pytest.fixture
async def live_bridge(
    docker_stack: tuple[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[tuple[ManageSieveServer, Path, str]]:
    docker_bin, roundcube_url = docker_stack
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "starttls-cert.pem"))
    config = BridgeConfig(
        roundcube_url=roundcube_url,
        allow_insecure_upstream_http=True,
        listen_host="127.0.0.1",
        listen_port=0,
        tls_mode="auto",
        state_dir=tmp_path,
    )
    server = ManageSieveServer(config)
    await server.start()
    try:
        yield server, tmp_path, docker_bin
    finally:
        await server.stop()


def _exercise_live_sievelib(port: int) -> None:
    alice = SieveClient("127.0.0.1", port)
    bob = SieveClient("127.0.0.1", port)
    try:
        assert alice.connect("alice@example.test", "alice-pass", starttls=True)
        assert bob.connect("bob@example.test", "bob-pass", starttls=True)

        script = 'require ["fileinto"];\n# £ UTF-8\nfileinto "INBOX";\n'
        assert alice.putscript("live-main", script) is True
        assert alice.setactive("live-main") is True

        # Bob must not see Alice's script (Roundcube creates 'roundcube')
        bob_active, bob_others = bob.listscripts()
        assert bob_active != "live-main"
        assert "live-main" not in bob_others

        # Active delete guard
        assert alice.deletescript("live-main") is False

        # Genuine Pigeonhole syntax error propagation
        assert alice.checkscript("invalid_pigeonhole_cmd;") is False

        # Rename active script
        assert alice.renamescript("live-main", "live-primary") is True
        active, _ = alice.listscripts()
        assert active == "live-primary"

        downloaded = alice.getscript("live-primary")
        assert downloaded is not None
        assert "# £ UTF-8" in downloaded
    finally:
        alice.logout()
        bob.logout()


async def test_live_roundcube_dovecot_and_sieve_connect(
    live_bridge: tuple[ManageSieveServer, Path, str],
) -> None:
    server, state_dir, docker_bin = live_bridge
    await asyncio.to_thread(_exercise_live_sievelib, server.bound_port)

    # Verify Dovecot filesystem ground truth
    ls_res = subprocess.run(  # noqa: S603
        [
            docker_bin,
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "dovecot",
            "ls",
            "-la",
            "/srv/mail/alice@example.test/sieve",
        ],
        check=True,
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
    )
    assert "live-primary.sieve" in ls_res.stdout

    link_res = subprocess.run(  # noqa: S603
        [
            docker_bin,
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "dovecot",
            "readlink",
            "/srv/mail/alice@example.test/.dovecot.sieve",
        ],
        check=True,
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
    )
    assert "live-primary.sieve" in link_res.stdout

    # Exercise containerised sieve-connect CLI
    cert_path = state_dir / "starttls-cert.pem"
    sc_res = await asyncio.to_thread(
        subprocess.run,
        [
            docker_bin,
            "run",
            "--rm",
            "-i",
            "--network",
            "host",
            "-v",
            f"{cert_path}:/etc/ssl/bridge.pem:ro",
            SIEVE_CONNECT_IMAGE,
            "--server",
            "localhost",
            "--port",
            str(server.bound_port),
            "--user",
            "alice@example.test",
            "--passwordfd",
            "0",
            "--tlscafile",
            "/etc/ssl/bridge.pem",
            "--list",
        ],
        input="alice-pass\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    assert "live-primary" in sc_res.stdout
