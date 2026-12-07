# Roundcube-ManageSieve-Bridge

A local **RFC 5804 ManageSieve** daemon (`127.0.0.1:4190`) that bridges
standard ManageSieve clients (`sieve-connect`, Python `sievelib`, Thunderbird's
`thsmi/sieve` add-on, KMail) to a remote **Roundcube** webmail instance's
`managesieve` plugin over authenticated HTTPS.

## Features

- **RFC 5804 Compliance:** Full `STARTTLS` upgrade (with pre-TLS plaintext
  pipelining defence), SASL `PLAIN` (1-RTT and 2-RTT `""` challenge),
  `CAPABILITY`, `NOOP`, `LISTSCRIPTS`, `GETSCRIPT`, `PUTSCRIPT`, `CHECKSCRIPT`,
  `SETACTIVE`, `DELETESCRIPT`, `RENAMESCRIPT`, `HAVESPACE`, `UNAUTHENTICATE`,
  and `LOGOUT`.
- **Per-Connection Isolation:** Each TCP session owns a dedicated in-memory
  `httpx.AsyncClient` cookie jar and `SecretCredentials` buffer that is wiped
  with zeros on logout or disconnect.
- **Roundcube Skin Compatibility:** Supports Roundcube 1.4–1.7 across
  `elastic`, `larry`, and `classic` skins, `use_secure_urls`, and transparent
  re-authentication on session expiry.
- **Rule-Based Raw-Editor Emulation:** When `managesieve_raw_editor` is
  disabled on the Roundcube server, automatically translates Sieve scripts to
  and from Roundcube's structured filter-rule endpoints (`raw_editor_fallback =
  "rules"` by default, or `"disabled"` to reject with `NO`).
- **Automatic Local STARTTLS:** Generates and caches a local ECDSA P-256
  self-signed certificate (`0600` private key) in
  `$XDG_STATE_HOME/roundcube-managesieve-bridge/`.

## Installation

Requires Python `>= 3.12`. Using `uv`:

```bash
uv tool install .
```

Or in a virtual environment with `pip`:

```bash
python3 -m venv .venv
.venv/bin/pip install .
```

## Configuration

Copy [`config.example.toml`](config.example.toml) to
`$XDG_CONFIG_HOME/roundcube-managesieve-bridge/config.toml` (typically
`~/.config/roundcube-managesieve-bridge/config.toml`) and set
`roundcube_url`:

```toml
listen = "127.0.0.1:4190"
roundcube_url = "https://webmail.example.com/roundcube"
tls_mode = "auto"
```

Start the bridge manually:

```bash
roundcube-managesieve-bridge \
  --roundcube-url https://webmail.example.com/roundcube
```

### User-Level `systemd` Service

Install the hardened user unit from
[`contrib/roundcube-managesieve-bridge.service`](contrib/roundcube-managesieve-bridge.service):

```bash
mkdir -p ~/.config/systemd/user
cp contrib/roundcube-managesieve-bridge.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now roundcube-managesieve-bridge.service
```

## Client Setup

- **`sieve-connect`:**

  ```bash
  sieve-connect --server localhost --port 4190 \
    --user alice@example.com \
    --tlscafile ~/.local/state/roundcube-managesieve-bridge/starttls-cert.pem \
    --list
  ```

- **Thunderbird (`thsmi/sieve` add-on):** Configure host `127.0.0.1`, port
  `4190`, security `STARTTLS`, and accept the local self-signed certificate on
  first connection.
- **Python `sievelib`:** Connect with `Client("127.0.0.1", 4190)` and
  `client.connect(user, password, starttls=True)`.

## Development & Testing

```bash
uv sync
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src tests
uv run pytest
```

To run the live Docker end-to-end suite against genuine Roundcube 1.6 and
Dovecot Pigeonhole:

```bash
uv run pytest -m docker -v
```

## Licence

Licensed under the GNU General Public License v3.0 or later ([`LICENSE`](LICENSE)).
