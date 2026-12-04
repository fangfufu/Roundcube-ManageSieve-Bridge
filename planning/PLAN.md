# Architectural & Implementation Plan: Roundcube-ManageSieve-Bridge

## 1. Objective & Context

`roundcube-managesieve-bridge` is a local daemon that exposes a standard
**RFC 5804 ManageSieve** TCP server (default `127.0.0.1:4190`) on the client
machine and translates ManageSieve commands into authenticated HTTPS requests
against a remote **Roundcube** webmail instance's `managesieve` plugin.

Many shared and institutional mail hosts run Dovecot Pigeonhole or Cyrus Sieve
bound exclusively to `127.0.0.1:4190` on the mail server whilst exposing
Roundcube over HTTPS. By bridging RFC 5804 to Roundcube's web endpoints,
standard ManageSieve clients (`sieve-connect`, Python `sievelib`, Thunderbird's
`thsmi/sieve` add-on, KMail, and CLI scripts) can manage server-side Sieve
scripts transparently without direct port `4190` access.

### 1.1 Mandatory Repository Standards

An agent or developer executing this plan **must** obey all repository rules in
`.agents/rules/` across every file created or modified:

1. **British English (`en-GB`)** (`.agents/rules/british-spelling.md`):
   - Use British spelling (`behaviour`, `initialise`, `serialise`, `normalise`,
     `sanitise`, `synchronise`, `authorise`, `authorisation`, `cancelled`,
     `catalogue`, `colour`, `centre`, `defence`, `licence` as noun) in all
     prose, Markdown, comments, docstrings, log messages, error strings, and
     newly introduced Python identifiers (functions, methods, variables,
     classes, constants, and module names).
   - **Exception:** Keep exact spellings required by external APIs, protocols,
     and libraries (for example, RFC 5804 commands like `AUTHENTICATE`, Python
     stdlib `asyncio.CancelledError`, `ssl.create_default_context`, or
     `pyproject.toml` `license`).
2. **80-Character Line Length** (`.agents/rules/line-length.md`):
   - Wrap all Python source code, comments, docstrings, TOML files, systemd
     units, and Markdown files at **80 columns maximum** (`line-length = 80` in
     Ruff). Only unbreakable URLs or raw test fixtures may exceed 80 columns.
3. **Commit Messages** (`.agents/rules/commit-messages.md`):
   - Use **Conventional Commits** (`feat:`, `fix:`, `test:`, `docs:`, `chore:`)
     in lowercase imperative mood with no trailing full stop, adhering strictly
     to **50/72** formatting (subject `<= 50` chars, body wrapped at `<= 72`
     chars).
4. **GitHub MathJax Safety** (`.agents/rules/github-mathjax.md`):
   - Never leave bare `$` characters in Markdown prose; enclose shell or PHP
     variables in backticks (for example, `` `$XDG_CONFIG_HOME` `` or
     `` `$_POST` ``) or escape literal dollars as `\$`.
5. **Local Port & Licensing**:
   - The project is licensed under **GNU GPL v3.0 or later** (`LICENSE`).
   - Automated tests must bind ephemeral ports (`127.0.0.1:0`). If an ad-hoc
     diagnostic HTTP server is ever started manually, bind port `34521`.

---

## 2. System Architecture Overview

Each incoming TCP client connection owns an isolated `ManageSieveSession` and a
dedicated `RoundcubeClient` (`httpx.AsyncClient`) cookie jar. No credentials,
cookies, or CSRF tokens are shared across TCP connections, eliminating
cross-user session bleed by construction.

```mermaid
flowchart LR
    Client["ManageSieve Client<br/>(sieve-connect / sievelib)"]
    Server["asyncio TCP + STARTTLS<br/>(127.0.0.1:4190)"]
    Session["ManageSieveSession<br/>(RFC 5804 State Machine)"]
    Adapter["RoundcubeClient<br/>(httpx.AsyncClient + CSRF)"]
    RC["Remote Roundcube<br/>(plugins/managesieve)"]

    Client <-->|"RFC 5804 TCP / TLS"| Server
    Server <--> Session
    Session <-->|"Domain Models"| Adapter
    Adapter <-->|"HTTPS + Cookies + JSON/HTML"| RC
```

### 2.1 Technical Stack

- **Runtime:** Python `>= 3.12` (tested on Python 3.12 and 3.13 on Debian
  Trixie).
- **Build Backend:** `hatchling` via PEP 621 `pyproject.toml` (compatible with
  both `uv` and `pip`).
- **Runtime Dependencies:**
  - `httpx >= 0.27,< 1.0` — async HTTPS client, redirect control, cookie jar.
  - `beautifulsoup4 >= 4.12,< 5.0` — resilient HTML DOM extraction across
    Roundcube skins (using Python's built-in `html.parser` backend to avoid C
    `lxml` build requirements, with optional `lxml` acceleration if installed).
  - `cryptography >= 42.0` — programmatic generation of self-signed ECDSA P-256
    X.509 certificates with `localhost` / `127.0.0.1` / `::1` Subject
    Alternative Names (SANs) for local `STARTTLS`.
- **Standard Library Modules:** `asyncio`, `ssl`, `tomllib`, `argparse`,
  `base64`, `json`, `html`, `re`, `logging`, `dataclasses`, `enum`, `pathlib`,
  `secrets`, `urllib.parse`.
- **Development & Test Dependencies:**
  - `pytest >= 8.0`
  - `pytest-asyncio >= 0.24`
  - `pytest-cov >= 5.0`
  - `sievelib >= 1.4` — used both as an independent RFC 5804 client in
    integration tests and as a real RFC 5228 Sieve parser inside the mock
    Roundcube server.
  - `ruff >= 0.6` — linting and 80-column formatting enforcement.
  - `mypy >= 1.11` (`types-beautifulsoup4`) — strict static type checking.

---

## 3. Project Directory Layout & Module Contracts

```text
Roundcube-ManageSieve-Bridge/
├── .agents/
│   └── rules/
├── LICENSE
├── README.md
├── config.example.toml
├── docker-compose.test.yml
├── pyproject.toml
├── contrib/
│   └── roundcube-managesieve-bridge.service
├── planning/
│   └── PLAN.md
├── src/
│   └── roundcube_managesieve_bridge/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── config.py
│       ├── security.py
│       ├── tls.py
│       ├── server.py
│       ├── protocol/
│       │   ├── __init__.py
│       │   ├── constants.py
│       │   ├── errors.py
│       │   ├── lexer.py
│       │   ├── formatter.py
│       │   ├── sasl.py
│       │   └── session.py
│       └── roundcube/
│           ├── __init__.py
│           ├── errors.py
│           ├── models.py
│           ├── parser.py
│           └── client.py
└── tests/
    ├── conftest.py
    ├── docker/
    │   ├── dovecot/
    │   │   ├── Dockerfile
    │   │   ├── dovecot.conf
    │   │   └── users
    │   ├── roundcube/
    │   │   └── managesieve.inc.php
    │   └── sieve-connect/
    │       └── Dockerfile
    ├── fixtures/
    │   ├── mock_roundcube.py
    │   └── html/
    │       ├── login_elastic.html
    │       ├── login_larry.html
    │       ├── managesieve_elastic.html
    │       ├── managesieve_larry.html
    │       ├── managesieve_classic.html
    │       ├── managesieve_no_set_list.html
    │       ├── seteditraw_elastic.html
    │       └── filteredit_elastic.html
    ├── unit/
    │   ├── test_config.py
    │   ├── test_tls.py
    │   ├── test_security.py
    │   ├── test_lexer.py
    │   ├── test_formatter.py
    │   ├── test_sasl.py
    │   └── test_roundcube_parser.py
    ├── integration/
    │   ├── test_roundcube_client.py
    │   ├── test_rfc5804_compliance.py
    │   ├── test_sievelib_interop.py
    │   └── test_sieve_connect_cli.py
    └── e2e/
        └── test_docker_live_stack.py
```

### 3.1 `pyproject.toml` Specification

Configure `pyproject.toml` with:
- `[project]`:
  - `name = "roundcube-managesieve-bridge"`
  - `version = "0.1.0"`
  - `requires-python = ">=3.12"`
  - `license = { file = "LICENSE" }`
  - `[project.scripts]`:
    `roundcube-managesieve-bridge = "roundcube_managesieve_bridge.cli:main"`
- `[tool.hatch.build.targets.wheel]`:
  - `packages = ["src/roundcube_managesieve_bridge"]`
- `[tool.ruff]`:
  - `line-length = 80`
  - `target-version = "py312"`
  - `[tool.ruff.lint]`: `select = ["E", "F", "W", "I", "B", "UP", "SIM", "S"]`
    (ignoring `S101` in `tests/`).
- `[tool.mypy]`:
  - `python_version = "3.12"`, `strict = true`, `mypy_path = "src"`.
- `[tool.pytest.ini_options]`:
  - `asyncio_mode = "auto"`, `testpaths = ["tests"]`.
  - `addopts = "-m 'not docker'"` so standard `uv run pytest` executes in under
    2 seconds without requiring running containers.
  - `markers = ["docker: live end-to-end tests using Roundcube + Dovecot"]`.

### 3.2 Module Responsibilities & Key Interfaces

- `config.py`:
  - `BridgeConfig` frozen dataclass holding validated runtime settings.
  - `load_config(argv: Sequence[str] | None = None) -> BridgeConfig`: merges
    CLI flags over TOML config (`--config` or default XDG path
    `$XDG_CONFIG_HOME/roundcube-managesieve-bridge/config.toml`) over built-in
    defaults.
- `security.py`:
  - `SecretCredentials`: holds `username: str` and `password_bytes: bytearray`
    with explicit `wipe() -> None` zeroing the `bytearray` on logout/close and
    `__repr__` returning `"SecretCredentials(username='***')"`.
  - `RedactingFilter(logging.Filter)`: scrubs patterns matching `_pass=...`,
    `AUTHENTICATE "PLAIN" ...`, `roundcube_sessid=...`, `roundcube_sessauth=`,
    and `X-Roundcube-Request` values from log records.
  - `is_loopback_host(host: str) -> bool`: checks IPv4/IPv6 loopback
    (`127.0.0.0/8`, `::1`, or `"localhost"`).
- `tls.py`:
  - `initialise_tls_context(config: BridgeConfig) -> ssl.SSLContext | None`:
    loads user-supplied `--tls-cert` + `--tls-key`, or generates/loads a
    local self-signed ECDSA P-256 certificate (`0600` key permissions) in
    `$XDG_STATE_HOME/roundcube-managesieve-bridge/` when `tls_mode` is `"auto"`
    (the default). Configures TLS 1.2+ minimum (`ssl.TLSVersion.TLSv1_2`).
- `protocol/lexer.py`:
  - `CommandReader`: wraps `asyncio.StreamReader` with strict byte-accurate
    line reading (`read_crlf_line`), literal header detection (`{N+}\r\n` and
    lenient `{N}\r\n`), exact `readexactly(N)` byte streaming, and tokenisation
    into `ParsedCommand(name: str, args: list[str | bytes])`.
  - `has_buffered_bytes() -> bool`: checks whether unconsumed plaintext bytes
    remain in the underlying reader buffer prior to `STARTTLS`.
- `protocol/formatter.py`:
  - `serialise_capabilities(...) -> bytes`
  - `format_quoted_or_literal(text: str) -> bytes`
  - `format_script_response(script_text: str) -> bytes`
  - `format_ok(code: str | None = None, message: str | None = None) -> bytes`
  - `format_no(code: str | None = None, message: str | None = None) -> bytes`
  - `format_bye(code: str | None = None, message: str | None = None) -> bytes`
- `protocol/sasl.py`:
  - `SaslPlainIdentity(authzid: str, authcid: str, password: bytearray)`
  - `decode_sasl_plain(b64_payload: str) -> SaslPlainIdentity`
- `protocol/session.py`:
  - `SessionState(Enum)`: `NON_AUTHENTICATED`, `STARTTLS_UPGRADING`,
    `AUTHENTICATING`, `AUTHENTICATED`, `LOGOUT`.
  - `ManageSieveSession`: drives one client TCP connection from greeting banner
    through command dispatch to teardown.
- `roundcube/models.py`:
  - `ScriptSet(name: str, active: bool)`
  - `SieveDiagnostic(line: int | None, message: str)`
  - `RoundcubeEnv`: parsed `rcmail.set_env` fields (`request_token`,
    `filtersets`, `currentset`, `raw_sieve_editor`, `disabled_actions`,
    `no_set_list`, `filter_conn_error`).
- `roundcube/parser.py`:
  - Stateless HTML, inline-JS, and JSON parsers supporting Roundcube 1.4, 1.5,
    1.6, and 1.7 (`elastic`, `larry`, and `classic` skins).
- `roundcube/client.py`:
  - `UpstreamBackend` (`typing.Protocol`) and concrete `RoundcubeClient`
    implementing async methods: `authenticate`, `list_scripts`, `get_script`,
    `put_script`, `check_script`, `set_active`, `delete_script`,
    `rename_script`, `have_space`, `keep_alive`, `probe_extensions`, and
    `close`.
- `server.py` & `cli.py`:
  - `ManageSieveServer`: `asyncio.start_server` wrapper managing active session
    tasks, connection concurrency cap (`max_connections`), idle timeouts, and
    graceful `SIGINT`/`SIGTERM` drain.

---

## 4. Configuration, CLI, & Security Design

### 4.1 CLI Arguments & TOML Keys

Each option may be set via CLI flag or TOML key (CLI flags take precedence):

- `--config PATH` (default: XDG config path): Optional TOML configuration file.
- `--listen HOST:PORT` / `listen = "127.0.0.1:4190"`: Local bind address and
  TCP port.
- `--roundcube-url URL` / `roundcube_url` *(required)*: Base URL of the remote
  Roundcube instance.
- `--roundcube-host HOST` / `roundcube_host` (default: `None`): Optional
  `_host` login selector value for multi-host Roundcube setups.
- `--tls-mode MODE` / `tls_mode = "auto"`: `"auto"`, `"custom"`, or
  `"disabled"`.
- `--tls-cert PATH` / `tls_cert` (default: `None`): PEM certificate when
  `tls_mode = "custom"`.
- `--tls-key PATH` / `tls_key` (default: `None`): PEM private key when
  `tls_mode = "custom"`.
- `--allow-insecure-auth` / `allow_insecure_auth = false`: Permit SASL `PLAIN`
  without `STARTTLS` (restricted to loopback bind addresses).
- `--allow-insecure-upstream-http` / `allow_insecure_upstream_http = false`:
  Allow `http://` Roundcube URL (local mock testing only).
- `--upstream-ca-bundle PATH` / `upstream_ca_bundle` (default: `None`): Custom
  CA PEM bundle for verifying the upstream Roundcube HTTPS certificate.
- `--sieve-extensions LIST` / `sieve_extensions` (default: baseline set):
  Space- or comma-separated list of advertised `SIEVE` extensions.
- `--probe-extensions` / `probe_extensions = true`: Refine advertised `SIEVE`
  extensions post-login by inspecting Roundcube's filter UI.
- `--max-script-size BYTES` / `max_script_size = 1048576`: Maximum upload
  literal size in bytes (default 1 MiB).
- `--request-timeout SECS` / `request_timeout = 30.0`: Per-HTTP-request timeout
  in seconds.
- `--idle-timeout SECS` / `idle_timeout = 1800.0`: Client TCP idle timeout in
  seconds (default 30 minutes).
- `--max-connections N` / `max_connections = 16`: Maximum concurrent TCP client
  sessions.
- `--log-level LEVEL` / `log_level = "INFO"`: `DEBUG`, `INFO`, `WARNING`, or
  `ERROR`.

Default baseline `sieve_extensions` advertised prior to post-auth probing:
`fileinto reject envelope encoded-character vacation subaddress`
`comparator-i;ascii-numeric relational regex imap4flags copy include variables`
`body enotify environment mailbox date index ihave duplicate mime editheader`.

### 4.2 Security Invariants

1. **Upstream HTTPS Enforcement:** `roundcube_url` must use `https://` unless
   `--allow-insecure-upstream-http` is explicitly enabled (and restricted to
   loopback or test environments with a prominent `WARNING` log).
2. **Pre-TLS Authentication Guard (RFC 5804 §1.6):**
   - When `tls_active` is `False` and `allow_insecure_auth` is `False`:
     - Omit `"PLAIN"` from `"SASL"` in `CAPABILITY` (emit `"SASL" ""`).
     - Reject `AUTHENTICATE` with
       `NO (ENCRYPT-NEEDED) "TLS required before authentication"`.
   - Refuse startup if `allow_insecure_auth` is `True` on a non-loopback bind
     address (for example, `0.0.0.0`), preventing accidental cleartext password
     exposure on a LAN.
3. **Zero Disk Credential Persistence:** User passwords exist solely in an
   in-memory `bytearray` inside `SecretCredentials` for the lifetime of that
   client connection and are overwritten with zeros (`0x00`) upon `LOGOUT`,
   `UNAUTHENTICATE`, or socket teardown.

---

## 5. Frontend Design: RFC 5804 State Machine & Wire Parser

### 5.1 State Transitions

```mermaid
stateDiagram-v2
    [*] --> NON_AUTHENTICATED: TCP Connect + Send Banner
    NON_AUTHENTICATED --> STARTTLS_UPGRADING: STARTTLS
    STARTTLS_UPGRADING --> NON_AUTHENTICATED: TLS Handshake OK + New Banner
    STARTTLS_UPGRADING --> [*]: TLS Handshake Failure
    NON_AUTHENTICATED --> AUTHENTICATING: AUTHENTICATE "PLAIN" (no arg)
    AUTHENTICATING --> NON_AUTHENTICATED: "*" or Auth Failed (NO)
    AUTHENTICATING --> AUTHENTICATED: Base64 Credentials Valid (OK)
    NON_AUTHENTICATED --> AUTHENTICATED: AUTHENTICATE "PLAIN" <b64> Valid (OK)
    AUTHENTICATED --> NON_AUTHENTICATED: UNAUTHENTICATE (OK)
    NON_AUTHENTICATED --> LOGOUT: LOGOUT (OK)
    AUTHENTICATED --> LOGOUT: LOGOUT (OK)
    LOGOUT --> [*]: Close Transport
```

### 5.2 Command Legality Matrix

| Command | `NON_AUTHENTICATED` | `AUTHENTICATED` | Notes |
| :--- | :--- | :--- | :--- |
| `CAPABILITY` | Allowed | Allowed | Re-emits current capabilities + `OK` |
| `STARTTLS` | Allowed (if `!tls`) | `NO` | Illegal if `tls_active` or authed |
| `AUTHENTICATE` | Allowed (TLS/insecure) | `NO` | Illegal once authed |
| `UNAUTHENTICATE` | `NO` | Allowed | Logs out Roundcube, resets session |
| `NOOP` | Allowed | Allowed | Echoes `(TAG "<t>")` if tag given |
| `LOGOUT` | Allowed | Allowed | Best-effort Roundcube logout + `OK` |
| `LISTSCRIPTS` | `NO` | Allowed | Requires authentication |
| `GETSCRIPT` | `NO` | Allowed | Requires authentication |
| `PUTSCRIPT` | `NO` | Allowed | Requires authentication |
| `SETACTIVE` | `NO` | Allowed | Requires authentication |
| `DELETESCRIPT` | `NO` | Allowed | Requires authentication |
| `RENAMESCRIPT` | `NO` | Allowed | Requires authentication |
| `CHECKSCRIPT` | `NO` | Allowed | Requires authentication |
| `HAVESPACE` | `NO` | Allowed | Requires authentication |

Command names are **case-insensitive** ASCII (`authenticate`, `Authenticate`,
and `AUTHENTICATE` are identical per RFC 5804 §1.7).

### 5.3 Framing, Tokenisation, & Octet-Counted Literals

ManageSieve grammar (RFC 5804 §4) is line-oriented (`CRLF = "\r\n"`), with
embedded byte-counted literals. Careless line-splitting breaks scripts and
multi-byte UTF-8 payloads. Implement `CommandReader` with the following exact
rules:

1. **Line Reading (`read_crlf_line`):**
   - Read up to `\n` with a hard 8192-byte per-line cap (excluding literal
     bodies). If exceeded without `\n`, return
     `NO "Command line too long"` and close if unrecoverable.
   - Strip `\r\n` (accept bare `\n` leniently on command lines for manual `nc`
     testing, while **always** emitting strict `\r\n` from the server).
2. **Arguments & Quoted Strings:**
   - Parse `SP`-separated tokens on the command line:
     - Unquoted atom (only command name, or `number` in `HAVESPACE`).
     - Quoted string (`"..."`): UTF-8 octets, unescaping `\"` -> `"` and
       `\\` -> `\`. Reject raw NUL (`\x00`), CR, or LF inside quoted strings.
     - Literal marker at end of line: `{<number>+}` (`literal-c2s` per RFC 5804
       §4) or lenient `{<number>}`. Note that RFC 5804 client-to-server
       literals are **always non-synchronising** (the server **never** sends
       `+\r\n` before receiving literal octets).
3. **Streaming Literal Octets & Trailing Command `CRLF`:**
   - Validate `0 <= number <= config.max_script_size`. If
     `number > config.max_script_size`, drain up to a small safety threshold or
     send `BYE (QUOTA) "Literal exceeds maximum allowed size"` and close the
     socket rather than buffering unbounded memory.
   - Call `await reader.readexactly(number)` to read exact raw octets, then
     decode as strict UTF-8 (`errors="strict"` -> `NO "Invalid UTF-8"` on
     `UnicodeDecodeError`).
   - **Critical Framing Detail:** After the `number` literal octets, if no more
     arguments follow on that command, the client still terminates the command
     with `CRLF` (for example, `sievelib` sends
     `PUTSCRIPT "name" {14+}\r\nrequire [];\r\n\r\n`). `CommandReader` must
     read the remainder of the logical command line after each literal: if the
     remainder is empty (`b""`), the command is complete; if it starts with
     `SP`, continue parsing remaining arguments on that logical command!
4. **Outgoing Server-to-Client Literals (`literal-s2c`):**
   - Server-to-client literals **must** use `{<byte_len>}\r\n` (**without** `+`
     per RFC 5804 §4 `literal-s2c = "{" number "}" CRLF *OCTET`).
   - Always compute `byte_len = len(payload.encode("utf-8"))`, never `len(str)`.

### 5.4 Greeting & `CAPABILITY` Format

Immediately upon TCP accept, after `STARTTLS` handshake completion, and in
response to `CAPABILITY`, send:

```text
"IMPLEMENTATION" "Roundcube-ManageSieve-Bridge"
"SASL" "PLAIN"
"SIEVE" "fileinto reject envelope ... editheader"
"STARTTLS"
"UNAUTHENTICATE"
"VERSION" "1.0"
OK
```

- Omit `"STARTTLS"` if `tls_mode == "disabled"` or `tls_active == True`.
- Replace `"SASL" "PLAIN"` with `"SASL" ""` when `tls_active == False` and
  `allow_insecure_auth == False` (and once `AUTHENTICATED`, RFC 5804 §2.4 still
  allows advertising `"SASL" "PLAIN"` or `""`).
- Advertising `"VERSION" "1.0"` is mandatory: `sievelib` inspects `"VERSION"`
  in capabilities to decide whether the server supports native `CHECKSCRIPT`
  and `RENAMESCRIPT`.

### 5.5 `STARTTLS` Upgrade Procedure

1. Verify state is `NON_AUTHENTICATED`, `ssl_context is not None`, and
   `tls_active is False` (otherwise reply `NO "STARTTLS not available"`).
2. Verify command has zero arguments (else `NO "Syntax error"`).
3. **Plaintext Injection Defence (CVE-2011-0411 / RFC 5804 §2.2):** Check
   `command_reader.has_buffered_bytes()`. If the client pipelined extra bytes
   after `STARTTLS\r\n` prior to TLS negotiation, reply
   `BYE "Command pipelining across STARTTLS forbidden"` and close transport.
4. Transition to `STARTTLS_UPGRADING`, write
   `OK "Begin TLS negotiation now"\r\n`, and `await writer.drain()`.
5. Call Python 3.12+'s native
   `await writer.start_tls(ssl_context, ssl_handshake_timeout=15.0)`.
   (`StreamWriter.start_tls` automatically detects `server_side=True` on
   sockets accepted by `asyncio.start_server` and rebinds the stream protocol).
6. Set `tls_active = True`, transition back to `NON_AUTHENTICATED`, and
   **immediately send the fresh unsolicited `CAPABILITY` banner** (without
   `"STARTTLS"` and with `"SASL" "PLAIN"`) per RFC 5804 §2.2.

### 5.6 `AUTHENTICATE "PLAIN"` Flows (Important RFC 5804 Distinction)

> **Critical Protocol Note:** Unlike IMAP (RFC 3501), RFC 5804 §2.1 **does not**
> use `+\r\n` for SASL challenge continuations! In ManageSieve, server
> challenges are ManageSieve `string` tokens. An empty challenge for `PLAIN`
> **must** be sent as `""\r\n` (an empty quoted string followed by `CRLF`).

Support both RFC 5804 §2.1 SASL `PLAIN` flows:

1. **Initial-Response Flow (1 RTT, used by `sievelib` and `sieve-connect`):**
   - Client sends: `AUTHENTICATE "PLAIN" "<base64>"\r\n` (or literal
     `{N+}\r\n<base64>\r\n`).
2. **Challenge-Response Flow (2 RTT):**
   - Client sends: `AUTHENTICATE "PLAIN"\r\n`.
   - Server transitions to `AUTHENTICATING` and sends: `""\r\n`.
   - Client sends one ManageSieve `string` line (`"<base64>"\r\n` or
     `{N+}\r\n<base64>\r\n`).
   - If the decoded string is `"*"`, transition to `NON_AUTHENTICATED` and
     send `NO "Authentication cancelled"\r\n`.
3. **SASL `PLAIN` Decoding (RFC 4616):**
   - Base64-decode strictly (`validate=True`) into raw bytes.
   - Split on `b"\x00"` — must yield **exactly 3 parts**:
     `[authzid_bytes, authcid_bytes, passwd_bytes]`.
   - Decode `authzid`, `authcid`, and `passwd` as UTF-8 (`authcid` and `passwd`
     must be non-empty).
   - If `authzid` is non-empty and `authzid != authcid`, reject with
     `NO "Proxy authorisation is not supported"\r\n` (Roundcube web login
     authenticates solely as the target mailbox user).
   - Call `await roundcube_client.authenticate(authcid, passwd)`.
   - On success: if `config.probe_extensions` is `True`, optionally run the
     one-time capability probe, transition to `AUTHENTICATED`, and send
     `OK "Authenticated"\r\n`.
   - On invalid credentials: transition to `NON_AUTHENTICATED`, pause briefly
     (or rely on Roundcube's response latency), and send
     `NO "Authentication failed"\r\n`.

### 5.7 Wire Formatting of Responses

- **`LISTSCRIPTS`:**
  - Zero or more lines: `"<escaped_name>"\r\n` for inactive sets, and
    `"<escaped_name>" ACTIVE\r\n` for the active set (use `{byte_len}\r\n<name>`
    if `<name>` ever contains CR/LF, otherwise quoted string), followed by
    `OK "Listscripts completed"\r\n`.
- **`GETSCRIPT "<name>"`:**
  - Normalise bare `\n` line endings in `<script_body>` to `\r\n` (RFC 5228
    §2.2 canonical wire format, ensuring `sievelib` and `sieve-connect` parse
    line boundaries identically).
  - Encode as UTF-8 bytes `raw = normalised.encode("utf-8")`.
  - Send `{len(raw)}\r\n` + `raw` + `\r\nOK\r\n`.
    - Example for empty script (`b""`): `{0}\r\n\r\nOK\r\n`.
- **`NOOP [<tag>]`:**
  - With no argument: `OK "NOOP completed"\r\n`.
  - With `<tag>` string (RFC 5804 §2.11):
    `OK (TAG "<escaped_tag>") "NOOP completed"\r\n`.
- **`NO` Diagnostics:**
  - Single-line reason: `NO (<CODE>) "<escaped_reason>"\r\n` (or
    `NO "<escaped_reason>"\r\n` if no response code applies).
  - Multi-line reason (for example, multiple Sieve compiler line errors):
    `NO {<byte_len>}\r\n<utf8_lines_crlf>\r\n` (RFC 5804 §4 `response-nobye`
    forbids CR/LF inside quoted strings and uses `literal-s2c` instead; both
    `sievelib` and `sieve-connect` parse literal `NO` payloads natively).

---

## 6. Backend Design: Roundcube HTTP & HTML/JSON Adapter

> **Verified Ground Truth (Roundcube 1.4–1.6+):** The endpoint and DOM rules
> below are verified directly against Roundcube's upstream `managesieve.php`,
> `rcube_sieve_engine.php`, `rcube_sieve.php`, `managesieve.js`,
> `rcmail_output_json.php`, and templates across the **Elastic**, **Larry**, and
> **Classic** skins. Do **not** invent unverified action names such as
> `plugin.managesieve-setrename` or `plugin.managesieve-setdis` — they do not
> exist in Roundcube.

### 6.1 Session, Cookie, CSRF, & JSON AJAX Mechanics

1. **Per-Session `httpx.AsyncClient`:**
   - Instantiate with `follow_redirects=False` (manual redirect inspection is
     cleaner and prevents silent login-page redirects from looking like `200 OK`
     settings responses!), `timeout=config.request_timeout`, TLS verification
     enabled (`verify=config.upstream_ca_bundle or True`), and a standard
     `User-Agent: Roundcube-ManageSieve-Bridge/0.1`.
2. **Dual Output Modes in Roundcube (`rcmail.php` line 145):**
   - **HTML Mode (omit `X-Roundcube-Request` header):** Roundcube renders full
     skin HTML containing inline `<script>` calls such as
     `rcmail.set_env({...});`. Use HTML mode for:
     - `GET /?_task=login` (initial login form scrape)
     - `GET /?_task=settings&_action=plugin.managesieve` (listing sets & active
       status)
     - `GET /?_task=settings&_action=plugin.managesieve-action&_act=setget...`
       (raw script binary download)
     - `GET /?_task=settings&_action=plugin.managesieve-action&_framed=1...`
       (fallback raw textarea or extension probe)
   - **JSON AJAX Mode (send `X-Roundcube-Request: <request_token>` header and
     `_remote=1` parameter):** Roundcube's `check_request()` validates the CSRF
     token directly from `X-Roundcube-Request` and `rcmail_output_json` returns
     compact `application/json`:
     ```json
     {
       "action": "plugin.managesieve-saveraw",
       "env": {
         "sieve_errors": [{"line": "3", "msg": " unknown command 'foo'"}]
       },
       "exec": "this.display_message(\"Unable to save filter.\",\"error\",0);\n"
     }
     ```
     Use JSON AJAX mode for all mutating `POST` operations (`saveraw`, `save`,
     `setact`, `deact`, `setdel`) and `keep-alive`.
3. **`use_secure_urls` Support (`rcube.php` line 985):**
   - Some Roundcube installations enable `$config['use_secure_urls'] = true`,
     embedding a 16-byte per-session token in the URL path on post-login `302`
     redirect (for example, `Location: /AbCdEf0123456789/?_task=mail` or
     `./AbCdEf0123456789/?_task=mail`).
   - Resolve the post-login `Location` header against `roundcube_url` and store
     its directory base URL (`active_base_url`) for all subsequent authenticated
     requests in that session!

### 6.2 Authentication & Session Expiry Lifecycle

1. **Step 1 — Fetch Login Token (`GET <roundcube_url>?_task=login`):**
   - Parse `<form>` with BeautifulSoup:
     - Extract `<input name="_token" value="...">` (fallback: regex on
       `"request_token":"([^"]+)"` in inline `<script>`).
     - Check `<input type="hidden" name="_host">` or `<select name="_host">`:
       if `config.roundcube_host` is configured, send `_host`; else if a hidden
       `_host` input exists, preserve its `value`.
2. **Step 2 — Submit Credentials (`POST <roundcube_url>?_task=login`):**
   - Form fields (`application/x-www-form-urlencoded`):
     - `_token`: scraped login token
     - `_task`: `"login"`
     - `_action`: `"login"`
     - `_timezone`: `"_default_"`
     - `_url`: `"_task=settings&_action=plugin.managesieve"`
     - `_user`: `username`
     - `_pass`: `password`
     - `_host`: *(if present/configured)*
   - **Success Detection:** HTTP `302` (or `303`) response whose `Location`
     points to `_task=mail` or `_task=settings` (not `_task=login`), accompanied
     by a rotated `roundcube_sessid` / `roundcube_sessauth` cookie. Update
     `active_base_url` from `Location`, follow the redirect via `GET` to load
     `plugin.managesieve`, and capture the post-login authenticated
     `request_token` and initial `RoundcubeEnv`!
   - **Failure Detection:** HTTP `401` or `200` rendering the login form (or
     `display_message("...", "warning"|"error")`). Raise
     `RoundcubeAuthError` -> `NO "Authentication failed"`.
3. **Transparent Re-Authentication on Session Expiry:**
   - If a mid-session request returns HTTP `401`/`403`, a `302` redirect to
     `_task=login` / `_err=session`, or JSON `exec` containing
     `this.session_error(` or `this.redirect(` to `_task=login`:
     - Clear cookies, reset `active_base_url`, re-run `authenticate()` **once**
       using the in-memory `SecretCredentials`, and retry the operation once.
     - If re-authentication also fails, raise `RoundcubeSessionExpiredError` ->
       emit `BYE (TRYLATER) "Upstream Roundcube session expired"` and close.

### 6.3 Exact Endpoint Mapping for Every ManageSieve Operation

#### A. `LISTSCRIPTS` (and Environment Sync)
- **Request:** `GET <active_base_url>?_task=settings&_action=plugin.managesieve`
  (HTML mode).
- **Extraction (`roundcube/parser.py`):**
  1. Extract `rcmail.set_env({...})` JSON object from `<script>` tags (note:
     Roundcube emits `rcmail.set_env({...});` at the top of `get_js_commands()`
     across Elastic, Larry, and Classic skins). Update `request_token`,
     `raw_sieve_editor`, `managesieve_disabled_actions`,
     `managesieve_no_set_list`, `filtersets`, `currentset`, and
     `filterconnerror`.
  2. If `filterconnerror` is `True`, Roundcube itself cannot reach its local
     ManageSieve server (`localhost:4190`); raise `RoundcubeUpstreamSieveError`
     -> `NO (TRYLATER) "Roundcube failed to reach mail server Sieve backend"`.
  3. **Special Case (`managesieve_no_set_list == True`):** When the admin added
     `list_sets` in `disabled_actions`, `<table id="filtersetslist">`
     is omitted and Roundcube forces `currentset` active. Return
     `[ScriptSet(name=env.currentset, active=True)]` (or `[]` if empty).
  4. **Standard Case (`Elastic`, `Larry`, and `Classic` skins):** All three
     official skins render `<table id="filtersetslist">` where each row is
     `<tr id="rcmrowS0" class="disabled"><td class="name">...</td></tr>` when
     **inactive**, and `<tr id="rcmrowS1"><td class="name">...</td></tr>`
     (**without** `"disabled"` in `class`) when **active**!
     - Map each `<tr id="rcmrow<key>">` via `env.filtersets[<key>]` (falling
       back to `<td class="name">` text if `env.filtersets` is absent) to get
       the exact unescaped script name, and set
       `active = "disabled" not in tr_classes`.
     - If Kolab KEP:14 causes multiple sets to appear active, mark only the
       first active set as `active=True` (RFC 5804 allows at most one `ACTIVE`
       script in `LISTSCRIPTS`) and log a `DEBUG` note.

#### B. `GETSCRIPT "<name>"`
- First refresh or check `list_scripts()` to confirm `<name>` exists; if absent,
  raise `ScriptNotFoundError` -> `NO (NONEXISTENT) "Script does not exist"`.
- **Primary Fast-Path (`_act=setget`):** Used when `"download_set"` is not in
  `disabled_actions`:
  ```text
  GET <active_base_url>?_task=settings&_action=plugin.managesieve-action
      &_act=setget&_set=<urlencoded_name>&_token=<request_token>
  ```
  (HTML/raw mode — **do not** send `X-Roundcube-Request`).
  - Roundcube (`rcube_sieve_engine.php` line 442) responds with
    `Content-Disposition: attachment; filename="<name>.txt"` and echoes the
    exact unmodified script bytes (`echo $script; exit;`).
  - Verify `Content-Disposition` contains `attachment`:
    - Present + `b""` body -> genuinely empty 0-byte script `""`.
    - Absent + `b""` body -> protected or nonexistent script -> raise
      `ScriptNotFoundError` (`NO (NONEXISTENT)`).
- **Fallback Path (`_seteditraw=1`):** Used when `"download_set"` is disabled
  and `raw_sieve_editor` is `True`:
  ```text
  GET <active_base_url>?_task=settings&_action=plugin.managesieve-action
      &_framed=1&_nav=hide&_seteditraw=1&_set=<urlencoded_name>
  ```
  - Parse `<textarea id="rawfiltersettxt" name="rawsetcontent">` with
    BeautifulSoup, read its text content (note HTML5 strips one leading newline
    inside `<textarea>`, and Roundcube calls `rtrim($script)` on line 1382),
    and append `"\n"` if non-empty.

#### C. `PUTSCRIPT "<name>" <body>` (Critical Roundcube Quirk Handled)

> **Crucial Roundcube Quirk (`rcube_sieve_engine.php` lines 514–523):**
> `saveraw()` calls `$error = $this->start()`, which attempts to load
> `$_POST['_set']` via `Net_Sieve::getScript($name)`. If `<name>` **does not
> exist yet**, `start()` returns `ERROR_OTHER` (`255`), and `saveraw()` aborts
> **before** calling `save_script()`! Therefore, uploading a brand-new script
> requires creating an empty set first via `plugin.managesieve-save`
> (`_newset=1`) and rolling it back if `saveraw()` rejects the Sieve syntax.

Execute `put_script(name, body)` as follows:
1. Validate `len(name) <= 128` (`NO "Script name too long"`) and
   `len(body.encode("utf-8")) <= config.max_script_size`
   (`NO (QUOTA) "Script exceeds maximum size"`).
2. Require `raw_sieve_editor == True` (if `False`, see fallback note below).
3. Check current `list_scripts()` to determine
   `already_exists = any(s.name == name for s in sets)`.
4. **If `not already_exists`:**
   - Create empty filter set via JSON AJAX `POST`:
     - URL: `<active_base_url>?_task=settings&_action=plugin.managesieve-save`
     - Header: `X-Roundcube-Request: <request_token>`
     - Form data: `_task=settings`, `_action=plugin.managesieve-save`,
       `_newset=1`, `_name=<name>`, `_from=none`, `_remote=1`,
       `_token=<request_token>`.
   - Verify JSON `exec` contains `managesieve_updatelist("setadd"` (if it fails
     with `namereserved` or `disabledaction`, return `NO "<reason>"`).
5. **Save Raw Content via JSON AJAX `POST`:**
   - URL: `<active_base_url>?_task=settings&_action=plugin.managesieve-saveraw`
   - Header: `X-Roundcube-Request: <request_token>`
   - Form data: `_task=settings`, `_action=plugin.managesieve-saveraw`,
     `_set=<name>`, `rawsetcontent=<body_lf>`, `_remote=1`,
     `_token=<request_token>` (normalise `\r\n` to `\n` in `rawsetcontent` to
     match browser form submissions and `rcube_sieve.php`).
   - Note: When `body` is `""`, Roundcube (`rcube_sieve.php` line 179) stores
     `"/* empty script */"`, which is a valid no-op Sieve comment.
6. **Evaluate Result & Atomic Rollback:**
   - **Success:** JSON `exec` contains `managesieve_updatelist("refresh"` or
     `display_message(..., "confirmation")` and `env.sieve_errors` is absent ->
     return `OK`.
   - **Syntax / Save Failure:**
     - **If `not already_exists`:** Roll back the empty set created in Step 4
       via `POST plugin.managesieve-action` (`_act=setdel`, `_set=<name>`,
       `_remote=1`) inside a `try ... finally` guard so failed `PUTSCRIPT`
       leaves zero orphaned scripts on the server (RFC 5804 §2.6 atomicity)!
     - Extract `env.sieve_errors` (`[{"line": "3", "msg": "..."}]`) and format
       as `"line 3: ..."` lines, falling back to the `display_message` error
       text if `sieve_errors` is empty; raise `SieveSyntaxError(diagnostics)`.
- *Fallback if `raw_sieve_editor == False`:* Return a clear `NO` reply:
  `NO "Roundcube raw Sieve editor is disabled on server"`
  (do not silently pass raw scripts through `_newset=1&_from=file`, because
  Roundcube's `_from=file` parses and re-serialises scripts through
  `rcube_sieve_script`, which mutates `elsif` constructs and drops unsupported
  comments/formatting).

#### D. `CHECKSCRIPT <body>`
- Roundcube has no standalone syntax-check endpoint.
- When `"new_set"` and `"delete_set"` are **not** in `disabled_actions` and
  `raw_sieve_editor` is `True`:
  1. Generate temporary name
     `temp_name = f"__rcbridge_chk_{secrets.token_hex(6)}"`
     (guaranteed `<= 27` chars, non-colliding, and inactive).
  2. Create empty set `temp_name` (`_newset=1`, `_from=none`).
  3. In a `try ... finally` block:
     - `try`: `POST plugin.managesieve-saveraw` (`_set=temp_name`,
       `rawsetcontent=body`) and record `OK` vs `env.sieve_errors`.
     - `finally`: unconditionally delete `temp_name` via
       `POST plugin.managesieve-action` (`_act=setdel`, `_set=temp_name`).
       (Note: although `managesieve.js` disables the UI delete button when only
       one set exists, `rcube_sieve_engine.php` line 427 enforces **no** minimum
       set count in PHP!).
- When `"new_set"` or `"delete_set"` is disabled on Roundcube: return
  `NO "CHECKSCRIPT unavailable: set creation/deletion disabled in Roundcube"`.

#### E. `SETACTIVE "<name>"` and `SETACTIVE ""`
- **Activate (`<name> != ""`):**
  1. Check `list_scripts()`; if `<name>` does not exist, return
     `NO (NONEXISTENT) "Script does not exist"`.
  2. If already active, still call Roundcube (or return `OK`; calling Roundcube
     confirms server state).
  3. JSON AJAX `POST` to
     `<active_base_url>?_task=settings&_action=plugin.managesieve-action`
     with `_act=setact`, `_set=<name>`, `_remote=1`. Verify `exec` contains
     `managesieve_updatelist("setact"` with `"active":true`.
- **Deactivate All (`<name> == ""`):**
  1. Check `list_scripts()` to find currently active set `active_set`.
  2. If no set is active, return `OK` immediately (RFC 5804 §2.8 idempotence).
  3. JSON AJAX `POST` to
     `<active_base_url>?_task=settings&_action=plugin.managesieve-action`
     with `_act=deact`, `_set=<active_set.name>`, `_remote=1`. (Passing the
     active script name works in both standard ManageSieve mode and Kolab KEP:14
     mode!).

#### F. `DELETESCRIPT "<name>"` (Critical Active-Script Guard)

> **Crucial RFC 5804 vs Roundcube Divergence (`rcube_sieve.php` line 271):**
> Roundcube's `remove()` automatically calls `setActive('')` before deleting an
> active script! By contrast, **RFC 5804 §2.9 mandates** that `DELETESCRIPT` on
> an active script **must fail** with `NO (ACTIVE)` without deleting or
> deactivating it.

1. Refresh `list_scripts()` immediately before deletion.
2. If `<name>` is not in the list -> return
   `NO (NONEXISTENT) "Script does not exist"`.
3. **If `<name>` is active -> immediately return
   `NO (ACTIVE) "Active script cannot be deleted"` without sending `_act=setdel`
   to Roundcube!**
4. Otherwise, JSON AJAX `POST` to
   `<active_base_url>?_task=settings&_action=plugin.managesieve-action`
   with `_act=setdel`, `_set=<name>`, `_remote=1`. Verify `exec` contains
   `managesieve_updatelist("setdel"`.

#### G. `RENAMESCRIPT "<old>" "<new>"`
- Roundcube has **no** rename action, **but** `plugin.managesieve-save` supports
  direct server-side script copying (`_newset=1`, `_from=set`, `_copy=<old>`),
  avoiding downloading and re-uploading the script body!
1. Refresh `list_scripts()`.
2. If `<old>` not found -> return
   `NO (NONEXISTENT) "Old script does not exist"`.
3. If `<new>` already exists (including when `<old> == <new>`) -> return
   `NO (ALREADYEXISTS) "Target script name already exists"` (RFC 5804 §2.10).
4. Copy on server via JSON AJAX `POST plugin.managesieve-save`:
   `_newset=1`, `_name=<new>`, `_from=set`, `_copy=<old>`, `_remote=1`.
   Verify `managesieve_updatelist("setadd"`.
5. If `<old>` was active:
   - Activate `<new>` via `_act=setact`, `_set=<new>` (atomically switching the
     active symlink on Dovecot/Cyrus from `<old>` to `<new>` so mail delivery is
     never left unfiltered!).
   - If activation fails, delete `<new>` to roll back and return `NO`.
6. Delete `<old>` via `_act=setdel`, `_set=<old>` (now guaranteed inactive!).

#### H. `HAVESPACE "<name>" <size>`
- Validate `<name>` (`1 <= len(name) <= 128`) and `<size >= 0>`.
- If `<size> > config.max_script_size`, return
  `NO (QUOTA) "Script exceeds maximum allowed size"`.
- Perform lightweight `keep_alive()` if session is stale, then return `OK`.

#### I. Post-Auth Sieve Extension Probing (`probe_extensions`)
- Optionally after login, fetch the framed filter editor form via `GET`:
  `<active_base_url>?_task=settings&_action=plugin.managesieve-action`
  `&_framed=1&_nav=hide`. This renders `filter_form()`
  (`rcube_sieve_engine.php` lines 1712–2585), which conditionally emits HTML
  controls according to `$this->sieve->get_extensions()`:
  - `<option value="fileinto">` -> `fileinto`
  - `<option value="fileinto_copy">` or `redirect_copy` -> `copy`
  - `<option value="reject">` -> `reject`; `<option value="ereject">` ->
    `ereject`
  - `<option value="vacation">` -> `vacation`
  - `<select name="_action_interval_type[0]">` -> `vacation-seconds`
  - `<option value="setflag">` -> `imap4flags`
  - `<option value="addheader">` -> `editheader`
  - `<option value="set">` -> `variables`
  - `<option value="notify">` -> `enotify` (if `#action_notifyfrom0` present)
    else `notify`
  - `<option value="body">` -> `body`
  - `<option value="date">` -> `date`
  - `<option value="message">` -> `duplicate`
  - `<option value="spamtest">` -> `spamtest`
  - `<option value="count-gt">` -> `relational`
  - `<option value="regex">` -> `regex`
  - `<option value="envelope">` -> `envelope`
  - `<option value="user">` -> `subaddress`
  - `<div id="rule_mime0">` -> `mime`
  - `<div id="rule_index_div0">` -> `index`
  - `<option value="i;ascii-numeric">` -> `comparator-i;ascii-numeric`
- Union the probed set with any extensions Roundcube does not render GUI widgets
  for if present in `config.sieve_extensions` (or expose a config mode:
  `"static"` vs `"probe"`), defaulting to advertising `config.sieve_extensions`
  pre-auth and updating post-auth capabilities when probed.

#### J. `LOGOUT` & `UNAUTHENTICATE`
- Send `GET <active_base_url>?_task=logout&_token=<request_token>` with a short
  5-second timeout (`try ... except httpx.HTTPError: pass` so local TCP `LOGOUT`
  always completes cleanly even if upstream network drops), close the
  `httpx.AsyncClient`, and zero `SecretCredentials`.

---

## 7. Testing Strategy

### 7.1 Layer 1 — Fast Deterministic Unit Tests (`tests/unit/`)
1. **`test_lexer.py` & `test_formatter.py`:**
   - Multi-byte UTF-8 scripts (for example, `£`, `€`, CJK, emoji) verifying
     byte-length vs character-length handling.
   - Adversarial TCP chunking: feed wire bytes 1 byte at a time into
     `asyncio.StreamReader` across CRLF boundaries and `{N+}\r\n` literals.
   - Empty `{0+}\r\n` upload and `{0}\r\n\r\nOK\r\n` download framing.
   - Trailing command `CRLF` consumption after literal arguments.
   - Oversized literal rejection (`> max_script_size`) and `> 8 KiB` line guard.
   - Single-line quoted `NO` vs multi-line literal `NO` formatting.
2. **`test_sasl.py`:**
   - `\x00user\x00pass`, `user\x00user\x00pass`, mismatched `authzid != authcid`
     rejection, malformed Base64, missing NULs, embedded NULs, UTF-8 passwords.
3. **`test_roundcube_parser.py`:**
   - Recorded HTML fixtures for **Elastic** (Roundcube 1.4–1.6+), **Larry**
     (Roundcube 1.4–1.5), **Classic** (Roundcube 1.4–1.5), and
     `managesieve_no_set_list = true`.
   - Extraction of `rcmail.set_env`, active vs `class="disabled"` rows,
     `rawfiltersettxt` textarea, `sieve_errors` JSON, `display_message` error
     strings, and `session_error` expiry payloads.
4. **`test_config.py`, `test_tls.py`, & `test_security.py`:**
   - Precedence (CLI > TOML > defaults), non-loopback `allow_insecure_auth`
     refusal, ECDSA P-256 self-signed SAN certificate generation, `0600` file
     mode check, `SecretCredentials.wipe()`, and log credential redaction.

### 7.2 Layer 2 — Stateful Mock Roundcube (`tests/fixtures/mock_roundcube.py`)
Build a self-contained, stateful async HTTP mock server (usable both via
in-process `httpx.MockTransport` for fast client tests and bound to
`127.0.0.1:0` via `asyncio` HTTP/TLS for full end-to-end daemon tests) that
faithfully models real Roundcube behaviour:
- Issues temporary session cookie + `_token` on `GET /?_task=login`.
- Validates `_user`/`_pass`/`_token`, rotates session ID + `roundcube_sessauth`,
  and optionally redirects to `/<secure_token>/?_task=mail` when testing
  `use_secure_urls`.
- Enforces `X-Roundcube-Request` / `_token` CSRF checks (`403 Invalid Request`
  on mismatch).
- Reproduces Roundcube's exact `saveraw()` quirk: rejects `saveraw` with
  `filterconnerror` / `filtersaveerror` if `_set` was **not** previously created
  via `_newset=1`!
- Reproduces Roundcube's exact `setdel` quirk: silently deactivates and deletes
  active scripts if called, proving the bridge itself enforces `NO (ACTIVE)`!
- Validates uploaded Sieve scripts using `sievelib.parser.Parser` so invalid
  scripts return realistic `env.sieve_errors = [{"line": "2", "msg": "..."}]`!
- Supports fault injection: mid-session cookie invalidation (testing automatic
  re-login), `filterconnerror = true`, and `managesieve_raw_editor = false`.

### 7.3 Layer 3 — End-to-End RFC 5804 & Client Interop (`tests/integration/`)
1. **`test_rfc5804_compliance.py` (Raw `asyncio` TCP/TLS Client):**
   - Pre-TLS capability check (`STARTTLS` present, `SASL ""`), `AUTHENTICATE`
     rejected before `STARTTLS` with `NO (ENCRYPT-NEEDED)`.
   - `STARTTLS` upgrade + pipelined-bytes-before-TLS attack rejection.
   - Both SASL `PLAIN` flows: initial-response and `""\r\n` challenge-response,
     plus `"*"` cancellation (`NO "Authentication cancelled"`).
   - Full lifecycle: `LISTSCRIPTS`, `PUTSCRIPT` (new + overwrite + syntax error
     rollback), `GETSCRIPT` (UTF-8 + 0-byte script), `CHECKSCRIPT` (valid +
     invalid with zero leftover temp scripts), `SETACTIVE` (`"<name>"` and
     `""`), `DELETESCRIPT` (`NO (ACTIVE)` on active script, `NO (NONEXISTENT)`
     on missing script, `OK` on inactive script), `RENAMESCRIPT` (including
     renaming the currently active script and `NO (ALREADYEXISTS)`),
     `HAVESPACE` (`OK` and `NO (QUOTA)`), `NOOP "<tag>"`, `UNAUTHENTICATE`, and
     `LOGOUT`.
   - Transparent recovery when the mock Roundcube expires the session mid-TCP
     connection.
   - Concurrent multi-client isolation test (two simultaneous TCP sessions for
     different users modifying scripts without state bleed).
2. **`test_sievelib_interop.py` (`sievelib.managesieve.Client`):**
   - Runs genuine `sievelib.managesieve.Client` in `asyncio.to_thread(...)`
     with `starttls=True` (trusting the generated local cert) exercising
     `connect`, `listscripts`, `putscript`, `getscript`, `checkscript`,
     `setactive`, `renamescript`, `deletescript`, `havespace`, and `logout`.
3. **`test_sieve_connect_cli.py`:**
   - Uses host `shutil.which("sieve-connect")` if installed, or falls back to
     the disposable `debian:trixie-slim` `sieve-connect` image when Docker is
     available (skipping cleanly if neither is present). Passes credentials via
     `--passwordfd 0` over `stdin` (never CLI flags) to test `--list`,
     `--localsieve` upload, and `--download`.

### 7.4 Layer 4 — Live Docker E2E Stack (`docker-compose.test.yml`)
To validate against genuine PHP Roundcube, PEAR `Net_Sieve`, and Dovecot
Pigeonhole without requiring external accounts or host-installed Sieve clients,
provide a self-contained Docker Compose stack (`tests/e2e/`):

1. **Internal Mail + Sieve Server (`dovecot`, `tests/docker/dovecot/`):**
   - Built from `alpine:3.20` (`apk add --no-cache dovecot`
     `dovecot-pigeonhole-plugin`, pinning stable Dovecot `2.3.x` configuration
     syntax rather than floating `dovecot/dovecot:latest`).
   - Standalone `/etc/dovecot/dovecot.conf` enabling `protocols = imap sieve`,
     `ssl = no`, `disable_plaintext_auth = no` (isolated Docker bridge network
     only), static `vmail` (`uid=1000`) maildirs under `/srv/mail/%u`, and
     `sieve = file:~/sieve;active=~/.dovecot.sieve`.
   - `/etc/dovecot/users` (`passwd-file` with `scheme=PLAIN`) pre-seeding two
     test mailboxes: `alice@example.test` and `bob@example.test`.
   - Exposes ports `143` and `4190` **exclusively on the internal Compose
     network** (`expose:`, **no** host `ports:` mapping), faithfully reproducing
     a firewalled port `4190` mail host.
2. **Real Roundcube Instance (`roundcube` service):**
   - Image: `roundcube/roundcubemail:1.6.x-apache` using built-in SQLite (zero
     external database container required).
   - Published strictly on `127.0.0.1:34521:80` (matching the repository's port
     `34521` rule).
   - Environment variables:
     - `ROUNDCUBEMAIL_DEFAULT_HOST=dovecot`
     - `ROUNDCUBEMAIL_DEFAULT_PORT=143`
     - `ROUNDCUBEMAIL_PLUGINS=archive,zipdownload,managesieve`
   - Bind-mounts `./tests/docker/roundcube/managesieve.inc.php` to
     `/var/roundcube/config/managesieve.inc.php:ro` (auto-included by the
     official entrypoint):
     ```php
     <?php
     $config['managesieve_host'] = 'dovecot:4190';
     $config['managesieve_auth_type'] = 'PLAIN';
     $config['managesieve_raw_editor'] = true;
     ```
3. **Containerised `sieve-connect` Client (`tests/docker/sieve-connect/`):**
   - Tiny `debian:trixie-slim` `Dockerfile` installing `sieve-connect` and
     `ca-certificates` (`ENTRYPOINT ["sieve-connect"]`).
   - Executed on demand with `docker run --rm -i --network host`, trusting the
     bridge's generated self-signed PEM certificate via `--sslcacert` and
     reading the user password from `stdin` via `--passwordfd 0`.
4. **Live Suite (`tests/e2e/test_docker_live_stack.py`):** Marked with
   `@pytest.mark.docker`:
   - Fixture brings up `docker compose -f docker-compose.test.yml up -d --build`
     (tearing down with `down -v`), polling
     `http://127.0.0.1:34521/?_task=login`
     until ready, then launches `roundcube-managesieve-bridge` in-process with
     `--roundcube-url http://127.0.0.1:34521 --allow-insecure-upstream-http`.
   - Exercises both `sievelib.managesieve.Client` (from `.venv`) and the
     containerised `sieve-connect` CLI through the bridge:
     - Full script upload, UTF-8 download comparison, `SETACTIVE`,
       `DELETESCRIPT` (`NO (ACTIVE)` guard + inactive delete), `RENAMESCRIPT` of
       an active script, and `CHECKSCRIPT`.
     - Genuine Pigeonhole syntax error propagation (verifying line numbers from
       Dovecot's Sieve compiler reach the ManageSieve client).
     - Filesystem ground-truth assertion (`docker compose exec -T dovecot`
       checking `/srv/mail/alice@example.test/sieve/` and the `~/.dovecot.sieve`
       active symlink directly).
     - Multi-user session isolation (`alice@example.test` vs
       `bob@example.test`).

---

## 8. Ordered Implementation Milestones

Execute these milestones sequentially. Run `ruff check`, `ruff format --check`,
`mypy src tests`, and `pytest` at the end of every milestone before committing.

### Milestone 1: Project Scaffolding, Config, Security, & Local TLS
- **Goal:** Establish buildable package structure, TOML + CLI configuration,
  secret wiping/redaction, and automatic self-signed `STARTTLS` certificates.
- **Files:** `pyproject.toml`, `src/roundcube_managesieve_bridge/__init__.py`,
  `config.py`, `security.py`, `tls.py`, `tests/unit/test_config.py`,
  `tests/unit/test_security.py`, `tests/unit/test_tls.py`.
- **Verification:**
  `uv run pytest tests/unit/test_config.py tests/unit/test_security.py`
  `tests/unit/test_tls.py`
- **Commit:** `feat(core): add config, security, and local tls`

### Milestone 2: Roundcube HTML/JSON Parsers & Stateful Mock Server
- **Goal:** Build skin-agnostic Roundcube 1.4–1.6+ parsers (`elastic`, `larry`,
  `classic`) and the stateful mock Roundcube HTTP server with `sievelib` syntax
  checking.
- **Files:** `roundcube/models.py`, `roundcube/errors.py`,
  `roundcube/parser.py`, `tests/fixtures/html/*.html`,
  `tests/fixtures/mock_roundcube.py`, `tests/unit/test_roundcube_parser.py`.
- **Verification:** `uv run pytest tests/unit/test_roundcube_parser.py`
- **Commit:** `feat(roundcube): add html/json parsers and mock`

### Milestone 3: Roundcube Async HTTP Client (Auth, Session, & Read/Write API)
- **Goal:** Implement `RoundcubeClient` covering login, `use_secure_urls`, CSRF
  `X-Roundcube-Request` handling, automatic re-login on session expiry, and all
  script operations (`list_scripts`, `get_script`, atomic `put_script`,
  `check_script`, `set_active`, guarded `delete_script`, compound
  `rename_script`, `probe_extensions`, `logout`).
- **Files:** `roundcube/client.py`,
  `tests/integration/test_roundcube_client.py`.
- **Verification:** `uv run pytest tests/integration/test_roundcube_client.py`
- **Commit:** `feat(roundcube): implement async http adapter`

### Milestone 4: RFC 5804 Lexer, Formatter, SASL PLAIN, & Read-Only Server
- **Goal:** Implement the ManageSieve wire parser, literal framing, `STARTTLS`
  upgrade (with pre-TLS buffer guard), SASL `PLAIN` (1-RTT and `""\r\n` 2-RTT),
  and read-only commands (`CAPABILITY`, `LISTSCRIPTS`, `GETSCRIPT`, `NOOP`,
  `UNAUTHENTICATE`, `LOGOUT`).
- **Files:** `protocol/constants.py`, `protocol/errors.py`, `protocol/lexer.py`,
  `protocol/formatter.py`, `protocol/sasl.py`, `protocol/session.py`,
  `server.py`, `tests/unit/test_lexer.py`, `tests/unit/test_formatter.py`,
  `tests/unit/test_sasl.py`.
- **Verification:** `uv run pytest tests/unit/`
- **Commit:** `feat(protocol): add rfc 5804 parser and session`

### Milestone 5: Full Write, Validation, & Quota Commands End-to-End
- **Goal:** Wire `PUTSCRIPT`, `CHECKSCRIPT`, `SETACTIVE`, `DELETESCRIPT`,
  `RENAMESCRIPT`, and `HAVESPACE` into `ManageSieveSession` with full RFC 5804
  response codes (`(ACTIVE)`, `(NONEXISTENT)`, `(ALREADYEXISTS)`, `(QUOTA)`,
  `(TRYLATER)`) and multi-line compiler diagnostics.
- **Files:** `protocol/session.py`,
  `tests/integration/test_rfc5804_compliance.py`,
  `tests/integration/test_sievelib_interop.py`,
  `tests/integration/test_sieve_connect_cli.py`.
- **Verification:** `uv run pytest tests/integration/`
- **Commit:** `feat(protocol): complete rfc 5804 write commands`

### Milestone 6: CLI Entrypoint, `systemd` User Unit, & Documentation
- **Goal:** Provide clean CLI startup/shutdown (`SIGINT`/`SIGTERM`), example
  TOML configuration, hardened Debian Trixie user-level `systemd` service unit,
  and comprehensive user/client setup guide (`sieve-connect`, Thunderbird,
  `sievelib`).
- **Files:** `cli.py`, `__main__.py`, `config.example.toml`,
  `contrib/roundcube-managesieve-bridge.service` (using `%h` /
  `%E/roundcube-managesieve-bridge/config.toml`, `NoNewPrivileges=yes`,
  `PrivateTmp=yes`, `ProtectSystem=strict`), `README.md`.
- **Verification:** `uv run roundcube-managesieve-bridge --help`
- **Commit:** `docs: add cli daemon, systemd unit, and readme`

### Milestone 7: Live Docker Stack (`Roundcube` + `Dovecot` + `sieve-connect`)
- **Goal:** Build and pass the live containerised end-to-end suite against real
  Roundcube `1.6.x` (`127.0.0.1:34521`) and internal Dovecot Pigeonhole using
  both `sievelib` and containerised `sieve-connect`.
- **Files:** `docker-compose.test.yml`, `tests/docker/dovecot/*`,
  `tests/docker/roundcube/managesieve.inc.php`,
  `tests/docker/sieve-connect/Dockerfile`,
  `tests/e2e/test_docker_live_stack.py`.
- **Verification:** `uv run pytest -m docker -v`
- **Commit:** `test(e2e): add docker roundcube and dovecot stack`

### Milestone 8: Final Quality, Type, Coverage, & Rule Audit
- **Goal:** Achieve `>= 90%` test coverage, zero `mypy --strict` errors, zero
  `ruff` lint/format issues at 80 columns, passing live Docker E2E tests, and
  100% British English and 80-column compliance across all repository files.
- **Verification:**
  - `uv run ruff check src tests`
  - `uv run ruff format --check src tests`
  - `uv run mypy src tests`
  - `uv run pytest --cov=roundcube_managesieve_bridge --cov-fail-under=90`
  - `uv run pytest -m docker`
- **Commit:** `test: finalise compliance and coverage checks`
