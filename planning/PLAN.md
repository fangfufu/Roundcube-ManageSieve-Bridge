# Project Specification: Roundcube-to-ManageSieve Protocol Bridge

## Objective
Design and plan a local daemon (`roundcube-managesieve-bridge`) that exposes a standard **RFC 5804 ManageSieve** TCP server (default `127.0.0.1:4190`) on the client side and translates protocol commands into authenticated HTTPS requests against a remote **Roundcube** webmail instance's `managesieve` plugin.

This solves the common hosting restriction where TCP port `4190` is firewalled to localhost on the mail server, allowing standard ManageSieve clients (`sieve-connect`, `sievelib`, `thsmi/sieve`, Thunderbird add-ons) to manage server-side Sieve scripts transparently through Roundcube's web interface.

## Technical Stack & Environment
- **Language:** Python 3.12+ (using standard library `asyncio` for the TCP/TLS socket server, `httpx` for persistent async HTTP sessions, and `beautifulsoup4` / regex for HTML/JS token extraction).
- **Target OS:** Linux (Debian Trixie, runnable via CLI or a user-level `systemd` unit).
- **Spellings & Conventions:** British English (`en-GB`) in documentation, docstrings, and log messages.

## Core Architectural Requirements

### 1. Frontend: RFC 5804 ManageSieve TCP Server
Implement the RFC 5804 line-oriented state machine (`Non-Authenticated` -> `Authenticated` -> `Logout`) supporting:
- **Initial Greeting & `CAPABILITY`:** Advertise `"IMPLEMENTATION" "Roundcube-ManageSieve-Bridge"`, `"VERSION" "1.0"`, `"SASL" "PLAIN"`, `"STARTTLS"` (when TLS cert/key are configured), and configurable `"SIEVE"` extensions.
- **`STARTTLS`:** Upgrade the `asyncio` transport in-place via `loop.start_tls()` using a user-supplied or auto-generated self-signed local certificate, resetting advertised capabilities post-upgrade as required by RFC 5804.
- **`AUTHENTICATE "PLAIN"`:** Support both initial-response (`AUTHENTICATE "PLAIN" <base64>`) and challenge-response (`+\r\n` continuation) SASL PLAIN flows, decoding `\x00username\x00password` to log into Roundcube.
- **Octet-Counted Literals:** Properly parse incoming `{length}\r\n<octets>` and `{length+}\r\n<octets>` (non-synchronising literals) using exact UTF-8 byte lengths, and format outgoing scripts with accurate byte counts.
- **Core Commands:**
  - `LISTSCRIPTS` -> Returns script names, appending `ACTIVE` to the currently enabled set.
  - `GETSCRIPT "<name>"` -> Returns `{byte_len}\r\n<script_body>\r\nOK`.
  - `PUTSCRIPT "<name>" {len}\r\n<body...>` -> Uploads/overwrites a raw Sieve script; returns `NO` with Roundcube's compiler diagnostic if syntax validation fails.
  - `SETACTIVE "<name>"` -> Activates `<name>`, or deactivates all scripts if `<name>` is `""`.
  - `DELETESCRIPT "<name>"` -> Deletes `<name>` (returning `NO (ACTIVE)` if active, per RFC 5804).
  - `RENAMESCRIPT "<old>" "<new>"` -> Renames a filter set.
  - `CHECKSCRIPT {len}\r\n<body...>` -> Validates Sieve syntax without altering active rules.
  - `HAVESPACE "<name>" <size>` -> Returns `OK` (or `NO (QUOTA)` if rejected).
  - `NOOP` & `LOGOUT` -> Keep-alive and clean Roundcube session logout (`?_task=logout`).

### 2. Backend: Roundcube HTTP Adapter
Maintain a per-connection `httpx.AsyncClient` session with cookie persistence and CSRF `request_token` tracking:
- **Authentication:** `GET /` to scrape hidden login `_token`, then `POST /?_task=login` (`_task=login`, `_action=login`, `_user`, `_pass`, `_url=`).
- **Endpoint Mapping:**
  - Listing sets: `GET /?_task=settings&_action=plugin.managesieve` (parse the filter sets list/DOM and active indicator).
  - Reading raw Sieve: `GET /?_task=settings&_action=plugin.managesieve-setedit&_set=<name>` (extract `request_token` from `rcmail.set_env(...)` and script text from `<textarea name="_source">`).
  - Saving raw Sieve: `POST /?_task=settings&_action=plugin.managesieve-saveraw` (and fallback support for `plugin.managesieve-save` with `_raw=1` depending on Roundcube version).
  - Activating/deactivating/deleting/renaming sets: Map to Roundcube's corresponding `plugin.managesieve-setact`, `plugin.managesieve-setdis`, `plugin.managesieve-setdel`, and `plugin.managesieve-setrename` actions.
- **Error & Session Handling:** Parse Roundcube's JS `display_message(..., 'error')` responses into RFC 5804 `NO "<reason>"` replies, and handle session expiry gracefully.

### 3. Configuration & Security
- CLI arguments and optional TOML config file (`--listen 127.0.0.1:4190`, `--roundcube-url https://...`, `--tls-cert`, `--tls-key`, `--allow-insecure-auth` for local loopback testing without STARTTLS).
- Never persist user passwords to disk; hold credentials strictly in memory for the lifetime of the TCP session.

## Deliverable for This Planning Phase
Do not write full implementation files yet. Produce a comprehensive architectural plan covering:
1. **Project Directory Layout** (package structure, modules, tests).
2. **State Machine & Protocol Parser Design** (handling CRLF framing, literal byte streaming, and SASL PLAIN).
3. **Roundcube HTML/Endpoint Abstraction Layer** (selector strategies across Roundcube 1.4–1.6+ skins like Elastic and Larry, plus CSRF token refresh lifecycle).
4. **Testing Strategy** (mock Roundcube HTTP server fixtures + compliance tests using `sievelib` / `sieve-connect` against the local bridge).
5. **Implementation Milestones** (ordered incremental steps from minimal `LISTSCRIPTS`/`GETSCRIPT` read-only prototype to full RFC 5804 compliance).