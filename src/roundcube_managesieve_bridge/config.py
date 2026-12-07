"""Configuration loading, validation, and CLI argument parsing."""

from __future__ import annotations

import argparse
import os
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from roundcube_managesieve_bridge.security import is_loopback_host

TlsMode = Literal["auto", "custom", "disabled"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]
RawEditorFallback = Literal["rules", "disabled"]

APP_DIR_NAME = "roundcube-managesieve-bridge"

DEFAULT_SIEVE_EXTENSIONS: tuple[str, ...] = (
    "fileinto",
    "reject",
    "envelope",
    "encoded-character",
    "vacation",
    "subaddress",
    "comparator-i;ascii-numeric",
    "relational",
    "regex",
    "imap4flags",
    "copy",
    "include",
    "variables",
    "body",
    "enotify",
    "environment",
    "mailbox",
    "date",
    "index",
    "ihave",
    "duplicate",
    "mime",
    "editheader",
)


class ConfigError(ValueError):
    """Raised when configuration values are missing or invalid."""


@dataclass(frozen=True, slots=True)
class BridgeConfig:
    """Validated runtime configuration for the ManageSieve bridge."""

    roundcube_url: str
    listen_host: str = "127.0.0.1"
    listen_port: int = 4190
    roundcube_host: str | None = None
    tls_mode: TlsMode = "auto"
    tls_cert: Path | None = None
    tls_key: Path | None = None
    allow_insecure_auth: bool = False
    allow_insecure_upstream_http: bool = False
    upstream_ca_bundle: Path | None = None
    sieve_extensions: tuple[str, ...] = DEFAULT_SIEVE_EXTENSIONS
    probe_extensions: bool = True
    raw_editor_fallback: RawEditorFallback = "rules"
    max_script_size: int = 1_048_576
    request_timeout: float = 30.0
    idle_timeout: float = 1800.0
    max_connections: int = 16
    log_level: LogLevel = "INFO"
    state_dir: Path = Path(".")


def default_config_path() -> Path:
    """Return the XDG default configuration file path."""
    xdg_config = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg_config) if xdg_config else Path.home() / ".config"
    return base / APP_DIR_NAME / "config.toml"


def default_state_dir() -> Path:
    """Return the XDG default state directory path."""
    xdg_state = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg_state) if xdg_state else Path.home() / ".local" / "state"
    return base / APP_DIR_NAME


def parse_listen_address(value: str) -> tuple[str, int]:
    """Parse ``HOST:PORT`` (supporting IPv6 brackets) into host and port."""
    text = value.strip()
    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket == -1:
            raise ConfigError(f"Invalid listen address: {value!r}")
        host = text[1:end_bracket]
        remainder = text[end_bracket + 1 :]
        if not remainder.startswith(":"):
            raise ConfigError(f"Missing port in listen address: {value!r}")
        port_text = remainder[1:]
    else:
        if ":" not in text:
            raise ConfigError(f"Missing port in listen address: {value!r}")
        host, port_text = text.rsplit(":", 1)

    if not host:
        raise ConfigError(f"Empty host in listen address: {value!r}")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ConfigError(f"Invalid port in listen address: {value!r}") from exc
    if not (1 <= port <= 65535):
        raise ConfigError(f"Port out of range (1-65535): {port}")
    return host, port


def parse_sieve_extensions(raw: str | Sequence[str]) -> tuple[str, ...]:
    """Parse space- or comma-separated Sieve extension names."""
    if isinstance(raw, str):
        tokens = raw.replace(",", " ").split()
    else:
        tokens = [str(item).strip() for item in raw if str(item).strip()]
    return tuple(dict.fromkeys(tokens))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="roundcube-managesieve-bridge",
        description=(
            "Local RFC 5804 ManageSieve server bridging to Roundcube webmail."
        ),
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to TOML configuration file.",
    )
    parser.add_argument(
        "--listen",
        type=str,
        default=None,
        help="Local HOST:PORT to bind (default: 127.0.0.1:4190).",
    )
    parser.add_argument(
        "--roundcube-url",
        type=str,
        default=None,
        help="Base URL of the remote Roundcube instance.",
    )
    parser.add_argument(
        "--roundcube-host",
        type=str,
        default=None,
        help="Optional _host login selector for multi-host Roundcube.",
    )
    parser.add_argument(
        "--tls-mode",
        choices=("auto", "custom", "disabled"),
        default=None,
        help="STARTTLS mode (default: auto).",
    )
    parser.add_argument(
        "--tls-cert",
        type=Path,
        default=None,
        help="PEM certificate path when --tls-mode=custom.",
    )
    parser.add_argument(
        "--tls-key",
        type=Path,
        default=None,
        help="PEM private key path when --tls-mode=custom.",
    )
    parser.add_argument(
        "--allow-insecure-auth",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Permit SASL PLAIN without STARTTLS on loopback only.",
    )
    parser.add_argument(
        "--allow-insecure-upstream-http",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Allow http:// Roundcube URLs (testing only).",
    )
    parser.add_argument(
        "--upstream-ca-bundle",
        type=Path,
        default=None,
        help="Custom CA PEM bundle for upstream Roundcube HTTPS.",
    )
    parser.add_argument(
        "--sieve-extensions",
        type=str,
        default=None,
        help="Space- or comma-separated SIEVE extensions to advertise.",
    )
    parser.add_argument(
        "--probe-extensions",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Probe Roundcube filter UI post-login for extensions.",
    )
    parser.add_argument(
        "--raw-editor-fallback",
        choices=("rules", "disabled"),
        default=None,
        help=(
            "Fallback when Roundcube raw editor is disabled (default: rules)."
        ),
    )
    parser.add_argument(
        "--max-script-size",
        type=int,
        default=None,
        help="Maximum Sieve script size in bytes (default: 1048576).",
    )
    parser.add_argument(
        "--request-timeout",
        type=float,
        default=None,
        help="Per-HTTP-request timeout in seconds (default: 30.0).",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=None,
        help="Client TCP idle timeout in seconds (default: 1800.0).",
    )
    parser.add_argument(
        "--max-connections",
        type=int,
        default=None,
        help="Maximum concurrent TCP sessions (default: 16).",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default=None,
        help="Logging verbosity level (default: INFO).",
    )
    return parser


def _load_toml(path: Path | None) -> dict[str, Any]:
    if path is not None:
        if not path.is_file():
            raise ConfigError(f"Configuration file not found: {path}")
        target = path
    else:
        candidate = default_config_path()
        if not candidate.is_file():
            return {}
        target = candidate

    with target.open("rb") as handle:
        data = tomllib.load(handle)
    if not isinstance(data, dict):
        raise ConfigError("Configuration file root must be a TOML table.")
    return data


def _pick(
    cli_val: Any,
    toml_data: dict[str, Any],
    toml_key: str,
    default: Any,
) -> Any:
    if cli_val is not None:
        return cli_val
    if toml_key in toml_data and toml_data[toml_key] is not None:
        return toml_data[toml_key]
    return default


def _optional_path(value: Any) -> Path | None:
    if value is None:
        return None
    return Path(value).expanduser()


def _validate_config(config: BridgeConfig) -> None:
    if not config.roundcube_url:
        raise ConfigError("roundcube_url is required.")
    parsed_url = urlparse(config.roundcube_url)
    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        raise ConfigError(f"Invalid roundcube_url: {config.roundcube_url!r}")
    if parsed_url.scheme == "http" and not config.allow_insecure_upstream_http:
        raise ConfigError(
            "Upstream http:// URL requires --allow-insecure-upstream-http."
        )
    if config.tls_mode not in ("auto", "custom", "disabled"):
        raise ConfigError(f"Invalid tls_mode: {config.tls_mode!r}")
    if config.tls_mode == "custom" and (
        config.tls_cert is None or config.tls_key is None
    ):
        raise ConfigError(
            "tls_mode='custom' requires both tls_cert and tls_key."
        )
    if config.allow_insecure_auth and not is_loopback_host(config.listen_host):
        raise ConfigError(
            "allow_insecure_auth is only permitted on loopback addresses."
        )
    if config.max_script_size <= 0:
        raise ConfigError("max_script_size must be positive.")
    if config.request_timeout <= 0:
        raise ConfigError("request_timeout must be positive.")
    if config.idle_timeout <= 0:
        raise ConfigError("idle_timeout must be positive.")
    if config.max_connections <= 0:
        raise ConfigError("max_connections must be positive.")
    if config.log_level not in ("DEBUG", "INFO", "WARNING", "ERROR"):
        raise ConfigError(f"Invalid log_level: {config.log_level!r}")
    if config.raw_editor_fallback not in ("rules", "disabled"):
        raise ConfigError(
            f"Invalid raw_editor_fallback: {config.raw_editor_fallback!r}"
        )


def load_config(argv: Sequence[str] | None = None) -> BridgeConfig:
    """Merge CLI flags over TOML configuration over built-in defaults."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    toml_data = _load_toml(args.config)

    listen_raw = _pick(args.listen, toml_data, "listen", "127.0.0.1:4190")
    listen_host, listen_port = parse_listen_address(str(listen_raw))

    raw_exts = _pick(
        args.sieve_extensions,
        toml_data,
        "sieve_extensions",
        DEFAULT_SIEVE_EXTENSIONS,
    )
    extensions = parse_sieve_extensions(raw_exts)

    state_raw = toml_data.get("state_dir")
    state_dir = (
        Path(state_raw).expanduser()
        if state_raw is not None
        else default_state_dir()
    )

    config = BridgeConfig(
        roundcube_url=str(
            _pick(args.roundcube_url, toml_data, "roundcube_url", "")
        ).strip(),
        listen_host=listen_host,
        listen_port=listen_port,
        roundcube_host=_pick(
            args.roundcube_host, toml_data, "roundcube_host", None
        ),
        tls_mode=_pick(args.tls_mode, toml_data, "tls_mode", "auto"),
        tls_cert=_optional_path(
            _pick(args.tls_cert, toml_data, "tls_cert", None)
        ),
        tls_key=_optional_path(_pick(args.tls_key, toml_data, "tls_key", None)),
        allow_insecure_auth=bool(
            _pick(
                args.allow_insecure_auth,
                toml_data,
                "allow_insecure_auth",
                False,
            )
        ),
        allow_insecure_upstream_http=bool(
            _pick(
                args.allow_insecure_upstream_http,
                toml_data,
                "allow_insecure_upstream_http",
                False,
            )
        ),
        upstream_ca_bundle=_optional_path(
            _pick(
                args.upstream_ca_bundle,
                toml_data,
                "upstream_ca_bundle",
                None,
            )
        ),
        sieve_extensions=extensions,
        probe_extensions=bool(
            _pick(args.probe_extensions, toml_data, "probe_extensions", True)
        ),
        raw_editor_fallback=_pick(
            args.raw_editor_fallback,
            toml_data,
            "raw_editor_fallback",
            "rules",
        ),
        max_script_size=int(
            _pick(args.max_script_size, toml_data, "max_script_size", 1_048_576)
        ),
        request_timeout=float(
            _pick(args.request_timeout, toml_data, "request_timeout", 30.0)
        ),
        idle_timeout=float(
            _pick(args.idle_timeout, toml_data, "idle_timeout", 1800.0)
        ),
        max_connections=int(
            _pick(args.max_connections, toml_data, "max_connections", 16)
        ),
        log_level=_pick(args.log_level, toml_data, "log_level", "INFO"),
        state_dir=state_dir,
    )
    _validate_config(config)
    return config
