"""Unit tests for configuration loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from roundcube_managesieve_bridge.config import (
    DEFAULT_SIEVE_EXTENSIONS,
    ConfigError,
    load_config,
    parse_listen_address,
)


def test_defaults_and_cli_override(tmp_path: Path) -> None:
    cfg = load_config(
        [
            "--roundcube-url",
            "https://mail.example.test/roundcube",
            "--listen",
            "127.0.0.1:4191",
        ]
    )
    assert cfg.roundcube_url == "https://mail.example.test/roundcube"
    assert cfg.listen_host == "127.0.0.1"
    assert cfg.listen_port == 4191
    assert cfg.tls_mode == "auto"
    assert cfg.sieve_extensions == DEFAULT_SIEVE_EXTENSIONS
    assert cfg.max_script_size == 1_048_576


def test_cli_overrides_toml_overrides_defaults(tmp_path: Path) -> None:
    toml_file = tmp_path / "config.toml"
    toml_file.write_text(
        'roundcube_url = "https://toml.example.test"\n'
        'listen = "127.0.0.1:5000"\n'
        'log_level = "WARNING"\n'
        "max_connections = 8\n",
        encoding="utf-8",
    )
    cfg = load_config(
        [
            "--config",
            str(toml_file),
            "--log-level",
            "DEBUG",
        ]
    )
    assert cfg.roundcube_url == "https://toml.example.test"
    assert cfg.listen_port == 5000
    assert cfg.log_level == "DEBUG"
    assert cfg.max_connections == 8


def test_ipv6_listen_address_parsing() -> None:
    assert parse_listen_address("[::1]:4190") == ("::1", 4190)
    with pytest.raises(ConfigError):
        parse_listen_address("127.0.0.1")
    with pytest.raises(ConfigError):
        parse_listen_address("127.0.0.1:99999")


def test_rejects_non_loopback_insecure_auth() -> None:
    with pytest.raises(ConfigError, match="loopback"):
        load_config(
            [
                "--roundcube-url",
                "https://mail.example.test",
                "--listen",
                "0.0.0.0:4190",
                "--allow-insecure-auth",
            ]
        )


def test_rejects_http_without_opt_in() -> None:
    with pytest.raises(ConfigError, match="allow-insecure-upstream-http"):
        load_config(["--roundcube-url", "http://127.0.0.1:34521"])


def test_allows_http_with_opt_in() -> None:
    cfg = load_config(
        [
            "--roundcube-url",
            "http://127.0.0.1:34521",
            "--allow-insecure-upstream-http",
        ]
    )
    assert cfg.roundcube_url == "http://127.0.0.1:34521"
    assert cfg.allow_insecure_upstream_http is True


def test_custom_tls_requires_cert_and_key(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="tls_cert"):
        load_config(
            [
                "--roundcube-url",
                "https://mail.example.test",
                "--tls-mode",
                "custom",
                "--tls-cert",
                str(tmp_path / "cert.pem"),
            ]
        )


def test_missing_config_and_numeric_bounds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(["--config", str(tmp_path / "nope.toml")])

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    cfg = load_config(["--roundcube-url", "https://mail.example.test"])
    assert cfg.roundcube_url == "https://mail.example.test"

    for flag, val in (
        ("--max-script-size", "0"),
        ("--request-timeout", "0"),
        ("--idle-timeout", "-1"),
        ("--max-connections", "0"),
    ):
        with pytest.raises(ConfigError):
            load_config(
                [
                    "--roundcube-url",
                    "https://mail.example.test",
                    flag,
                    val,
                ]
            )
