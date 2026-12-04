"""Unit tests for local STARTTLS certificate generation and loading."""

from __future__ import annotations

import ipaddress
import ssl
import stat
from pathlib import Path

import pytest
from cryptography import x509

from roundcube_managesieve_bridge.config import BridgeConfig
from roundcube_managesieve_bridge.tls import TlsError, initialise_tls_context


def test_auto_tls_generates_ecdsa_cert_with_0600_key(tmp_path: Path) -> None:
    config = BridgeConfig(
        roundcube_url="https://mail.example.test",
        tls_mode="auto",
        state_dir=tmp_path,
    )
    ctx = initialise_tls_context(config)
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2

    cert_path = tmp_path / "starttls-cert.pem"
    key_path = tmp_path / "starttls-key.pem"
    assert cert_path.is_file()
    assert key_path.is_file()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600

    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    san = cert.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value
    assert "localhost" in san.get_values_for_type(x509.DNSName)
    ips = san.get_values_for_type(x509.IPAddress)
    assert ipaddress.IPv4Address("127.0.0.1") in ips
    assert ipaddress.IPv6Address("::1") in ips

    # Second call reuses existing certificate without regenerating
    serial_before = cert.serial_number
    initialise_tls_context(config)
    cert_after = x509.load_pem_x509_certificate(cert_path.read_bytes())
    assert cert_after.serial_number == serial_before


def test_disabled_tls_returns_none(tmp_path: Path) -> None:
    config = BridgeConfig(
        roundcube_url="https://mail.example.test",
        tls_mode="disabled",
        state_dir=tmp_path,
    )
    assert initialise_tls_context(config) is None


def test_custom_tls_loads_existing_and_rejects_missing(tmp_path: Path) -> None:
    auto_cfg = BridgeConfig(
        roundcube_url="https://mail.example.test",
        tls_mode="auto",
        state_dir=tmp_path,
    )
    initialise_tls_context(auto_cfg)

    custom_cfg = BridgeConfig(
        roundcube_url="https://mail.example.test",
        tls_mode="custom",
        tls_cert=tmp_path / "starttls-cert.pem",
        tls_key=tmp_path / "starttls-key.pem",
        state_dir=tmp_path,
    )
    assert isinstance(initialise_tls_context(custom_cfg), ssl.SSLContext)

    bad_cfg = BridgeConfig(
        roundcube_url="https://mail.example.test",
        tls_mode="custom",
        tls_cert=tmp_path / "missing.pem",
        tls_key=tmp_path / "missing.key",
        state_dir=tmp_path,
    )
    with pytest.raises(TlsError):
        initialise_tls_context(bad_cfg)
