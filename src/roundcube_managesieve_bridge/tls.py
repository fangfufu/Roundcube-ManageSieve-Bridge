"""Local STARTTLS certificate management and SSLContext initialisation."""

from __future__ import annotations

import datetime
import ipaddress
import os
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from roundcube_managesieve_bridge.config import BridgeConfig


class TlsError(RuntimeError):
    """Raised when TLS certificates cannot be loaded or generated."""


def _generate_self_signed_ecdsa(cert_path: Path, key_path: Path) -> None:
    """Generate an ECDSA P-256 self-signed certificate with local SANs."""
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    private_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(
                NameOID.COMMON_NAME,
                "Roundcube-ManageSieve-Bridge Local STARTTLS",
            ),
        ]
    )
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            x509.IPAddress(ipaddress.IPv6Address("::1")),
        ]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(san, critical=False)
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .sign(private_key, hashes.SHA256())
    )

    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)

    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, key_pem)
    finally:
        os.close(fd)
    os.chmod(key_path, 0o600)

    cert_path.write_bytes(cert_pem)
    os.chmod(cert_path, 0o644)


def _is_certificate_usable(cert_path: Path) -> bool:
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    except (OSError, ValueError):
        return False
    now = datetime.datetime.now(datetime.UTC)
    return cert.not_valid_after_utc > now + datetime.timedelta(days=7)


def _build_server_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    except (OSError, ssl.SSLError) as exc:
        raise TlsError(f"Failed to load TLS certificate/key: {exc}") from exc
    return context


def initialise_tls_context(config: BridgeConfig) -> ssl.SSLContext | None:
    """Initialise the server SSLContext according to ``config.tls_mode``."""
    if config.tls_mode == "disabled":
        return None

    if config.tls_mode == "custom":
        if config.tls_cert is None or config.tls_key is None:
            raise TlsError("Custom TLS mode requires tls_cert and tls_key.")
        return _build_server_context(config.tls_cert, config.tls_key)

    cert_path = config.state_dir / "starttls-cert.pem"
    key_path = config.state_dir / "starttls-key.pem"
    if not (
        cert_path.is_file()
        and key_path.is_file()
        and _is_certificate_usable(cert_path)
    ):
        _generate_self_signed_ecdsa(cert_path, key_path)
    return _build_server_context(cert_path, key_path)
