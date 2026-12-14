"""TLS for the software testbed (Part 5, encrypted traffic).

With AGENTNET_TLS=1 (see addresses.py) every server serves HTTPS and every client
verifies the server against the testbed's own certificate authority. The CA and the
server certificate are generated locally on first use and never leave the machine:
they live in software_testbed/tls/, which git ignores (private keys are never committed).

One server certificate covers both server addresses (MCP and A2A) as IP subject
alternative names, so clients verify hostnames normally - nothing is switched off.
"""

from __future__ import annotations

import datetime
import ipaddress
import ssl
from pathlib import Path

import addresses

TLS_DIR = Path(__file__).resolve().parent / "tls"
CA_CERT = TLS_DIR / "ca.pem"
CA_KEY = TLS_DIR / "ca.key"
SERVER_CERT = TLS_DIR / "server.pem"
SERVER_KEY = TLS_DIR / "server.key"
SERVER_HOSTS = (addresses.MCP_HOST, addresses.A2A_HOST)
VALID_DAYS = 365


def enabled() -> bool:
    return addresses.TLS


def _key():
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.generate_private_key(ec.SECP256R1())


def _write_key(key, path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


def ensure_certs(tls_dir: Path | None = None, hosts: tuple[str, ...] = SERVER_HOSTS) -> tuple[Path, Path, Path]:
    """Create the testbed CA and a server certificate for `hosts` if they do not exist yet.

    Returns (ca_cert, server_cert, server_key)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    d = Path(tls_dir) if tls_dir else TLS_DIR
    ca_cert, ca_key, srv_cert, srv_key = d / CA_CERT.name, d / CA_KEY.name, d / SERVER_CERT.name, d / SERVER_KEY.name
    if ca_cert.exists() and srv_cert.exists() and srv_key.exists():
        return ca_cert, srv_cert, srv_key
    d.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    start, end = now - datetime.timedelta(minutes=5), now + datetime.timedelta(days=VALID_DAYS)

    cakey = _key()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AgentNet testbed CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(cakey.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(cakey.public_key()), critical=False)
          .sign(cakey, hashes.SHA256()))

    skey = _key()
    srv = (x509.CertificateBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AgentNet testbed servers")]))
           .issuer_name(ca_name).public_key(skey.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(start).not_valid_after(end)
           .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(h)) for h in hosts]),
                          critical=False)
           .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
           .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cakey.public_key()), critical=False)
           .sign(cakey, hashes.SHA256()))

    _write_key(cakey, ca_key)
    _write_key(skey, srv_key)
    ca_cert.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    srv_cert.write_bytes(srv.public_bytes(serialization.Encoding.PEM))
    return ca_cert, srv_cert, srv_key


def uvicorn_ssl() -> dict:
    """Keyword arguments that make uvicorn serve HTTPS (empty for plaintext)."""
    if not enabled():
        return {}
    _, cert, key = ensure_certs()
    return {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}


def client_verify():
    """The `verify` argument for httpx clients: the testbed CA under TLS, default otherwise."""
    return str(ensure_certs()[0]) if enabled() else True


def ssl_context() -> ssl.SSLContext | None:
    """A client SSL context trusting the testbed CA (None for plaintext)."""
    return ssl.create_default_context(cafile=str(ensure_certs()[0])) if enabled() else None
