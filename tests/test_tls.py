"""Tests for the testbed TLS setup (software_testbed/tls.py, Part 5)."""

import socket
import ssl
import sys
import threading

import pytest

import testbed

sys.path.append(str(testbed.TESTBED))
import addresses  # noqa: E402
import tls  # noqa: E402


def test_certificates_cover_both_servers(tmp_path):
    from cryptography import x509
    ca, cert, key = tls.ensure_certs(tmp_path)
    assert ca.exists() and cert.exists() and key.exists()
    c = x509.load_pem_x509_certificate(cert.read_bytes())
    ips = {str(i) for i in c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress)}
    assert ips == {addresses.MCP_HOST, addresses.A2A_HOST}
    assert tls.ensure_certs(tmp_path) == (ca, cert, key)                    # created once, then reused
    assert "PRIVATE KEY" in key.read_text() and "PRIVATE KEY" not in cert.read_text()


def test_plaintext_by_default():
    # The test process runs without AGENTNET_TLS: everything stays HTTP, as recorded so far.
    assert not addresses.TLS and addresses.SCHEME == "http" and addresses.TRANSPORT == "HTTP"
    assert tls.uvicorn_ssl() == {} and tls.client_verify() is True and tls.ssl_context() is None


@pytest.mark.skipif(testbed.MCP_SERVER.in_use(), reason="MCP server address in use")
def test_handshake_verifies_against_the_testbed_ca_only(tmp_path):
    ca, cert, key = tls.ensure_certs(tmp_path)
    srv_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    srv_ctx.load_cert_chain(cert, key)
    sock = socket.socket()
    sock.bind((addresses.MCP_HOST, 0))
    sock.listen(2)
    port = sock.getsockname()[1]

    def serve():
        for _ in range(2):
            conn, _ = sock.accept()
            try:
                with srv_ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(16)
            except (ssl.SSLError, OSError):
                pass
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    good = ssl.create_default_context(cafile=str(ca))
    with socket.create_connection((addresses.MCP_HOST, port), timeout=5) as raw:
        with good.wrap_socket(raw, server_hostname=addresses.MCP_HOST) as s:  # hostname = IP in the SAN
            s.sendall(b"hello")
            assert s.version() in ("TLSv1.2", "TLSv1.3")
    untrusting = ssl.create_default_context()                            # system CAs only
    with socket.create_connection((addresses.MCP_HOST, port), timeout=5) as raw:
        with pytest.raises(ssl.SSLCertVerificationError):
            untrusting.wrap_socket(raw, server_hostname=addresses.MCP_HOST)
    sock.close()
