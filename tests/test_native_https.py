"""Native inbound TLS configuration tests."""

import ssl
from unittest.mock import Mock

import pytest

from proxmox_mcp import server_http


@pytest.fixture(autouse=True)
def clear_tls(monkeypatch):
    for name in ("MCP_TLS_CERTFILE", "MCP_TLS_KEYFILE"):
        monkeypatch.delenv(name, raising=False)


def test_tls_unconfigured():
    assert server_http.http_tls_options() == {}


@pytest.mark.parametrize("cert,key", [("cert.pem", None), (None, "key.pem"), ("", "")])
def test_tls_incomplete(monkeypatch, cert, key):
    for name, value in (("MCP_TLS_CERTFILE", cert), ("MCP_TLS_KEYFILE", key)):
        if value is not None:
            monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match="Set both"):
        server_http.http_tls_options()


def test_tls_options(monkeypatch):
    monkeypatch.setenv("MCP_TLS_CERTFILE", "cert.pem")
    monkeypatch.setenv("MCP_TLS_KEYFILE", "key.pem")
    context = Mock()
    monkeypatch.setattr(server_http.ssl, "SSLContext", Mock(return_value=context))
    assert server_http.http_tls_options() == {
        "ssl_certfile": "cert.pem", "ssl_keyfile": "key.pem"
    }
    context.load_cert_chain.assert_called_once_with(
        certfile="cert.pem", keyfile="key.pem", password=""
    )


def test_tls_invalid_pem(monkeypatch, tmp_path):
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    cert.write_text("invalid")
    key.write_text("invalid")
    monkeypatch.setenv("MCP_TLS_CERTFILE", str(cert))
    monkeypatch.setenv("MCP_TLS_KEYFILE", str(key))
    with pytest.raises(ssl.SSLError):
        server_http.http_tls_options()
