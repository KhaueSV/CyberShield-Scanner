import socket
import ssl
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone

import pytest
import requests

from cybershield.audit import _check_tls, make_tls_context, run_checks
from cybershield.config import Service
from cybershield.demo import DemoPage
from cybershield.network import NetworkPolicy
from conftest import running_server


def statuses(url, port, bundle=None):
    bundle = str(bundle or requests.certs.where())
    scheme = url.split(":", 1)[0]
    checks = run_checks(Service("demo", "Demo", url, scheme, "127.0.0.1", port),
                        make_tls_context(bundle), 1.0, NetworkPolicy.parse("127.0.0.1", "127.0.0.1/32"))
    return {check.code: check.status for check in checks}


def test_refused_port_skips_http_and_tls():
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]
        assert statuses(f"https://127.0.0.1:{port}/", port) == {
            "tcp": "error", "http": "skipped", "tls": "skipped",
        }


def test_http_redirect_is_recorded_without_a_second_request():
    paths = []

    class Redirect(DemoPage):
        def do_HEAD(self):
            paths.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/configurada")
            self.send_header("Content-Length", "0")
            self.end_headers()

    with running_server(Redirect) as port:
        result = statuses(f"http://127.0.0.1:{port}/inicio", port)
    assert paths == ["/inicio"]
    assert result["http"] == "review"
    assert result["html-headers"] == "skipped"


def test_non_html_response_skips_page_headers():
    class JsonHealth(DemoPage):
        def do_HEAD(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "2")
            self.end_headers()

    with running_server(JsonHealth) as port:
        result = statuses(f"http://127.0.0.1:{port}/", port)
    assert result["http"] == "ok"
    assert result["html-headers"] == "skipped"
    assert "csp" not in result


@pytest.mark.tls_loopback
@pytest.mark.parametrize(("days_left", "expected"), [(60, "ok"), (7, "review")])
def test_tls_validates_and_checks_expiration(certificate_authority, days_left, expected):
    class SecurePage(DemoPage):
        def end_headers(self):
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            super().end_headers()

    bundle, issue = certificate_authority
    context = issue("127.0.0.1", not_after=datetime.now(timezone.utc) + timedelta(days=days_left))
    with running_server(SecurePage, tls_context=context) as port:
        result = statuses(f"https://127.0.0.1:{port}/configurada", port, bundle)
    assert result["tls"] == expected
    assert {result[code] for code in ("http", "tcp", "hsts", "csp", "framing", "nosniff", "referrer")} == {"ok"}


@pytest.mark.tls_loopback
@pytest.mark.parametrize(("cert_name", "trust_ca"), [("127.0.0.1", False), ("localhost", True)])
def test_untrusted_certificate_or_wrong_name_blocks_http(certificate_authority, cert_name, trust_ca):
    bundle, issue = certificate_authority
    with running_server(tls_context=issue(cert_name)) as port:
        result = statuses(f"https://127.0.0.1:{port}/configurada", port, bundle if trust_ca else None)
    assert result == {"tcp": "ok", "tls": "error", "http": "skipped"}


@pytest.mark.parametrize(("name", "trust_ca", "days", "expected"), [
    ("127.0.0.1", True, 60, "ok"),
    ("127.0.0.1", True, 7, "review"),
    ("127.0.0.1", False, 60, "error"),
    ("localhost", True, 60, "error"),
    ("127.0.0.1", True, -1, "error"),
])
def test_certificate_validation_without_network(certificate_authority, monkeypatch, name, trust_ca, days, expected):
    bundle, issue = certificate_authority
    client_context = make_tls_context(str(bundle) if trust_ca else requests.certs.where())
    server_context = issue(name, not_after=datetime.now(timezone.utc) + timedelta(days=days))

    class InMemoryTransport:
        def wrap_socket(self, _socket, server_hostname):
            client_in, client_out = ssl.MemoryBIO(), ssl.MemoryBIO()
            server_in, server_out = ssl.MemoryBIO(), ssl.MemoryBIO()
            client = client_context.wrap_bio(client_in, client_out, server_hostname=server_hostname)
            server = server_context.wrap_bio(server_in, server_out, server_side=True)
            for _ in range(10):
                try:
                    client.do_handshake()
                    return nullcontext(client)
                except ssl.SSLWantReadError:
                    server_in.write(client_out.read())
                try:
                    server.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                client_in.write(server_out.read())
            raise AssertionError("A negociação TLS em memória não terminou.")

    monkeypatch.setattr(socket, "create_connection", lambda *_args, **_kwargs: nullcontext(None))
    service = Service("tls", "TLS local", "https://127.0.0.1/", "https", "127.0.0.1", 443)
    check = _check_tls(service, InMemoryTransport(), 1.0, address="127.0.0.1")
    assert check.status == expected
