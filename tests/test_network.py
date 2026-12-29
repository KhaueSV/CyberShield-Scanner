import socket

import pytest

from cybershield.config import Service
from cybershield.audit import run_checks
from cybershield.network import NetworkPolicy


def test_unknown_host_is_blocked_before_dns(monkeypatch):
    def unexpected_dns(*args, **kwargs):
        pytest.fail("Host sem permissão chegou ao resolvedor")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected_dns)
    service = Service("demo", "Demo", "http://demo.test/", "http", "demo.test", 80)
    assert run_checks(service, None, 1, NetworkPolicy())[0].code == "scope"


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "10.0.0.1", "::ffff:10.0.0.1", "169.254.169.254"])
def test_nonpublic_destination_is_blocked_by_default(address):
    with pytest.raises(PermissionError):
        NetworkPolicy.parse(address, "").resolve(address, 443)


def test_mixed_dns_answer_is_rejected(monkeypatch):
    records = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
               for ip in ("8.8.8.8", "192.168.1.2")]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: records)
    with pytest.raises(PermissionError):
        NetworkPolicy.parse("demo.test", "").resolve("demo.test", 443)


def test_private_address_requires_both_host_and_matching_network():
    assert NetworkPolicy.parse("::1", "::1/128").resolve("::1", 8081) == "::1"
    with pytest.raises(PermissionError):
        NetworkPolicy.parse("169.254.169.254", "169.254.169.0/24").resolve("169.254.169.254", 80)


def test_tcp_and_http_share_the_validated_address(monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace

    calls = []

    def resolve(host, port, **kwargs):
        calls.append(("dns", host, port))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port))]

    def connect(address, **kwargs):
        calls.append(("tcp", *address))
        return nullcontext()

    def pool(address, port):
        calls.append(("http", address, port))

        def response(method, path, **kwargs):
            assert method == "HEAD" and not kwargs["redirect"]
            assert kwargs["headers"]["Host"] == "demo.test"
            return SimpleNamespace(status=200, headers={}, close=lambda: None)

        return nullcontext(SimpleNamespace(urlopen=response))

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr("cybershield.audit.HTTPConnectionPool", pool)
    service = Service("demo", "Demo", "http://demo.test/", "http", "demo.test", 80)
    run_checks(service, None, 1, NetworkPolicy.parse("demo.test", ""))
    assert calls == [("dns", "demo.test", 80), ("tcp", "8.8.8.8", 80), ("http", "8.8.8.8", 80)]
