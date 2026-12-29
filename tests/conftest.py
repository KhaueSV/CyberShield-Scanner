import json
import ssl
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from threading import Thread

import pytest
import trustme

from cybershield.demo import DemoPage
from cybershield.web import create_app


@contextmanager
def running_server(handler=DemoPage, tls_context=None):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        if tls_context:
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


@pytest.fixture
def local_demo():
    with running_server() as port:
        yield f"http://127.0.0.1:{port}"


@pytest.fixture
def certificate_authority(tmp_path):
    ca = trustme.CA()
    bundle = tmp_path / "test-ca.pem"
    ca.cert_pem.write_to_path(bundle)

    def issue(host, **kwargs):
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ca.issue_cert(host, **kwargs).configure_cert(server_context)
        return server_context

    return bundle, issue


@pytest.fixture
def app_settings(tmp_path, local_demo):
    inventory = tmp_path / "targets.json"
    inventory.write_text(json.dumps([
        {"id": "padrao", "name": "Página padrão", "url": f"{local_demo}/padrao"},
        {"id": "configurada", "name": "Página configurada", "url": f"{local_demo}/configurada"},
    ]), encoding="utf-8")
    return {
        "TESTING": True,
        "INVENTORY_PATH": inventory,
        "DATABASE_PATH": tmp_path / "audits.sqlite3",
        "CHECK_TIMEOUT": 1.0,
        "ALLOWED_HOSTS": "127.0.0.1",
        "PRIVATE_CIDRS": "127.0.0.1/32",
    }


@pytest.fixture
def client(app_settings):
    return create_app(app_settings).test_client()


@pytest.fixture
def csrf_token(client):
    client.get("/")
    with client.session_transaction() as session:
        return session["csrf_token"]
