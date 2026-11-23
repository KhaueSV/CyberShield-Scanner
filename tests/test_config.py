import json

import pytest

from cybershield.config import load_inventory


@pytest.mark.parametrize("url", [
    "ftp://localhost/teste", "https://user:pass@localhost", "http://localhost:0/",
    "https://127.0.0.1:65536/", "http://localhost:/", "http://*/", "http://localhost/?",
    "http://localhost/#secao", "http://bad_name/", "http://localhost/a b",
])
def test_invalid_inventory_addresses_are_rejected(tmp_path, url):
    inventory = tmp_path / "targets.json"
    inventory.write_text(json.dumps([{"id": "demo", "name": "Teste", "url": url}]), encoding="utf-8")
    with pytest.raises(ValueError):
        load_inventory(inventory)


def test_inventory_resolves_default_and_explicit_ports(tmp_path):
    inventory = tmp_path / "targets.json"
    inventory.write_text(json.dumps([
        {"id": "tls", "name": "HTTPS", "url": "https://EXEMPLO.test/a"},
        {"id": "demo", "name": "IPv6", "url": "http://[::1]:9898/"},
    ]), encoding="utf-8")
    services = load_inventory(inventory)
    assert (services["tls"].host, services["tls"].port) == ("exemplo.test", 443)
    assert (services["demo"].host, services["demo"].port) == ("::1", 9898)
