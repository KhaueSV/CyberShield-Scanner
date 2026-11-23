from dataclasses import replace

import pytest

from cybershield.audit import Check, _header_checks
from cybershield.config import load_inventory
from cybershield.storage import Store


def test_compares_same_endpoint_and_classifies_changes(client, app_settings):
    store = Store(app_settings["DATABASE_PATH"])
    service = load_inventory(app_settings["INVENTORY_PATH"])["padrao"]
    baseline = store.save(service, [
        Check("tcp", "TCP", "ok", "12 ms"),
        Check("tls", "TLS", "review", "Renovar"),
        Check("csp", "CSP", "ok", "Presente"),
        Check("http", "HTTP", "ok", "200"),
        Check("hsts", "HSTS", "ok", "Presente"),
    ])
    store.save(replace(service, url=service.url + "/mudou"), [Check("tls", "TLS", "error", "Falhou")])
    current = store.save(service, [
        Check("tcp", "TCP", "ok", "30 ms"),
        Check("tls", "TLS", "ok", "Renovado"),
        Check("csp", "CSP", "review", "Ausente"),
        Check("http", "HTTP", "skipped", "Sem evidência"),
        Check("framing", "Incorporação", "ok", "Presente"),
    ])
    assert store.previous(store.get(current)).id == baseline
    response = client.get(f"/runs/{current}/report.json")
    assert response.status_code == 200
    assert "attachment" in response.headers["Content-Disposition"]
    assert response.json["schema"] == 1
    assert response.json["baseline"]["id"] == baseline
    assert response.json["audit"]["url"] == service.url
    changes = {change["code"]: change for change in response.json["changes"]}
    assert set(changes) == {"tls", "csp", "http", "framing", "hsts"}
    assert changes["tls"]["kind"] == "recovery"
    assert changes["csp"]["kind"] == "regression"
    assert changes["http"]["kind"] == changes["framing"]["kind"] == changes["hsts"]["kind"] == "evidence_changed"
    assert changes["hsts"]["current"] is None
    assert "Comparação com a execução anterior" in client.get(f"/runs/{current}").text
    first = client.get(f"/runs/{baseline}/report.json").json
    assert first["baseline"] is None
    assert first["changes"] == []
    assert client.get("/runs/987/report.json").status_code == 404


@pytest.mark.parametrize(("value", "expected"), [
    ("max-age=31536000; includeSubDomains", "ok"),
    ('max-age="31536000"', "ok"),
    ("max-age=3600; max-age=0", "review"),
    ("max-age=3600; includeSubDomains, max-age=0", "review"),
    ("max-age=0", "review"),
    ("max-age=3600extra", "review"),
])
def test_hsts_requires_one_unambiguous_positive_max_age(value, expected):
    checks = list(_header_checks({"Strict-Transport-Security": value}, "https"))
    assert checks[0].code == "hsts" and checks[0].status == expected
