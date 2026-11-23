from io import BytesIO

import pytest
from pypdf import PdfReader

from cybershield.storage import Store
from cybershield.web import create_app


def test_flow_dashboard_audit_history_and_pdf(client, csrf_token, app_settings):
    assert "primeira execução" in client.get("/").get_data(as_text=True)
    results = {}
    for service_id, expected in (("padrao", 5), ("configurada", 1)):
        response = client.post("/runs", data={"csrf_token": csrf_token, "service_id": service_id})
        assert response.status_code == 303
        results[service_id] = response.headers["Location"]
        detail = client.get(results[service_id])
        assert detail.status_code == 200
        assert "Resposta HTTP" in detail.get_data(as_text=True)
        assert f"{expected} ponto" in detail.get_data(as_text=True)
        assert detail.headers["Cache-Control"] == "no-store"

    restored_client = create_app(app_settings).test_client()
    landing = restored_client.get("/")
    assert "Página configurada" in landing.get_data(as_text=True)
    assert Store(app_settings["DATABASE_PATH"]).dashboard()[0] == 2
    assert restored_client.get("/health").json == {"status": "ok"}

    pdf = client.get(results["padrao"] + "/report.pdf")
    assert pdf.status_code == 200
    assert pdf.mimetype == "application/pdf"
    assert "attachment" in pdf.headers["Content-Disposition"]
    contents = "\n".join(page.extract_text() for page in PdfReader(BytesIO(pdf.data)).pages)
    assert "Página padrão" in contents
    assert "Política de incorporação" in contents
    assert "Ação sugerida" in contents


@pytest.mark.parametrize(("extra_fields", "expected"), [
    ({"service_id": "inexistente"}, 404),
    ({"service_id": "padrao", "url": "http://exemplo.test/"}, 400),
    ({"service_id": "padrao", "csrf_token": "inválido"}, 400),
    ({"service_id": ["padrao", "configurada"]}, 400),
])
def test_post_requires_inventory_id_and_valid_form(client, csrf_token, app_settings, extra_fields, expected):
    response = client.post("/runs", data={"csrf_token": csrf_token, **extra_fields})
    assert response.status_code == expected
    assert Store(app_settings["DATABASE_PATH"]).dashboard()[0] == 0


def test_panel_declines_unexpected_http_host(client):
    assert client.get("/", base_url="http://example.invalid").status_code == 400


@pytest.mark.parametrize("path", ["/runs/99", "/runs/99/report.pdf", "/runs/9223372036854775808"])
def test_unknown_run_returns_not_found(client, path):
    assert client.get(path).status_code == 404
