"""Local dashboard, inventory selection and PDF download."""

import hashlib
import hmac
import os
import secrets
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from threading import Lock
from zoneinfo import ZoneInfo

import requests
from flask import Flask, abort, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.exceptions import SecurityError

from .audit import STATUS_LABELS, make_tls_context, run_checks
from .comparison import CHANGE_LABELS, compare_runs
from .config import load_inventory
from .network import NetworkPolicy
from .report import make_report
from .storage import Store

ROOT = Path(__file__).resolve().parent.parent
ERROR_MESSAGES = {
    400: "A requisição é inválida ou o formulário venceu. Abra o painel e tente novamente.",
    404: "O serviço ou a execução solicitada não está disponível.",
    409: "Há uma verificação em andamento. Aguarde alguns instantes e tente novamente.",
    413: "A requisição é maior que o limite aceito pelo painel.",
    500: "O painel encontrou um erro inesperado. Consulte o terminal do aplicativo.",
}


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=secrets.token_hex(32),
        INVENTORY_PATH=os.environ.get("CYBERSHIELD_INVENTORY", ROOT / "config" / "targets.json"),
        DATABASE_PATH=os.environ.get("CYBERSHIELD_DATABASE", ROOT / "data" / "audits.sqlite3"),
        CA_BUNDLE=os.environ.get("CYBERSHIELD_CA_BUNDLE", requests.certs.where()),
        TIMEZONE=os.environ.get("CYBERSHIELD_TIMEZONE", "America/Sao_Paulo"),
        CHECK_TIMEOUT=3.0,
        ALLOWED_HOSTS=os.environ.get("CYBERSHIELD_ALLOWED_HOSTS", ""),
        PRIVATE_CIDRS=os.environ.get("CYBERSHIELD_PRIVATE_CIDRS", ""),
        TRUSTED_HOSTS=["127.0.0.1", "localhost", "[::1]"],
        MAX_CONTENT_LENGTH=4096,
        SESSION_COOKIE_NAME="cybershield_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
    )
    if overrides:
        app.config.update(overrides)
    inventory = load_inventory(Path(app.config["INVENTORY_PATH"]))
    policy = NetworkPolicy.parse(app.config["ALLOWED_HOSTS"], app.config["PRIVATE_CIDRS"])
    store = Store(Path(app.config["DATABASE_PATH"]))
    ca_bundle = str(app.config["CA_BUNDLE"])
    tls_context = make_tls_context(ca_bundle)
    display_zone = ZoneInfo(app.config["TIMEZONE"])
    audit_lock = Lock()

    @app.template_filter("local_date")
    def local_date(value):
        return datetime.fromisoformat(value).astimezone(display_zone).strftime("%d/%m/%Y às %H:%M")

    app.jinja_env.globals["status_labels"] = STATUS_LABELS
    app.jinja_env.globals["change_labels"] = CHANGE_LABELS

    @app.after_request
    def protective_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; img-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    def render_error(error):
        return render_template("error.html", code=error.code, message=ERROR_MESSAGES[error.code]), error.code

    for code in ERROR_MESSAGES:
        app.register_error_handler(code, render_error)

    @app.errorhandler(SecurityError)
    def invalid_host(_error):
        return "Use o endereço local do CyberShield.", 400, {"Content-Type": "text/plain; charset=utf-8"}

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/")
    def dashboard():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)
        total, recent = store.dashboard()
        latest = recent[0] if recent else None
        return render_template("dashboard.html", services=inventory.values(),
                               total=total, recent=recent, latest=latest)

    @app.post("/runs")
    def create_run():
        if set(request.form) != {"csrf_token", "service_id"}:
            abort(400)
        if any(len(request.form.getlist(key)) != 1 for key in request.form):
            abort(400)
        given = request.form["csrf_token"]
        expected = session.get("csrf_token")
        if not expected or len(given) != 64 or not given.isascii() or not hmac.compare_digest(expected, given):
            abort(400)
        service = inventory.get(request.form["service_id"])
        if service is None:
            abort(404)
        if not audit_lock.acquire(blocking=False):
            abort(409)
        try:
            checks = run_checks(service, tls_context, app.config["CHECK_TIMEOUT"], policy)
            run_id = store.save(service, checks)
        finally:
            audit_lock.release()
        return redirect(url_for("run_detail", run_id=run_id), code=303)

    @app.get("/runs/<int:run_id>")
    def run_detail(run_id):
        run = store.get(run_id)
        if run is None:
            abort(404)
        baseline = store.previous(run)
        return render_template("run.html", run=run, baseline=baseline, changes=compare_runs(baseline, run),
                               timezone=display_zone.key)

    @app.get("/runs/<int:run_id>/report.json")
    def download_json(run_id):
        run = store.get(run_id)
        if run is None:
            abort(404)
        baseline = store.previous(run)
        response = jsonify(
            schema=1,
            audit=asdict(run),
            baseline={"id": baseline.id, "created_at": baseline.created_at} if baseline else None,
            changes=[asdict(change) for change in compare_runs(baseline, run)],
        )
        response.headers["Content-Disposition"] = f'attachment; filename="cybershield-verificacao-{run.id}.json"'
        response.headers["X-Report-SHA256"] = hashlib.sha256(response.get_data()).hexdigest()
        return response

    @app.get("/runs/<int:run_id>/report.pdf")
    def download_report(run_id):
        run = store.get(run_id)
        if run is None:
            abort(404)
        report = make_report(run, local_date(run.created_at), display_zone.key)
        response = send_file(
            report,
            mimetype="application/pdf", as_attachment=True,
            download_name=f"cybershield-verificacao-{run.id}.pdf",
        )
        response.headers["X-Report-SHA256"] = hashlib.sha256(report.getbuffer()).hexdigest()
        return response

    return app
