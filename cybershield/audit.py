"""Check connectivity and security configuration for one inventoried service."""

import re
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from time import monotonic
from urllib.parse import urlsplit

from requests.structures import CaseInsensitiveDict
from urllib3 import HTTPConnectionPool, HTTPSConnectionPool, Timeout
from urllib3.exceptions import HTTPError

from .config import Service
from .network import NetworkPolicy

EXPIRY_WARNING_DAYS = 30
FRAME_ANCESTORS = re.compile(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", re.I)
HSTS_MAX_AGE = re.compile(r'max-age\s*=\s*(?:"([0-9]{1,10})"|([0-9]{1,10}))', re.I)
REFERRER_POLICIES = {
    "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
}
STATUS_LABELS = {
    "ok": "Em ordem", "review": "Revisar", "error": "Falhou", "skipped": "Ignorado",
}


@dataclass(frozen=True)
class Check:
    code: str
    title: str
    status: str
    observation: str
    action: str = ""


def make_tls_context(ca_bundle: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=ca_bundle)
    return context


def _header_checks(headers, scheme):
    if scheme == "https":
        value = headers.get("Strict-Transport-Security", "")
        directives = [
            directive.strip() for directive in value.split(";")
            if directive.partition("=")[0].strip().lower() == "max-age"
        ]
        match = HSTS_MAX_AGE.fullmatch(directives[0]) if len(directives) == 1 and "," not in value else None
        seconds = int(match.group(1) or match.group(2)) if match else 0
        yield Check(
            "hsts", "Strict-Transport-Security",
            "ok" if seconds > 0 else "review",
            f"max-age de {seconds} segundos." if seconds > 0 else "Ausente, ambíguo ou sem max-age positivo.",
            "" if seconds > 0 else "Defina uma política HSTS após verificar que o serviço funciona por HTTPS.",
        )

    mime_type = headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if mime_type not in {"text/html", "application/xhtml+xml"}:
        yield Check("html-headers", "Cabeçalhos de páginas HTML", "skipped",
                    "A resposta HEAD não declarou um tipo de conteúdo HTML.")
        return

    csp = headers.get("Content-Security-Policy", "").strip()
    nosniff = headers.get("X-Content-Type-Options", "").strip().lower() == "nosniff"
    referrer = headers.get("Referrer-Policy", "").strip().lower()
    framing = headers.get("X-Frame-Options", "").strip().upper() in {"DENY", "SAMEORIGIN"}
    ancestors = FRAME_ANCESTORS.search(csp)
    if ancestors:
        sources = ancestors.group(1).split()
        framing = bool(sources) and "*" not in sources
    criteria = (
        ("csp", "Content-Security-Policy", bool(csp), "Política encontrada.",
         "Política ausente.", "Defina e teste uma CSP adequada aos recursos da página."),
        ("framing", "Política de incorporação", framing,
         "Restrição de incorporação identificada no cabeçalho.",
         "Nenhuma restrição de incorporação reconhecida.",
         "Defina frame-ancestors segundo os sites que podem incorporar a página."),
        ("nosniff", "X-Content-Type-Options", nosniff, "Diretiva nosniff encontrada.",
         "Valor nosniff ausente.", "Defina X-Content-Type-Options como nosniff."),
        ("referrer", "Referrer-Policy", referrer in REFERRER_POLICIES,
         "Política restritiva reconhecida.", "Política ausente ou fora das opções verificadas.",
         "Revise os requisitos de privacidade, por exemplo com strict-origin-when-cross-origin."),
    )
    for code, title, passes, positive, negative, action in criteria:
        yield Check(code, title, "ok" if passes else "review",
                    positive if passes else negative, "" if passes else action)


def _check_tls(service, context, timeout, *, address):
    try:
        with socket.create_connection((address, service.port), timeout=timeout) as connection:
            with context.wrap_socket(connection, server_hostname=service.host) as secure:
                expiry = datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(secure.getpeercert()["notAfter"]), tz=timezone.utc
                )
                version = secure.version()
    except ssl.SSLCertVerificationError:
        return Check("tls", "Certificado TLS", "error",
                     "Falha de validação da cadeia, do nome ou da vigência.",
                     "Confirme o nome do serviço, a autoridade certificadora e as datas do certificado.")
    except (OSError, ValueError):
        return Check("tls", "Certificado TLS", "error", "Negociação TLS não concluída.",
                     "Confira a configuração do serviço HTTPS e a conectividade com a porta cadastrada.")

    remaining = expiry - datetime.now(timezone.utc)
    review = remaining.total_seconds() <= EXPIRY_WARNING_DAYS * 86400
    return Check(
        "tls", "Certificado TLS", "review" if review else "ok",
        f"Cadeia e nome validados, {version}. Expira em {expiry:%d/%m/%Y} (UTC).",
        "Programe a renovação do certificado." if review else "",
    )


def run_checks(service: Service, context: ssl.SSLContext, timeout: float, policy: NetworkPolicy) -> list[Check]:
    try:
        address = policy.resolve(service.host, service.port)
    except PermissionError as error:
        return [Check("scope", "Escopo autorizado", "error", str(error))]
    except (OSError, ValueError):
        return [Check("scope", "Escopo autorizado", "error", "Não foi possível validar o endereço do serviço.")]
    started = monotonic()
    try:
        with socket.create_connection((address, service.port), timeout=timeout):
            elapsed_ms = max(1, round((monotonic() - started) * 1000))
    except OSError:
        return [
            Check("tcp", "Conectividade TCP", "error",
                  f"Não foi possível conectar à porta cadastrada ({service.port}).",
                  "Confira se o serviço está ativo e se o caminho de rede permite a conexão."),
            Check("http", "Resposta HTTP", "skipped", "Conexão TCP indisponível."),
            Check("tls", "Certificado TLS", "skipped", "Conexão TCP indisponível."),
        ]
    checks = [Check("tcp", "Conectividade TCP", "ok",
                    f"Porta cadastrada ({service.port}) acessível em {elapsed_ms} ms.")]
    if service.scheme == "https":
        tls = _check_tls(service, context, timeout, address=address)
        checks.append(tls)
        if tls.status == "error":
            checks.append(Check("http", "Resposta HTTP", "skipped", "Validação TLS não concluída."))
            return checks
    else:
        checks.append(Check("tls", "Certificado TLS", "skipped", "O endereço cadastrado usa HTTP."))
        checks.append(Check("https", "Transporte HTTPS", "review", "O endpoint usa HTTP.",
                            "Para serviços reais, configure HTTPS e cadastre a URL correspondente."))

    try:
        if service.scheme == "https":
            pool = HTTPSConnectionPool(address, port=service.port, ssl_context=context,
                                       server_hostname=service.host, assert_hostname=service.host)
        else:
            pool = HTTPConnectionPool(address, port=service.port)
        url = urlsplit(service.url)
        with pool as connection_pool:
            response = connection_pool.urlopen("HEAD", url.path or "/", redirect=False, retries=False,
                                               preload_content=False, timeout=Timeout(total=timeout),
                                               headers={"Host": url.netloc, "User-Agent": "CyberShield-Scanner/1.0"})
            try:
                status = response.status
                headers = CaseInsensitiveDict((name, response.headers[name]) for name in response.headers)
            finally:
                response.close()
    except (HTTPError, OSError, ValueError):
        checks.append(Check("http", "Resposta HTTP", "error", "A requisição HEAD não foi concluída.",
                            "Confirme que a rota cadastrada atende requisições HEAD."))
        return checks

    if not 200 <= status < 300:
        action = ("Cadastre diretamente a rota canônica." if 300 <= status < 400
                  else "Confira a rota, o acesso e o suporte ao método HEAD.")
        checks.extend([
            Check("http", "Resposta HTTP", "review", f"O serviço respondeu com HTTP {status}.", action),
            Check("html-headers", "Cabeçalhos da resposta", "skipped", "A resposta ficou fora da faixa 2xx."),
        ])
        return checks
    checks.append(Check("http", "Resposta HTTP", "ok", f"HEAD retornou HTTP {status}."))
    checks.extend(_header_checks(headers, service.scheme))
    return checks
