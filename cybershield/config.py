"""Load the service inventory from an operator-controlled file."""

import json
import re
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

SERVICE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I | re.ASCII)


@dataclass(frozen=True)
class Service:
    id: str
    name: str
    url: str
    scheme: str
    host: str
    port: int


def _validate_service(entry):
    if not isinstance(entry, dict) or set(entry) != {"id", "name", "url"}:
        raise ValueError("Cada serviço deve ter os campos id, name e url.")
    service_id, name, url = (entry[key] for key in ("id", "name", "url"))
    if not isinstance(service_id, str) or not SERVICE_ID.fullmatch(service_id):
        raise ValueError("O id deve ter até 40 caracteres entre letras minúsculas, dígitos e hífens.")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80 or not name.strip().isprintable():
        raise ValueError(f"Serviço {service_id}: informe um nome de até 80 caracteres.")
    if (
        not isinstance(url, str)
        or not 1 <= len(url) <= 250
        or not url.isascii()
        or any(not char.isprintable() or char.isspace() or char in "?#\\" for char in url)
    ):
        raise ValueError(f"Serviço {service_id}: informe uma URL ASCII sem consulta ou fragmento.")
    try:
        parsed = urlsplit(url)
        port = parsed.port
        host = parsed.hostname
    except ValueError as error:
        raise ValueError(f"Serviço {service_id}: host ou porta inválidos.") from error
    if parsed.scheme not in {"http", "https"} or not host or parsed.username is not None:
        raise ValueError(f"Serviço {service_id}: use uma URL HTTP ou HTTPS sem credenciais.")
    if port == 0 or parsed.netloc.endswith(":") or "%" in host:
        raise ValueError(f"Serviço {service_id}: host ou porta inválidos.")
    try:
        ip_address(host)
    except ValueError:
        if len(host) > 253 or not all(DNS_LABEL.fullmatch(label) for label in host.split(".")):
            raise ValueError(f"Serviço {service_id}: host inválido.") from None
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority = f"{authority}:{port}"
    if parsed.netloc.lower() != authority:
        raise ValueError(f"Serviço {service_id}: use o formato convencional de host e porta.")
    return Service(
        service_id, name.strip(), url, parsed.scheme, host,
        port if port is not None else (443 if parsed.scheme == "https" else 80),
    )


def load_inventory(path: Path) -> dict[str, Service]:
    entries = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(entries, list) or not 1 <= len(entries) <= 25:
        raise ValueError("O inventário deve conter de 1 a 25 serviços.")
    inventory = {}
    for entry in entries:
        service = _validate_service(entry)
        if service.id in inventory:
            raise ValueError(f"Id duplicado no inventário: {service.id}")
        inventory[service.id] = service
    return inventory
