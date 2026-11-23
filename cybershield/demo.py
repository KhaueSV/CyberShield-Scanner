"""Two local HTTP pages used by the dashboard demo."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class DemoPage(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self._respond(send_body=False)

    def do_GET(self):
        self._respond(send_body=True)

    def _respond(self, send_body):
        if self.path not in {"/padrao", "/configurada"}:
            self.send_error(404)
            return
        label = "Página padrão" if self.path == "/padrao" else "Página configurada"
        body = f'<!doctype html><html lang="pt-BR"><title>{label}</title><h1>{label}</h1></html>'.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if self.path == "/configurada":
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.end_headers()
        if send_body:
            self.wfile.write(body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Servidor HTTP de demonstração do CyberShield.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8081)
    args = parser.parse_args()
    with ThreadingHTTPServer((args.host, args.port), DemoPage) as server:
        print(f"Demonstração HTTP em {args.host}:{args.port}", flush=True)
        server.serve_forever()
