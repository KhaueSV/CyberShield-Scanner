"""Run the dashboard with Waitress."""

import os

from waitress import serve

from .web import create_app


if __name__ == "__main__":
    serve(
        create_app(),
        host=os.environ.get("CYBERSHIELD_BIND", "127.0.0.1"),
        port=int(os.environ.get("CYBERSHIELD_PORT", "8080")),
        threads=4,
        max_request_body_size=4096,
        ident="CyberShield",
    )
