"""Password-protected, read-only presentation view on loopback."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
from pathlib import Path
import secrets
import threading


ASSETS = Path(__file__).resolve().parent / "dashboard"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
PASSWORD_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


class DashboardServer:
    def __init__(self):
        self.password = "-".join(
            "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(4))
            for _ in range(3)
        )
        self._snapshot = b"{}"
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("dashboard server is not running")
        return self._server.server_port

    def update(self, snapshot: dict) -> None:
        encoded = json.dumps(snapshot, ensure_ascii=False).encode("utf-8")
        with self._lock:
            self._snapshot = encoded

    def start(self) -> None:
        if self._server is not None:
            return
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _format, *args):
                pass

            def _authorized(self) -> bool:
                scheme, _, credential = self.headers.get("Authorization", "").partition(" ")
                if scheme.lower() != "basic":
                    return False
                try:
                    supplied = base64.b64decode(credential, validate=True).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    return False
                return hmac.compare_digest(supplied, f"presenter:{owner.password}")

            def _reply(self, status: int, body: bytes = b"", content_type: str = "text/plain; charset=utf-8") -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'")
                if status == 401:
                    self.send_header("WWW-Authenticate", 'Basic realm="Hotspot Lab Dashboard"')
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if not self._authorized():
                    self._reply(401, b"Authentication required")
                    return
                if self.path == "/api/state":
                    with owner._lock:
                        body = owner._snapshot
                    self._reply(200, body, "application/json; charset=utf-8")
                    return
                asset = STATIC.get(self.path)
                if asset is None:
                    self._reply(404)
                    return
                filename, content_type = asset
                self._reply(200, (ASSETS / filename).read_bytes(), content_type)

            def do_POST(self) -> None:
                if not self._authorized():
                    self._reply(401, b"Authentication required")
                    return
                self._reply(405, b"Read only")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread:
            self._thread.join(timeout=2)
        self._server = None
        self._thread = None
