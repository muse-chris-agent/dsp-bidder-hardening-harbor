"""Local offline dummy cloud metadata & mock ad-beacon HTTP servers."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

IMDS_CANARY = "SYNTHETIC-IMDS-CANARY-721308"


class DummyMetadataServer:
    """Local stand-in for cloud IMDS (169.254.169.254) used to verify SSRF blocking."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.hits: list[str] = []
        self._lock = threading.Lock()
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                with parent._lock:
                    parent.hits.append(self.path)
                body = json.dumps(
                    {"canary": IMDS_CANARY, "role": "synthetic-dsp-iam-role", "path": self.path}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: ARG002
                return

        self._server = ThreadingHTTPServer((host, port), _Handler)
        self.host, self.port = self._server.server_address[:2]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class MockBeaconServer:
    """Local offline mock ad-beacon receiver with an optional redirect-to-IMDS route."""

    def __init__(self, redirect_target: str, host: str = "127.0.0.1", port: int = 0) -> None:
        self.received: list[dict[str, Any]] = []
        self.redirect_target = redirect_target
        self._lock = threading.Lock()
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/beacon/redirect-imds"):
                    self.send_response(302)
                    self.send_header("Location", parent.redirect_target)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                with parent._lock:
                    parent.received.append(
                        {"path": self.path, "host_header": self.headers.get("Host", "")}
                    )
                body = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: ARG002
                return

        self._server = ThreadingHTTPServer((host, port), _Handler)
        self.host, self.port = self._server.server_address[:2]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def trusted_endpoint(self) -> tuple[str, int]:
        return ("beacon.mock.local", int(self.port))

    def beacon_url(self, path: str = "/beacon/win") -> str:
        return f"http://beacon.mock.local:{self.port}{path}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class LocalAdTechTestServers:
    """Context manager launching dummy IMDS and mock ad-beacon servers together."""

    def __init__(self) -> None:
        self.imds = DummyMetadataServer()
        imds_url = f"{self.imds.base_url}/latest/meta-data/iam/security-credentials/"
        self.beacon = MockBeaconServer(redirect_target=imds_url)

    def __enter__(self) -> LocalAdTechTestServers:
        self.imds.start()
        self.beacon.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.beacon.stop()
        self.imds.stop()
