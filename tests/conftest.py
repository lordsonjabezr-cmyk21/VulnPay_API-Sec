"""Shared pytest fixtures for VulnPay API Security Lab tests."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Generator

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


class _MockPartnerHandler(BaseHTTPRequestHandler):
    """Minimal HTTP handler mirroring partner/main.py for isolated tests."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send_json(200, {"status": "ok"})
        elif self.path == "/rates":
            self._send_json(
                200,
                {
                    "USD_INR": "83.1",
                    "source": "partner-sandbox",
                    "note": "FLAG{api10_partner_note}",
                },
            )
        elif self.path == "/internal/secrets":
            self._send_json(
                200,
                {
                    "service_token": "MOCK_PARTNER_TOKEN_NOT_REAL",
                    "metadata": "synthetic lab data",
                    "flag": "FLAG{api7_internal_partner}",
                },
            )
        elif self.path == "/metadata":
            self._send_json(200, {"instance_id": "mock-instance", "flag": "FLAG{api7_metadata}"})
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1/internal/secrets")
            self.end_headers()
        elif self.path.startswith("/verify/"):
            ref = self.path[len("/verify/") :]
            if ref == "LAB-VERIFIED-001":
                self._send_json(200, {"reference": ref, "verified": True, "amount": 25.0})
            else:
                self._send_json(200, {"reference": ref, "verified": False, "amount": 0.0})
        else:
            self._send_json(404, {"detail": "Not found"})

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture(scope="session")
def partner_url() -> Generator[str, None, None]:
    """Start an ephemeral mock partner HTTP server for the test session."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockPartnerHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()


def _make_client(tmp_path: Path, partner_url: str, mode: str, hints: bool = False) -> TestClient:
    db_file = tmp_path / f"vulnpay_{mode}.db"
    log_file = tmp_path / f"access_{mode}.log"
    settings = Settings(
        mode=mode,
        hints_enabled=hints,
        jwt_secret="vulnpay-dev-secret",
        database_url=f"sqlite:///{db_file.as_posix()}",
        log_file=log_file,
        partner_base_url=partner_url,
    )
    app = create_app(settings)
    return TestClient(app)


@pytest.fixture()
def vuln_client(tmp_path: Path, partner_url: str) -> Generator[TestClient, None, None]:
    with _make_client(tmp_path, partner_url, mode="vulnerable", hints=True) as client:
        yield client


@pytest.fixture()
def fixed_client(tmp_path: Path, partner_url: str) -> Generator[TestClient, None, None]:
    with _make_client(tmp_path, partner_url, mode="fixed", hints=False) as client:
        yield client


def login_token(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]
