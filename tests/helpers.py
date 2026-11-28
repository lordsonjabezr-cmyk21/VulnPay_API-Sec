"""Shared helper functions for VulnPay tests."""

from __future__ import annotations

from fastapi.testclient import TestClient


def login_token(client: TestClient, username: str, password: str) -> str:
    """Authenticate a seeded user and return the bearer JWT."""
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]
