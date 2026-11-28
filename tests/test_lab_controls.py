"""Tests for lab management endpoints, hints, scoreboard, reset, and access logs."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from tests.helpers import login_token


def test_root_and_health(vuln_client: TestClient) -> None:
    root = vuln_client.get("/")
    assert root.status_code == 200
    assert root.json()["mode"] == "vulnerable"

    health = vuln_client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "mode": "vulnerable"}


def test_hints_enabled_and_disabled(vuln_client: TestClient, fixed_client: TestClient) -> None:
    resp_on = vuln_client.get("/lab/hints/API1")
    assert resp_on.status_code == 200
    assert len(resp_on.json()["hints"]) == 3

    resp_bad = vuln_client.get("/lab/hints/API99")
    assert resp_bad.status_code == 404

    resp_off = fixed_client.get("/lab/hints/API1")
    assert resp_off.status_code == 404


def test_flag_submit_scoreboard_and_reset(vuln_client: TestClient) -> None:
    sb_initial = vuln_client.get("/lab/scoreboard")
    assert sb_initial.status_code == 200
    body = sb_initial.json()
    assert body["captured_flags"] == 0
    assert body["total_flags"] == 26
    assert body["total_categories"] == 10

    bad = vuln_client.post("/lab/flags/submit", json={"flag": "FLAG{not_real}"})
    assert bad.status_code == 400

    ok = vuln_client.post("/lab/flags/submit", json={"flag": "FLAG{api1_order_private_note}"})
    assert ok.status_code == 200
    assert ok.json()["accepted"] is True
    assert ok.json()["category"] == "API1"

    sb_after = vuln_client.get("/lab/scoreboard").json()
    assert sb_after["captured_flags"] == 1

    reset = vuln_client.post("/lab/reset")
    assert reset.status_code == 200
    assert vuln_client.get("/lab/scoreboard").json()["captured_flags"] == 0


def test_structured_access_log_records_authenticated_user(vuln_client: TestClient) -> None:
    tok = login_token(vuln_client, "alice", "Alice123!")
    resp = vuln_client.get("/api/v1/orders/1", headers={"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 200

    log_path = vuln_client.app.state.settings.log_file
    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]
    order_logs = [entry for entry in lines if entry["path"] == "/api/v1/orders/1"]
    assert order_logs
    assert order_logs[-1]["user"] == "alice"
    assert order_logs[-1]["status"] == 200
    assert "duration_ms" in order_logs[-1]
