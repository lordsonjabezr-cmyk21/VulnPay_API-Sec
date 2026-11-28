"""Mock upstream partner service for VulnPay API Security Lab."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException

app = FastAPI(title="VulnPay Mock Partner", version="1.0.0")


@app.get("/")
def root() -> dict[str, object]:
    return {"service": "mock-partner", "lab_only": True}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/rates")
def rates() -> dict[str, str]:
    return {
        "USD_INR": "83.1",
        "source": "partner-sandbox",
        "note": "FLAG{api10_partner_note}",
    }


@app.get("/verify/{reference}")
def verify_reference(reference: str) -> dict[str, object]:
    """Authoritative mock verification endpoint consumed by fixed mode."""
    if reference == "LAB-VERIFIED-001":
        return {"reference": reference, "verified": True, "amount": 25.0}
    return {"reference": reference, "verified": False, "amount": 0.0}


@app.get("/internal/secrets")
def internal_secrets() -> dict[str, str]:
    return {
        "service_token": "MOCK_PARTNER_TOKEN_NOT_REAL",
        "metadata": "synthetic lab data",
        "flag": "FLAG{api7_internal_partner}",
    }


@app.get("/metadata")
def metadata() -> dict[str, str]:
    return {"instance_id": "mock-instance", "flag": "FLAG{api7_metadata}"}


@app.get("/redirect")
def redirect() -> None:
    raise HTTPException(302, "Redirect simulation only; no external redirect is performed")
