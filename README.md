# VulnPay — Deliberately Vulnerable API Security Lab

> **INTENTIONALLY VULNERABLE – DO NOT DEPLOY.** For local AppSec training, offensive API testing, and defensive remediation practice only. Never expose this stack to a LAN or the public internet.

VulnPay is a realistic, containerized fintech API lab built with **FastAPI**, **SQLAlchemy**, and a **mock upstream partner microservice** to demonstrate all **OWASP API Security Top 10 (2023)** categories side-by-side in two runtime modes:

- **`LAB_MODE=vulnerable` (default):** Deliberately vulnerable handlers with discoverable `FLAG{...}` markers, a live flag submission scoreboard (`/lab/scoreboard`), optional progressive hints (`/lab/hints/{category}`), and structured JSON access logs (`logs/access.log`).
- **`LAB_MODE=fixed`:** Hardened reference implementations featuring object-level ownership enforcement, salted PBKDF2 hashing, strict JWT validation (`HS256`, `exp`/`iss`/`aud`), strict Pydantic DTOs (`extra="forbid"`), atomic SQL state transitions against race conditions, canonicalized SSRF allowlisting with redirect denial, security headers, and server-side upstream verification.

---

## OWASP API Security Top 10 (2023) Coverage

| Category | Lab Vulnerability | Target Endpoint(s) | Fixed-Mode Remediation |
|---|---|---|---|
| **API1** Broken Object Level Authorization | Read/modify foreign orders, wallets, and tickets | `GET /api/v1/orders/{order_id}`, `GET /api/v1/wallets/{wallet_id}/transactions`, `PUT /api/v1/tickets/{tid}` | Enforce `resource.user_id == user.id or user.is_admin` on every query/mutation |
| **API2** Broken Authentication | Username enumeration, `alg=none` JWT bypass, brute-forceable 4-digit OTP & `X-Debug-OTP` leak | `POST /api/v1/auth/login`, `GET /api/v1/auth/me`, `POST /api/v1/auth/reset-password` | Salted PBKDF2-SHA256, uniform errors, lockout (`429`), strict `HS256` + `exp`/`iss`/`aud`, CSPRNG 6-digit OTP |
| **API3** Broken Object Property Level Authorization | Password hash / internal notes leak & mass assignment of `is_admin`/`balance` | `GET /api/v1/users/{uid}`, `PUT /api/v1/users/me`, `PATCH /api/v1/users/{uid}` | Public DTO (`UserPublicOut`) and `ConfigDict(extra="forbid")` rejecting extra fields (`422`) |
| **API4** Unrestricted Resource Consumption | Unbounded pagination (`limit=5000`), uncapped uploads, regex report scans, unlimited OTP sends | `GET /api/v1/products`, `POST /api/v1/files/upload`, `GET /api/v1/reports/export`, `POST /api/v1/auth/send-otp` | `1 <= limit <= 100`, `1 <= rows <= 500` literal match, 2 MiB upload limit (`413`), per-user OTP rate limit (`429`) |
| **API5** Broken Function Level Authorization | Regular users invoking admin routes or `PATCH`/`DELETE /api/v1/users/{uid}` | `GET/DELETE /api/v1/admin/*`, `POST /api/v1/admin/refunds`, `PATCH/DELETE /api/v1/users/{uid}` | Centralized `require_admin` dependency (`403 Forbidden`) and method-level ownership checks |
| **API6** Unrestricted Access to Sensitive Business Flows | Coupon replay/TOCTOU race, negative drop stock race, self-referral & repeat farming | `POST /api/v1/coupons/redeem`, `POST /api/v1/products/{pid}/buy`, `POST /api/v1/referrals/claim` | Atomic conditional SQL `UPDATE ... WHERE` checks, balance checks, and one-time referral locks |
| **API7** Server-Side Request Forgery | Avatar URL & deferred webhook delivery reaching partner internals and mock metadata | `POST /api/v1/profile/avatar-from-url`, `POST /api/v1/webhooks/register`, `POST /api/v1/webhooks/{wid}/deliver` | Canonical `urlparse` + `posixpath.normpath` allowlist, redirect denial, webhook ownership enforcement |
| **API8** Security Misconfiguration | Wildcard CORS + credentials, stack traces, `/debug/env`, `/actuator`, `/swagger.json`, `TRACE` | `/debug/env`, `/actuator`, `/swagger.json`, `/trace`, global middleware | Restricted CORS, generic 500 errors, defensive headers, disabled diagnostics (`404`/`405`) |
| **API9** Improper Inventory Management | Unauthenticated legacy, beta, and staging routes leaking credentials & ledgers | `GET /api/v0/users`, `GET /api/beta/transactions`, `GET /api/staging/config` | Decommissioned legacy/staging routes (`404 Not Found`) and CI route coverage |
| **API10** Unsafe Consumption of APIs | Unvalidated partner rates payload & caller-trusted `is_verified` wallet credits | `GET /api/v1/partner/rates`, `POST /api/v1/partner/verify-credit` | Strict partner schema/range validation, authoritative `/verify/{reference}` lookup, idempotency |

---

## Architecture

```text
Postman / Burp / curl / pytest
          │ 127.0.0.1:8000
          ▼
   ┌───────────────────────────┐         SQLite (data/vulnpay.db)
   │  FastAPI VulnPay (api)    │◄───────► Users, Wallets, Orders, Tickets,
   │  LAB_MODE=vulnerable|fixed│          Coupons, Webhooks, Flags, Logs
   └────────────┬──────────────┘
                │ Docker-internal network (vulnlab)
                ▼
   ┌───────────────────────────┐
   │ Mock Partner Service      │  /rates, /verify/{ref},
   │ (partner:9000)            │  /internal/secrets, /metadata, /redirect
   └───────────────────────────┘

logs/access.log ◄── structured JSON access events (ts, method, path, status, duration_ms, user)
```

---

## Quickstart

### Option 1: Docker Compose (Recommended)

```bash
# Start in vulnerable mode (default)
docker compose up --build

# Or start in fixed mode to verify remediations
LAB_MODE=fixed docker compose up --build --force-recreate

# Optional: enable progressive hints (/lab/hints/API1 .. API10)
LAB_HINTS=on docker compose up --build --force-recreate
```

- **Swagger UI:** http://127.0.0.1:8000/docs
- **Mock Partner:** http://127.0.0.1:9000
- **Reset Seed Data:** `curl -X POST http://127.0.0.1:8000/lab/reset`
- **Scoreboard:** `curl http://127.0.0.1:8000/lab/scoreboard`

### Option 2: Local Python (Without Docker)

```bash
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt

# Terminal 1: start mock partner
uvicorn partner.main:app --host 127.0.0.1 --port 9000

# Terminal 2: start VulnPay API
PARTNER_BASE_URL=http://127.0.0.1:9000 uvicorn app.main:app --host 127.0.0.1 --port 8000
```

---

## Seeded Accounts

| Username | Password | Role | Notes |
|---|---|---|---|
| `alice` | `Alice123!` | `user` | Primary testing account (`id=1`, referral `ALICE1`) |
| `bob` | `Bob123!` | `user` | Cross-user target (`id=2`, order `#2` holds API1 flag) |
| `charlie` | `Charlie123!` | `user` | Cross-user target (`id=3`, ticket `#3` holds API1 flag) |
| `admin` | `admin` | `admin` | Deliberately weak lab credential (`id=4`) |
| `premium` | `Premium123!` | `user` | `is_premium=True` tier account (`id=5`) |

---

## Testing & Verification

Run the automated test suite covering both `vulnerable` and `fixed` modes (including concurrent race-condition tests, path-traversal SSRF bypass checks, and full 26-flag scoreboard validation):

```bash
python -m pytest -v
python -m ruff check app partner tests
```

Against a live Docker Compose stack:

```bash
# Vulnerable-mode smoke checks (Bash / PowerShell)
./scripts/smoke_test.sh
./scripts/smoke_test.ps1

# Fixed-mode regression checks (Bash / PowerShell)
./scripts/verify_fixed.sh
./scripts/verify_fixed.ps1
```

Import [VulnPay.postman_collection.json](VulnPay.postman_collection.json) and [VulnPay.postman_environment.json](VulnPay.postman_environment.json) into Postman for interactive testing.

---

## Documentation & Lab Curriculum

- [Testing Methodology](docs/METHODOLOGY.md) — Reconnaissance, authorization matrix, race-condition testing, and reporting template.
- [30-Day Practice Plan](docs/PLAN.md) — Structured daily exercises across discovery, exploitation, logging review, and remediation.
- **Lab Guides (No Spoilers):** [API1](docs/LABS/API1-broken-object-level-authorization.md) · [API2](docs/LABS/API2-broken-authentication.md) · [API3](docs/LABS/API3-broken-object-property-level-authorization.md) · [API4](docs/LABS/API4-unrestricted-resource-consumption.md) · [API5](docs/LABS/API5-broken-function-level-authorization.md) · [API6](docs/LABS/API6-unrestricted-access-to-sensitive-business-flows.md) · [API7](docs/LABS/API7-server-side-request-forgery.md) · [API8](docs/LABS/API8-security-misconfiguration.md) · [API9](docs/LABS/API9-improper-inventory-management.md) · [API10](docs/LABS/API10-unsafe-consumption-of-apis.md)
- **Solutions & Remediations:** [API1](docs/SOLUTIONS/API1-solution.md) · [API2](docs/SOLUTIONS/API2-solution.md) · [API3](docs/SOLUTIONS/API3-solution.md) · [API4](docs/SOLUTIONS/API4-solution.md) · [API5](docs/SOLUTIONS/API5-solution.md) · [API6](docs/SOLUTIONS/API6-solution.md) · [API7](docs/SOLUTIONS/API7-solution.md) · [API8](docs/SOLUTIONS/API8-solution.md) · [API9](docs/SOLUTIONS/API9-solution.md) · [API10](docs/SOLUTIONS/API10-solution.md)

---

## Project Structure

```text
VulnPay-API-Security-Lab/
├── app/
│   ├── config.py          # Environment-driven Settings (mode, hints, paths, partner URL)
│   ├── database.py        # SQLAlchemy engine & session factory
│   ├── main.py            # FastAPI app factory, middleware, and API1–API10 endpoints
│   ├── models.py          # ORM domain models (User, Wallet, Tx, Order, Ticket, LabFlag, ...)
│   ├── schemas.py         # Strict Pydantic schemas for fixed-mode validation
│   ├── security.py        # PBKDF2-SHA256 hashing and JWT creation/verification
│   └── seed.py            # Deterministic lab seed data & 26 registered flags
├── partner/
│   ├── Dockerfile
│   └── main.py            # Simulated upstream partner service
├── tests/
│   ├── conftest.py        # Isolated vulnerable/fixed TestClient & mock partner fixtures
│   ├── test_lab_controls.py
│   ├── test_vulnerable_mode.py
│   └── test_fixed_mode.py
├── docs/
│   ├── LABS/              # Category-specific lab instructions (API1–API10)
│   ├── SOLUTIONS/         # Root cause analysis and remediation guides (API1–API10)
│   ├── METHODOLOGY.md
│   └── PLAN.md
├── scripts/
│   ├── reset.sh
│   ├── smoke_test.sh / .ps1
│   └── verify_fixed.sh / .ps1
├── .github/workflows/ci.yml
├── docker-compose.yml
├── Dockerfile
├── pyproject.toml
├── requirements.txt
└── requirements-dev.txt
```

---

## Safety & Responsible Use

All accounts, tokens, balances, and `FLAG{...}` strings are synthetic. Outbound network calls in the SSRF exercises are constrained to the simulated local partner service and synthetic metadata response; no real cloud metadata endpoints or external internet targets are contacted. Ports bind exclusively to `127.0.0.1`. Do not deploy or expose this application in production or on shared networks.
