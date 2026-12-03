# terminators-ctf — OWASP API Top 10 2023

A set of 10 deliberately vulnerable **Flask + SQLite** reference APIs, one per OWASP API Top 10 2023 category. Each API is a self-contained challenge with:

- `app.py` — the vulnerable reference implementation
- `schema.sql` — SQLite schema + seed data
- `test_*.py` — automated tests encoding **secure behavior** (they **fail** against the vulnerable `app.py` where the flaw exists, or confirm the flaw is present)
- `README.md` — flaw description, flag location, fix guidance, and run instructions

## Authentication model (all APIs)
Every API uses **bearer-token authentication**:

- `POST /register` — create a new account (`username`, `password`; optional `role` where applicable).
- `POST /login` — returns `{"access_token": "<token>", "token_type": "Bearer", ...}`.
- Protected routes require the header `Authorization: Bearer <access_token>`.

Each API also embeds a `FLAG{...}` value in sensitive data that is exposed by the corresponding vulnerability (e.g., another tenant's invoice in API1, an admin route in API5, an SSRF metadata endpoint in API7). A user is **not** able to delete the flag (no flag-deletion endpoint is exposed).

## Structure

| Directory | OWASP API# | Topic | Port |
|-----------|-----------|-------|------|
| `api1_bola` | API1:2023 | Broken Object Level Authorization | 5001 |
| `api2_broken_auth` | API2:2023 | Broken Authentication | 5002 |
| `api3_bopla` | API3:2023 | Broken Object Property Level Authorization | 5003 |
| `api4_resource_consumption` | API4:2023 | Unrestricted Resource Consumption | 5004 |
| `api5_bfla` | API5:2023 | Broken Function Level Authorization | 5005 |
| `api6_business_flow` | API6:2023 | Unrestricted Access to Sensitive Business Flows | 5006 |
| `api7_ssrf` | API7:2023 | Server-Side Request Forgery | 5007 |
| `api8_misconfiguration` | API8:2023 | Security Misconfiguration | 5008 |
| `api9_inventory` | API9:2023 | Improper Inventory Management | 5009 |
| `api10_unsafe_api_consumption` | API10:2023 | Unsafe Consumption of APIs | 5010 |

## Run a single API

```
cd api1_bola
pip install flask pytest
python app.py        # start the server
pytest               # run the automated tests
```

## Run all test suites

```
./run_tests.sh
```

## Intended outcome

Each `test_*.py` verifies the vulnerability is present (secure-behavior assertions fail on the vulnerable app; flaw-confirmation assertions pass). Participants implement the fixes described in each `README.md` (centralized ownership checks, token rotation, per-role field allowlists, limits/bounds, default-deny role guards, atomic state transitions, URL/IP validation, secure config defaults, legacy retirement, upstream signature validation, etc.) until the tests demonstrate the flaws are closed.

## Requirements

Python 3, Flask, pytest (already installed in this environment). Raw `sqlite3` is used throughout (no ORM).
