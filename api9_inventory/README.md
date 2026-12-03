# API9: Improper Inventory Management

## Challenge
A Flask + SQLite payment/ledger API exposing versioned blueprints (v1, v2, beta) and legacy endpoints backed by SQLite tables. An older/undocumented legacy endpoint (`/legacy/pay`) runs alongside current versions with weaker validation and no auth.

## Authentication
- `POST /register` / `POST /login` — bearer `access_token`.
- `Authorization: Bearer <access_token>` required on v2/beta routes.
- v1 and `/legacy/*` are public (weaker auth) — the flaw.

## Flag
`FLAG{...}` is stored in a `ledger_entries.note` (api_version 'v2'). The legacy endpoint lets unauthenticated users write ledger rows with weaker validation.

## Vulnerable behavior (the flaw)
API lifecycle/deprecation is not enforced:

- `/legacy/pay` — undocumented legacy endpoint, no authentication, no amount validation (accepts negatives).
- `/v1/payments` — older version, weaker validation, no auth.
- `/v2/payments` — current version, auth + strict validation (the desired baseline).
- No route catalog, deprecation headers, or sunset plan for legacy paths.

## Tests
`test_api9.py` encodes secure behavior (legacy path hardened to match v2; route catalog lists all versions). Against the vulnerable `app.py` these confirm legacy lacks auth/validation and all routes (incl. legacy) are cataloged.

## Fix guidance
- Add `GET /__routes__` to catalog active routes and versions.
- Retire `/legacy/pay` or harden it to match v2 (auth + validation) and add `Deprecation`/`Link` sunset headers.
- Enforce auth + validation uniformly across all versions; version the data (`api_version` column) and document deprecation/sunset dates.

## Run
```
cd api9_inventory
pip install flask pytest
python app.py          # runs on :5009
pytest                 # confirms the inventory-management flaws
```
