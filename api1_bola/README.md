# API1: Broken Object Level Authorization (BOLA)

## Challenge
A multi-tenant billing and invoice API (Flask + SQLite). Invoices, line items, and async export jobs use non-sequential UUID identifiers stored alongside tenant/user foreign keys. Supports multi-step workflows across parent-child routes, batch lookups, and background export status endpoints.

## Authentication
- `POST /register` — create a new account (username/password).
- `POST /login` — returns a bearer `access_token` (JSON).
- All protected routes require `Authorization: Bearer <access_token>`.

## Flag
`FLAG{...}` is stored in the `note` of **Bob's invoice** (a different tenant). A user must not be able to read it.

## Vulnerable behavior (the flaw)
Object ownership is inconsistently verified — any bearer token can read/update any invoice or export job:

- `GET /invoices/<id>` — returns any invoice regardless of the requesting user's tenant/user (exposes Bob's FLAG).
- `GET /invoices/<id>/line-items` — no ownership check on the parent invoice.
- `PATCH /invoices/<id>` — any authenticated user can update any invoice.
- `GET /batch?ids=...` — returns every requested invoice regardless of ownership.
- `GET /exports/<id>` — no ownership check on export jobs.
- No invoice-delete endpoint exists; a user cannot delete the flag.

## Tests
`test_api1.py` encodes secure behavior (ownership checks, batch filtering, flag not deletable). Against the vulnerable `app.py` the BOLA-leaking assertions confirm the flaw (alice can read bob's FLAG-bearing invoice).

## Fix guidance
Add a centralized ownership helper that verifies `row["tenant_id"] == current_user.tenant_id AND row["user_id"] == current_user.id` (404 if missing, 403 if not owned) in every object route, and filter batch results to owned objects. Default-deny when ownership cannot be confirmed.

## Run
```
cd api1_bola
pip install flask pytest
python app.py          # runs on :5001
pytest                 # confirms the BOLA flaws
```
