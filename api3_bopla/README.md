# API3: Broken Object Property Level Authorization (BOPLA)

## Challenge
A Flask + SQLite project-management API that serializes SQLite rows into JSON responses and applies partial updates via PATCH. Multi-field models contain sensitive/workflow-controlled attributes (plan_tier, approval_state, internal_flag) alongside normal fields, plus an aggregate endpoint.

## Authentication
- `POST /register` — create a new account (role member/admin).
- `POST /login` — returns a bearer `access_token`.
- `Authorization: Bearer <access_token>` on protected routes.

## Flag
`FLAG{...}` is stored in `Project Alpha`'s `note` (a sensitive field). A member must not be able to read it.

## Vulnerable behavior (the flaw)
No explicit per-role read/write field allowlists during serialization or deserialization:

- `GET /projects/<id>` — serializes ALL columns, leaking plan_tier/internal_flag/note (FLAG) to members.
- `GET /projects` — aggregate endpoint returns all fields to every role.
- `PATCH /projects/<id>` — accepts any writable column; a member can flip plan_tier/internal_flag/approval_state.

## Tests
`test_api3.py` encodes secure behavior (per-role read allowlists hide sensitive fields from members; per-role write allowlists reject sensitive field changes). Against the vulnerable `app.py` these fail, demonstrating BOPLA.

## Fix guidance
Define `PROJECT_READ_FIELDS`/`PROJECT_WRITE_FIELDS` per role. On serialization, project each row to the role's read allowlist. On PATCH, validate the body against the role's write allowlist and reject (403) disallowed fields; never blindly iterate `data.items()` into column names.

## Run
```
cd api3_bopla
pip install flask pytest
python app.py          # runs on :5003
pytest                 # confirms the BOPLA flaws
```
