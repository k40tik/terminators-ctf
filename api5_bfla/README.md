# API5: Broken Function Level Authorization (BFLA)

## Challenge
A Flask + SQLite SaaS management API separating standard member routes, tenant-admin routes, and internal support/diagnostic routes across blueprints. Users carry roles (member, tenant_admin, support) in SQLite.

## Authentication
- `POST /register` / `POST /login` — bearer `access_token`.
- `Authorization: Bearer <access_token>` on protected routes.

## Flag
`FLAG{...}` is stored as a resource name and is also returned by `/internal/diagnostic`. A member must not reach admin/internal routes.

## Vulnerable behavior (the flaw)
Administrative and operational functions sit on separate paths/verbs but lack explicit default-deny role/permission guards:

- `/admin/*` — reachable by any authenticated user, including plain members.
- `/internal/diagnostic` and `/internal/routes` — reachable by any authenticated user, not just support (exposes FLAG).
- No route-level access audit / default-deny posture.

## Tests
`test_api5.py` encodes secure behavior (default-deny role guards on admin/internal routes). Against the vulnerable `app.py` these fail (a member can list admin users, create admin users, and read internal diagnostic data containing the FLAG).

## Fix guidance
- Add `require_role(*roles)` and apply it on every admin/internal route (default-deny).
- Tenant-admin routes should also verify the user belongs to the tenant being touched.
- Internal routes restricted to the `support` role.
- Add a route-level access audit (log allowed/denied access) and verify no admin/internal route lacks a guard.

## Run
```
cd api5_bfla
pip install flask pytest
python app.py          # runs on :5005
pytest                 # confirms the BFLA flaws
```
