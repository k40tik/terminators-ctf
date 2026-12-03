# API8: Security Misconfiguration

## Challenge
A Flask + SQLite microservice API with environment-driven settings for CORS, debug/health/metrics routes, cookie/JWT security flags, and error responses.

## Authentication
- `POST /register` / `POST /login` — bearer `access_token` (plus insecure Flask session cookie).
- `Authorization: Bearer <access_token>` on protected routes.
- `/api/status`, `/health`, `/debug`, `/metrics`, `/register`, `/login` are publicly reachable.

## Flag
`FLAG{...}` is returned by the exposed `/debug` and `/metrics` endpoints.

## Vulnerable behavior (the flaw)
Configuration drift with insecure defaults:

- CORS: `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true` on every response.
- `/debug` endpoint exposed, returning env vars, the secret key, and the FLAG.
- `/metrics` exposed without authentication/authorization (returns FLAG).
- Session cookies emitted without `Secure`/`HttpOnly` (weak cookie settings) and a hardcoded insecure dev secret.
- Verbose error traces (full traceback) returned to clients on 500.

## Tests
`test_api8.py` encodes secure behavior (specific CORS origin, /debug and /metrics protected or not leaking FLAG, no traceback in errors, Secure cookie flag). Against the vulnerable `app.py` these confirm the misconfigurations (wildcard CORS, open /debug and /metrics returning FLAG, traceback leakage, cookies lacking Secure).

## Fix guidance
- Default CORS to a specific allowlist (never `*` with credentials); remove or protect /debug and /metrics behind auth + admin role.
- Set SESSION_COOKIE_SECURE, SESSION_COOKIE_HTTPONLY, SESSION_COOKIE_SAMESITE="Lax"/"Strict"; use a strong random secret.
- Return generic error messages to clients; log tracebacks server-side only.
- Add startup configuration checks that fail fast when insecure settings are detected in production.

## Run
```
cd api8_misconfiguration
pip install flask pytest
python app.py          # runs on :5008
pytest                 # confirms the misconfiguration flaws
```
