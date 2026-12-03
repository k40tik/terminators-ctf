# API2: Broken Authentication

## Challenge
A Flask + SQLite authentication service supporting session cookies, bearer access tokens, refresh-token rotation, and step-up verification codes. Models realistic authentication state transitions across concurrent refresh requests, token revocation tables, and step-up challenges.

## Authentication
- `POST /register` — create a new account.
- `POST /login` — returns `access_token` (bearer) + `refresh_token`.
- `Authorization: Bearer <access_token>` on protected routes.
- `POST /refresh` — refresh access token (vulnerable: no rotation).
- `POST /logout` — revoke presented token only (vulnerable: partial invalidation).
- `POST /step-up` / `POST /verify-step-up` — step-up challenge (vulnerable: codes replayable).

## Flag
`FLAG{...}` is stored in **Bob's profile** (`profiles.secret_note`). It is reachable through `/profile` even with a revoked/stale bearer token because `/profile` does not enforce revocation (inconsistent validation).

## Vulnerable behavior (the flaw)
Token lifecycle management and session invalidation are weak:

- `POST /refresh` — does not rotate/revoke the refresh token; reuse and concurrent refresh both succeed.
- `POST /logout` — revokes only the presented access token; all other user tokens stay valid.
- `GET /profile` — validates expiration but NOT revocation (inconsistent with `/me`), so revoked tokens still work.
- `POST /verify-step-up` — step-up codes are never marked used (replayable/stale state).

## Tests
`test_api2.py` encodes secure behavior (rotation, single-use refresh, full logout invalidation, consistent revocation, single-use step-up). Against the vulnerable `app.py` these fail, demonstrating broken authentication. A test also confirms Bob's FLAG is reachable via a revoked token on `/profile`.

## Fix guidance
- Rotate refresh tokens on every refresh (revoke old, issue new, detect reuse).
- On logout/revocation, invalidate ALL tokens and sessions for the user.
- Apply identical revocation + expiration checks on every bearer endpoint (default-deny).
- Bind step-up codes to a session, mark them used on verification, enforce expiration.

## Run
```
cd api2_broken_auth
pip install flask pytest
python app.py          # runs on :5002
pytest                 # confirms the broken-auth flaws
```
