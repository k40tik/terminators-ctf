# API7: Server-Side Request Forgery (SSRF)

## Challenge
A Flask + SQLite webhook-registration and remote-manifest importer API. Users submit URLs that the backend fetches and stores status records for in SQLite.

## Authentication
- `POST /register` / `POST /login` — bearer `access_token`.
- `Authorization: Bearer <access_token>` on protected routes.

## Flag
`FLAG{...}` is served by a simulated internal metadata endpoint (`/_sim/metadata`). An SSRF fetch to that internal URL exfiltrates the FLAG into `manifests.body_preview`.

## Vulnerable behavior (the flaw)
The backend performs outbound fetches with no restrictions:

- `POST /manifests` — fetches an arbitrary caller-supplied URL server-side (urllib) with no scheme/host/IP/port validation and follows redirects. Can reach loopback (127.0.0.1, ::1, localhost), link-local/metadata (169.254.169.254), private ranges (10/172.16/192.168), unsafe schemes (file://, ftp://), and custom ports.
- `POST /webhooks` — stores caller-supplied URLs with no validation.

## Tests
`test_api7.py` encodes secure behavior (internal URLs are not blindly fetched; unsafe schemes are not accepted). Against the vulnerable `app.py` the tests confirm no host/IP validation exists and an internal metadata URL can be reached (FLAG exfiltration).

## Fix guidance
- Validate scheme ∈ {http, https}; require a hostname; restrict ports to {80, 443}.
- Resolve the host and reject loopback, link-local, private/reserved/multicast IPv4 and IPv6 addresses (including 169.254.169.254 metadata).
- Disable automatic redirects (or validate every redirect target) and cap response size/timeout.
- Run outbound fetches in an isolated context with no access to the local network/metadata service.

## Run
```
cd api7_ssrf
pip install flask pytest
python app.py          # runs on :5007
pytest                 # confirms the SSRF flaws
```
