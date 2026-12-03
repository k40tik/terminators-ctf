# API10: Unsafe Consumption of APIs

## Challenge
A Flask + SQLite order-fulfillment API that calls simulated upstream identity, payment, and shipping services and persists external responses in SQLite. Simulated upstream endpoints (`/_sim/config`, `/_sim/reset`) model untrusted third-party behavior (delayed, malformed, unexpected status codes, unverified callbacks).

## Authentication
- `POST /register` / `POST /login` — bearer `access_token`.
- `Authorization: Bearer <access_token>` on protected routes.

## Flag
`FLAG{...}` is embedded in the simulated **payment** upstream response (`note` field). An unsafe consumer persists and returns the unverified upstream payload.

## Vulnerable behavior (the flaw)
The order handler consumes third-party APIs unsafely:

- No schema validation of upstream responses (malformed JSON persisted raw).
- No request timeouts (delayed upstreams block the handler).
- No signature/authenticity checks on upstream callbacks/responses.
- No resilient fallback handling; failures propagate.

## Tests
`test_api10.py` encodes secure behavior (schema validation of upstream responses, signature verification, fallback on failure). Against the vulnerable `app.py` these fail (malformed upstream JSON accepted, unsigned responses accepted). A test confirms a valid order persists upstream responses including the payment note.

## Fix guidance
- Validate every upstream response against a strict schema before persisting.
- Enforce per-request timeouts on outbound calls (threading/circuit breaker).
- Verify signatures/authenticity of upstream callbacks (reject unverified payloads, 402).
- Add resilient fallbacks (degraded order status, retry with backoff, circuit breaker) so one failing upstream doesn't fail the whole order.

## Run
```
cd api10_unsafe_api_consumption
pip install flask pytest
python app.py          # runs on :5010
pytest                 # confirms the unsafe-consumption flaws
```
