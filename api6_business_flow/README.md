# API6: Unrestricted Access to Sensitive Business Flows

## Challenge
A Flask + SQLite event-seat and promo-code reservation API with multi-step hold, confirmation, and release states tracked in SQLite.

## Authentication
- `POST /register` / `POST /login` — bearer `access_token`.
- `Authorization: Bearer <access_token>` on protected routes.

## Flag
`FLAG{...}` is stored in `seat S01`'s `note`. A user must not be able to claim/confirm it without a valid prior active hold.

## Vulnerable behavior (the flaw)
Business-workflow abuse is possible because state transitions are not atomic, holds have no expiration, and there are no workflow rate/abuse controls:

- `POST /holds` — no availability check, no `held_until` TTL, no per-user hold limit (ties up inventory).
- `POST /confirm` — confirms a seat without a valid prior active hold (bypasses step order).
- `POST /release` — releases a seat without requiring a prior hold/confirmation.
- `POST /promo` — no `max_uses`/`used_count` enforcement (promo reusable past limit).

## Tests
`test_api6.py` encodes secure behavior (atomic state transitions, confirm/release require prior active hold, per-seat hold exclusivity, promo max_uses). Against the vulnerable `app.py` these fail, demonstrating business-flow abuse.

## Fix guidance
- Use a SQLite transaction: check `status = 'available'`, then atomically flip to `held` and set `held_until = now + TTL`.
- Reject `confirm` unless a non-expired active hold exists for (user, seat); transition held → confirmed.
- Reject `release` unless the user owns an active hold/reservation.
- Enforce `promo_codes.used_count < max_uses` atomically; add hold-expiration cleanup.

## Run
```
cd api6_business_flow
pip install flask pytest
python app.py          # runs on :5006
pytest                 # confirms the business-flow flaws
```
