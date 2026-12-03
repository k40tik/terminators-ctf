# API4: Unrestricted Resource Consumption

## Challenge
A Flask + SQLite reporting and file-ingestion API that accepts CSV/JSON uploads, runs SQLite aggregations, and queues asynchronous processing tasks.

## Authentication
- `POST /register` / `POST /login` — bearer `access_token`.
- `Authorization: Bearer <access_token>` on protected routes.

## Flag
`FLAG{...}` is hidden in `events.note` (one row). An unbounded report query can surface it.

## Vulnerable behavior (the flaw)
No request/payload limits, query bounds, timeouts, backpressure, or rate controls:

- `POST /reports` — `group_by`/`limit` are unbounded; expensive GROUP BY can return huge result sets (and leak the FLAG).
- `POST /uploads` — no payload-size cap and no row-count cap for CSV/JSON ingestion.
- `POST /jobs` — unbounded `batch_size`; unthrottled queue submissions.

## Tests
`test_api4.py` encodes secure behavior (capped report limit, whitelisted group_by, capped upload rows/payload size, capped job batch size). Against the vulnerable `app.py` these fail, demonstrating unrestricted resource consumption. A test confirms an unbounded report exposes the FLAG.

## Fix guidance
- Enforce `MAX_PAYLOAD_BYTES` in `before_request` (413 when exceeded).
- Whitelist `group_by` columns; never interpolate user input into SQL; cap `LIMIT`.
- Cap upload row count and JSON array size; cap job `batch_size`; add rate limiting/backpressure (e.g., Flask-Limiter).

## Run
```
cd api4_resource_consumption
pip install flask pytest
python app.py          # runs on :5004
pytest                 # confirms the resource-consumption flaws
```
