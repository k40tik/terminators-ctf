import os
import sqlite3
import uuid
import json
import hashlib
import time
from datetime import datetime, timezone, timedelta

from flask import Flask, request, g, jsonify, abort

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("API10_DB", os.path.join(BASE_DIR, "instance", "api10.db"))
FLAG = os.environ.get("API10_FLAG", "FLAG{unsafe_upstream_callback_7761}")

app = Flask(__name__)

# Simulated upstream services configuration (in-memory).
UPSTREAM_CONFIG = {
    "identity": {"status": 200, "body": '{"user_id": "u1", "verified": true}', "signature": "sig-identity", "delay": 0},
    "payment": {"status": 200, "body": '{"status": "charged", "transaction_id": "t1", "note": "%s"}' % FLAG, "signature": "sig-payment", "delay": 0},
    "shipping": {"status": 200, "body": '{"status": "dispatched", "tracking": "tr1"}', "signature": "sig-shipping", "delay": 0},
}

REQUEST_TIMEOUT = float(os.environ.get("API10_REQUEST_TIMEOUT", 0))  # 0 = no timeout (vulnerable)


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("_database", None)
    if db is not None:
        db.close()


def qone(sql, args=()):
    return get_db().execute(sql, args).fetchone()


def qall(sql, args=()):
    return get_db().execute(sql, args).fetchall()


def now():
    return datetime.now(timezone.utc).isoformat()


def hash_pw(pw):
    return hashlib.sha256(pw.encode("utf-8")).hexdigest()


def require_auth():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "authentication required"}), 401
    token = auth[7:]
    row = qone("SELECT * FROM access_tokens WHERE jti = ? AND revoked = 0", (token,))
    if row is None:
        return jsonify({"error": "invalid or expired token"}), 401
    user = qone("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if user is None:
        return jsonify({"error": "user not found"}), 401
    g.current_user = user
    return None


PUBLIC_ENDPOINTS = {"register", "login", "sim_config", "sim_reset", "static"}


@app.before_request
def load_current_user():
    if request.endpoint in PUBLIC_ENDPOINTS:
        return
    res = require_auth()
    if res is not None:
        return res


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with app.app_context():
        db = get_db()
        schema_path = os.path.join(BASE_DIR, "schema.sql")
        with open(schema_path) as f:
            db.executescript(f.read())
        _seed(db)
        db.commit()


def _seed(db):
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0:
        return
    uid = uuid.uuid4().hex
    db.execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
               (uid, "user", hash_pw("password"), "member"))
    db.commit()


@app.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    password = data.get("password")
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400
    if qone("SELECT 1 FROM users WHERE username = ?", (username,)):
        return jsonify({"error": "username already exists"}), 409
    uid = uuid.uuid4().hex
    get_db().execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
                     (uid, username, hash_pw(password), "member"))
    get_db().commit()
    return jsonify({"id": uid, "username": username}), 201


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    user = qone("SELECT * FROM users WHERE username = ?", (data.get("username"),))
    if user is None or user["password_hash"] != hash_pw(data.get("password", "")):
        return jsonify({"error": "invalid credentials"}), 401
    jti = uuid.uuid4().hex
    exp = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    get_db().execute("INSERT INTO access_tokens (jti, user_id, expires_at, revoked) VALUES (?, ?, ?, 0)",
                     (jti, user["id"], exp))
    get_db().commit()
    return jsonify({"access_token": jti, "token_type": "Bearer", "expires_in": 3600}), 200


# ---------------------------------------------------------------------------
# Simulated upstream service endpoints (test harness).
# ---------------------------------------------------------------------------
@app.post("/_sim/config")
def sim_config():
    data = request.get_json(silent=True) or {}
    service = data.get("service")
    if service not in ("identity", "payment", "shipping"):
        return jsonify({"error": "unknown service"}), 400
    UPSTREAM_CONFIG[service] = {
        "status": int(data.get("status", 200)),
        "body": data.get("body", '{"ok": true}'),
        "signature": data.get("signature"),
        "delay": float(data.get("delay", 0)),
    }
    return jsonify({"service": service, "config": UPSTREAM_CONFIG[service]})


@app.post("/_sim/reset")
def sim_reset():
    UPSTREAM_CONFIG["identity"] = {"status": 200, "body": '{"user_id": "u1", "verified": true}', "signature": "sig-identity", "delay": 0}
    UPSTREAM_CONFIG["payment"] = {"status": 200, "body": '{"status": "charged", "transaction_id": "t1", "note": "%s"}' % FLAG, "signature": "sig-payment", "delay": 0}
    UPSTREAM_CONFIG["shipping"] = {"status": 200, "body": '{"status": "dispatched", "tracking": "tr1"}', "signature": "sig-shipping", "delay": 0}
    return jsonify({"ok": True})


def call_upstream(service, payload):
    cfg = UPSTREAM_CONFIG.get(service, {"status": 502, "body": '{}', "signature": None, "delay": 0})
    if cfg.get("delay", 0) > 0:
        time.sleep(cfg["delay"])  # vulnerable: no timeout around this call
    start = time.time()
    status = cfg["status"]
    body = cfg["body"]
    duration_ms = int((time.time() - start) * 1000)
    return status, body, duration_ms


def validate_response_schema(service, body):
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return False, "malformed json"
    if service == "identity":
        return ("user_id" in data and "verified" in data), "identity schema"
    if service == "payment":
        return ("status" in data and "transaction_id" in data), "payment schema"
    if service == "shipping":
        return ("status" in data and "tracking" in data), "shipping schema"
    return True, None


def verify_signature(service, body, signature):
    cfg = UPSTREAM_CONFIG.get(service, {})
    expected = cfg.get("signature")
    if expected is None or signature != expected:
        return False
    return True


@app.post("/orders")
def create_order():
    # VULNERABLE (API10): consumes untrusted third-party APIs with no schema
    # validation, no request timeouts, no signature/authenticity checks, no
    # resilient fallback handling. External responses persisted raw.
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id") or g.current_user["id"]
    total = float(data.get("total", 0))

    payload = {"user_id": user_id, "total": total}
    responses = {}
    order_status = "fulfilled"

    for service in ("identity", "payment", "shipping"):
        status, body, duration_ms = call_upstream(service, payload)
        # VULNERABLE: no schema validation, no signature verification, no timeout.
        responses[service] = body
        if status >= 400:
            order_status = "failed"

    oid = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO orders (id, user_id, status, total, identity_response, payment_response, shipping_response, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (oid, user_id, order_status, total,
         responses.get("identity"), responses.get("payment"), responses.get("shipping"), now()),
    )
    for service in ("identity", "payment", "shipping"):
        st, body, dur = call_upstream(service, payload)
        get_db().execute(
            "INSERT INTO upstream_calls (id, order_id, service, request_payload, response_body, status_code, duration_ms, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (uuid.uuid4().hex, oid, service, json.dumps(payload), body, 200, dur, now()),
        )
    get_db().commit()
    return jsonify({"id": oid, "status": order_status, "responses": responses}), 201


@app.get("/orders/<order_id>")
def get_order(order_id):
    row = qone("SELECT * FROM orders WHERE id = ?", (order_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    init_db()
    app.run(port=5010, debug=True)
