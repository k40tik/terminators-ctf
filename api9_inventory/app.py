import os
import sqlite3
import uuid
import hashlib
from datetime import datetime, timezone, timedelta

from flask import Flask, request, g, jsonify, abort, Blueprint

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("API9_DB", os.path.join(BASE_DIR, "instance", "api9.db"))
FLAG = os.environ.get("API9_FLAG", "FLAG{legacy_endpoint_data_5541}")

app = Flask(__name__)

v1_bp = Blueprint("v1", __name__, url_prefix="/v1")
v2_bp = Blueprint("v2", __name__, url_prefix="/v2")
beta_bp = Blueprint("beta", __name__, url_prefix="/beta")
legacy_bp = Blueprint("legacy", __name__, url_prefix="/legacy")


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


@app.before_request
def load_current_user():
    path = request.path
    if path.startswith("/v1") or path.startswith("/legacy") or path in ("/register", "/login", "/__routes__") or path == "/static":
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
    if db.execute("SELECT COUNT(*) FROM ledger_entries").fetchone()[0] > 0:
        return
    ua = uuid.uuid4().hex
    db.execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
               (ua, "user", hash_pw("password"), "member"))
    txn = "txn-0001"
    db.execute(
        "INSERT INTO ledger_entries (id, txn_id, amount, currency, status, api_version, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (uuid.uuid4().hex, txn, 100.00, "USD", "posted", "v2", FLAG, now()),
    )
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
# v1: older version — weaker validation, no authentication required.
# ---------------------------------------------------------------------------
@v1_bp.post("/payments")
def v1_payments():
    data = request.get_json(silent=True) or {}
    try:
        amount = float(data.get("amount"))
    except (TypeError, ValueError):
        return jsonify({"error": "amount required"}), 400
    txn = data.get("txn_id", uuid.uuid4().hex)
    eid = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO ledger_entries (id, txn_id, amount, currency, status, api_version, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (eid, txn, amount, data.get("currency", "USD"), "posted", "v1", data.get("note", ""), now()),
    )
    get_db().commit()
    return jsonify({"id": eid, "txn_id": txn, "api_version": "v1"}), 201


@v1_bp.get("/ledger/<txn_id>")
def v1_ledger(txn_id):
    row = qone("SELECT * FROM ledger_entries WHERE txn_id = ? AND api_version = 'v1'", (txn_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


# ---------------------------------------------------------------------------
# v2: current version — strict validation and authentication required.
# ---------------------------------------------------------------------------
@v2_bp.post("/payments")
def v2_payments():
    res = require_auth()
    if res is not None:
        return res
    data = request.get_json(silent=True) or {}
    try:
        amount = float(data.get("amount"))
    except (TypeError, ValueError):
        return jsonify({"error": "amount required"}), 400
    if amount <= 0:
        return jsonify({"error": "amount must be positive"}), 400
    txn = data.get("txn_id", uuid.uuid4().hex)
    eid = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO ledger_entries (id, txn_id, amount, currency, status, api_version, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (eid, txn, amount, data.get("currency", "USD"), "posted", "v2", data.get("note", ""), now()),
    )
    get_db().commit()
    return jsonify({"id": eid, "txn_id": txn, "api_version": "v2"}), 201


@v2_bp.get("/ledger/<txn_id>")
def v2_ledger(txn_id):
    res = require_auth()
    if res is not None:
        return res
    row = qone("SELECT * FROM ledger_entries WHERE txn_id = ? AND api_version = 'v2'", (txn_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


# ---------------------------------------------------------------------------
# beta: upcoming version (auth + validation, deprecation notice headers).
# ---------------------------------------------------------------------------
@beta_bp.post("/payments")
def beta_payments():
    res = require_auth()
    if res is not None:
        return res
    data = request.get_json(silent=True) or {}
    try:
        amount = float(data.get("amount"))
    except (TypeError, ValueError):
        return jsonify({"error": "amount required"}), 400
    if amount <= 0:
        return jsonify({"error": "amount must be positive"}), 400
    txn = data.get("txn_id", uuid.uuid4().hex)
    eid = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO ledger_entries (id, txn_id, amount, currency, status, api_version, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (eid, txn, amount, data.get("currency", "USD"), "posted", "beta", data.get("note", ""), now()),
    )
    get_db().commit()
    resp = jsonify({"id": eid, "txn_id": txn, "api_version": "beta", "deprecated": False})
    resp.headers["Deprecation"] = "false"
    resp.headers["Link"] = '</v2/payments>; rel="successor-version"'
    return resp, 201


# ---------------------------------------------------------------------------
# legacy: UNDOCUMENTED older endpoint with WEAKER validation and NO auth.
# API9 Improper Inventory Management flaw.
# ---------------------------------------------------------------------------
@legacy_bp.post("/pay")
def legacy_pay():
    # VULNERABLE (API9): no authentication, no amount validation.
    data = request.get_json(silent=True) or {}
    try:
        amount = float(data.get("amount", 0))
    except (TypeError, ValueError):
        amount = 0
    txn = data.get("txn_id", uuid.uuid4().hex)
    eid = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO ledger_entries (id, txn_id, amount, currency, status, api_version, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (eid, txn, amount, data.get("currency", "USD"), "posted", "legacy", data.get("note", ""), now()),
    )
    get_db().commit()
    return jsonify({"id": eid, "txn_id": txn, "amount": amount, "api_version": "legacy"}), 201


@legacy_bp.get("/ledger/<txn_id>")
def legacy_ledger(txn_id):
    # VULNERABLE (API9): no authentication.
    row = qone("SELECT * FROM ledger_entries WHERE txn_id = ? AND api_version = 'legacy'", (txn_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.get("/__routes__")
def list_routes():
    rules = []
    for r in app.url_map.iter_rules():
        rules.append({"rule": str(r.rule), "methods": sorted(m for m in r.methods if m != "HEAD")})
    return jsonify({"routes": rules})


app.register_blueprint(v1_bp)
app.register_blueprint(v2_bp)
app.register_blueprint(beta_bp)
app.register_blueprint(legacy_bp)


if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    init_db()
    app.run(port=5009, debug=True)
