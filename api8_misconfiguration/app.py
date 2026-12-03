import os
import sqlite3
import uuid
import hashlib
import traceback
from datetime import datetime, timezone, timedelta

from flask import Flask, request, g, jsonify, make_response, session

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("API8_DB", os.path.join(BASE_DIR, "instance", "api8.db"))
FLAG = os.environ.get("API8_FLAG", "FLAG{misconfiguration_debug_2278}")

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Insecure, environment-driven defaults (configuration drift).
# ---------------------------------------------------------------------------
app.config["DEBUG"] = os.environ.get("API8_DEBUG", "true").lower() == "true"
app.config["SECRET_KEY"] = os.environ.get("API8_SECRET_KEY", "insecure-dev-secret")
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("API8_SESSION_COOKIE_SECURE", "false").lower() == "true"
app.config["SESSION_COOKIE_HTTPONLY"] = os.environ.get("API8_SESSION_COOKIE_HTTPONLY", "false").lower() == "true"
app.config["SESSION_COOKIE_SAMESITE"] = os.environ.get("API8_SESSION_COOKIE_SAMESITE", "Lax")
CORS_ORIGIN = os.environ.get("API8_CORS_ORIGIN", "*")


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


# ---------------------------------------------------------------------------
# Misconfiguration: permissive CORS on every response (wildcard + credentials).
# ---------------------------------------------------------------------------
@app.after_request
def add_cors_headers(resp):
    resp.headers["Access-Control-Allow-Origin"] = CORS_ORIGIN  # "*" by default
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
    return resp


# ---------------------------------------------------------------------------
# Misconfiguration: verbose error traces returned to the client.
# ---------------------------------------------------------------------------
@app.errorhandler(500)
def server_error(e):
    return jsonify({
        "error": "internal server error",
        "message": str(e),
        "traceback": traceback.format_exc(),   # verbose leak
    }), 500


@app.errorhandler(Exception)
def unhandled(e):
    return jsonify({"error": "internal server error", "traceback": traceback.format_exc()}), 500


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


PUBLIC_ENDPOINTS = {"status", "health", "debug", "metrics", "register", "login", "static", "trigger_error"}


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
    ua = uuid.uuid4().hex
    db.execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
               (ua, "user", hash_pw("password"), "member"))
    db.commit()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/api/status")
def status():
    return jsonify({"status": "ok", "service": "api8"})


# Misconfiguration: exposed diagnostic endpoint returning FLAG + secrets.
@app.get("/debug")
def debug():
    return jsonify({
        "debug": app.config["DEBUG"],
        "secret_key": app.config["SECRET_KEY"],
        "flag": FLAG,
        "env": {k: v for k, v in os.environ.items() if k.startswith("API8")},
    })


# Misconfiguration: exposed metrics endpoint without auth.
@app.get("/metrics")
def metrics():
    return jsonify({"requests_total": 12345, "errors_total": 42, "flag": FLAG})


@app.get("/health")
def health():
    return jsonify({"status": "healthy", "version": "1.0.0-debug"})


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
    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    resp = jsonify({"access_token": jti, "token_type": "Bearer", "expires_in": 3600})
    return resp, 200


@app.get("/api/me")
def me():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"error": "authentication required"}), 401
    user = qone("SELECT id, username FROM users WHERE id = ?", (uid,))
    return jsonify({"id": user["id"], "username": user["username"]})


@app.get("/api/trigger-error")
def trigger_error():
    raise RuntimeError("simulated internal failure")


if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    init_db()
    app.run(port=5008, debug=app.config["DEBUG"])
