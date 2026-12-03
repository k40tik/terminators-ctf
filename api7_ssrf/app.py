import os
import sqlite3
import uuid
import hashlib
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta

from flask import Flask, request, g, jsonify, abort

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("API7_DB", os.path.join(BASE_DIR, "instance", "api7.db"))
FLAG = os.environ.get("API7_FLAG", "FLAG{ssrf_metadata_9942}")

app = Flask(__name__)

FETCH_TIMEOUT = int(os.environ.get("API7_FETCH_TIMEOUT", 10))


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


PUBLIC_ENDPOINTS = {"register", "login", "static"}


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
               (ua, "importer", hash_pw("password"), "member"))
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
# Vulnerable fetch: no URL/host/IP/port validation, follows redirects, allows
# any scheme/port including internal/loopback/link-local/metadata targets.
# The FLAG is served by the simulated internal metadata endpoint.
# ---------------------------------------------------------------------------
def fetch_url_vulnerable(url):
    req = urllib.request.Request(url, headers={"User-Agent": "manifest-importer/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
            preview = resp.read(300)
            return resp.status, resp.geturl(), preview.decode("utf-8", "replace"), None
    except Exception as exc:  # noqa: BLE001
        return None, url, None, str(exc)


@app.post("/webhooks")
def register_webhook():
    data = request.get_json(silent=True) or {}
    url = data.get("url")
    if not url:
        return jsonify({"error": "url required"}), 400
    wid = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO webhooks (id, user_id, url, events, active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
        (wid, g.current_user["id"], url, data.get("events", "all"), now()),
    )
    get_db().commit()
    return jsonify({"id": wid, "url": url}), 201


@app.get("/webhooks")
def list_webhooks():
    rows = qall("SELECT * FROM webhooks WHERE user_id = ?", (g.current_user["id"],))
    return jsonify({"webhooks": [dict(r) for r in rows]})


@app.post("/manifests")
def import_manifest():
    # VULNERABLE (API7 SSRF): fetches arbitrary caller-supplied URL server-side
    # with no validation of scheme/host/IP/port and follows redirects.
    data = request.get_json(silent=True) or {}
    url = data.get("url")
    if not url:
        return jsonify({"error": "url required"}), 400
    status, final_url, preview, error = fetch_url_vulnerable(url)
    mid = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO manifests (id, user_id, url, status, http_status, body_preview, error, fetched_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (mid, g.current_user["id"], url, "fetched" if error is None else "error",
         status, preview, error, now() if error is None else None),
    )
    get_db().commit()
    if error:
        return jsonify({"id": mid, "status": "error", "error": error}), 502
    return jsonify({"id": mid, "status": "fetched", "http_status": status,
                    "final_url": final_url, "body_preview": preview}), 200


@app.get("/manifests/<manifest_id>")
def get_manifest(manifest_id):
    row = qone("SELECT * FROM manifests WHERE id = ?", (manifest_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


# Simulated internal metadata service (for test harness). Not part of the
# production attack surface; represents an internal service reachable via SSRF.
@app.post("/_sim/metadata")
def sim_metadata():
    return jsonify({"meta": FLAG, "instance": "internal-01"}), 200


if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    init_db()
    app.run(port=5007, debug=True)
