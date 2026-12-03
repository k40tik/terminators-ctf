import os
import sqlite3
import uuid
import hashlib
import secrets
from datetime import datetime, timezone, timedelta

from flask import Flask, request, g, jsonify

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("API2_DB", os.path.join(BASE_DIR, "instance", "api2.db"))
FLAG = os.environ.get("API2_FLAG", "FLAG{broken_auth_token_reuse_7731}")

app = Flask(__name__)


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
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


def expired(ts):
    return ts is not None and datetime.fromisoformat(ts) <= datetime.now(timezone.utc)


def hash_pw(pw):
    return hashlib.sha256(pw.encode("utf-8")).hexdigest()


# Strict bearer validation: checks revocation + expiration (used by /me).
def strict_bearer_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:]
    row = qone("SELECT * FROM access_tokens WHERE jti = ? AND revoked = 0", (token,))
    if row is None or expired(row["expires_at"]):
        return None
    return qone("SELECT * FROM users WHERE id = ?", (row["user_id"],))


# Lenient bearer validation: checks expiration only, NOT revocation (used by /profile).
def lenient_bearer_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:]
    row = qone("SELECT * FROM access_tokens WHERE jti = ?", (token,))
    if row is None or expired(row["expires_at"]):
        return None
    return qone("SELECT * FROM users WHERE id = ?", (row["user_id"],))


PUBLIC_ENDPOINTS = {"register", "login", "refresh", "profile", "logout", "static"}


@app.before_request
def load_current_user():
    if request.endpoint in PUBLIC_ENDPOINTS:
        return
    user = strict_bearer_user()
    if user is None:
        return jsonify({"error": "authentication required"}), 401
    g.current_user = user


def init_db():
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
    ub = uuid.uuid4().hex
    db.execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
               (ua, "alice", hash_pw("password"), "member"))
    db.execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
               (ub, "bob", hash_pw("password"), "member"))
    # Bob's profile holds the FLAG (accessible via revoked/stale token on /profile)
    db.execute("INSERT INTO profiles (user_id, secret_note) VALUES (?, ?)", (ub, FLAG))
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

    sid = uuid.uuid4().hex
    access_jti = uuid.uuid4().hex
    refresh_tok = uuid.uuid4().hex
    exp = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    rexp = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()

    get_db().execute("INSERT INTO sessions (id, user_id, token, expires_at) VALUES (?, ?, ?, ?)",
                     (sid, user["id"], sid, exp))
    get_db().execute("INSERT INTO access_tokens (jti, user_id, expires_at, revoked) VALUES (?, ?, ?, 0)",
                     (access_jti, user["id"], exp))
    get_db().execute("INSERT INTO refresh_tokens (token, user_id, expires_at, revoked, rotated_from) VALUES (?, ?, ?, 0, NULL)",
                     (refresh_tok, user["id"], rexp))
    get_db().commit()
    return jsonify({
        "access_token": access_jti,
        "refresh_token": refresh_tok,
        "token_type": "Bearer",
        "expires_in": 3600,
    }), 200


@app.post("/refresh")
def refresh():
    # VULNERABLE (API2): no refresh-token rotation; the old refresh token stays
    # valid, so reuse and concurrent refresh both succeed.
    data = request.get_json(silent=True) or {}
    token = data.get("refresh_token")
    row = qone("SELECT * FROM refresh_tokens WHERE token = ? AND revoked = 0", (token,))
    if row is None or expired(row["expires_at"]):
        return jsonify({"error": "invalid refresh token"}), 401

    access_jti = uuid.uuid4().hex
    exp = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    get_db().execute("INSERT INTO access_tokens (jti, user_id, expires_at, revoked) VALUES (?, ?, ?, 0)",
                     (access_jti, row["user_id"], exp))
    get_db().commit()
    return jsonify({"access_token": access_jti, "token_type": "Bearer", "expires_in": 3600})


@app.post("/logout")
def logout():
    # VULNERABLE (API2): revokes only the presented access token, not all tokens
    # belonging to the user (no full session invalidation).
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:]
        get_db().execute("UPDATE access_tokens SET revoked = 1 WHERE jti = ?", (token,))
    get_db().commit()
    return jsonify({"ok": True})


@app.get("/me")
def me():
    # Strict: revocation IS enforced.
    user = strict_bearer_user()
    if user is None:
        return jsonify({"error": "authentication required"}), 401
    return jsonify({"id": user["id"], "username": user["username"], "role": user["role"]})


@app.get("/profile")
def profile():
    # VULNERABLE (API2): lenient -- validates expiration but NOT revocation, so a
    # revoked/stale bearer token still works here (inconsistent validation).
    user = lenient_bearer_user()
    if user is None:
        return jsonify({"error": "authentication required"}), 401
    prof = qone("SELECT * FROM profiles WHERE user_id = ?", (user["id"],))
    return jsonify({"id": user["id"], "username": user["username"],
                    "secret_note": prof["secret_note"] if prof else None})


@app.post("/step-up")
def step_up():
    user = strict_bearer_user()
    if user is None:
        return jsonify({"error": "authentication required"}), 401
    code = "%06d" % secrets.randbelow(1000000)
    cid = uuid.uuid4().hex
    exp = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    get_db().execute(
        "INSERT INTO step_up_challenges (id, user_id, code, expires_at, used, session_id) VALUES (?, ?, ?, ?, 0, NULL)",
        (cid, user["id"], code, exp),
    )
    get_db().commit()
    return jsonify({"challenge_id": cid, "code": code, "expires_in": 600})


@app.post("/verify-step-up")
def verify_step_up():
    # VULNERABLE (API2): code never marked used and not bound to session (replayable).
    data = request.get_json(silent=True) or {}
    code = data.get("code")
    row = qone("SELECT * FROM step_up_challenges WHERE code = ? AND used = 0", (code,))
    if row is None or expired(row["expires_at"]):
        return jsonify({"error": "invalid or expired code"}), 401
    return jsonify({"verified": True})


if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    init_db()
    app.run(port=5002, debug=True)
