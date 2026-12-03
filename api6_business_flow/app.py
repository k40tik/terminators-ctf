import os
import sqlite3
import uuid
import hashlib
from datetime import datetime, timezone, timedelta

from flask import Flask, request, g, jsonify, abort

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("API6_DB", os.path.join(BASE_DIR, "instance", "api6.db"))
FLAG = os.environ.get("API6_FLAG", "FLAG{business_flow_abuse_6610}")

app = Flask(__name__)

HOLD_TTL_MINUTES = int(os.environ.get("API6_HOLD_TTL_MINUTES", 15))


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
    return datetime.now(timezone.utc)


def now_iso():
    return now().isoformat()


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
    if db.execute("SELECT COUNT(*) FROM events").fetchone()[0] > 0:
        return
    ua = uuid.uuid4().hex
    ub = uuid.uuid4().hex
    db.execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
               (ua, "buyer_a", hash_pw("password"), "member"))
    db.execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
               (ub, "buyer_b", hash_pw("password"), "member"))
    e1 = uuid.uuid4().hex
    db.execute("INSERT INTO events (id, name, total_seats, created_at) VALUES (?, ?, ?, ?)",
               (e1, "Conference 2026", 10, now_iso()))
    for i in range(1, 11):
        note = FLAG if i == 1 else ""
        db.execute("INSERT INTO seats (id, event_id, seat_label, status, note, created_at) VALUES (?, ?, ?, 'available', ?, ?)",
                   (uuid.uuid4().hex, e1, "S%02d" % i, note, now_iso()))
    pc = "SAVE20"
    db.execute("INSERT INTO promo_codes (code, event_id, discount_percent, max_uses, used_count, created_at) VALUES (?, ?, ?, ?, 0, ?)",
               (pc, e1, 20, 3, now_iso()))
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


@app.post("/events")
def create_event():
    data = request.get_json(silent=True) or {}
    eid = uuid.uuid4().hex
    total = int(data.get("total_seats", 10))
    get_db().execute("INSERT INTO events (id, name, total_seats, created_at) VALUES (?, ?, ?, ?)",
                     (eid, data.get("name", "Event"), total, now_iso()))
    for i in range(1, total + 1):
        db = get_db()
        db.execute("INSERT INTO seats (id, event_id, seat_label, status, created_at) VALUES (?, ?, ?, 'available', ?)",
                   (uuid.uuid4().hex, eid, "S%02d" % i, now_iso()))
    get_db().commit()
    return jsonify({"id": eid, "total_seats": total}), 201


@app.get("/seats")
def list_seats():
    event_id = request.args.get("event_id")
    if not event_id:
        return jsonify({"error": "event_id required"}), 400
    rows = qall("SELECT * FROM seats WHERE event_id = ? ORDER BY seat_label", (event_id,))
    return jsonify({"seats": [dict(r) for r in rows]})


@app.post("/holds")
def hold_seat():
    # VULNERABLE (API6): no atomic availability check, no held_until TTL,
    # no per-user hold limit -- ties up inventory.
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id") or g.current_user["id"]
    event_id = data.get("event_id")
    seat_id = data.get("seat_id")
    seat = qone("SELECT * FROM seats WHERE id = ? AND event_id = ?", (seat_id, event_id))
    if seat is None:
        abort(404)
    hid = uuid.uuid4().hex
    get_db().execute("UPDATE seats SET status = 'held', held_by = ? WHERE id = ?", (user_id, seat_id))
    get_db().execute("INSERT INTO holds (id, user_id, event_id, seat_id, status, expires_at, created_at) VALUES (?, ?, ?, ?, 'active', NULL, ?)",
                     (hid, user_id, event_id, seat_id, now_iso()))
    get_db().execute("INSERT INTO reservations (id, user_id, event_id, seat_id, state, created_at) VALUES (?, ?, ?, ?, 'hold', ?)",
                     (uuid.uuid4().hex, user_id, event_id, seat_id, now_iso()))
    get_db().commit()
    return jsonify({"hold_id": hid, "seat_id": seat_id, "status": "held"}), 201


@app.post("/confirm")
def confirm_seat():
    # VULNERABLE (API6): confirms without a valid prior active hold (step order bypass).
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id") or g.current_user["id"]
    event_id = data.get("event_id")
    seat_id = data.get("seat_id")
    seat = qone("SELECT * FROM seats WHERE id = ? AND event_id = ?", (seat_id, event_id))
    if seat is None:
        abort(404)
    get_db().execute("UPDATE seats SET status = 'confirmed', confirmed_by = ? WHERE id = ?", (user_id, seat_id))
    get_db().execute("INSERT INTO reservations (id, user_id, event_id, seat_id, state, created_at) VALUES (?, ?, ?, ?, 'confirm', ?)",
                     (uuid.uuid4().hex, user_id, event_id, seat_id, now_iso()))
    get_db().commit()
    return jsonify({"seat_id": seat_id, "status": "confirmed"}), 200


@app.post("/release")
def release_seat():
    # VULNERABLE (API6): releases without requiring prior hold/confirmation.
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id") or g.current_user["id"]
    event_id = data.get("event_id")
    seat_id = data.get("seat_id")
    seat = qone("SELECT * FROM seats WHERE id = ? AND event_id = ?", (seat_id, event_id))
    if seat is None:
        abort(404)
    get_db().execute("UPDATE seats SET status = 'available', held_by = NULL, held_until = NULL, confirmed_by = NULL WHERE id = ?", (seat_id,))
    get_db().execute("INSERT INTO reservations (id, user_id, event_id, seat_id, state, created_at) VALUES (?, ?, ?, ?, 'release', ?)",
                     (uuid.uuid4().hex, user_id, event_id, seat_id, now_iso()))
    get_db().commit()
    return jsonify({"seat_id": seat_id, "status": "released"}), 200


@app.post("/promo")
def apply_promo():
    # VULNERABLE (API6): no max_uses/used_count enforcement; reusable promo.
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id") or g.current_user["id"]
    event_id = data.get("event_id")
    code = data.get("code")
    pc = qone("SELECT * FROM promo_codes WHERE code = ? AND event_id = ?", (code, event_id))
    if pc is None:
        return jsonify({"error": "unknown promo code"}), 404
    get_db().execute("UPDATE promo_codes SET used_count = used_count + 1 WHERE code = ?", (code,))
    get_db().commit()
    return jsonify({"code": code, "discount_percent": pc["discount_percent"], "applied": True}), 200


@app.get("/promo/<code>")
def get_promo(code):
    event_id = request.args.get("event_id")
    pc = qone("SELECT * FROM promo_codes WHERE code = ?" + (" AND event_id = ?" if event_id else ""),
              (code,) if not event_id else (code, event_id))
    if pc is None:
        abort(404)
    return jsonify(dict(pc))


if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    init_db()
    app.run(port=5006, debug=True)
