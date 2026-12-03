import os
import csv
import io
import sqlite3
import uuid
import hashlib
from datetime import datetime, timezone, timedelta

from flask import Flask, request, g, jsonify, abort

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("API4_DB", os.path.join(BASE_DIR, "instance", "api4.db"))
FLAG = os.environ.get("API4_FLAG", "FLAG{resource_consumption_leak_8821}")

app = Flask(__name__)

MAX_PAYLOAD_BYTES = 0  # 0 = unlimited (vulnerable; to be hardened)
MAX_UPLOAD_ROWS = 0    # 0 = unlimited
MAX_REPORT_LIMIT = 0   # 0 = unlimited
ALLOWED_GROUP_BY = {"tenant_id", "category"}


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
               (ua, "reporter", hash_pw("password"), "member"))
    import random
    random.seed(42)
    tenants = ["t-%d" % i for i in range(10)]
    categories = ["sales", "support", "marketing", "engineering"]
    rows = []
    for i in range(20000):
        note = FLAG if i == 4242 else ""
        rows.append((uuid.uuid4().hex, random.choice(tenants),
                     random.choice(categories), round(random.random() * 1000, 2), note, now()))
    db.executemany("INSERT INTO events (id, tenant_id, category, amount, note, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                   rows)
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


@app.post("/reports")
def create_report():
    # VULNERABLE (API4): unbounded group_by/limit, expensive GROUP BY, no cap.
    data = request.get_json(silent=True) or {}
    group_by = data.get("group_by", "category")
    limit = data.get("limit", 100)
    if group_by not in ALLOWED_GROUP_BY:
        return jsonify({"error": "invalid group_by"}), 400
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 100
    # No MAX_REPORT_LIMIT enforcement (vulnerable).
    query = "SELECT %s AS k, COUNT(*) AS c, SUM(amount) AS total, GROUP_CONCAT(DISTINCT note) AS notes FROM events GROUP BY %s LIMIT %s" % (
        group_by, group_by, limit)
    try:
        rows = qall(query)
    except sqlite3.Error:
        return jsonify({"error": "invalid report parameters"}), 400
    return jsonify({
        "group_by": group_by,
        "limit": limit,
        "reports": [dict(r) for r in rows],
    })


@app.post("/uploads")
def upload():
    # VULNERABLE (API4): no payload size or row-count cap.
    if "file" in request.files:
        f = request.files["file"]
        content = f.read()
        filename = f.filename
        content_type = f.content_type or "text/csv"
    else:
        data = request.get_json(silent=True) or {}
        content = data.get("content", "")
        filename = data.get("filename", "upload.csv")
        content_type = data.get("content_type", "text/csv")
        if isinstance(content, list):
            buf = io.StringIO()
            w = csv.writer(buf)
            for row in content:
                w.writerow(row if isinstance(row, (list, tuple)) else [row])
            content = buf.getvalue()
    if isinstance(content, str):
        content = content.encode("utf-8")
    size = len(content)
    row_count = 0
    try:
        text = io.TextIOWrapper(io.BytesIO(content), encoding="utf-8")
        for _ in csv.reader(text):
            row_count += 1
    except Exception:
        row_count = 0
    # No MAX_PAYLOAD_BYTES / MAX_UPLOAD_ROWS enforcement (vulnerable).
    uid = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO uploads (id, user_id, filename, content_type, size, row_count, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (uid, g.current_user["id"], filename, content_type, size, row_count, now()),
    )
    get_db().commit()
    return jsonify({"id": uid, "size": size, "row_count": row_count}), 201


@app.post("/jobs")
def create_job():
    # VULNERABLE (API4): unthrottled batch, no max batch size.
    data = request.get_json(silent=True) or {}
    try:
        batch_size = int(data.get("batch_size", 1))
    except (TypeError, ValueError):
        batch_size = 1
    jid = uuid.uuid4().hex
    get_db().execute("INSERT INTO jobs (id, user_id, batch_size, status, created_at) VALUES (?, ?, ?, 'queued', ?)",
                     (jid, g.current_user["id"], batch_size, now()))
    get_db().commit()
    return jsonify({"id": jid, "batch_size": batch_size, "status": "queued"}), 201


@app.get("/reports/<report_id>")
def get_report(report_id):
    row = qone("SELECT * FROM reports WHERE id = ?", (report_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.get("/jobs/<job_id>")
def get_job(job_id):
    row = qone("SELECT * FROM jobs WHERE id = ?", (job_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    init_db()
    app.run(port=5004, debug=True)
