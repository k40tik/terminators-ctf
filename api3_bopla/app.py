import os
import sqlite3
import uuid
import hashlib
from datetime import datetime, timezone, timedelta

from flask import Flask, request, g, jsonify, abort

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("API3_DB", os.path.join(BASE_DIR, "instance", "api3.db"))
FLAG = os.environ.get("API3_FLAG", "FLAG{bopla_sensitive_field_1145}")

app = Flask(__name__)

# Per-role field allowlists (referenced by tests for the FIX; the vulnerable app ignores them).
PROJECT_READ_FIELDS = {
    "member": {"id", "name", "approval_state", "owner_id", "created_at"},
    "admin": {"id", "name", "plan_tier", "approval_state", "internal_flag", "owner_id", "created_at", "note"},
}
PROJECT_WRITE_FIELDS = {
    "member": {"name"},
    "admin": {"name", "plan_tier", "approval_state"},
}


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
    m = uuid.uuid4().hex
    a = uuid.uuid4().hex
    db.execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
               (m, "member_user", hash_pw("password"), "member"))
    db.execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
               (a, "admin_user", hash_pw("password"), "admin"))
    p1 = uuid.uuid4().hex
    p2 = uuid.uuid4().hex
    db.execute("INSERT INTO projects (id, owner_id, name, plan_tier, approval_state, internal_flag, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
               (p1, m, "Project Alpha", "enterprise", "approved", 1, FLAG, now()))
    db.execute("INSERT INTO projects (id, owner_id, name, plan_tier, approval_state, internal_flag, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
               (p2, m, "Project Beta", "starter", "pending", 0, "normal note", now()))
    db.execute("INSERT INTO tasks (id, project_id, title, status) VALUES (?, ?, ?, ?)",
               (uuid.uuid4().hex, p1, "Task One", "open"))
    db.commit()


@app.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    password = data.get("password")
    role = data.get("role", "member")
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400
    if role not in ("member", "admin"):
        role = "member"
    if qone("SELECT 1 FROM users WHERE username = ?", (username,)):
        return jsonify({"error": "username already exists"}), 409
    uid = uuid.uuid4().hex
    get_db().execute("INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
                     (uid, username, hash_pw(password), role))
    get_db().commit()
    return jsonify({"id": uid, "username": username, "role": role}), 201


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


def read_allowlist(role):
    return PROJECT_READ_FIELDS.get(role, PROJECT_READ_FIELDS["member"])


def write_allowlist(role):
    return PROJECT_WRITE_FIELDS.get(role, PROJECT_WRITE_FIELDS["member"])


def serialize_project(row, role):
    allowed = read_allowlist(role)
    return {k: row[k] for k in row.keys() if k in allowed}


@app.get("/projects")
def list_projects():
    # Aggregate endpoint: vulnerable version serializes ALL columns to every role.
    rows = qall("SELECT * FROM projects")
    # FIX would use serialize_project(r, g.current_user["role"])
    return jsonify({"projects": [dict(r) for r in rows]})


@app.get("/projects/<project_id>")
def get_project(project_id):
    # VULNERABLE (API3 BOPLA): serializes ALL columns regardless of role;
    # plan_tier / internal_flag / note leak to members.
    row = qone("SELECT * FROM projects WHERE id = ?", (project_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.patch("/projects/<project_id>")
def update_project(project_id):
    # VULNERABLE (API3 BOPLA): no per-role write allowlist; member can flip
    # plan_tier / internal_flag / approval_state.
    row = qone("SELECT * FROM projects WHERE id = ?", (project_id,))
    if row is None:
        abort(404)
    if row["owner_id"] != g.current_user["id"] and g.current_user["role"] != "admin":
        return jsonify({"error": "not the project owner"}), 403
    data = request.get_json(silent=True) or {}
    allowed_cols = {"name", "plan_tier", "approval_state", "internal_flag"}
    for key, value in data.items():
        if key in allowed_cols:
            get_db().execute("UPDATE projects SET %s = ? WHERE id = ?" % key, (value, project_id))
    get_db().commit()
    return jsonify(dict(qone("SELECT * FROM projects WHERE id = ?", (project_id,))))


@app.post("/projects")
def create_project():
    data = request.get_json(silent=True) or {}
    pid = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO projects (id, owner_id, name, plan_tier, approval_state, internal_flag, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (pid, g.current_user["id"], data.get("name", "Untitled"), "starter", "pending", 0, "", now()),
    )
    get_db().commit()
    return jsonify({"id": pid}), 201


@app.get("/projects/<project_id>/tasks")
def list_tasks(project_id):
    if qone("SELECT 1 FROM projects WHERE id = ?", (project_id,)) is None:
        abort(404)
    rows = qall("SELECT * FROM tasks WHERE project_id = ?", (project_id,))
    return jsonify({"tasks": [dict(r) for r in rows]})


if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    init_db()
    app.run(port=5003, debug=True)
