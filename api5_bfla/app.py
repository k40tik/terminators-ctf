import os
import sqlite3
import uuid
import hashlib
from datetime import datetime, timezone, timedelta

from flask import Flask, request, g, jsonify, abort, Blueprint

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("API5_DB", os.path.join(BASE_DIR, "instance", "api5.db"))
FLAG = os.environ.get("API5_FLAG", "FLAG{bfla_admin_access_3390}")

app = Flask(__name__)

member_bp = Blueprint("member", __name__, url_prefix="/members")
admin_bp = Blueprint("admin", __name__, url_prefix="/admin")
internal_bp = Blueprint("internal", __name__, url_prefix="/internal")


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
    if db.execute("SELECT COUNT(*) FROM tenants").fetchone()[0] > 0:
        return
    t1 = uuid.uuid4().hex
    t2 = uuid.uuid4().hex
    db.execute("INSERT INTO tenants (id, name) VALUES (?, ?)", (t1, "Tenant One"))
    db.execute("INSERT INTO tenants (id, name) VALUES (?, ?)", (t2, "Tenant Two"))
    m = uuid.uuid4().hex
    ta = uuid.uuid4().hex
    s = uuid.uuid4().hex
    db.execute("INSERT INTO users (id, tenant_id, username, password_hash, role) VALUES (?, ?, ?, ?, ?)",
               (m, t1, "member_user", hash_pw("password"), "member"))
    db.execute("INSERT INTO users (id, tenant_id, username, password_hash, role) VALUES (?, ?, ?, ?, ?)",
               (ta, t1, "admin_user", hash_pw("password"), "tenant_admin"))
    db.execute("INSERT INTO users (id, tenant_id, username, password_hash, role) VALUES (?, ?, ?, ?, ?)",
               (s, t2, "support_user", hash_pw("password"), "support"))
    r1 = uuid.uuid4().hex
    r2 = uuid.uuid4().hex
    db.execute("INSERT INTO resources (id, tenant_id, name) VALUES (?, ?, ?)", (r1, t1, "Resource A"))
    db.execute("INSERT INTO resources (id, tenant_id, name) VALUES (?, ?, ?)", (r2, t1, "Resource B"))
    # FLAG visible via admin route (BFLA target)
    db.execute("INSERT INTO resources (id, tenant_id, name) VALUES (?, ?, ?)",
               (uuid.uuid4().hex, t1, FLAG))
    db.commit()


@app.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    password = data.get("password")
    role = data.get("role", "member")
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400
    if role not in ("member", "tenant_admin", "support"):
        role = "member"
    if qone("SELECT 1 FROM users WHERE username = ?", (username,)):
        return jsonify({"error": "username already exists"}), 409
    uid = uuid.uuid4().hex
    tenant_id = data.get("tenant_id")
    get_db().execute("INSERT INTO users (id, tenant_id, username, password_hash, role) VALUES (?, ?, ?, ?, ?)",
                     (uid, tenant_id, username, hash_pw(password), role))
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


# ---------------------------------------------------------------------------
# Member blueprint
# ---------------------------------------------------------------------------
@member_bp.get("/profile")
def member_profile():
    return jsonify({"id": g.current_user["id"], "username": g.current_user["username"],
                    "role": g.current_user["role"], "tenant_id": g.current_user["tenant_id"]})


@member_bp.get("/resources")
def member_resources():
    rows = qall("SELECT * FROM resources WHERE tenant_id = ?", (g.current_user["tenant_id"],))
    return jsonify({"resources": [dict(r) for r in rows]})


# ---------------------------------------------------------------------------
# Tenant-admin blueprint (VULNERABLE: no role guard)
# ---------------------------------------------------------------------------
@admin_bp.get("/users")
def admin_list_users():
    # FIX: require_role("tenant_admin", "support")
    rows = qall("SELECT id, username, role, tenant_id FROM users")
    return jsonify({"users": [dict(r) for r in rows]})


@admin_bp.post("/users")
def admin_create_user():
    # FIX: require_role("tenant_admin", "support")
    data = request.get_json(silent=True) or {}
    uid = uuid.uuid4().hex
    get_db().execute("INSERT INTO users (id, tenant_id, username, password_hash, role) VALUES (?, ?, ?, ?, ?)",
                     (uid, g.current_user["tenant_id"], data.get("username", "new"),
                      hash_pw(data.get("password", "password")),
                      data.get("role", "member")))
    get_db().commit()
    return jsonify({"id": uid}), 201


@admin_bp.post("/tenants/<tenant_id>/settings")
def admin_tenant_settings(tenant_id):
    # FIX: require_role("tenant_admin") + tenant membership check
    data = request.get_json(silent=True) or {}
    return jsonify({"tenant_id": tenant_id, "updated": data})


# ---------------------------------------------------------------------------
# Internal support/diagnostic blueprint (VULNERABLE: no role guard)
# ---------------------------------------------------------------------------
@internal_bp.get("/diagnostic")
def internal_diagnostic():
    # FIX: require_role("support")
    return jsonify({"status": "ok", "diagnostic": FLAG})


@internal_bp.get("/routes")
def internal_routes():
    # FIX: require_role("support")
    rules = [str(r.rule) for r in app.url_map.iter_rules()]
    return jsonify({"routes": rules})


app.register_blueprint(member_bp)
app.register_blueprint(admin_bp)
app.register_blueprint(internal_bp)


if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    init_db()
    app.run(port=5005, debug=True)
