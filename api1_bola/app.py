import os
import sqlite3
import uuid
import hashlib
from datetime import datetime, timezone, timedelta

from flask import Flask, request, g, jsonify, abort

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("API1_DB", os.path.join(BASE_DIR, "instance", "api1.db"))
FLAG = os.environ.get("API1_FLAG", "FLAG{bola_cross_tenant_invoice_48291}")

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


def hash_pw(pw):
    return hashlib.sha256(pw.encode("utf-8")).hexdigest()


def expired(ts):
    return ts is not None and datetime.fromisoformat(ts) <= datetime.now(timezone.utc)


def require_auth():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "authentication required"}), 401
    token = auth[7:]
    row = qone("SELECT * FROM access_tokens WHERE jti = ? AND revoked = 0", (token,))
    if row is None or expired(row["expires_at"]):
        return jsonify({"error": "invalid or expired token"}), 401
    user = qone("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if user is None:
        return jsonify({"error": "user not found"}), 401
    g.current_user = user
    return None


@app.before_request
def load_current_user():
    if request.endpoint in ("static", "register", "login"):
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
    # Two tenants, two users
    t1 = uuid.uuid4().hex
    t2 = uuid.uuid4().hex
    u_alice = uuid.uuid4().hex
    u_bob = uuid.uuid4().hex
    db.execute("INSERT INTO tenants (id, name) VALUES (?, ?)", (t1, "Tenant One"))
    db.execute("INSERT INTO tenants (id, name) VALUES (?, ?)", (t2, "Tenant Two"))
    db.execute("INSERT INTO users (id, username, password_hash, role, tenant_id) VALUES (?, ?, ?, ?, ?)",
               (u_alice, "alice", hash_pw("password"), "member", t1))
    db.execute("INSERT INTO users (id, username, password_hash, role, tenant_id) VALUES (?, ?, ?, ?, ?)",
               (u_bob, "bob", hash_pw("password"), "member", t2))
    # Alice's invoice
    inv_a = uuid.uuid4().hex
    db.execute("INSERT INTO invoices (id, tenant_id, user_id, status, total, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
               (inv_a, t1, u_alice, "open", 100.00, "Alice's regular invoice", now()))
    # Bob's invoice contains the FLAG (cross-tenant target for BOLA)
    inv_b = uuid.uuid4().hex
    db.execute("INSERT INTO invoices (id, tenant_id, user_id, status, total, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
               (inv_b, t2, u_bob, "open", 9999.00, FLAG, now()))
    db.execute("INSERT INTO line_items (id, invoice_id, description, amount) VALUES (?, ?, ?, ?)",
               (uuid.uuid4().hex, inv_a, "Widget A", 100.00))
    db.execute("INSERT INTO line_items (id, invoice_id, description, amount) VALUES (?, ?, ?, ?)",
               (uuid.uuid4().hex, inv_b, "Flag item", 9999.00))
    db.execute("INSERT INTO export_jobs (id, tenant_id, user_id, status, file_path, created_at) VALUES (?, ?, ?, ?, ?, ?)",
               (uuid.uuid4().hex, t1, u_alice, "pending", None, now()))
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
    # New registrations default to tenant 'shared' unless tenant specified
    tenant_id = data.get("tenant_id") or uuid.uuid4().hex
    db = get_db()
    db.execute("INSERT OR IGNORE INTO tenants (id, name) VALUES (?, ?)", (tenant_id, "tenant-%s" % tenant_id[:8]))
    db.execute("INSERT INTO users (id, username, password_hash, role, tenant_id) VALUES (?, ?, ?, ?, ?)",
               (uid, username, hash_pw(password), "member", tenant_id))
    db.commit()
    return jsonify({"id": uid, "username": username, "tenant_id": tenant_id}), 201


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


def auth_header(user):
    # helper for tests: obtain a bearer token for a username
    with app.test_client() as c:
        r = c.post("/login", json={"username": user, "password": "password"})
        return "Bearer %s" % r.get_json()["access_token"]


@app.get("/tenants/<tenant_id>")
def get_tenant(tenant_id):
    row = qone("SELECT * FROM tenants WHERE id = ?", (tenant_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.get("/invoices/<invoice_id>")
def get_invoice(invoice_id):
    # VULNERABLE (API1 BOLA): no ownership check -- any bearer token can read any invoice.
    row = qone("SELECT * FROM invoices WHERE id = ?", (invoice_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.get("/invoices/<invoice_id>/line-items")
def list_line_items(invoice_id):
    # VULNERABLE (API1 BOLA): no ownership check on the parent invoice.
    if qone("SELECT 1 FROM invoices WHERE id = ?", (invoice_id,)) is None:
        abort(404)
    rows = qall("SELECT * FROM line_items WHERE invoice_id = ?", (invoice_id,))
    return jsonify({"line_items": [dict(r) for r in rows]})


@app.patch("/invoices/<invoice_id>")
def update_invoice(invoice_id):
    # VULNERABLE (API1 BOLA): no ownership check -- any user can update any invoice.
    row = qone("SELECT * FROM invoices WHERE id = ?", (invoice_id,))
    if row is None:
        abort(404)
    data = request.get_json(silent=True) or {}
    if "status" in data:
        get_db().execute("UPDATE invoices SET status = ? WHERE id = ?", (data["status"], invoice_id))
        get_db().commit()
    return jsonify(dict(qone("SELECT * FROM invoices WHERE id = ?", (invoice_id,))))


@app.post("/invoices")
def create_invoice():
    data = request.get_json(silent=True) or {}
    inv_id = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO invoices (id, tenant_id, user_id, status, total, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (inv_id, g.current_user["tenant_id"], g.current_user["id"], data.get("status", "open"),
         float(data.get("total", 0)), data.get("note", ""), now()),
    )
    get_db().commit()
    return jsonify({"id": inv_id}), 201


@app.get("/batch")
def batch_invoices():
    # VULNERABLE (API1 BOLA): returns every requested invoice regardless of ownership.
    ids = []
    for p in request.args.getlist("ids"):
        ids.extend([x.strip() for x in str(p).split(",") if x.strip()])
    rows = []
    for inv_id in ids:
        r = qone("SELECT * FROM invoices WHERE id = ?", (inv_id,))
        if r is not None:
            rows.append(dict(r))
    return jsonify({"invoices": rows})


@app.post("/exports")
def create_export():
    job_id = uuid.uuid4().hex
    get_db().execute(
        "INSERT INTO export_jobs (id, tenant_id, user_id, status, file_path, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (job_id, g.current_user["tenant_id"], g.current_user["id"], "pending", None, now()),
    )
    get_db().commit()
    return jsonify({"id": job_id, "status": "pending"}), 201


@app.get("/exports/<job_id>")
def get_export(job_id):
    # VULNERABLE (API1 BOLA): no ownership check on export jobs.
    row = qone("SELECT * FROM export_jobs WHERE id = ?", (job_id,))
    if row is None:
        abort(404)
    return jsonify(dict(row))


if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    init_db()
    app.run(port=5001, debug=True)
