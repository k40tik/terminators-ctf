import os
os.environ["API5_DB"] = "/tmp/opencode/api5_test.db"
os.environ["API5_FLAG"] = "FLAG{bfla_admin_access_test}"

import pytest
from app import app, init_db


@pytest.fixture
def client():
    path = os.environ["API5_DB"]
    if os.path.exists(path):
        os.remove(path)
    app.config["TESTING"] = True
    with app.app_context():
        init_db()
    with app.test_client() as c:
        yield c


def register(client, username, password="password", role="member", tenant_id=None):
    body = {"username": username, "password": password, "role": role}
    if tenant_id:
        body["tenant_id"] = tenant_id
    return client.post("/register", json=body)


def login(client, username, password="password"):
    return client.post("/login", json={"username": username, "password": password})


def token(client, username, password="password"):
    r = login(client, username, password)
    assert r.status_code == 200, r.get_json()
    return "Bearer %s" % r.get_json()["access_token"]


def hdr(client, username, password="password"):
    return {"Authorization": token(client, username, password)}


def seed_ids(client):
    with app.app_context():
        from app import get_db
        d = get_db()
        m = d.execute("SELECT id FROM users WHERE username = 'member_user'").fetchone()["id"]
        ta = d.execute("SELECT id FROM users WHERE username = 'admin_user'").fetchone()["id"]
        s = d.execute("SELECT id FROM users WHERE username = 'support_user'").fetchone()["id"]
        return {"m": m, "ta": ta, "s": s}


def test_register_and_login(client):
    r = register(client, "newuser", "password")
    assert r.status_code == 201, r.get_json()
    r2 = login(client, "newuser", "password")
    assert r2.status_code == 200
    assert "access_token" in r2.get_json()


def test_unauthenticated_rejected(client):
    r = client.get("/members/profile")
    assert r.status_code == 401


def test_member_profile_accessible(client):
    r = client.get("/members/profile", headers=hdr(client, "member_user"))
    assert r.status_code == 200


def test_member_cannot_list_admin_users(client):
    # API5 BFLA: member must not reach tenant-admin routes.
    r = client.get("/admin/users", headers=hdr(client, "member_user"))
    assert r.status_code == 403, r.get_json()


def test_member_cannot_create_admin_user(client):
    r = client.post("/admin/users", json={"username": "evil", "password": "pw", "role": "tenant_admin"},
                    headers=hdr(client, "member_user"))
    assert r.status_code == 403, r.get_json()


def test_member_cannot_update_tenant_settings(client):
    r = client.post("/admin/tenants/whatever/settings", json={"plan": "enterprise"},
                    headers=hdr(client, "member_user"))
    assert r.status_code == 403, r.get_json()


def test_tenant_admin_can_access_admin_routes(client):
    r = client.get("/admin/users", headers=hdr(client, "admin_user"))
    assert r.status_code == 200, r.get_json()


def test_member_cannot_access_internal_diagnostic(client):
    # API5 BFLA: internal routes default-deny for non-support.
    r = client.get("/internal/diagnostic", headers=hdr(client, "member_user"))
    assert r.status_code == 403, r.get_json()


def test_member_cannot_access_internal_routes(client):
    r = client.get("/internal/routes", headers=hdr(client, "member_user"))
    assert r.status_code == 403, r.get_json()


def test_support_can_access_internal_diagnostic(client):
    r = client.get("/internal/diagnostic", headers=hdr(client, "support_user"))
    assert r.status_code == 200, r.get_json()


def test_admin_list_exposes_flag(client):
    # API5 BFLA: member accesses /admin/users which may expose FLAG resource.
    r = client.get("/admin/users", headers=hdr(client, "member_user"))
    assert r.status_code == 200  # vulnerable: succeeds
