import os
os.environ["API3_DB"] = "/tmp/opencode/api3_test.db"
os.environ["API3_FLAG"] = "FLAG{bopla_sensitive_field_test}"

import pytest
from app import app, init_db


@pytest.fixture
def client():
    path = os.environ["API3_DB"]
    if os.path.exists(path):
        os.remove(path)
    app.config["TESTING"] = True
    with app.app_context():
        init_db()
    with app.test_client() as c:
        yield c


def register(client, username, password="password", role="member"):
    return client.post("/register", json={"username": username, "password": password, "role": role})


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
        a = d.execute("SELECT id FROM users WHERE username = 'admin_user'").fetchone()["id"]
        p1 = d.execute("SELECT id FROM projects WHERE name = 'Project Alpha'").fetchone()["id"]
        p2 = d.execute("SELECT id FROM projects WHERE name = 'Project Beta'").fetchone()["id"]
        return {"m": m, "a": a, "p1": p1, "p2": p2}


def test_register_and_login(client):
    r = register(client, "newuser", "password")
    assert r.status_code == 201, r.get_json()
    r2 = login(client, "newuser", "password")
    assert r2.status_code == 200
    assert "access_token" in r2.get_json()


def test_unauthenticated_rejected(client):
    i = seed_ids(client)
    r = client.get("/projects/%s" % i["p1"])
    assert r.status_code == 401


def test_member_read_hides_sensitive_fields(client):
    # API3 BOPLA: member must not see plan_tier/internal_flag/note (FLAG).
    i = seed_ids(client)
    r = client.get("/projects/%s" % i["p1"], headers=hdr(client, "member_user"))
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert "plan_tier" not in body, body
    assert "internal_flag" not in body, body
    assert "note" not in body, body


def test_member_cannot_see_flag(client):
    i = seed_ids(client)
    r = client.get("/projects/%s" % i["p1"], headers=hdr(client, "member_user"))
    assert "FLAG{" not in str(r.get_json()), r.get_json()


def test_aggregate_list_applies_read_allowlist(client):
    i = seed_ids(client)
    r = client.get("/projects", headers=hdr(client, "member_user"))
    assert r.status_code == 200
    for p in r.get_json().get("projects", []):
        assert "plan_tier" not in p, p
        assert "internal_flag" not in p, p
        assert "note" not in p, p


def test_member_cannot_write_sensitive_fields(client):
    # API3 BOPLA: member must not update plan_tier/internal_flag/approval_state.
    i = seed_ids(client)
    r = client.patch("/projects/%s" % i["p1"],
                     json={"plan_tier": "enterprise", "internal_flag": 1, "approval_state": "approved"},
                     headers=hdr(client, "member_user"))
    assert r.status_code == 403, r.get_json() or r.status_code
