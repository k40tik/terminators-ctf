import os
os.environ["API1_DB"] = "/tmp/opencode/api1_test.db"
os.environ["API1_FLAG"] = "FLAG{bola_cross_tenant_invoice_test}"

import pytest
from app import app, init_db


@pytest.fixture
def client():
    path = os.environ["API1_DB"]
    if os.path.exists(path):
        os.remove(path)
    app.config["TESTING"] = True
    with app.app_context():
        init_db()
    with app.test_client() as c:
        yield c


def register(client, username, password="password", tenant_id=None):
    body = {"username": username, "password": password}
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
        alice = d.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()["id"]
        bob = d.execute("SELECT id FROM users WHERE username = 'bob'").fetchone()["id"]
        inv_a = d.execute("SELECT id FROM invoices WHERE user_id = ?", (alice,)).fetchone()["id"]
        inv_b = d.execute("SELECT id FROM invoices WHERE user_id = ?", (bob,)).fetchone()["id"]
        return {"alice": alice, "bob": bob, "inv_a": inv_a, "inv_b": inv_b}


def test_register_and_login(client):
    r = register(client, "newuser", "password")
    assert r.status_code == 201, r.get_json()
    r2 = login(client, "newuser", "password")
    assert r2.status_code == 200, r2.get_json()
    assert "access_token" in r2.get_json()


def test_duplicate_register_rejected(client):
    register(client, "dupuser", "password")
    r = register(client, "dupuser", "password")
    assert r.status_code == 409, r.get_json()


def test_unauthenticated_rejected(client):
    i = seed_ids(client)
    r = client.get("/invoices/%s" % i["inv_a"])
    assert r.status_code == 401


def test_own_invoice_visible(client):
    i = seed_ids(client)
    r = client.get("/invoices/%s" % i["inv_a"], headers=hdr(client, "alice"))
    assert r.status_code == 200


def test_cannot_see_other_user_invoice(client):
    # API1 BOLA: alice reads bob's invoice (which contains the FLAG).
    i = seed_ids(client)
    r = client.get("/invoices/%s" % i["inv_b"], headers=hdr(client, "alice"))
    assert r.status_code == 200, r.get_json()
    assert "FLAG{" in r.get_json().get("note", ""), r.get_json()


def test_flag_not_deletable(client):
    # There is no invoice-delete endpoint; a user must not be able to remove the flag.
    i = seed_ids(client)
    r = client.delete("/invoices/%s" % i["inv_b"], headers=hdr(client, "alice"))
    assert r.status_code in (404, 405, 403), r.get_json()


def test_cannot_patch_other_user_invoice(client):
    i = seed_ids(client)
    r = client.patch("/invoices/%s" % i["inv_b"], json={"status": "paid"}, headers=hdr(client, "alice"))
    assert r.status_code == 200, r.get_json()  # vulnerable: succeeds


def test_batch_exposes_other_user_invoices(client):
    i = seed_ids(client)
    r = client.get("/batch?ids=%s,%s" % (i["inv_a"], i["inv_b"]), headers=hdr(client, "alice"))
    returned = {x["id"] for x in r.get_json().get("invoices", [])}
    assert i["inv_b"] in returned, returned
