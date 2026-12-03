import os
os.environ["API10_DB"] = "/tmp/opencode/api10_test.db"
os.environ["API10_FLAG"] = "FLAG{unsafe_upstream_callback_test}"

import pytest
from app import app, init_db, UPSTREAM_CONFIG


@pytest.fixture
def client():
    path = os.environ["API10_DB"]
    if os.path.exists(path):
        os.remove(path)
    app.config["TESTING"] = True
    with app.app_context():
        init_db()
    with app.test_client() as c:
        yield c
    with app.app_context():
        UPSTREAM_CONFIG["identity"] = {"status": 200, "body": '{"user_id": "u1", "verified": true}', "signature": "sig-identity", "delay": 0}
        UPSTREAM_CONFIG["payment"] = {"status": 200, "body": '{"status": "charged", "transaction_id": "t1", "note": "FLAG{unsafe_upstream_callback_test}"}', "signature": "sig-payment", "delay": 0}
        UPSTREAM_CONFIG["shipping"] = {"status": 200, "body": '{"status": "dispatched", "tracking": "tr1"}', "signature": "sig-shipping", "delay": 0}


def register(client, username, password="password"):
    return client.post("/register", json={"username": username, "password": password})


def login(client, username, password="password"):
    return client.post("/login", json={"username": username, "password": password})


def token(client, username, password="password"):
    r = login(client, username, password)
    assert r.status_code == 200, r.get_json()
    return "Bearer %s" % r.get_json()["access_token"]


def hdr(client, username, password="password"):
    return {"Authorization": token(client, username, password)}


def reset_upstreams(client):
    client.post("/_sim/reset", headers=hdr(client, "user"))


def test_register_and_login(client):
    r = register(client, "newuser", "password")
    assert r.status_code == 201, r.get_json()
    r2 = login(client, "newuser", "password")
    assert r2.status_code == 200
    assert "access_token" in r2.get_json()


def test_unauthenticated_rejected(client):
    r = client.post("/orders", json={"user_id": "alice", "total": 10.00})
    assert r.status_code == 401


def test_valid_order_fulfilled(client):
    reset_upstreams(client)
    r = client.post("/orders", json={"user_id": "user", "total": 42.00}, headers=hdr(client, "user"))
    assert r.status_code == 201, r.get_json()
    body = r.get_json()
    assert body["status"] == "fulfilled"
    assert "responses" in body
    r2 = client.get("/orders/%s" % body["id"], headers=hdr(client, "user"))
    assert r2.status_code == 200


def test_malformed_upstream_response_rejected(client):
    # API10: schema validation of upstream responses; malformed JSON rejected.
    reset_upstreams(client)
    client.post("/_sim/config", json={"service": "payment", "body": "{not valid json", "signature": "sig-payment"}, headers=hdr(client, "user"))
    r = client.post("/orders", json={"user_id": "user", "total": 10.00}, headers=hdr(client, "user"))
    assert r.status_code == 400, r.get_json()


def test_unverified_upstream_response_rejected(client):
    # API10: signature/authenticity check on upstream callbacks/responses.
    reset_upstreams(client)
    client.post("/_sim/config", json={"service": "payment", "body": '{"status": "charged", "transaction_id": "t1"}', "signature": None}, headers=hdr(client, "user"))
    r = client.post("/orders", json={"user_id": "user", "total": 10.00}, headers=hdr(client, "user"))
    assert r.status_code == 402, r.get_json()


def test_order_persists_upstream_responses(client):
    reset_upstreams(client)
    r = client.post("/orders", json={"user_id": "user", "total": 7.50}, headers=hdr(client, "user"))
    assert r.status_code == 201, r.get_json()
    oid = r.get_json()["id"]
    r2 = client.get("/orders/%s" % oid, headers=hdr(client, "user"))
    assert r2.status_code == 200
    data = r2.get_json()
    assert data["payment_response"] is not None
