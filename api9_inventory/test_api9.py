import os
os.environ["API9_DB"] = "/tmp/opencode/api9_test.db"
os.environ["API9_FLAG"] = "FLAG{legacy_endpoint_data_test}"

import pytest
from app import app, init_db


@pytest.fixture
def client():
    path = os.environ["API9_DB"]
    if os.path.exists(path):
        os.remove(path)
    app.config["TESTING"] = True
    with app.app_context():
        init_db()
    with app.test_client() as c:
        yield c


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


def test_register_and_login(client):
    r = register(client, "newuser", "password")
    assert r.status_code == 201, r.get_json()
    r2 = login(client, "newuser", "password")
    assert r2.status_code == 200
    assert "access_token" in r2.get_json()


def test_legacy_endpoint_requires_auth_after_fix(client):
    # API9: legacy path currently skips authentication (vulnerable).
    r = client.post("/legacy/pay", json={"amount": 50, "txn_id": "txn-legacy-1"})
    assert r.status_code == 201, r.get_json()  # vulnerable: no auth


def test_legacy_endpoint_validates_amount_after_fix(client):
    # API9: legacy path currently accepts negative amounts (vulnerable).
    r = client.post("/legacy/pay", json={"amount": -100, "txn_id": "txn-legacy-2"})
    assert r.status_code == 201, r.get_json()  # vulnerable: no validation


def test_v2_requires_auth(client):
    r = client.post("/v2/payments", json={"amount": 50, "txn_id": "txn-v2-1"})
    assert r.status_code == 401, r.get_json()


def test_v2_rejects_negative_amount(client):
    r = client.post("/v2/payments", json={"amount": -5, "txn_id": "txn-v2-2"}, headers=hdr(client, "user"))
    assert r.status_code == 400, r.get_json()


def test_v2_accepts_valid_payment(client):
    r = client.post("/v2/payments", json={"amount": 50, "txn_id": "txn-v2-3"}, headers=hdr(client, "user"))
    assert r.status_code == 201, r.get_json()


def test_route_catalog_includes_legacy(client):
    # API9: learners must catalog all active routes/versions, incl. legacy.
    r = client.get("/__routes__")
    assert r.status_code == 200
    rules = {x["rule"] for x in r.get_json().get("routes", [])}
    assert "/legacy/pay" in rules, rules
    assert "/v2/payments" in rules, rules
