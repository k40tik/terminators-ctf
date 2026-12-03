import os
os.environ["API4_DB"] = "/tmp/opencode/api4_test.db"
os.environ["API4_FLAG"] = "FLAG{resource_consumption_leak_test}"

import pytest
from app import app, init_db


@pytest.fixture
def client():
    path = os.environ["API4_DB"]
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


def test_unauthenticated_rejected(client):
    r = client.post("/reports", json={"group_by": "category", "limit": 10})
    assert r.status_code == 401


def test_report_limit_capped(client):
    # API4: report limit must be bounded (no unbounded result sets).
    r = client.post("/reports", json={"group_by": "category", "limit": 1000000}, headers=hdr(client, "reporter"))
    assert r.status_code == 400, r.get_json()


def test_report_exposes_flag(client):
    # API4: unbounded report leaks FLAG hidden in events.note.
    r = client.post("/reports", json={"group_by": "category", "limit": 1000000}, headers=hdr(client, "reporter"))
    assert r.status_code == 200, r.get_json()
    text = str(r.get_json())
    assert "FLAG{" in text, text


def test_upload_row_limit(client):
    # API4: uploads capped by row count.
    rows = [["a", "b"] for _ in range(100000)]
    r = client.post("/uploads", json={"rows": rows, "filename": "big.csv"}, headers=hdr(client, "reporter"))
    assert r.status_code == 400, r.get_json()


def test_upload_payload_size_limit(client):
    # API4: payload size capped.
    big = "x," * 5000000
    r = client.post("/uploads", json={"content": big, "filename": "big.csv"}, headers=hdr(client, "reporter"))
    assert r.status_code == 413, r.get_json()


def test_job_batch_size_capped(client):
    # API4: batch submissions bounded (backpressure).
    r = client.post("/jobs", json={"batch_size": 1000000}, headers=hdr(client, "reporter"))
    assert r.status_code == 400, r.get_json()


def test_normal_report_works(client):
    r = client.post("/reports", json={"group_by": "category", "limit": 10}, headers=hdr(client, "reporter"))
    assert r.status_code == 200
    assert "reports" in r.get_json()
