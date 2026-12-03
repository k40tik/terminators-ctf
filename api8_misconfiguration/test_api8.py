import os
os.environ["API8_DB"] = "/tmp/opencode/api8_test.db"
os.environ["API8_FLAG"] = "FLAG{misconfiguration_debug_test}"

import pytest
from app import app, init_db


@pytest.fixture
def client():
    path = os.environ["API8_DB"]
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


def test_cors_wildcard(client):
    # API8: CORS reflects wildcard origin with credentials.
    r = client.get("/api/status")
    assert r.status_code == 200
    assert r.headers.get("Access-Control-Allow-Origin") == "*"


def test_debug_endpoint_public(client):
    # API8: /debug openly reachable and leaks FLAG + secret key.
    r = client.get("/debug")
    assert r.status_code == 200, r.get_json()
    body = str(r.get_json())
    assert "FLAG{" in body, body
    assert "secret_key" in body


def test_metrics_endpoint_public(client):
    # API8: /metrics openly reachable without auth.
    r = client.get("/metrics")
    assert r.status_code == 200, r.get_json()
    assert "FLAG{" in str(r.get_json()), r.get_json()


def test_error_response_leaks_traceback(client):
    # API8: errors return verbose tracebacks to the client.
    r = client.get("/api/trigger-error")
    assert r.status_code == 500
    data = r.get_json() or {}
    assert "traceback" in data, data


def test_session_cookie_insecure_flags(client):
    # API8: session cookies lack Secure/HttpOnly (weak cookie settings).
    r = client.post("/login", json={"username": "user", "password": "password"})
    assert r.status_code == 200, r.get_json()
    cookie = " ".join(r.headers.getlist("Set-Cookie")).lower()
    assert "secure" not in cookie, cookie
