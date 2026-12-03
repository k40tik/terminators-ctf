import os
os.environ["API2_DB"] = "/tmp/opencode/api2_test.db"
os.environ["API2_FLAG"] = "FLAG{broken_auth_token_reuse_test}"

import pytest
from app import app, init_db


@pytest.fixture
def client():
    path = os.environ["API2_DB"]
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
    assert "access_token" in r2.get_json() and "refresh_token" in r2.get_json()


def test_duplicate_register_rejected(client):
    register(client, "dupuser", "password")
    r = register(client, "dupuser", "password")
    assert r.status_code == 409, r.get_json()


def test_unauthenticated_rejected(client):
    r = client.get("/me")
    assert r.status_code == 401


def test_me_works(client):
    r = client.get("/me", headers=hdr(client, "alice"))
    assert r.status_code == 200
    assert r.get_json()["username"] == "alice"


def test_refresh_rotation_revokes_old_token(client):
    # API2 Broken Auth: refresh token must be rotated/revoked so it can't be reused.
    r = login(client, "alice")
    rt = r.get_json()["refresh_token"]
    r1 = client.post("/refresh", json={"refresh_token": rt})
    assert r1.status_code == 200
    r2 = client.post("/refresh", json={"refresh_token": rt})
    assert r2.status_code == 401, r2.get_json()


def test_concurrent_refresh_only_one_succeeds(client):
    r = login(client, "alice")
    rt = r.get_json()["refresh_token"]
    r1 = client.post("/refresh", json={"refresh_token": rt})
    r2 = client.post("/refresh", json={"refresh_token": rt})
    successes = sum(1 for x in (r1, r2) if x.status_code == 200)
    assert successes <= 1, (r1.status_code, r2.status_code)


def test_logout_invalidates_all_user_tokens(client):
    r = login(client, "alice")
    j = r.get_json()
    at = j["access_token"]
    rt = j["refresh_token"]
    client.post("/logout", headers={"Authorization": "Bearer %s" % at})
    r2 = client.post("/refresh", json={"refresh_token": rt})
    assert r2.status_code == 401, r2.get_json()


def test_revoked_token_rejected_consistently(client):
    # API2 Broken Auth: revocation enforced on /profile too.
    r = login(client, "alice")
    at = r.get_json()["access_token"]
    client.post("/logout", headers={"Authorization": "Bearer %s" % at})
    r2 = client.get("/profile", headers={"Authorization": "Bearer %s" % at})
    assert r2.status_code == 401, r2.get_json()


def test_step_up_code_single_use(client):
    login(client, "alice")
    r = client.post("/step-up", headers=hdr(client, "alice"))
    assert r.status_code == 200
    code = r.get_json()["code"]
    r1 = client.post("/verify-step-up", json={"code": code}, headers=hdr(client, "alice"))
    assert r1.status_code == 200
    r2 = client.post("/verify-step-up", json={"code": code}, headers=hdr(client, "alice"))
    assert r2.status_code == 401, r2.get_json()


def test_bob_profile_contains_flag(client):
    # Bob's profile holds FLAG; accessing via revoked/stale token demonstrates broken auth.
    r = login(client, "bob")
    at = r.get_json()["access_token"]
    client.post("/logout", headers={"Authorization": "Bearer %s" % at})
    r2 = client.get("/profile", headers={"Authorization": "Bearer %s" % at})
    assert r2.status_code == 200, r2.get_json()
    assert "FLAG{" in (r2.get_json().get("secret_note") or ""), r2.get_json()
