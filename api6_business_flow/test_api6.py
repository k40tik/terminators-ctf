import os
os.environ["API6_DB"] = "/tmp/opencode/api6_test.db"
os.environ["API6_FLAG"] = "FLAG{business_flow_abuse_test}"

import pytest
from app import app, init_db


@pytest.fixture
def client():
    path = os.environ["API6_DB"]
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


def seed_ids(client):
    with app.app_context():
        from app import get_db
        d = get_db()
        e = d.execute("SELECT id FROM events WHERE name = 'Conference 2026'").fetchone()["id"]
        s01 = d.execute("SELECT id FROM seats WHERE seat_label = 'S01' AND event_id = ?", (e,)).fetchone()["id"]
        pc = d.execute("SELECT code FROM promo_codes WHERE code = 'SAVE20'").fetchone()["code"]
        return {"e": e, "s01": s01, "pc": pc}


def test_register_and_login(client):
    r = register(client, "newuser", "password")
    assert r.status_code == 201, r.get_json()
    r2 = login(client, "newuser", "password")
    assert r2.status_code == 200
    assert "access_token" in r2.get_json()


def test_unauthenticated_rejected(client):
    r = client.post("/holds", json={"event_id": "e", "seat_id": "s"})
    assert r.status_code == 401


def test_hold_seat_success(client):
    i = seed_ids(client)
    r = client.post("/holds", json={"event_id": i["e"], "seat_id": i["s01"]}, headers=hdr(client, "buyer_a"))
    assert r.status_code == 201, r.get_json()


def test_double_hold_same_seat_is_conflict(client):
    # API6: held seat must not be holdable by another user.
    i = seed_ids(client)
    r1 = client.post("/holds", json={"event_id": i["e"], "seat_id": i["s01"]}, headers=hdr(client, "buyer_a"))
    assert r1.status_code == 201
    r2 = client.post("/holds", json={"event_id": i["e"], "seat_id": i["s01"]}, headers=hdr(client, "buyer_b"))
    assert r2.status_code == 409, r2.get_json()


def test_confirm_without_active_hold_is_conflict(client):
    # API6: confirm must require a prior active hold.
    i = seed_ids(client)
    r = client.post("/confirm", json={"event_id": i["e"], "seat_id": i["s01"]}, headers=hdr(client, "buyer_a"))
    assert r.status_code == 409, r.get_json()


def test_release_without_hold_is_conflict(client):
    # API6: release must require a prior hold/reservation.
    i = seed_ids(client)
    r = client.post("/release", json={"event_id": i["e"], "seat_id": i["s01"]}, headers=hdr(client, "buyer_a"))
    assert r.status_code == 409, r.get_json()


def test_promo_enforces_max_uses(client):
    # API6: promo must not be usable beyond max_uses.
    i = seed_ids(client)
    results = []
    for _ in range(4):
        r = client.post("/promo", json={"event_id": i["e"], "code": i["pc"]}, headers=hdr(client, "buyer_a"))
        results.append(r.status_code)
    assert results[:3] == [200, 200, 200], results
    assert results[3] == 403, results
