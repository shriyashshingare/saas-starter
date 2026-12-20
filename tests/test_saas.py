import hashlib
import hmac
import json
import os
import time

os.environ["DATABASE_URL"] = "sqlite://"
os.environ["STRIPE_WEBHOOK_SECRET"] = "whsec_test"

from fastapi.testclient import TestClient

from saaskit.api import PLANS, app
from saaskit.security import hash_password, verify_password

c = TestClient(app)
PW = "correct-horse-battery"


def signup(email, org="Acme"):
    r = c.post("/auth/signup", json={"email": email, "name": "A", "password": PW,
                                     "org_name": org})
    assert r.status_code == 201, r.text
    return r.json()["token"], r.json()["org_id"]


def h(t):
    return {"Authorization": f"Bearer {t}"}


def test_password_hashing():
    s = hash_password("pw-1234567890")
    assert s.startswith("scrypt$") and verify_password("pw-1234567890", s)
    assert not verify_password("wrong", s)


def test_signup_login_and_validation():
    signup("owner1@acme.io")
    assert c.post("/auth/signup", json={"email": "owner1@acme.io", "name": "x", "password": PW,
                                        "org_name": "y"}).status_code == 409
    assert c.post("/auth/signup", json={"email": "x@y.io", "name": "x", "password": "short",
                                        "org_name": "y"}).status_code == 422
    assert c.post("/auth/login", json={"email": "owner1@acme.io",
                                       "password": "nope"}).status_code == 401
    t = c.post("/auth/login", json={"email": "OWNER1@acme.io", "password": PW}).json()["token"]
    assert c.get("/me", headers=h(t)).json()["orgs"][0]["role"] == "owner"
    assert c.get("/me", headers=h("garbage")).status_code == 401


def test_tenant_isolation():
    ta, oa = signup("a@tenant-a.io", "A")
    tb, ob = signup("b@tenant-b.io", "B")
    assert c.get(f"/orgs/{oa}/members", headers=h(tb)).status_code == 404
    assert c.post(f"/orgs/{oa}/api-keys", json={"name": "x"}, headers=h(tb)).status_code == 404


def test_invite_roles_and_seat_limit():
    t, o = signup("boss@seats.io", "Seats")
    inv = c.post(f"/orgs/{o}/invitations", json={"email": "m1@seats.io", "role": "member"},
                 headers=h(t)).json()["invite_token"]
    tm = c.post("/invitations/accept", json={"token": inv, "name": "M", "password": PW}
                ).json()["token"]
    assert c.post("/invitations/accept", json={"token": inv, "name": "M", "password": PW}
                  ).status_code == 400  # single use
    assert c.post(f"/orgs/{o}/api-keys", json={"name": "k"}, headers=h(tm)).status_code == 403
    assert len(c.get(f"/orgs/{o}/members", headers=h(tm)).json()) == 2
    c.post(f"/orgs/{o}/invitations", json={"email": "m2@seats.io", "role": "member"},
           headers=h(t))
    inv3 = c.post(f"/orgs/{o}/invitations", json={"email": "m3@seats.io", "role": "member"},
                  headers=h(t)).json()["invite_token"]
    c.post("/invitations/accept", json={"token": inv3, "name": "M3", "password": PW})
    r = c.post(f"/orgs/{o}/invitations", json={"email": "m4@seats.io", "role": "member"},
               headers=h(t))
    assert r.status_code == 402 and PLANS["free"]["seats"] == 3


def test_api_keys_metering_and_revocation(monkeypatch):
    t, o = signup("dev@keys.io", "Keys")
    k = c.post(f"/orgs/{o}/api-keys", json={"name": "prod"}, headers=h(t)).json()
    assert k["key"].startswith("sk_live_")
    assert "key" not in c.get(f"/orgs/{o}/api-keys", headers=h(t)).json()[0]
    assert c.get("/v1/ping", headers={"x-api-key": k["key"]}).json()["org"] == "Keys"
    assert c.get(f"/orgs/{o}/usage", headers=h(t)).json()["calls"] == 1
    monkeypatch.setitem(PLANS["free"], "api_calls", 1)
    assert c.get("/v1/ping", headers={"x-api-key": k["key"]}).status_code == 429
    monkeypatch.setitem(PLANS["free"], "api_calls", 1000)
    assert c.delete(f"/orgs/{o}/api-keys/{k['id']}", headers=h(t)).status_code == 204
    assert c.get("/v1/ping", headers={"x-api-key": k["key"]}).status_code == 401


def stripe_post(event: dict, secret="whsec_test"):
    body = json.dumps(event).encode()
    ts = int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return c.post("/webhooks/stripe", content=body,
                  headers={"stripe-signature": f"t={ts},v1={sig}"})


def test_stripe_webhook_upgrades_and_downgrades():
    t, o = signup("cfo@billing.io", "Billing")
    c.post(f"/orgs/{o}/billing/link-customer", params={"customer_id": "cus_123"}, headers=h(t))
    sub = {"customer": "cus_123", "status": "active",
           "items": {"data": [{"price": {"id": "price_pro"}}]}}
    assert stripe_post({"type": "customer.subscription.updated",
                        "data": {"object": sub}}).json()["plan"] == "pro"
    assert stripe_post({"type": "x", "data": {"object": sub}}, secret="wrong").status_code == 400
    assert stripe_post({"type": "customer.subscription.deleted",
                        "data": {"object": sub}}).json()["plan"] == "free"
