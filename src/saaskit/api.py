"""HTTP API. Every org-scoped route checks membership and role (tenant isolation)."""
from __future__ import annotations

import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .db import ApiKey, Invitation, Membership, Org, Usage, User, get_db, role_of, utcnow
from .security import (
    create_token,
    decode_token,
    hash_password,
    new_api_key,
    new_invite_token,
    sha256,
    verify_password,
    verify_stripe_signature,
)

PLANS = {"free": {"seats": 3, "api_calls": 1_000, "api_keys": 2},
         "pro": {"seats": 20, "api_calls": 100_000, "api_keys": 20},
         "enterprise": {"seats": 10_000, "api_calls": 10_000_000, "api_keys": 1_000}}
RANK = {"member": 1, "admin": 2, "owner": 3}
PRICE_TO_PLAN = json.loads(os.getenv("STRIPE_PRICE_PLANS", '{"price_pro": "pro", '
                                     '"price_ent": "enterprise"}'))

app = FastAPI(title="SaaS Starter", version="1.0.0")
DB = Annotated[Session, Depends(get_db)]


# ---------- schemas ----------
class SignupIn(BaseModel):
    email: EmailStr
    name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    org_name: str = Field(min_length=1, max_length=120)


class LoginIn(BaseModel):
    email: EmailStr
    password: str


class InviteIn(BaseModel):
    email: EmailStr
    role: str = Field(pattern="^(admin|member)$")


class AcceptIn(BaseModel):
    token: str
    name: str = Field(min_length=1)
    password: str = Field(min_length=10)


class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)


# ---------- auth dependencies ----------
def current_user(db: DB, authorization: str = Header("")) -> User:
    uid = decode_token(authorization.removeprefix("Bearer ").strip())
    user = db.get(User, uid) if uid else None
    if not user:
        raise HTTPException(401, "invalid or expired token")
    return user


CurrentUser = Annotated[User, Depends(current_user)]


def require(min_role: str):
    def dep(org_id: int, user: CurrentUser, db: DB) -> Org:
        role = role_of(db, user.id, org_id)
        if role is None:
            raise HTTPException(404, "organisation not found")  # don't leak existence
        if RANK[role] < RANK[min_role]:
            raise HTTPException(403, f"requires {min_role}")
        return db.get(Org, org_id)
    return dep


def org_from_api_key(db: DB, x_api_key: str = Header("")) -> Org:
    k = db.scalar(select(ApiKey).where(ApiKey.key_hash == sha256(x_api_key),
                                       ApiKey.revoked == 0))
    if not k:
        raise HTTPException(401, "invalid API key")
    k.last_used = utcnow()
    org = db.get(Org, k.org_id)
    period = utcnow().strftime("%Y-%m")
    u = db.scalar(select(Usage).where(Usage.org_id == org.id, Usage.period == period))
    if not u:
        u = Usage(org_id=org.id, period=period, calls=0)
        db.add(u)
    if u.calls >= PLANS[org.plan]["api_calls"]:
        raise HTTPException(429, "monthly API quota exceeded, upgrade your plan")
    u.calls += 1
    db.commit()
    return org


# ---------- routes ----------
@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/auth/signup", status_code=201)
def signup(body: SignupIn, db: DB) -> dict:
    if db.scalar(select(User).where(User.email == body.email.lower())):
        raise HTTPException(409, "email already registered")
    u = User(email=body.email.lower(), name=body.name, password_hash=hash_password(body.password))
    org = Org(name=body.org_name)
    db.add_all([u, org])
    db.flush()
    db.add(Membership(user_id=u.id, org_id=org.id, role="owner"))
    db.commit()
    return {"token": create_token(u.id), "org_id": org.id}


@app.post("/auth/login")
def login(body: LoginIn, db: DB) -> dict:
    u = db.scalar(select(User).where(User.email == body.email.lower()))
    if not u or not verify_password(body.password, u.password_hash):
        raise HTTPException(401, "invalid credentials")
    return {"token": create_token(u.id)}


@app.get("/me")
def me(user: CurrentUser, db: DB) -> dict:
    rows = db.execute(select(Org, Membership.role).join(Membership, Membership.org_id == Org.id)
                      .where(Membership.user_id == user.id)).all()
    return {"email": user.email, "name": user.name,
            "orgs": [{"id": o.id, "name": o.name, "plan": o.plan, "role": r} for o, r in rows]}


@app.get("/orgs/{org_id}/members")
def members(org: Annotated[Org, Depends(require("member"))], db: DB) -> list[dict]:
    rows = db.execute(select(User, Membership.role).join(Membership, Membership.user_id == User.id)
                      .where(Membership.org_id == org.id)).all()
    return [{"email": u.email, "name": u.name, "role": r} for u, r in rows]


@app.post("/orgs/{org_id}/invitations", status_code=201)
def invite(body: InviteIn, org: Annotated[Org, Depends(require("admin"))], db: DB) -> dict:
    seats = db.scalar(select(func.count()).select_from(Membership)
                      .where(Membership.org_id == org.id))
    if seats >= PLANS[org.plan]["seats"]:
        raise HTTPException(402, f"{org.plan} plan allows {PLANS[org.plan]['seats']} seats")
    token, h = new_invite_token()
    db.add(Invitation(org_id=org.id, email=body.email.lower(), role=body.role, token_hash=h,
                      expires_at=utcnow() + timedelta(days=7)))
    db.commit()
    # In production this token is emailed; it is returned here for the demo/tests.
    return {"invite_token": token, "expires_in_days": 7}


@app.post("/invitations/accept")
def accept(body: AcceptIn, db: DB) -> dict:
    inv = db.scalar(select(Invitation).where(Invitation.token_hash == sha256(body.token)))
    exp = inv.expires_at.replace(tzinfo=utcnow().tzinfo) if inv else None
    if not inv or inv.accepted or exp < utcnow():
        raise HTTPException(400, "invalid or expired invitation")
    u = db.scalar(select(User).where(User.email == inv.email))
    if not u:
        u = User(email=inv.email, name=body.name, password_hash=hash_password(body.password))
        db.add(u)
        db.flush()
    db.add(Membership(user_id=u.id, org_id=inv.org_id, role=inv.role))
    inv.accepted = 1
    db.commit()
    return {"token": create_token(u.id), "org_id": inv.org_id}


@app.post("/orgs/{org_id}/api-keys", status_code=201)
def create_key(body: KeyIn, org: Annotated[Org, Depends(require("admin"))], db: DB) -> dict:
    n = db.scalar(select(func.count()).select_from(ApiKey)
                  .where(ApiKey.org_id == org.id, ApiKey.revoked == 0))
    if n >= PLANS[org.plan]["api_keys"]:
        raise HTTPException(402, "API key limit reached for plan")
    raw, prefix, h = new_api_key()
    k = ApiKey(org_id=org.id, name=body.name, prefix=prefix, key_hash=h)
    db.add(k)
    db.commit()
    return {"id": k.id, "key": raw, "prefix": prefix, "note": "store this key now; "
            "it will not be shown again"}


@app.get("/orgs/{org_id}/api-keys")
def list_keys(org: Annotated[Org, Depends(require("admin"))], db: DB) -> list[dict]:
    return [{"id": k.id, "name": k.name, "prefix": k.prefix, "revoked": bool(k.revoked)}
            for k in db.scalars(select(ApiKey).where(ApiKey.org_id == org.id))]


@app.delete("/orgs/{org_id}/api-keys/{key_id}", status_code=204)
def revoke_key(key_id: int, org: Annotated[Org, Depends(require("admin"))], db: DB) -> None:
    k = db.get(ApiKey, key_id)
    if not k or k.org_id != org.id:
        raise HTTPException(404, "key not found")
    k.revoked = 1
    db.commit()


@app.get("/orgs/{org_id}/usage")
def usage(org: Annotated[Org, Depends(require("member"))], db: DB) -> dict:
    period = utcnow().strftime("%Y-%m")
    u = db.scalar(select(Usage).where(Usage.org_id == org.id, Usage.period == period))
    return {"plan": org.plan, "period": period, "calls": u.calls if u else 0,
            "limit": PLANS[org.plan]["api_calls"]}


@app.get("/v1/ping")
def public_api(org: Annotated[Org, Depends(org_from_api_key)]) -> dict:
    """Example metered endpoint for customers' API keys."""
    return {"pong": True, "org": org.name}


@app.post("/orgs/{org_id}/billing/link-customer")
def link_customer(customer_id: str, org: Annotated[Org, Depends(require("owner"))],
                  db: DB) -> dict:
    org.stripe_customer_id = customer_id
    db.commit()
    return {"ok": True}


@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request, db: DB,
                         stripe_signature: str = Header("")) -> dict:
    payload = await request.body()
    secret = os.getenv("STRIPE_WEBHOOK_SECRET", "")
    if not secret or not verify_stripe_signature(payload, stripe_signature, secret):
        raise HTTPException(400, "bad signature")
    event = json.loads(payload)
    obj = event["data"]["object"]
    org = db.scalar(select(Org).where(Org.stripe_customer_id == obj.get("customer")))
    if not org:
        return {"ignored": True}
    if event["type"] in ("customer.subscription.created", "customer.subscription.updated"):
        price = obj["items"]["data"][0]["price"]["id"]
        org.plan = PRICE_TO_PLAN.get(price, org.plan) if obj["status"] in (
            "active", "trialing") else "free"
    elif event["type"] == "customer.subscription.deleted":
        org.plan = "free"
    db.commit()
    return {"org_id": org.id, "plan": org.plan}


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return (Path(__file__).parent / "dashboard.html").read_text()
