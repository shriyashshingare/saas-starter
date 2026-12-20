# Case Study — SaaS Starter

**Upwork job type:** SaaS MVP development / backend API / Stripe integration
**Typical brief:** "Build the backend for our B2B SaaS: teams and roles, invites, API keys for customers, and Stripe subscriptions."

## Problem
Founders burn their first month (and budget) rebuilding auth, teams, billing and API keys, and they often get the security details wrong: plaintext keys, guessable invites, cross-tenant data leaks.

## Solution
A production-shaped multi-tenant backend where those foundations already work and are tested, so the product's real features can start in week one.

## Engineering highlights
- **Tenant isolation by construction:** a single `require(role)` dependency guards every org route, and non-members get 404 so IDs can't be enumerated.
- **Secrets done right:** scrypt password hashing, API keys and invite tokens stored only as hashes, keys shown once.
- **Stripe webhook verification** written from the documented signature scheme, with replay tolerance and plan mapping. Downgrade on cancellation is tested.
- Plan limits (seats, quota, keys) return proper 402/429 codes that a front end can turn into upgrade prompts.

## Demo results
- 6 automated tests covering the security-critical paths: cross-tenant access, role escalation, invite reuse, quota exhaustion, revoked keys and forged webhooks.

## Stack
Python, FastAPI, SQLAlchemy 2.0, Pydantic, python-jose (JWT), Stripe webhooks, SQLite/Postgres, Docker, GitHub Actions
