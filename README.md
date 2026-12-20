# SaaS Starter

A multi-tenant SaaS backend with the parts every B2B product needs on day one: **auth, organisations, roles, invitations, API keys, plan limits, usage metering and Stripe subscription webhooks**, all with tests. It includes a small dashboard and is ready to sit behind a React or Next.js front end.

## Features
| Area | Implementation |
|---|---|
| Auth | Email + password (stdlib **scrypt**), JWT access tokens (HS256, expiry) |
| Multi-tenancy | Organisations, memberships, roles `owner > admin > member`. Every org route checks membership and returns **404 (not 403)** to non-members so org IDs can't be enumerated |
| Invitations | Single-use, hashed, 7-day expiring tokens. Seat limits enforced per plan (402) |
| API keys | `sk_live_…` shown **once**. Only a SHA-256 hash and a display prefix are stored. Revocable |
| Metering | Per-org monthly call counter. 429 once the plan quota is reached |
| Billing | Stripe webhook with signature verification (`t=…,v1=…`, 5-minute tolerance), mapping price → plan on create, update and delete. A failed or cancelled subscription drops to free |
| Plans | `free / pro / enterprise` with seats, API calls and key limits in one dict |

## Quick start
```bash
pip install -e ".[dev]"
JWT_SECRET=change-me STRIPE_WEBHOOK_SECRET=whsec_... uvicorn saaskit.api:app --reload
# open http://localhost:8000 for the dashboard, or /docs for OpenAPI
```

## Key endpoints
`POST /auth/signup` · `POST /auth/login` · `GET /me` · `GET /orgs/{id}/members` · `POST /orgs/{id}/invitations` · `POST /invitations/accept` · `POST|GET|DELETE /orgs/{id}/api-keys` · `GET /orgs/{id}/usage` · `GET /v1/ping` (metered, `x-api-key`) · `POST /webhooks/stripe`

## Configuration
`DATABASE_URL` (SQLite or Postgres) · `JWT_SECRET` · `TOKEN_TTL_MIN` · `STRIPE_WEBHOOK_SECRET` · `STRIPE_PRICE_PLANS='{"price_123":"pro"}'`

## Tests
`pytest -q` runs 6 tests: hashing, signup/login validation, **cross-tenant isolation**, the role matrix, single-use invites, seat limits, show-once keys, metering, revocation and Stripe upgrade, bad signature and downgrade.
