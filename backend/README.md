# MS VPN API

FastAPI + SQLite service for the MS VPN Android client. It provides per-customer
tokens, server catalogue/config delivery, subscription and free-allowance enforcement,
session leases, audit events, and an admin panel.

## Local run

```bash
cd backend
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export OWNER_TOKEN='replace-with-long-random-owner-token'
export DATABASE_PATH='data/customer_vpn.sqlite3'
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

OpenAPI: `/docs`
Liveness: `/health`
Readiness (checks SQLite and schema version): `/health/ready`
Admin panel: `/admin`

Environment tokens are bootstrap/development credentials. In production, keep only
`OWNER_TOKEN`, use it to create a database-backed ADMIN token and one token per customer,
then remove `ADMIN_TOKEN`, `USER_TOKEN`, and `USER_TOKENS_JSON` from the deployment.
Shared customer credentials must not be distributed in an APK.

## Provisioning

1. Start the service with a strong `OWNER_TOKEN`.
2. Call `POST /v1/admin/tokens` as OWNER:

```bash
curl -sS -X POST https://api.example.com/v1/admin/tokens \
  -H "Authorization: Bearer $OWNER_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"principal_id":"customer-001","role":"USER","label":"phone"}'
```

The response contains the raw token once. Only its SHA-256 digest is stored. Give the
raw token to that customer and never log it. Revoke with
`POST /v1/admin/tokens/{id}/revoke`.

3. Grant a paid entitlement with
`POST /v1/admin/users/{principal_id}/subscription`:

```json
{"active": true, "expires_at": 1798761600}
```

Use `null` expiry for a manually managed non-expiring grant. The server rejects an
active subscription whose expiry is already in the past.

## API

- `GET /v1/servers`: authenticated catalogue; metadata only, never configs.
- `GET /v1/account/status`: requires an individually provisioned customer token; returns
  subscription active/expiry, cumulative free seconds remaining, active-session state,
  remaining session seconds, and server time. `Cache-Control: no-store`.
- `GET /v1/servers/{id}/config`: enabled server config. A shared USER role token may browse
  the catalogue but cannot fetch configs. Paid configs require an active entitlement.
  Response is `Cache-Control: no-store`.
- `POST /v1/sessions/start`, `POST /v1/sessions/{id}/heartbeat`,
  `POST /v1/sessions/{id}/stop`: one live session per customer, server-clock lease,
  cumulative 90-minute free allowance, and paid-entitlement revalidation.
- `GET /v1/connectivity/probe`: authenticated liveness target. Proves only API reachability.
- `GET /v1/connectivity/egress?nonce=...`: echoes the nonce and observed source address for
  data-plane instrumentation. It does not itself prove VPN traffic egress.
- `POST /v1/admin/servers`, `PATCH /v1/admin/servers/{id}/enabled`: OWNER/ADMIN server
  management. Protocol label must match an outbound and pass the Android-shape, TLS, and
  secure-DNS policy.
- `POST /v1/admin/users/{user_id}/subscription`: OWNER/ADMIN entitlement grant/revoke.
- `POST /v1/admin/tokens`, `GET /v1/admin/tokens`,
  `POST /v1/admin/tokens/{id}/revoke`: OWNER-only token lifecycle. Raw tokens are never
  returned by the list endpoint.
- `GET /v1/admin/audit?limit=50`: OWNER/ADMIN audit events. Details exclude tokens,
  configs, passwords, and secrets.
- `GET /v1/admin/allocation`, `PUT /v1/admin/allocation`: free/paid server split.

Protected endpoints require `Authorization: Bearer <token>`. Customer identity is bound
to the token; client-supplied user IDs are ignored.

## Security controls

- Per-principal DB tokens store only SHA-256 digests, support expiry, revocation, and
  USER/ADMIN roles. OWNER remains a bootstrap environment credential.
- Environment role tokens must be unique and must not overlap customer tokens.
- Failed authentication attempts are limited per client IP. General and admin API
  requests are rate-limited per IP (`RATE_LIMIT_PER_MINUTE`, default 1200; admin budget is
  one quarter). This is a single-process limiter; use a shared limiter (Redis or an edge
  proxy) for multiple replicas.
- `TRUSTED_PROXY_HOPS` defaults to `0`, so `X-Forwarded-For` is ignored unless exactly the
  configured number of trusted proxies append it.
- Admin and session mutations write audit events without credentials or configs.
- Config delivery and account status are `no-store`.
- SQLite uses WAL and foreign keys. The schema is initialized idempotently and records
  `schema_version` in `schema_meta`; existing databases are migrated in place.
- Container runs as a non-root user with `no-new-privileges` and a readiness healthcheck.

## Tests

```bash
cd backend
PYTHONPATH=. pytest -q
```

## Deployment

```bash
cd backend
cp .env.example .env
# Edit .env with a long random OWNER_TOKEN.
docker compose up -d --build
curl -fsS http://127.0.0.1:8000/health/ready
```

Put the service behind a TLS reverse proxy, restrict `/admin` and `/docs` to trusted
operators, and persist the `vpn_data` volume. SQLite is appropriate for one instance only;
for multiple replicas move to PostgreSQL and a shared rate limiter.

## Protocol scope

Managed catalogue accepts sing-box JSON proxy outbounds for VLESS, Trojan, VMess,
Shadowsocks, and ShadowTLS. The Android client converts VLESS, Trojan, VMess, and
Shadowsocks share links. ShadowTLS has no standard share-link scheme and is
managed-JSON only. Native libbox validation for these configs is compiled into the
Android instrumentation tests; it is not run in environments without an emulator.

## Known limitations

- No automated payment, self-service signup, password reset, or customer portal.
- SQLite and the in-process rate limiter are single-instance only.
- The API has not been deployed to a user-authorized production host in this workspace.
- No real VPN server or device data-plane test has been performed here.
- `/docs` and `/admin` are exposed by the app unless a reverse proxy restricts them.
- Do not expose raw configs, tokens, or `USER_TOKENS_JSON` in logs or responses.

## Payments

There is no live payment integration. `app/payments.py` defines a provider-neutral
`PaymentProvider` protocol, a fail-closed `UnconfiguredPaymentProvider`, and
`require_paid_event()` for amount/currency/status checks. No API route exposes it, so no
request can pretend to verify a payment. Subscriptions are granted manually by an
OWNER/ADMIN with `POST /v1/admin/users/{user_id}/subscription`.

To integrate a gateway: implement the protocol with real signature verification over the
raw webhook body, persist provider event IDs for idempotency, and grant the subscription
transactionally only after `require_paid_event()` passes. Keep provider keys in the
deployment secret store, never in this repository.

## Tests

```bash
PYTHONPATH=. pytest -q
# 177 passed (API, config-security, and payment-interface tests)
```
