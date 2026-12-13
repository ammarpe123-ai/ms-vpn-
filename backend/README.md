# Customer VPN API (MVP scaffold)

FastAPI + SQLite starter service for the Android client.

## Run locally

```bash
cd backend
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export OWNER_TOKEN='replace-with-owner-secret'
export ADMIN_TOKEN='replace-with-admin-secret'
export USER_TOKEN='replace-with-catalogue-user-secret'
# JSON object: bearer token -> immutable internal user ID
export USER_TOKENS_JSON='{"replace-with-individual-user-token":"user-001"}'
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

OpenAPI docs: `/docs`; health: `/health`.

## API

- `GET /v1/servers`: authenticated catalogue; returns metadata only, never raw configs.
- `GET /v1/servers/{id}/config`: authenticated retrieval of an enabled server config. Free server configs are available to authenticated users; paid server configs require an active server-side customer entitlement. Responses carry `Cache-Control: no-store` and `Pragma: no-cache`, and the visibility/entitlement decision is read in one transaction.
- `GET /v1/admin/servers`: OWNER/ADMIN only; lists every server including disabled ones so the admin panel can re-enable them.
- `POST /v1/admin/servers`: OWNER/ADMIN only; add a server config.
- `PATCH /v1/admin/servers/{id}/enabled?enabled=true|false`: OWNER/ADMIN only.
- `POST /v1/admin/users/{user_id}/subscription`: OWNER/ADMIN only; grant or revoke a customer's paid entitlement with optional Unix expiry.
- `POST /v1/sessions/start`: starts or resumes one active user session. Active paid subscribers receive a session that is not charged against the free allowance.
- `POST /v1/sessions/{id}/heartbeat`: checks the server-clock 90-minute cumulative free allowance, or revalidates the paid entitlement for a subscriber session.
- `POST /v1/sessions/{id}/stop`: closes the active session.

Protected endpoints require `Authorization: Bearer <token>`.
Session endpoints derive the internal user identity from `USER_TOKENS_JSON`; they do not trust `X-User-Id`.
Each user must receive an individually provisioned bearer token. Tokens present in `USER_TOKENS_JSON` are accepted as USER credentials for the catalogue and config endpoints as well as session endpoints; they do not need to be duplicated in `USER_TOKEN`. Do not put a shared USER token in a distributed APK.

## Important MVP limitations

- OWNER, ADMIN, and catalogue USER role credentials are still static environment secrets. Use a proper account system, hashed credential storage, rotation, revocation, and short-lived access tokens before production.
- `USER_TOKENS_JSON` is a development provisioning mechanism, not a complete customer account lifecycle. Keep it outside source control and never log it.
- SQLite is suitable only for development/single-instance evaluation. Use managed PostgreSQL and migrations for production.
- Android now starts a server session before launching a managed free-server tunnel, heartbeats every 30 seconds, and closes the session on user disconnect or VPN revocation. Three consecutive heartbeat failures stop the managed tunnel (fail-closed). This still requires device testing against a deployed HTTPS API.
- Paid-server entitlement checks and manual admin grants are implemented in the MVP API; automated payment processing, customer account lifecycle, entitlement audit history, and production-grade rate limiting are not implemented.
- Manually imported subscription links do not use the managed API session lifecycle; server-side trial enforcement applies only to managed servers selected from the API catalogue.
- **Bandwidth quota is not enforced.** The backend enforces server-clock session time, one active session, and paid entitlement. It does not count or cap transferred bytes, so a valid session has unlimited bandwidth. Enforcing a real quota requires proxy/server dataplane accounting and is not implemented.
- The admin panel lists disabled servers and can re-enable them. Free/paid classification is derived from the allocation policy; the create form and API do not accept a client-selected classification.
- Never expose the `config` field through user-facing API responses or logs.
- The current service has not yet been verified with a real deployed HTTPS endpoint and a working customer VPN configuration.
