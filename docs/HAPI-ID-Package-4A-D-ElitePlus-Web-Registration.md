# Package 4A-D — `eliteplus-web` link-only registration

Tenant `eliteplus-sports` (`e550fc5d-bde2-4ce5-9b0b-a085ce0b4209`, reused, never created or modified). Member app: https://elitesports.ai (Base44 `6a89a92c780c9ffa5ba886bc`).

## Model
The account-linking join (`ApplicationAccountLinks`) needs `applications` + `oidc_clients(client_id, application_id, status='active')`. It reads no redirect URI and no secret. So the client is registered **link-only**: `redirect_uris = []`, SUSPENDED, no Base44 SSO callback, `authorization_code`/PKCE/`client_secret_basic` metadata only. Verified on disposable PostgreSQL with the real server: a suspended client with empty `redirect_uris` loads, `/health/ready` is 200, other clients behave identically, and `eliteplus-web` is "Unknown client" at `/authorize`.

## Secret
`oidc_clients.client_secret` is NOT NULL. The script stores the scrypt hash of 48 random bytes generated in memory and discarded: no plaintext exists, nothing to custody, never printed. A usable secret is only needed if the client is ever activated for OAuth (separate approval).

## Script
`node scripts/register-eliteplus-web.mjs` prints the fixed plan (no DB access). `--execute` requires the `HAPI_APP_PROVISIONING_*` target guard. One transaction: verify tenant; insert application if absent; insert suspended client if absent; create `registry_provisioning_audit` if absent and append one row only when something was created; refuse any difference. Reruns are no-ops. Activation remains `activate-eliteplus-web.mjs` (not part of this package).

## Rollback (nothing references the rows; verify zero links first)
```sql
BEGIN;
SELECT count(*) FROM application_account_links WHERE application_id = :app_id;  -- must be 0
DELETE FROM oidc_clients WHERE client_id='eliteplus-web' AND application_id=:app_id AND status='suspended';
DELETE FROM applications WHERE id=:app_id AND slug='eliteplus-web';
COMMIT;
```
The audit row is retained.
