# HAPI ID E1C — Elite+ (`eliteplus-web`) provisioning and restricted integration

Status: local development only. Nothing here is applied to production. Merging this branch deploys `release/hapi-id-production`; provisioning itself is a separate operator action.

## Ownership
Elite+ gets its own tenant (`eliteplus-sports`) and application (`eliteplus-web`, key `ELITEPLUS`). The Bookwrm tenant owns `base44-web`; the HAPI Pilot tenant owns the retired certification client. Tenant and application UUIDs are passed explicitly by the operator.

## Client (fixed in `scripts/provision-eliteplus-web.mjs`)
confidential, `client_secret_basic`, authorization_code only, `response_types=["code"]`, PKCE required (S256 is platform-wide), scopes `openid email profile`, no refresh grant, one redirect URI:
`https://app.base44.com/api/apps/6a89a92c780c9ffa5ba886bc/auth/sso/callback`. Created `suspended`.

## Procedure (each step needs separate written approval)
1. Plan only: `node scripts/provision-eliteplus-web.mjs --tenant-id <uuid> --application-id <uuid>` (no database access).
2. Provision (creates records, client stays suspended): set `HAPI_APP_PROVISIONING_ACKNOWLEDGED=true`, `HAPI_APP_PROVISIONING_TARGET`, `OIDC_ISSUER`, `DATABASE_URL`, `HAPI_APP_PROVISIONING_DATABASE_{HOST,PORT,NAME,SCHEMA}`; pass the 48-byte base64url secret on stdin from the vault, then `--execute`. Re-running is a no-op; any difference refuses.
3. Verify: `/authorize` for `eliteplus-web` is rejected while suspended.
4. Email OTP eligibility (global production variable, separate approval): add `HAPI_EMAIL_APPLICATION_ALLOWLISTS` = `[{"applicationId":"<uuid>","tenantId":"<uuid>","emails":["<approved test address>"],"enabled":true}]`. Pilot variables stay unchanged. Set `enabled:false` or remove the entry to suspend OTP for the application independently. Emails match exactly as normalized (local part is case-sensitive, as for the pilot).
5. Activate (separate approval): `HAPI_APP_ACTIVATION_ACKNOWLEDGED=ACTIVATE_eliteplus-web node scripts/activate-eliteplus-web.mjs --application-id <uuid>` plus the same target variables. Updates exactly one suspended row or aborts.
6. Suspend again (rollback): `UPDATE oidc_clients SET status='suspended' WHERE client_id='eliteplus-web'` (one row), effective immediately.

## OTP eligibility policy
Unchanged pilot pair first; otherwise a grant must match application id, tenant id and exact email, and be enabled. Unknown applications, other tenants and unlisted emails get `PILOT_ACCESS_DENIED` before any challenge, OTP or identity exists. Rejections and registration-mode starts are now written to `email_authentication_audit` (no schema change; outcome codes only, no addresses).

## Integration contract
Issuer `https://id.hapiinc.com`; discovery `/.well-known/openid-configuration`; endpoints `/authorize`, `/token`, `/jwks`, `/userinfo`. Claims: `sub` (stable HAPI subject), `email`, `email_verified`, `name`, `given_name`, `family_name`, `preferred_username`. No refresh tokens, no RP-initiated logout endpoint is advertised: ending an Elite+ session does not end the HAPI session. HAPI ID authenticates the member; HAPI Commerce decides subscription entitlements.

## Account-linking risk (open)
Base44 reportedly selects an existing user by email, not by `sub`. HAPI cannot prevent that from its side. Until Base44 provides a verified provider-subject binding, use only an isolated test app or context with an authorized identity that matches no existing member; do not roll out publicly or migrate existing accounts.

## Not done
No durable provisioning-audit table is applied; a review-only draft is in `docs/proposed-migrations/application-provisioning-audit.sql`.
