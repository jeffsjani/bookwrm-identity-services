# HAPI ID E1D — Base44 sandbox client `eliteplus-sso-sandbox`

Status: prepared locally. Nothing is provisioned, activated, deployed or set in production.

## Client
Profile `eliteplus-sso-sandbox` in `scripts/eliteplus-client-profiles.mjs`: confidential, `client_secret_basic`, authorization_code only, PKCE required, scopes `openid email profile`, no refresh grant, created `suspended`, one callback fixed in code (no override):
`https://app.base44.com/api/apps/6b0f0f1bb6e7a0bee2a8a8d5/auth/sso/callback`
The operator confirms this against Base44's app-level SSO settings before provisioning.

It is a separate application (slug `eliteplus-sso-sandbox`, key `ELITEPLUS_SSO_SANDBOX`, own UUID) in the `eliteplus-sports` tenant. The `eliteplus-web` client is never read for change or modified; provisioning refuses any difference in existing rows.

## Deployment plan (each step separately approved)
1. Merge PR #4 (deploys `release/hapi-id-production`). Additive: env parsing, registration audit writes, scripts that do not run at deploy. Rollback: revert the merge; the variable below is then ignored-safe to remove first.
2. Set `HAPI_EMAIL_APPLICATION_ALLOWLISTS=[{"applicationId":"<sandbox app uuid>","tenantId":"<tenant uuid>","emails":["<approved test address>"],"enabled":true}]` on `bookwrm-identity-services`. Pilot variables unchanged. A malformed value fails startup, so validate it with the plan-only parser first.
3. Provision while suspended: plan-only `node scripts/provision-eliteplus-web.mjs --profile eliteplus-sso-sandbox --tenant-id <uuid> --application-id <uuid>`; then `--execute` with the `HAPI_APP_PROVISIONING_*` target variables and the secret on stdin. Verify `/authorize` is rejected while suspended.
4. Secret: generate 48 random bytes (base64url) in a vault; pipe to the provisioner stdin; paste into Base44's SSO secret field by the operator. Never chat, logs or the repo. Destroy the vault copy after both are set.
5. Activate (separate approval): `HAPI_APP_ACTIVATION_ACKNOWLEDGED=ACTIVATE_eliteplus-sso-sandbox node scripts/activate-eliteplus-web.mjs --profile eliteplus-sso-sandbox --application-id <uuid>`. Only allowlisted addresses can obtain an OTP.
6. Disable immediately: set the client `suspended` (one-row update, `UPDATE oidc_clients SET status='suspended' WHERE client_id='eliteplus-sso-sandbox'`), set the grant `enabled:false` or remove it, delete the secret in Base44, rotate before any reuse.

## Risks
- Base44 may match existing users by email rather than `sub`; use a test address that matches no Elite+ member.
- Same tenant as `eliteplus-web`: isolation is by application and allowlist grant, not tenant.
- Email matching is exact and case-sensitive in the local part.
- No durable provisioning audit exists yet (review-only draft only).
