# HAPI ID E1D — Base44 sandbox client `eliteplus-sso-sandbox`

Status: prepared locally. Nothing is provisioned, activated, deployed or set in production.

## Client
Profile `eliteplus-sso-sandbox` in `scripts/eliteplus-client-profiles.mjs`: confidential, `client_secret_basic`, authorization_code only, PKCE required, scopes `openid email profile`, no refresh grant, created `suspended`, one callback fixed in code (no override):
`https://app.base44.com/api/apps/6b0f0f1bb6e7a0bee2a8a8d5/auth/sso/callback`
The operator confirms this against Base44's app-level SSO settings before provisioning.

It is a separate application (slug `eliteplus-sso-sandbox`, key `ELITEPLUS_SSO_SANDBOX`, own UUID) in the `eliteplus-sports` tenant. The `eliteplus-web` client is never read for change or modified; provisioning refuses any difference in existing rows.

## Server-enforced test lease

The sandbox client is denied unless it is active and has an enabled, single-email
application grant for its registered tenant. Set `HAPI_SSO_SANDBOX_STARTS_AT` to
the UTC instant activation preparation starts and `HAPI_SSO_SANDBOX_EXPIRES_AT`
to a fixed UTC instant no more than 25 minutes later. Both use ISO 8601 UTC
(`YYYY-MM-DDTHH:mm:ss[.sss]Z`). Missing, invalid, future-starting, overlong, or
expired leases fail closed. Changing a lease invalidates its outstanding
interactions, authorization codes and sandbox UserInfo access tokens.

Deploy the reviewed guard with the sandbox suspended and lease unset first; verify
all traffic is on the guarded revision before activation. With separate approval,
record the start and deadline, configure the one-email grant and fixed lease, and
wait for the guarded deployment to become healthy. Activate only the sandbox,
verify the grant, client, PKCE S256 authorization probe and remaining time. Report
open only if at least 15 minutes remain; otherwise suspend and remove the grant.
Never extend an existing lease automatically. On explicit completion or expiry,
suspend the client, remove the grant, revoke relevant sessions and verify health
and B3. A local watchdog is cleanup assistance, not the expiration enforcement.
The deadline blocks new sandbox authorization codes, token responses and UserInfo;
it does not itself revoke previously issued JWTs. Before rolling back to a revision
without the guard, suspend the sandbox and remove the grant; never roll back while
the sandbox is active.

The sandbox uses the interactive email flow only. Direct client-authenticated
email/registration APIs and the alternate provider are unavailable to this client.
Sandbox access tokens are accepted only by UserInfo; other bearer APIs reject them.
No other client is subject to the lease.

## Historical provisioning plan (not the B4A activation procedure)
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
