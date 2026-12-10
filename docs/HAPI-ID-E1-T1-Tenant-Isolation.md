# HAPI ID E1-T1 Tenant Isolation

This change scopes the Elite+ ownership-proof ceremony to tenant
`e550fc5d-bde2-4ce5-9b0b-a085ce0b4209`, application
`3e30e60d-b8c8-4b02-ab22-978f9785c0fc`, and client `eliteplus-web`. It does not
activate the client or the global account-linking API.

`HAPI_ELITEPLUS_ALLOWED_SUBJECT_ID` is a separate, mandatory, single HAPI identity
subject UUID when the Elite+ bridge is configured. An absent, malformed, or
multiple-value allowlist fails startup. If the bridge is entirely unconfigured,
it stays disabled. The allowlist is not a Base44 user ID, email, or
browser-supplied claim. The active subject and the approved tenant, application,
and client are rechecked before a proof exchange and an idempotent result. The
atomic link insertion checks the same tenant relationship and locks the relevant
registry rows; ownership-proof evidence is required for this scoped repository.
After recovery-intent reservation, the production-scoped ceremony reacquires and
holds shared PostgreSQL locks on the subject, application, tenant, and client
through the bridge request. A revocation that commits before the lock is acquired
prevents the exchange; a later revocation waits for the request to finish. The
bridge transport has a 10-second timeout, so operators must account for the
resulting temporary contention and possible retry after a transport or database
failure. Fence connection acquisition and lock waits are limited to two seconds;
database statements have a four-second server limit and a five-second client
query limit.

Recovery stores the original transaction timestamps in additive database columns.
Older intents without those timestamps cannot be recovered. The first exchange
may be attempted without knowing the proof expiry; if it fails before a signed
expiry is received, the same proof is not retried. Start a new transaction and
obtain a new proof instead. Once a signed expiry is known, retries are refused at
or after that expiry. This deliberately favors fail-closed behavior over retrying
an ambiguously consumed proof with an unknown lifetime.
Each outbound retry consumes its prior verified retry authorization; another
retry requires a new verified response and cannot extend the prior signed expiry.

This allowlist limits the Elite+ ownership-proof ceremony, not other routes behind
the global `HAPI_ACCOUNT_LINKING_API_ENABLED` flag or other OAuth functionality.
It does not independently restrict a separate direct Base44 exchange harness.
The request/response fields, HKDF/HMAC implementation, replay protocol, and
Base44 endpoint are unchanged.

## Restricted ownership pilot

Keep `HAPI_ACCOUNT_LINKING_API_ENABLED` and `HAPI_PERSISTENT_SESSIONS_ENABLED`
off. With `HAPI_ELITEPLUS_OWNERSHIP_PILOT_ENABLED` on, the production issuer
opens only `POST /account/application-links/start` and `POST
/account/application-links/complete` for the allowlisted subject's recent
`eliteplus-web` email-authenticated session. Both require the canonical browser
origin and the CSRF cookie bound to that session. Sign-in-method management,
reauthentication, provider linking/unlinking, and provider-link callbacks still
require the global flag. These checks run in the application, not at the edge.

The pilot reuses the existing Email OTP interaction but does not register an
identity, continue an earlier session, issue an OAuth code, or call the Base44
SSO redirect. It issues the existing session and CSRF cookies only for the
approved subject and rejects token redemption for the pilot client. Other
clients retain their normal login behavior. The owner must designate one
active HAPI subject UUID (the registry ID, not the OIDC `sub`), its verified
email for the existing application-specific OTP grant, and one approved
Base44 member ID. Set `HAPI_ELITEPLUS_ALLOWED_BASE44_MEMBER_ID` privately; HAPI
requires an exact match with the signed Base44 account ID before reconciliation.
The separate Base44 proof-issuance and test harness must enforce the same pair
server-side, using the authenticated member, approval status, and explicit consent.
Do not pair by email or send bridge secrets, OTPs, proof codes, or session cookies
through chat or the PR.

After OTP, the private linking screen opens only the pinned Elite+ pilot popup.
The screen calls the existing HAPI endpoints from the HAPI origin; it exchanges
transaction data and the single-use proof in memory with the pinned popup.
The [Base44 build prompt](./HAPI-ID-B3-Elite-Plus-Base44-Build-Prompt.md) defines
the other half of the ceremony. Keep the pilot off until that half is implemented
and verified, including Base44's server-verifiable fresh login and consent.

For the release, deploy with the pilot off and `eliteplus-web` suspended. Verify
startup, the four nullable intent columns, and existing authentication. Then,
under the approved pilot window, configure the matching bridge credentials and
single-address OTP grant without changing existing grants, verify the Base44
restriction, and enable the pilot gate before activating `eliteplus-web`. Verify
the public SSO callback and global linking remain disabled, then run one fresh,
consented exchange and check signature, binding, consumption, canonical link and
audit, and unchanged entitlements. Close the pilot by suspending the client
before removing the pilot control. If rollback is needed, redeploy `07fe57c`
with linking disabled; keep the new columns and all identity, link, session, and
audit records. Do not restore the database as part of application rollback.

### Startup and rollback evidence

The Bookwrm seed and its repositories are identical to production revision
`07fe57c`. The production tenant is already `Bookwrm` / `bookwrm` / `active`.
The application is already linked to that tenant with name `Bookwrm Base44`,
slug `bookwrm-base44`, key `BOOKWRM`, active status, `HAPI_EMAIL` only, no
external providers, and Face setup enabled. On startup the same two upserts
leave these values unchanged and advance `updated_at`. The legacy client seed
is unconfigured, both identity and legacy-link backfills are skipped for the
production issuer, and no application key was null in the preflight. The
four nullable intent columns are the only new startup schema changes; the
older application revision can use the same database with those columns present.

The Base44 4A-E1 deployed source and acceptance checklist were unavailable for
independent comparison. Do not treat the repository's synthetic Base44 simulator
as evidence that the deployed endpoint enforces nonce replay or proof consumption.
Reviewers must verify the live Base44 contract and the currently deployed HAPI
revision before any controlled cross-system exchange or activation.

The PostgreSQL regression suite accepts only the dedicated local container named
`hapi-e1-t1-postgres`, bound to `127.0.0.1:55440`, with database
`hapi_e1_tenant_disposable`. It creates and drops an isolated schema and must
never be pointed at production. Tests use synthetic identities and bridge keys.