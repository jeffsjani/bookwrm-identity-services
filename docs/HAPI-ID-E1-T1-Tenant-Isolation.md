# HAPI ID E1-T1 Tenant Isolation

This development-only change scopes the Elite+ ownership-proof ceremony to tenant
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

The Base44 4A-E1 deployed source and acceptance checklist were unavailable for
independent comparison. Do not treat the repository's synthetic Base44 simulator
as evidence that the deployed endpoint enforces nonce replay or proof consumption.
Reviewers must verify the live Base44 contract and the currently deployed HAPI
revision before any controlled cross-system exchange or activation.

The PostgreSQL regression suite accepts only the dedicated local container named
`hapi-e1-t1-postgres`, bound to `127.0.0.1:55440`, with database
`hapi_e1_tenant_disposable`. It creates and drops an isolated schema and must
never be pointed at production. Tests use synthetic identities and bridge keys.