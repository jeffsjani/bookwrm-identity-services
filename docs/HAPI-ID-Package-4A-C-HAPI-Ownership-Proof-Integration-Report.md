# HAPI ID Package 4A-C — Ownership-Proof Integration Report

Status: **HAPI verifier and synthetic route integration complete. Live interoperability not run.**

No PR was merged, no deployment or registry write was made, no production bridge key was configured, and no live Base44 function was called. The Base44 Package 4A-B certification suite was not repeated.

## 1. HAPI verifier wiring

- Added `Base44OwnershipProofVerifier` using the Package 4A-B request/response field names, canonical strings, HKDF-SHA256 directional keys, constant-time HMAC comparison, deterministic exchange ID, and signed response claim checks.
- Wired it through the existing `ApplicationAccountLinkCeremony` dependency injection in `server.ts`. The verifier is only composed for the pinned HAPI production issuer and only when its required registration and primary-key configuration is supplied.
- The existing route still requires a session-bound HAPI subject/session, CSRF, recent authentication, explicit consent, and an authorized active application/client relationship. The start response returns the transaction, nonce, subject, app/client bindings, audience, and expiry.
- Canonical associations continue to use `PostgresApplicationAccountLinks` / `application_account_links`; no second identity-link registry or member/entitlement write was introduced.
- Transport failures map to HTTP 503. Successful completion writes an expiring Redis receipt atomically with transaction consumption; a same-session retry with the same proof returns the same link result. The retry checks the current canonical link and rejects a link that has since become suspended.
- `HAPI_ACCOUNT_LINKING_API_ENABLED` remains default-off. No runtime flag or OAuth client was activated.

## 2. Existing registry mapping

The local environment has no `DATABASE_URL`, so the HAPI tenant/application/client rows and their current statuses could not be read. No tenant ID or application UUID has been guessed.

| Mapping | Result |
|---|---|
| HAPI issuer | Confirmed in code as `https://id.hapiinc.com` |
| Client ID | Expected value `eliteplus-web`; registry status not verified |
| Tenant ID | Not verified |
| Authoritative Elite+ application UUID | Not verified |
| Application/client suspended status | Not verified; nothing was changed |
| Expected Base44 response issuer | Pinned as `base44:6a89a92c780c9ffa5ba886bc`; live Base44 configuration not independently inspected |

Run this narrowly scoped **read-only** query on the HAPI Identity Registry before configuring an exchange. It deliberately omits client secrets and member data:

```sql
SELECT
    t.id AS tenant_id,
    t.slug AS tenant_slug,
    t.status AS tenant_status,
    a.id AS application_uuid,
    a.slug AS application_slug,
    a.application_key,
    a.status AS application_status,
    c.client_id,
    c.status AS client_status
FROM oidc_clients AS c
JOIN applications AS a ON a.id = c.application_id
JOIN tenants AS t ON t.id = a.tenant_id
WHERE c.client_id = 'eliteplus-web';
```

Stop if the result is missing, ambiguous, not the Elite+ application, or does not show the expected suspended gate. The reported application UUID must then be independently matched to Base44 configuration before use.

## 3. Primary-key integration results

- HAPI only signs with the single configured primary key. The primary key ID and secret are scoped to the exact application/client registration.
- Request and response keys are independently derived with HKDF-SHA256. The response HMAC covers the request signature, HTTP status, response timestamp, and exact response bytes.
- The HAPI issuer and Base44 response issuer are checked against the expected values. Transaction ID, nonce, HAPI subject, application, client, audience, exchange ID, and request nonce are all bound and checked.
- Published synthetic request/response HMAC and deterministic exchange-ID vectors pass.
- Either HAPI `..._SECRET_NEXT` or `..._KEY_ID_NEXT` configuration fails closed. No NEXT key is accepted or used by this package.

No production or live Base44 test key was generated or configured; the integration tests use only a synthetic key.

## 4. Synthetic test totals

`tests/ElitePlusOwnershipProofIntegration.test.ts`: **17/17 passed**.

`npx vitest run tests/ElitePlusOwnershipProofIntegration.test.ts tests/AccountLinkingApi.test.ts tests/MultiClientFoundation.test.ts tests/ApplicationAccountLinkCeremony.redis.test.ts`: **51 passed, 2 skipped**. The two Redis integration tests are gated on `HAPI_APPLICATION_LINK_TEST_REDIS_URL`. `npm run build` and `git diff --check` passed.

Coverage includes the valid signed request and verified response, HAPI identity mismatch, expired HAPI transaction and Base44 proof, proof replay, completion concurrency, suspended authorization relationship, wrong app/client, bad response signature, Base44 transport outage, failure after exchange but before canonical persistence, deterministic retry, canonical one-to-one conflict, stale/suspended canonical link retry, unchanged synthetic member roles/Commerce/wellness records, and nonce replay rejection at the synthetic Base44 boundary.

No PostgreSQL integration test ran because the registry/database URL is unavailable. The Base44 certification suite was not rerun.

## 5. Canonical-link persistence and retry

Synthetic successful completion creates one canonical application link. Same-session concurrent completion and later retries return the same completed result without another link or a second bridge call. If canonical persistence fails after the simulated Base44 exchange consumes a proof, retry reuses the deterministic exchange ID, reconciles the single canonical link, and completes successfully. An existing account association is never reassigned, and a now-suspended canonical link is not reported as active.

These are in-memory synthetic integration results; production PostgreSQL persistence was not exercised in this environment.

## 6. Request-nonce replay risks

HAPI creates a fresh 128-bit random request nonce per exchange attempt and binds it into the request HMAC. A captured response is unusable for a later request because the response HMAC also binds the prior request signature and the verifier requires the echoed request nonce.

The Base44 side must still enforce an atomic, dedicated replay record keyed by `(keyId, nonce)` with at least the contract’s 120-second retention. The HAPI verifier cannot establish that the live Base44 endpoint has this replay protection enabled. A retry uses a fresh request nonce but the same deterministic `exchange_id`; Base44 must return the same consumed-proof claims only for that same exchange ID.

## 7. Key-rotation constraints

Primary key only. Before rotation, both systems must explicitly map the exact NEXT key ID to its NEXT secret; an unregistered ID must never fall back to a NEXT secret. HAPI currently rejects NEXT configuration entirely. Base44 must likewise use a finite explicit key-ID-to-secret map, not an implicit “unknown ID means NEXT secret” fallback. Rotation remains out of scope until both mappings and a separate approval are in place.

## 8. Minimal controlled interoperability plan

Only after the registry query and separate owner approval:

1. Use the verified HAPI application UUID, `client_id=eliteplus-web`, HAPI issuer `https://id.hapiinc.com`, and Base44 response issuer `base44:6a89a92c780c9ffa5ba886bc`.
2. Create one synthetic active/approved Base44 test member and a synthetic HAPI subject/transaction/nonce in an isolated test-only harness. Do not activate the suspended OAuth client and do not persist a canonical link during this low-level bridge check.
3. Generate one disposable bridge key outside source control (minimum 32 random bytes). Configure only the primary key and explicit key ID on both systems. Required HAPI values are:
   - `HAPI_ELITEPLUS_APPLICATION_ID`
   - `HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID`
   - `HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET`
   - `HAPI_ELITEPLUS_RESPONSE_ISSUER`
   - optionally `HAPI_ELITEPLUS_OWNERSHIP_EXCHANGE_URL`, which must equal the pinned endpoint

   Required Base44 values are `HAPI_BRIDGE_KEY_ID`, `HAPI_BRIDGE_SECRET`, `HAPI_BRIDGE_ISSUER=https://id.hapiinc.com`, `HAPI_ELITEPLUS_APPLICATION_ID`, `HAPI_ELITEPLUS_CLIENT_ID=eliteplus-web`, and `HAPI_BRIDGE_RESPONSE_ISSUER=base44:6a89a92c780c9ffa5ba886bc`.
4. The test-only HAPI verifier sends one request to `https://waves-elite-sync.base44.app/functions/hapiOwnershipProofExchange` with these exact JSON field names:

   ```json
   {
     "version": 1,
     "exchange_id": "<base64url(sha256(\"hapi-exchange-v1\\n\" + transaction_id + \"\\n\" + proof_code))>",
     "issuer": "https://id.hapiinc.com",
     "audience": "urn:hapi:application-account-link:complete",
     "transaction_id": "<synthetic transaction ID>",
     "nonce": "<synthetic HAPI transaction nonce>",
     "hapi_subject": "<synthetic HAPI subject>",
     "application_id": "<verified Elite+ application UUID>",
     "client_id": "eliteplus-web",
     "proof_code": "<one-time code from the synthetic Base44 member session>"
   }
   ```

   Send `Content-Type: application/json`, `X-HAPI-Bridge-Key-Id`, `X-HAPI-Bridge-Timestamp`, `X-HAPI-Bridge-Nonce` (16 random bytes, base64url), and `X-HAPI-Bridge-Signature`. The exact UTF-8 request-signature canonical string is newline-joined with no trailing newline:

   ```text
   HAPI-OWNERSHIP-EXCHANGE-V1
   POST
   hapiOwnershipProofExchange
   <key id>
   <Unix timestamp seconds>
   <request nonce>
   <lowercase hex SHA-256 of the exact raw body bytes>
   ```

   Derive the request HMAC key with the contract’s request-direction HKDF-SHA256 derivation. The secret and proof code must never appear in logs or source. This request is a plan only; it was not sent.
5. Verify the signed response, echoed bindings, nonce replay rejection, and consumed proof state. Capture audit evidence limited to timestamp, endpoint, key ID, synthetic transaction/exchange IDs, HTTP status, signature-verification outcome, and before/after app/client gate states. Do not capture the secret or plaintext proof code.
6. Preserve audit evidence, then remove the disposable key from both systems and clean up synthetic proof/member artifacts according to the owners’ retention policy. Confirm no roles, Commerce entitlements, wellness records, HAPI identities, OAuth client status, or canonical member links changed.
7. Roll back by keeping the HAPI flag off, removing both bridge configurations, and verifying the OAuth client remains suspended. If any unexpected canonical link or member-data change is observed, stop and escalate; do not auto-delete or reassign records.

Base44 configuration changes affect its live endpoint. Do not save those settings or run this request until the separate owner approval is recorded.

## 9. Go/No-Go

**NO-GO for a real cross-system exchange today.** HAPI-side verifier wiring and synthetic integration are complete, but the authoritative registry UUID and live suspended statuses were not available to verify, the live Base44 configuration is uninspected, and the required separate owner approval has not been given. Proceed only to the restricted low-level test above after those checks; keep the account-linking flag off and the OAuth client suspended.
