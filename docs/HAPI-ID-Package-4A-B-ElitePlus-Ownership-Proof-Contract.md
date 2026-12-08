# HAPI ID Package 4A-B — Elite+ Ownership-Proof Contract (final)

Status: **contract + synthetic tests only.** No production schema change, secret, client activation, deployment or member-record change. Supersedes the "wire format not selected" section of [Package 4A](./HAPI-ID-Package-4A-Verified-ElitePlus-Binding.md).

Executable references (all synthetic):
- HAPI verifier + signing primitives: [`Base44OwnershipProofBridge.ts`](../src/identity/ownershipProof/Base44OwnershipProofBridge.ts)
- Base44 create/exchange reference behavior: [`ownershipBridgeSimulator.ts`](../tests/ownershipBridgeSimulator.ts)
- Scenarios and vectors: [`Base44OwnershipProofBridge.test.ts`](../tests/Base44OwnershipProofBridge.test.ts)

## 1. Findings (Section A)

| Question | Answer |
|---|---|
| Does the HAPI transaction contain an external Base44 user ID? | **No.** `ApplicationAccountLinkTransaction` holds `id, identitySubjectId, sessionId, applicationId, clientId, nonce, consentGiven, createdAt, expiresAt`. The Base44 user ID exists only in the verified proof (`VerifiedApplicationOwnershipProof.externalAccountId`). **The trusted Base44 exchange supplies it**, derived from `auth.me().id` on the Base44 backend; never from the browser. |
| Verifier contract | `ApplicationOwnershipProofVerifier.verify(proof, expected)` must return claims only after verifying a key trusted for that application/client. `proof` is an opaque string (≤ 8192 chars) from the browser. `proofMatches` then requires matching app, client, audience, transaction ID, nonce, `expiresAt ≤ transaction.expiresAt`, lifetime ≤ 120 s, `issuedAt ≥ transaction.createdAt − 30 s`. |
| Issuer | `https://id.hapiinc.com` (`HAPI_PRODUCTION_ISSUER`). |
| Existing registrations | Reused, nothing created. Tenant `eliteplus-sports`; application `eliteplus-web` (key `ELITEPLUS`); OAuth client `eliteplus-web` ([`eliteplus-client-profiles.mjs`](../scripts/eliteplus-client-profiles.mjs), [E1C](./HAPI-ID-E1C-Elite-Plus-Provisioning.md)). UUIDs are operator-supplied at provisioning and are **not in this repo**. |
| **Blocker to note** | `PostgresApplicationAccountLinks.isAuthorized` requires the client `status='active'`. `eliteplus-web` is provisioned **suspended**, so `start` and `reconcile` fail closed until a separately approved activation. This package does not activate it. |
| Production wiring | Still absent: `server.ts` injects no ceremony or verifier; `HAPI_ACCOUNT_LINKING_API_ENABLED` is default-off. |

### Small HAPI changes made in this PR

1. `ApplicationOwnershipProofVerifier.verify` now receives `ApplicationOwnershipProofExpectation` = `{applicationId, clientId, transactionId, nonce, identitySubjectId}` taken from the server-held transaction (previously only app/client). The existing test verifiers ignore the extra fields.
2. `POST /account/application-links/start` additionally returns `hapiSubject` (the session-derived `identitySubjectId`), `applicationId`, `clientId`, so the browser can hand them to Base44 as *claims to be re-verified by HAPI* (see §3).
3. New `Base44OwnershipProofVerifier` (not wired into production).

## 2. Flow

```
Browser(HAPI session)      HAPI ID                    Browser(Elite+ session)     Elite+ Base44 backend
 start (consent) ─────────▶ transaction (5 min)
 ◀─ {transactionId, nonce, hapiSubject, applicationId, clientId, expiresAt}
        ── redirect ───────────────────────────────▶ member confirms
                                                      hapiOwnershipProofCreate ─▶ auth.me().id, store code hash
                                                      ◀─ {proof_code, expires_at}
 ◀──────────────────────────── proof_code ────────────
 complete {transactionId, ownershipProof: proof_code} ▶
                          verifier ── signed exchange ───────────────────────────▶ hapiOwnershipProofExchange
                                  ◀── signed response {base44_user_id, bindings} ──  (atomic consume)
                          verify response HMAC + bindings, registry check,
                          reconcile → canonical link (ACTIVE only now)
```

The browser carries only the opaque `proof_code`. A stolen or swapped code is useless without HAPI's own transaction (HAPI sends the transaction/nonce/subject it holds; Base44 rejects any mismatch).

## 3. `hapiOwnershipProofCreate` (Elite+ member → Base44 backend)

Authentication: Base44 member session. The user is **only** `auth.me().id`; any `user_id`/`email` in the body is ignored/rejected.

Request JSON:

| Field | Type | Rule |
|---|---|---|
| `transaction_id` | string | HAPI `transactionId` |
| `nonce` | string | HAPI `nonce` |
| `hapi_subject` | string | HAPI `hapiSubject`. Untrusted until HAPI re-checks it at exchange |
| `application_id` | string | must equal configured `HAPI_ELITEPLUS_APPLICATION_ID` |
| `client_id` | string | must equal `eliteplus-web` (`HAPI_ELITEPLUS_CLIENT_ID`) |
| `transaction_expires_at` | integer ms | HAPI `expiresAt` as epoch ms; must be in the future and ≤ now + 300 s + 60 s |
| `confirm` | boolean | must be exactly `true` after an explicit confirmation screen |

Behavior: reject if unauthenticated; member not found or not `active`; app/client mismatch; an unexpired proof already exists for `transaction_id`. Generate `proof_code` = 32 bytes from CSPRNG, base64url (43 chars). Store only `sha256(proof_code)` (hex). `expires_at = min(now + 120 s, transaction_expires_at)` — within the 5-minute rule and HAPI's 120 s proof ceiling.

Response 200: `{"proof_code": "...", "proof_id": "<uuid>", "expires_at": <epoch ms>}` (plaintext code returned exactly once).

Errors (`{"error": CODE}`): `401 UNAUTHENTICATED`, `400 CONFIRMATION_REQUIRED`, `400 INVALID_REQUEST`, `403 APPLICATION_MISMATCH`, `403 MEMBER_INELIGIBLE`, `409 TRANSACTION_ALREADY_BOUND` (start a new HAPI transaction), `429 RATE_LIMITED`.

Create writes only a `HapiOwnershipProof` row. It must not create/modify members, roles, entitlements or sessions.

## 4. `hapiOwnershipProofExchange` (HAPI backend → Base44 backend only)

Dedicated server-to-server endpoint; never callable with a member session; browsers never see the bridge secret.

### Request headers

| Header | Value |
|---|---|
| `X-HAPI-Bridge-Key-Id` | key identifier (rotation) |
| `X-HAPI-Bridge-Timestamp` | Unix seconds; accepted within ±60 s |
| `X-HAPI-Bridge-Nonce` | 16 random bytes base64url, single use per key ID |
| `X-HAPI-Bridge-Signature` | `v1=` + hex HMAC-SHA256 |

### Request body (exactly these bytes are signed)

```json
{"version":1,"exchange_id":"<sha256-base64url>","issuer":"https://id.hapiinc.com",
 "audience":"urn:hapi:application-account-link:complete","transaction_id":"…","nonce":"…",
 "hapi_subject":"…","application_id":"…","client_id":"eliteplus-web","proof_code":"…"}
```

`exchange_id` = `base64url(sha256("hapi-exchange-v1\n" + transaction_id + "\n" + proof_code))` — deterministic so a HAPI retry is idempotent.

### Canonical signature input (UTF-8, `\n` joined, no trailing newline)

```
HAPI-OWNERSHIP-EXCHANGE-V1
POST
hapiOwnershipProofExchange
<key id>
<timestamp>
<request nonce>
<lowercase hex sha256 of the raw request body bytes>
```

Key derivation (never use the raw secret as the HMAC key): `HKDF-SHA256(ikm=secret, salt="hapi-ownership-bridge-v1", info="hapi-ownership-bridge/request/v1", 32 bytes)`; the response uses `info="hapi-ownership-bridge/response/v1"`. The signed function label is a constant, not the URL path, so proxies/rewrites cannot break verification. Compare signatures in constant time.

### Base44 processing order

1. Verify key ID, signature, timestamp skew; record `(keyId, nonce)` in the **dedicated replay namespace** `hapi-ownership-bridge` (≥ 120 s retention); reuse → `409 BRIDGE_REPLAY`.
2. Validate `version`, `issuer == https://id.hapiinc.com`, `audience`, app/client equal configured values.
3. Look up by `sha256(proof_code)`. Compare all bindings: `transaction_id`, `nonce`, `hapi_subject`, `application_id`, `client_id`. A binding mismatch does **not** consume the proof and increments a failure counter (lock after 5).
4. Re-check the member is still `active`.
5. **Atomic consume:** one conditional write `status: issued → consumed` (record `exchange_id`, `consumed_at`); exactly one concurrent caller wins. If the platform has no compare-and-set, insert into a uniquely-keyed `proof_id` consumption row and treat unique violation as lost.
6. Idempotency: if already consumed **with the same `exchange_id`** and not expired, return the same claims again (freshly signed); a different `exchange_id` → `409 PROOF_ALREADY_CONSUMED`.

### Response 200 (the HAPI "signed proof")

Headers: `X-HAPI-Bridge-Response-Timestamp` (Unix s) and `X-HAPI-Bridge-Response-Signature` = `v1=` + HMAC-SHA256 (response key) over:

```
HAPI-OWNERSHIP-EXCHANGE-RESPONSE-V1
<http status>
<request X-HAPI-Bridge-Signature value>
<response timestamp>
<lowercase hex sha256 of the raw response body bytes>
```

Body:

```json
{"version":1,"status":"verified","issuer":"base44:6a89a92c780c9ffa5ba886bc",
 "audience":"urn:hapi:application-account-link:complete","exchange_id":"…","request_nonce":"…",
 "proof_id":"<uuid>","transaction_id":"…","nonce":"…","hapi_subject":"…",
 "application_id":"…","client_id":"eliteplus-web","base44_user_id":"<auth.me().id>",
 "issued_at":<epoch ms>,"expires_at":<epoch ms>}
```

`issued_at` is proof creation time; `expires_at − issued_at ≤ 120000`; `expires_at ≤ HAPI transaction expiry`. These map 1:1 onto `VerifiedApplicationOwnershipProof` (`base44_user_id → externalAccountId`, `proof_id → proofId`).

### Errors (non-200; unsigned; HAPI treats all as rejection)

`400 INVALID_REQUEST`, `401 BRIDGE_AUTH_FAILED`, `401 BRIDGE_TIMESTAMP_SKEW`, `409 BRIDGE_REPLAY`, `404 PROOF_NOT_FOUND`, `410 PROOF_EXPIRED`, `409 PROOF_ALREADY_CONSUMED`, `403 BINDING_MISMATCH`, `403 MEMBER_INELIGIBLE`. `5xx`/`429`/transport failure ⇒ HAPI raises `OwnershipBridgeUnavailable` (retryable with the same code, no state lost thanks to idempotent `exchange_id`). The exchange never creates or edits members, roles or entitlements.

### How HAPI trusts the response

A request HMAC proves only that HAPI asked. The answer is trusted only if **all** hold: (a) response HMAC valid under the response-direction key, which covers the request signature (so it cannot be replayed against another request), status, timestamp and body; (b) response timestamp within ±60 s; (c) `issuer` equals the registry's `responseIssuer` for that application/client; (d) `exchange_id`, `request_nonce`, transaction, nonce, subject, application and client echo exactly what HAPI sent; (e) the unchanged `proofMatches` checks pass in the ceremony. Keys are looked up per `(applicationId, clientId)`, which satisfies the verifier's "key trusted specifically for applicationId/clientId" requirement.

Residual trust (explicit): symmetric HMAC means Base44 holds a key that can mint responses for **its own** application only. That is acceptable because Base44 is the sole authority for its user IDs; the key is scoped to one app/client, rotated via `keys[]`, and transported over HTTPS only. If non-repudiation is later required, replace response signing with a pinned Ed25519 key without changing the JSON.

## 5. Canonical link & lifecycle (Section C)

- HAPI stays authoritative. Base44 stores only the consumed proof record. **No Base44 link is ACTIVE until HAPI's `reconcile` commits**; any Base44-side link state before that must be `pending_hapi_confirmation` and may only be promoted by an authenticated HAPI → Base44 confirmation (Package 4B, out of scope). Existing `pending_proof` records are untouched and are **not** imported.
- One-to-one inside Elite+ is already enforced by `application_account_links` `UNIQUE(application_id, external_account_id)` and `UNIQUE(identity_subject_id, application_id)`; `reconcile` raises `LINK_CONFLICT` for another subject on the same Base44 account, another account on the same subject, or a `suspended` row (never reactivates). Verified on disposable PostgreSQL 16 (`tests/MultiClientFoundation.postgres.test.ts`: same subject in two applications OK, both conflict directions rejected, suspended preserved, `revoked` rejected by CHECK).
- **There is no global one-link-per-subject constraint** on the canonical table; the only global-looking constraint is the legacy `identity_account_links` (`source='bookwrm'`, unique `(source, external_user_id)`), which is Bookwrm-only and mirrored by trigger. **No multi-application schema change is required for Elite+.**
- Proposal (not applied; separate approval): add a terminal `revoked` status with `revoked_at/by/reason`, and replace the two table-level UNIQUEs with partial unique indexes `WHERE status IN ('active','suspended')`, so a revoked link frees both sides for audited rebinding. Needs a migration plan, backfill = none, rollback = drop indexes/constraint relaxations.

## 6. Application registry mapping

| Concept | HAPI | Base44 |
|---|---|---|
| Tenant | `eliteplus-sports` | — |
| Application | `eliteplus-web` / `ELITEPLUS`, UUID from registry → `HAPI_ELITEPLUS_APPLICATION_ID` | `HAPI_ELITEPLUS_APPLICATION_ID` |
| Client | `eliteplus-web` (must be `active`) | `HAPI_ELITEPLUS_CLIENT_ID` |
| Base44 app | issuer label `base44:6a89a92c780c9ffa5ba886bc`, domain `elitesports.ai` | — |

Application/client come only from server configuration; browser values are compared, never trusted.

## 7. Secret/config names (no values)

HAPI: `HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID`, `HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET`, `HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET_NEXT` (+`_KEY_ID_NEXT`), `HAPI_ELITEPLUS_OWNERSHIP_EXCHANGE_URL`, `HAPI_ELITEPLUS_APPLICATION_ID`, `HAPI_ELITEPLUS_RESPONSE_ISSUER`.
Base44: `HAPI_BRIDGE_KEY_ID`, `HAPI_BRIDGE_SECRET`, `HAPI_BRIDGE_SECRET_NEXT`, `HAPI_BRIDGE_ISSUER` (`https://id.hapiinc.com`), `HAPI_ELITEPLUS_APPLICATION_ID`, `HAPI_ELITEPLUS_CLIENT_ID`, `HAPI_BRIDGE_RESPONSE_ISSUER`. The secret must be ≥ 32 random bytes, dedicated to this bridge (not the FuelLab secret) and never logged.

## 8. Minimal Base44 entities/functions

- `HapiOwnershipProof`: `proof_id`, `code_hash` (unique), `base44_user_id`, `transaction_id` (indexed), `nonce`, `hapi_subject`, `application_id`, `client_id`, `issued_at`, `expires_at`, `status` (`issued|consumed`), `exchange_id`, `consumed_at`, `failed_attempts`. Purge after expiry + 24 h. Never stores plaintext codes.
- `HapiBridgeReplay`: `key_id`, `nonce` (unique together), `expires_at`.
- Functions: `hapiOwnershipProofCreate`, `hapiOwnershipProofExchange`. Browser may call only `Create`; `Exchange` verifies the HMAC and rejects any session-only call.

## 9. Synthetic test vectors

Secret `synthetic-vector-secret`, body `{"version":1,"proof_code":"synthetic-code"}`, key ID `vec-k1`, timestamp `1780000000`, request nonce `vec-nonce`:

```
request  signature: v1=88cb847dab5c6cbc42551151cb68c92a09872632a0d46aba383374050fa1091b
response signature (status 200, response ts 1780000001, body {"status":"verified"}, bound to the request signature above):
                    v1=010921f56b61f19c197606247fb69923208161d6c9ba7fd390f8db733f8e2686
exchange_id("txn-1","code-1") = xfh7MZofhPK8c9-Pp1UBUfZirMwnkCaVMzU_mlpz8jo
```

Cross-checked with an independent Python HKDF/HMAC implementation.

## 10. Acceptance criteria

All verified in synthetic tests: successful proof; wrong account/subject (not consumed; legitimate redemption still works); wrong application/client; unconfirmed/unauthenticated create; expired code; replay (different transaction, replayed request nonce, stale timestamp, unknown key); concurrent redemption (one winner of three); idempotent same-`exchange_id` retry; identity conflict both directions; missing/unknown HAPI transaction (no Base44 call); suspended Base44 member; revoked HAPI client authorization; forged/tampered/unsigned/request-key-signed response; transport and 5xx failures; member roles/entitlements and HAPI subject unchanged; plaintext code absent from storage.

## 11. Not done / next approval

Not wired into `server.ts`; no secrets; `eliteplus-web` still suspended; no schema change.

**Next approval requested:** authorize the Elite+ Base44 Agent to implement the two functions and two entities per §3–§8 in a Base44 *non-production/sandbox app* with synthetic members, followed by one coordinated end-to-end synthetic test against this PR's verifier using a throwaway bridge secret. Production secrets, client activation and HAPI verifier wiring stay as separate later approvals.
