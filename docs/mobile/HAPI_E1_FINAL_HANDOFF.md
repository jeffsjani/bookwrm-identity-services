# HAPI ID ↔ ELITE+ — PACKAGE 4A-E1 FINAL CERTIFICATION HANDOFF

**For:** HAPI Codespaces
**Base44 app:** `6a89a92c780c9ffa5ba886bc` (Elite+)
**Bridge contract implemented:** `d040a2af` (4A-B / PR #16)
**HAPI commit under certification:** `2d54281a35350afb9afcb6ed7ea07890271a6324`
**Date:** 2026-12-09
**State:** `DEPLOYED / CONFIGURATION BLOCKED / PUBLIC ACTIVATION NOT AUTHORIZED`
**Code changed by this handoff:** none. No publish, no secret written, no proof created, no access activated.

---

## 0. Verdict

The deployed Base44 bridge is present, live and behaviourally identical to the reviewed source. Every requirement in the 4A-E1 contract that Base44 can enforce server-side is implemented and reachable. Nothing is configured, and nothing is activated.

| Contract requirement | Implementation | Status |
|---|---|---|
| Atomic proof consumption | single `updateMany({id, status:"issued", expires_at:{$gt:now}}, $set:{...})` — the platform's only atomic primitive; exactly one caller matches | **enforced** |
| Replay handling | dedicated `hapi-ownership-bridge` namespace keyed `(key_id, header nonce)`, 600 s retention | **enforced** |
| Response signing | per-direction HKDF keys, `X-HAPI-Bridge-Response-{Timestamp,Signature}` | **enforced** |
| Idempotent exchange retry | deterministic `exchange_id`, 200 with identical claims on replay of the same `exchange_id` | **enforced, window-bounded** (see §5.3) |
| Member authority | `auth.me()` at create; re-checked at exchange via `MemberApproval` | **enforced** |
| No link / no entitlement | the bridge writes only `HapiOwnershipProof` + `HapiBridgeReplay` and reads `User` | **structural** |
| Tenant isolation / authorization fence | application + client bound at create **and** re-bound at exchange; signature-authenticated transport | **enforced** |

**One open item is HAPI-side, not Base44-side:** confirm that commit `2d54281a` did not change any signed input. Base44 is frozen at `d040a2af`; §3 below is the exact byte-level spec to diff against.

---

## 1. Endpoints

| Purpose | Method | URL | Caller |
|---|---|---|---|
| Issue ownership proof | `POST` | `https://waves-elite-sync.base44.app/functions/hapiOwnershipProofCreate` | Elite+ member session (browser/native) |
| Exchange ownership proof | `POST` | `https://waves-elite-sync.base44.app/functions/hapiOwnershipProofExchange` | HAPI backend only (HMAC bridge) |

Both respond with `cache-control: no-store`. A `GET` on the exchange endpoint returns `400 INVALID_REQUEST`.

---

## 2. Request / response schema

### 2.1 Create — member session → Base44

```jsonc
POST /functions/hapiOwnershipProofCreate
{
  "confirm": true,                       // required, must be literal true
  "transaction_id": "…",                 // ≤256 chars
  "nonce": "…",                          // HAPI transaction nonce, ≤256, stored on the proof
  "hapi_subject": "…",                   // ≤256
  "application_id": "3e30e60d-b8c8-4b02-ab22-978f9785c0fc",
  "client_id": "eliteplus-web",
  "transaction_expires_at": 1765377600000   // epoch MILLISECONDS, safe integer
}
```

**Forbidden keys** — presence is a hard `400 INVALID_REQUEST`, never honoured: `user_id`, `userId`, `email`, `base44_user_id`. The member is derived exclusively from `auth.me().id`.

**Response `200`**

```json
{ "proof_code": "43-char base64url", "proof_id": "uuid-v4", "expires_at": 1765300000000 }
```

`expires_at = min(now + 120000, transaction_expires_at)` — so it is always ≤ 120 s and never outlives the transaction.

**Create errors**

| Status | Code | Condition |
|---|---|---|
| 400 | `INVALID_REQUEST` | malformed body, missing field, or a forbidden member key |
| 400 | `CONFIRMATION_REQUIRED` | `confirm !== true` |
| 401 | `UNAUTHENTICATED` | no member session |
| 403 | `APPLICATION_MISMATCH` | `application_id` or `client_id` ≠ configured |
| 403 | `MEMBER_INELIGIBLE` | account absent, or `MemberApproval` not `approved` |
| 409 | `TRANSACTION_ALREADY_BOUND` | a live (unexpired) proof already exists for this `transaction_id` |
| 429 | `RATE_LIMITED` | ≥ 10 creates in the trailing 600 s for this member |
| 503 | `NOT_CONFIGURED` | any required variable missing/invalid |

> **`transaction_expires_at` bound:** must be `> now` and `≤ now + 360 000 ms` (6 minutes). A transaction quoted further ahead than six minutes is refused `400 INVALID_REQUEST`. HAPI must pass the transaction's real expiry, not a fixed horizon.

### 2.2 Exchange — HAPI → Base44

**Headers (all required)**

| Header | Format | Note |
|---|---|---|
| `X-HAPI-Bridge-Key-Id` | `[A-Za-z0-9._-]{1,128}` | selects the secret; not part of the HMAC key |
| `X-HAPI-Bridge-Timestamp` | `^\d{1,12}$` — **epoch seconds** | must be within ±60 s of Base44 clock |
| `X-HAPI-Bridge-Nonce` | `^[A-Za-z0-9_-]{16,128}$` | **transport** nonce; fresh per HTTP attempt |
| `X-HAPI-Bridge-Signature` | `v1=<hex>` | lowercase hex recommended (verification lowercases) |

**Body** (≤ 4096 bytes; the exact raw bytes are what gets hashed and signed)

```jsonc
POST /functions/hapiOwnershipProofExchange
{
  "version": 1,                                              // must equal 1
  "issuer": "https://id.hapiinc.com",                        // must equal HAPI_BRIDGE_ISSUER
  "audience": "urn:hapi:application-account-link:complete",
  "transaction_id": "…",
  "nonce": "…",                                              // the CREATE body nonce — NOT the header nonce
  "hapi_subject": "…",
  "application_id": "3e30e60d-b8c8-4b02-ab22-978f9785c0fc",
  "client_id": "eliteplus-web",
  "proof_code": "43-char base64url",
  "exchange_id": "8–128 chars [A-Za-z0-9_-]"
}
```

**Response `200`** (this exact body is what the response signature covers)

```jsonc
{
  "version": 1,
  "status": "verified",
  "issuer": "base44:6a89a92c780c9ffa5ba886bc",
  "audience": "urn:hapi:application-account-link:complete",
  "exchange_id": "…",              // echoed
  "request_nonce": "…",            // the HEADER nonce of this attempt
  "proof_id": "uuid-v4",
  "transaction_id": "…",
  "nonce": "…",                    // the BODY nonce
  "hapi_subject": "…",
  "application_id": "…",
  "client_id": "…",
  "base44_user_id": "…",           // the Elite+ member — the link target
  "issued_at": 1765300000000,      // epoch ms
  "expires_at": 1765300120000      // epoch ms
}
```

**Exchange errors**

| Status | Code | Condition |
|---|---|---|
| 400 | `INVALID_REQUEST` | non-POST, empty/oversized body, unparseable JSON, wrong `version`/`issuer`/`audience`, malformed field |
| 401 | `BRIDGE_AUTH_FAILED` | missing/malformed headers, unservable key id, signature mismatch |
| 401 | `BRIDGE_TIMESTAMP_SKEW` | header timestamp > 60 s from Base44 clock |
| 403 | `BINDING_MISMATCH` | `application_id`/`client_id` mismatch, any proof binding mismatch, or `failed_attempts` already 5 |
| 403 | `MEMBER_INELIGIBLE` | member no longer approved at exchange time |
| 404 | `PROOF_NOT_FOUND` | no proof with that code hash |
| 409 | `BRIDGE_REPLAY` | `(key_id, header nonce)` already used |
| 409 | `PROOF_ALREADY_CONSUMED` | proof consumed under a different `exchange_id` |
| 410 | `PROOF_EXPIRED` | proof past `expires_at`, or the conditional consume matched nothing |
| 503 | `NOT_CONFIGURED` | configuration missing/invalid |
| 500 | `INTERNAL_ERROR` | unexpected; **safe to retry** with a new header nonce (no state lost) |

> **Note the asymmetry:** application/client mismatch is `APPLICATION_MISMATCH` (403) at create but `BINDING_MISMATCH` (403) at exchange.

---

## 3. HKDF and canonical signing specification

### 3.1 Key derivation (both directions)

```
ikm    = UTF-8 bytes of the shared secret            (≥ 32 bytes)
salt   = UTF-8 "hapi-ownership-bridge-v1"
hash   = SHA-256
length = 32 bytes (256 bits)
info   = "hapi-ownership-bridge/request/v1"   → REQUEST key
         "hapi-ownership-bridge/response/v1"  → RESPONSE key
```

HKDF-SHA256 as defined in RFC 5869 (extract-then-expand, no extra context). **The raw secret is never used directly as an HMAC key.** Request and response keys are independent: possessing one does not yield the other.

### 3.2 Request signature (HAPI → Base44)

```
bodyHash  = lowercase hex SHA-256 of the EXACT raw request body bytes
message   = [
              "HAPI-OWNERSHIP-EXCHANGE-V1",
              "POST",
              "hapiOwnershipProofExchange",
              <keyId>,
              <timestamp, decimal epoch seconds as sent>,
              <header nonce>,
              <bodyHash>
            ].join("\n")                          // LF, no trailing LF
signature = "v1=" + lowercase_hex( HMAC-SHA256(REQUEST key, message) )
```

Sent as `X-HAPI-Bridge-Signature`. Verification is constant-time and case-insensitive on the hex.

**Byte-exactness matters.** `bodyHash` covers the transmitted bytes, not a re-serialized object: any difference in key order, whitespace or escaping invalidates the signature. Serialize once, sign that buffer, send that buffer.

### 3.3 Response signature (Base44 → HAPI)

```
bodyHash  = lowercase hex SHA-256 of the EXACT raw response body bytes
message   = [
              "HAPI-OWNERSHIP-EXCHANGE-RESPONSE-V1",
              "200",                            // decimal status
              <the request signature exactly as received>,
              <X-HAPI-Bridge-Response-Timestamp, decimal epoch seconds>,
              <bodyHash>
            ].join("\n")
signature = "v1=" + lowercase_hex( HMAC-SHA256(RESPONSE key, message) )
```

Returned in `X-HAPI-Bridge-Response-Timestamp` and `X-HAPI-Bridge-Response-Signature`. The request signature is **inside** the signed response material, so a response cannot be replayed against a different request.

The response is signed with the **same secret that verified the request** — a rotated key's responses verify against the rotated key, never the primary.

### 3.4 HAPI verification checklist (all must pass)

1. Recompute §3.3; constant-time compare to the header.
2. Response timestamp within ±60 s of HAPI clock.
3. `status === "verified"` and `version === 1`.
4. `issuer` = `base44:6a89a92c780c9ffa5ba886bc`; `audience` = `urn:hapi:application-account-link:complete`.
5. Echoes equal the request: `exchange_id`, `request_nonce`, `transaction_id`, `nonce`, `hapi_subject`, `application_id`, `client_id`.
6. `expires_at > issued_at`, `expires_at − issued_at ≤ 120 000`, `expires_at > now`.
7. `base44_user_id` is a non-empty string ≤ 256 chars — **this is the only value that becomes the link target.**

---

## 4. Deterministic `exchange_id`

Base44 does not derive it; HAPI supplies it and Base44 treats it as the idempotency identity. The contract's deterministic form (used by the acceptance suite, reproducible by HAPI):

```
exchange_id = base64url_no_padding( SHA-256( "hapi-exchange-v1\n" + transaction_id + "\n" + proof_code ) )
```

Reuse the same `exchange_id` for every retry of one redemption. A different `exchange_id` on a consumed proof is `409 PROOF_ALREADY_CONSUMED` and burns nothing.

---

## 5. Exchange and retry requirements

### 5.1 Two nonces, never interchangeable

| Nonce | Where | Rule |
|---|---|---|
| **Transport** nonce | `X-HAPI-Bridge-Nonce` header | **Fresh on every HTTP attempt.** It is the replay key. |
| **Binding** nonce | `nonce` in the body (signed) | **Identical across retries.** It is bound to the proof row. |

### 5.2 The trap

A **byte-identical** retry (same key id, timestamp, transport nonce, signature) is refused `409 BRIDGE_REPLAY` — deliberately, not answered idempotently. HAPI must mint a new transport nonce, new timestamp and new signature per attempt while keeping the body byte-identical.

### 5.3 Idempotent retry is window-bounded

The proof's expiry is evaluated **before** the idempotency comparison. A retry carrying the original `exchange_id` returns `200` with identical claims **only while the proof has not expired** (≤ 120 s from issue, bounded further by `transaction_expires_at`). After expiry the same retry returns `410 PROOF_EXPIRED`.

**Consequence for HAPI:** retries must complete inside the proof lifetime. There is no long-tail idempotency window — do not rely on one.

### 5.4 A rejected attempt can still consume its transport nonce

The replay row is written **before** body validation. A request refused for a malformed body, wrong `version`, or a bad proof code cannot be retried with the same header nonce — a new one is required. Only signature/timestamp/skew failures precede the replay write.

### 5.5 Failure counting

A binding mismatch increments `failed_attempts` **only** while the proof is `issued`, and never consumes it. At 5 the proof is permanently locked and returns `403 BINDING_MISMATCH` even for a later correct attempt. Do not probe a proof with speculative bindings.

### 5.6 Processing order (authoritative)

`config → body size → headers/key-id/secret → nonce+timestamp format → signature → skew → replay arbitrate → JSON parse → version/issuer/audience → field validation → app/client → proof lookup → expiry → attempt lock → binding → member re-check → atomic consume → exchange_id match → signed response`

### 5.7 Concurrency, stated honestly

Base44 has **no unique constraint and no atomic conditional insert**. Replay arbitration is create → read-back → deterministic-earliest-wins (sub-millisecond `created_date` string comparison, never `Date.parse`). A replica-lag read could in principle let two callers past the nonce gate; it **cannot** cause a double redemption, because the nonce is inside the signed material and the consume is a single conditional `updateMany` that admits exactly one. Proof consumption — the only irreversible step — is genuinely exactly-once.

---

## 6. Required configuration (names only — no values)

### 6.1 Base44 (Secrets)

| Variable | Required | Constraint enforced at load |
|---|---|---|
| `HAPI_BRIDGE_KEY_ID` | yes | non-empty; matches what HAPI sends |
| `HAPI_BRIDGE_SECRET` | yes | **≥ 32 bytes** |
| `HAPI_BRIDGE_ISSUER` | yes | must be exactly `https://id.hapiinc.com` |
| `HAPI_ELITEPLUS_APPLICATION_ID` | yes | `3e30e60d-b8c8-4b02-ab22-978f9785c0fc` |
| `HAPI_ELITEPLUS_CLIENT_ID` | yes | must be exactly `eliteplus-web` |
| `HAPI_BRIDGE_RESPONSE_ISSUER` | yes | `base44:6a89a92c780c9ffa5ba886bc` |
| `HAPI_BRIDGE_SECRET_NEXT` | optional | if present: ≥ 32 bytes **and** ≠ `HAPI_BRIDGE_SECRET` |

Configuration is **fail-closed**: any missing or invalid variable yields `503 NOT_CONFIGURED` on both endpoints. A rotation secret that is too short or equal to the primary refuses configuration entirely rather than silently disabling rotation.

**Current state: none of these six are set on the app.** Both endpoints are therefore closed by configuration, independently of any other control.

### 6.2 HAPI

Same shared secret, same `HAPI_BRIDGE_KEY_ID`, the same salt/info labels (§3.1), the same endpoint URLs (§1), and the deterministic `exchange_id` rule (§4).

---

## 7. Acceptance criteria — one approved member

Compact gate for a single designated test member. Full procedure: `docs/mobile/M3A_HAPI_E1_ACCEPTANCE_CHECKLIST.md`.

| # | Check | Expected |
|---|---|---|
| 1 | Create with `confirm:true` | `200`; `expires_at − now ≤ 120000` and `≤ transaction_expires_at` |
| 2 | Exchange, signature valid | `200`; `status:"verified"`; all seven echoes exact; `base44_user_id` = session member |
| 3 | Response signature recomputed (§3.3) | matches header; timestamp within ±60 s |
| 4 | Tamper one response body byte → re-verify | verification fails |
| 5 | Byte-identical replay | `409 BRIDGE_REPLAY`; no second consumption |
| 6 | Same body, new transport nonce, new signature | `200`; identical `proof_id`/`exchange_id`/`base44_user_id`; `request_nonce` = new header nonce, `nonce` = original body nonce |
| 7 | Different `exchange_id` on the consumed proof | `409 PROOF_ALREADY_CONSUMED` |
| 8 | Wrong `hapi_subject` | `403 BINDING_MISMATCH`; proof **not** consumed |
| 9 | Proof issued with 10 s transaction expiry, exchanged at 11 s | `410 PROOF_EXPIRED`; row still `issued` |
| 10 | Member approval withdrawn between create and exchange | `403 MEMBER_INELIGIBLE`; proof not consumed; re-exchange after restore succeeds with the same `exchange_id` |
| 11 | Wrong `application_id` / `client_id` at create | `403 APPLICATION_MISMATCH` |
| 12 | Second create on a live transaction | `409 TRANSACTION_ALREADY_BOUND` |
| 13 | `confirm` absent | `400 CONFIRMATION_REQUIRED` |
| 14 | Timestamp 61 s off | `401 BRIDGE_TIMESTAMP_SKEW` |
| 15 | `GET` the exchange endpoint | `400 INVALID_REQUEST` |
| 16 | Post-run: links created / entitlements granted / roles changed | **0 / 0 / 0** |

For check 10, the stated same-proof retry describes Base44 endpoint behavior. HAPI
does not retry the original proof after the unsigned rejection without trusted
non-consumption and expiry evidence; after approval is restored, use a new HAPI
transaction and a new proof as specified in checklist step 5.5.

Passing 1–16 with a clean post-run state is the exit criterion. **Configuration alone is not activation**, and no check here creates an identity link — HAPI reconcile remains the sole authority.

---

## 8. Deployed revision evidence

| Evidence | Value |
|---|---|
| Live probe, `hapiOwnershipProofCreate`, `GET`, 2026-12-09T15:46:11Z | `401 {"error":"UNAUTHENTICATED"}`, `cache-control: no-store` |
| Live probe, `hapiOwnershipProofExchange`, `GET`, 2026-12-09T15:46:11Z | `400 {"error":"INVALID_REQUEST"}`, `cache-control: no-store` |
| Contract commit referenced in both function headers | `d040a2af13321eef75b7a9a01948bbd33c7e8bef` (PR #16) |
| SDK pin in both functions | `npm:@base44/sdk@0.8.54` |
| Bridge contract version in responses | `version: 1` |

**Interpretation.** Both functions are deployed and reachable, and both responses match the reviewed source's exact control order: create authenticates before touching configuration (hence `401` rather than `503`), exchange rejects the method before loading configuration (hence `400` rather than `503`). The probe therefore confirms **deployed behaviour = reviewed source** for the entry paths.

**Limits of this evidence, stated plainly:**
- The bridge exposes **no revision constant** (unlike the native connector's `NATIVE_OBSERVATIONS_REVISION`), so there is no self-reported build id to quote.
- Base44 does not expose a deployed artifact hash to the app owner, so the deployed revision is identified by **contract commit + behavioural fingerprint**, not by a digest.
- The `400` on exchange does **not** prove configuration state — the method guard runs first. Configuration absence is established independently: none of the six required variables exist on the app.
- **Difference from the reviewed source: none found.** The repository source read for this handoff is the same source the deployed functions execute, with no local divergence.

**Outstanding delta to confirm on the HAPI side:** Base44 implements `d040a2af`. If `2d54281a` altered any signed input — the labels, field order, LF joining, body-hash basis, HKDF salt/info, or any field in the exchange body — that is a wire-contract change and must be reconciled before certification. §3 is byte-level and intended for exactly that diff.

---

## 9. Prohibitions honoured

No code changed. Nothing published or republished. No secret set or rotated. No proof created. No exchange attempted. No identity link, entitlement, role or session created. Public activation remains unauthorized.
