# HAPI ID ↔ ELITE+ — PACKAGE 4A-E1 CONTROLLED ACCEPTANCE CHECKLIST

**Status: DEPLOYED / CONFIGURATION BLOCKED / PUBLIC ACTIVATION NOT AUTHORIZED**
**App:** `6a89a92c780c9ffa5ba886bc` · **Endpoint:** `https://waves-elite-sync.base44.app/functions/hapiOwnershipProofExchange`
**Bridge contract:** `d040a2af` (HAPI PR #16). **No code change is proposed by this document.**

---

## 0. Preconditions — all must be true before step 1

| # | Condition |
|---|---|
| P1 | HAPI Codespaces has **confirmed the signing contract** (§2 of the 4A-E1 report: HKDF-SHA256 key derivation, LF-joined canonical strings, `v1=` prefix, body hash over exact raw bytes). |
| P2 | The six required variables are set: `HAPI_BRIDGE_KEY_ID`, `HAPI_BRIDGE_SECRET` (≥32 bytes, shared with HAPI), `HAPI_BRIDGE_ISSUER=https://id.hapiinc.com`, `HAPI_ELITEPLUS_APPLICATION_ID=3e30e60d-b8c8-4b02-ab22-978f9785c0fc`, `HAPI_ELITEPLUS_CLIENT_ID=eliteplus-web`, `HAPI_BRIDGE_RESPONSE_ISSUER=base44:6a89a92c780c9ffa5ba886bc`. `HAPI_BRIDGE_SECRET_NEXT` stays unset. |
| P3 | One **designated test member** exists with `MemberApproval.approval_status = approved`. |
| P4 | HAPI holds a live link transaction for that member (client status no longer SUSPENDED, or a HAPI-side sandbox transaction). |
| P5 | Both sides have agreed the **nonce discipline**: a fresh transport nonce per HTTP attempt (see §6 — this is the trap). |
| P6 | Baseline captured: proof row count, replay row count, `MemberApproval` state for the test member. |

## 0b. Global prohibitions during this run

- **No identity link is created.** Base44 structurally cannot: the bridge touches only `HapiOwnershipProof`, `HapiBridgeReplay` and a **read** of `User`. No member, role, entitlement, session or link entity is written on any path.
- **No entitlement is granted.** Only HAPI reconcile activates a link.
- No publish, no republish, no function edit, no secret rotation mid-run.

---

## 1. Successful exchange

| Step | Action | Expected |
|---|---|---|
| 1.1 | Member session POSTs `hapiOwnershipProofCreate` with `confirm:true`, `transaction_id`, `nonce`, `hapi_subject`, `application_id`, `client_id`, `transaction_expires_at` | `200` `{proof_code, proof_id, expires_at}` |
| 1.2 | Confirm `expires_at − now ≤ 120000` and `expires_at ≤ transaction_expires_at` | true |
| 1.3 | HAPI POSTs the signed exchange with the proof code | `200`, body `status:"verified"`, `version:1` |
| 1.4 | Confirm echoed claims: `transaction_id`, `nonce` (= body nonce), `hapi_subject`, `application_id`, `client_id`, `base44_user_id` (= session member), `exchange_id` (= request) | exact match |
| 1.5 | Confirm response `issuer` = `base44:6a89a92c780c9ffa5ba886bc`, `audience` = `urn:hapi:application-account-link:complete` | exact match |
| 1.6 | Confirm proof row: `status:"consumed"`, `exchange_id` recorded, `consumed_at` set | true |

**Negative controls (same run):** wrong `application_id` → `403 APPLICATION_MISMATCH` at create; wrong `client_id` → same; second create on a live transaction → `409 TRANSACTION_ALREADY_BOUND`; `confirm` absent → `400 CONFIRMATION_REQUIRED`; 11 creates in 10 min → `429 RATE_LIMITED`.

## 2. Response signature verification (HAPI side)

| Step | Action | Expected |
|---|---|---|
| 2.1 | Recompute over `["HAPI-OWNERSHIP-EXCHANGE-RESPONSE-V1", "200", <exact request signature header>, <X-HAPI-Bridge-Response-Timestamp>, sha256Hex(<exact response body bytes>)].join("\n")` with the **response-direction HKDF key** | equals `X-HAPI-Bridge-Response-Signature` |
| 2.2 | Response timestamp within ±60 s of HAPI clock | true |
| 2.3 | Tamper one byte of the body, re-verify | verification **fails** |
| 2.4 | Substitute a different `exchange_id` in the body, re-verify | verification **fails** |

## 3. Replay prevention

| Step | Action | Expected |
|---|---|---|
| 3.1 | Re-send the **byte-identical** request (same key-id, timestamp, nonce, signature) | `409 BRIDGE_REPLAY` |
| 3.2 | Re-send with the same nonce but a different body | `401 BRIDGE_AUTH_FAILED` (signature no longer matches) |
| 3.3 | Confirm no second consumption occurred: proof row still `consumed` with the **first** `exchange_id` | unchanged |

## 4. Expiry

| Step | Action | Expected |
|---|---|---|
| 4.1 | Create a proof with `transaction_expires_at = now + 10 s` | `200`, `expires_at = now + 10 s` |
| 4.2 | Wait 11 s, then exchange | `410 PROOF_EXPIRED` |
| 4.3 | Confirm the proof was **not** consumed | `status:"issued"` |

## 5. Member eligibility withdrawal

> Requires explicit authorization to change one designated test member's approval. `adminSetMemberApprovalStatus` writes a `MemberApprovalAudit` row — that is expected. If changing a real member is unacceptable, **skip 5.x**: the in-memory suite already proves this path (98/98).

| Step | Action | Expected |
|---|---|---|
| 5.1 | Create a proof while the test member is `approved` | `200` |
| 5.2 | Set the test member to `rejected` | — |
| 5.3 | Exchange | `403 MEMBER_INELIGIBLE` |
| 5.4 | Confirm the proof was **not** consumed | `status:"issued"` |
| 5.5 | Restore `approved`; start a **new HAPI transaction** and issue a **new proof** before exchanging | `200`. The unsigned rejection provides HAPI no trusted expiry or proof of non-consumption, so HAPI will not retry the original proof. A same-proof Base44-only retry requires a separately approved exception and must not weaken HAPI's fail-closed policy. |
| 5.6 | Confirm no entitlement or link exists for the member | none |

## 6. Idempotent retry — read this before executing

The replay store is keyed on **`(key_id, header nonce)`**, while idempotency is keyed on **`exchange_id`** (body). They are different nonces:

- `X-HAPI-Bridge-Nonce` (header) → transport replay guard, **must be fresh on every HTTP attempt**.
- `nonce` (body, signed) → binds the proof row, **must stay identical** across retries.

| Step | Action | Expected |
|---|---|---|
| 6.1 | Re-send with the **same body** (same body `nonce`, same `exchange_id`), a **new header nonce**, a new timestamp and a new signature | `200` |
| 6.2 | Confirm identical `proof_id`, `exchange_id`, `transaction_id`, `base44_user_id` | exact match |
| 6.3 | Confirm `request_nonce` = the **new** header nonce, and `nonce` = the **original body** nonce | both correct |
| 6.4 | Re-send with a **different** `exchange_id` on the consumed proof | `409 PROOF_ALREADY_CONSUMED` |

**Trap:** a literal byte-identical retry is refused as `409 BRIDGE_REPLAY`, not answered idempotently. HAPI must mint a new transport nonce per attempt.

## 7. Binding and signature negatives

| Step | Action | Expected |
|---|---|---|
| 7.1 | Exchange a proof using a different `hapi_subject` | `403 BINDING_MISMATCH`; proof **not** consumed |
| 7.2 | Repeat 7.1 five times, then exchange correctly | `403 BINDING_MISMATCH` (locked at `failed_attempts = 5`) |
| 7.3 | Timestamp 61 s off | `401 BRIDGE_TIMESTAMP_SKEW` |
| 7.4 | Unknown key id with no rotation secret configured | `401 BRIDGE_AUTH_FAILED` |
| 7.5 | Unknown proof code | `404 PROOF_NOT_FOUND` |
| 7.6 | `GET` the endpoint | `400 INVALID_REQUEST` |

## 8. Evidence to capture

Per step: HTTP status, response headers (`X-HAPI-Bridge-Response-Timestamp`, `X-HAPI-Bridge-Response-Signature`), response body, and the server `proof_id`. Never capture the bridge secret, the proof code after use, or a full signature beyond the run record.

## 9. Post-run state verification

| Check | Expected |
|---|---|
| Identity links created | **0** (Base44 never creates one) |
| Entitlements / roles / sessions changed | **0** |
| `MemberApproval` for non-test members | unchanged |
| Test member approval | restored to its pre-run value |
| Proof rows | all `consumed` or expired |
| Replay rows | purged opportunistically after 600 s |
| Published functions | unchanged (no publish during the run) |

## 10. Abort conditions

Stop immediately on: any `5xx`, a `200` whose response signature does not verify, a `200` on a byte-identical replay, a consumed proof that should be `issued`, any link or entitlement appearing, or any non-test member's approval changing.

## 11. Exit criteria

GO for controlled activation only when §1–§7 pass with §9 clean. §5 may be waived with the in-memory suite standing in. Configuration alone (P2) does **not** constitute activation: nothing in this checklist creates a link, and HAPI reconcile remains the sole authority.
