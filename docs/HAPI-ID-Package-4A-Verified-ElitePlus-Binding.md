# HAPI ID Package 4A — Verified Elite+ Account Binding

## Status

> Update: the wire contract and trust mechanism are now fixed in [Package 4A-B](./HAPI-ID-Package-4A-B-ElitePlus-Ownership-Proof-Contract.md). Statements below that the format is "not selected" are superseded.

**HAPI contract: PARTIAL. Live Elite+ binding: BLOCKED pending Base44 proof capability verification.**

This package specifies the handoff and exercises the HAPI contract with synthetic identities. It does not configure a production proof verifier, change runtime routes or feature gates, access Elite+ member records, or create production links.

## Existing capabilities

| Capability | Finding |
|---|---|
| Permanent HAPI identity | HAPI stores an internal identity-subject ID mapped to an immutable OIDC `sub`. Application links refer to that identity; email is not the link key. |
| Canonical relationship | `application_account_links` is unique by `(identity_subject_id, application_id)` and `(application_id, external_account_id)`. Current relationship states are `active` and `suspended`; `revoked` is not a schema state. |
| Link ceremony | HAPI has authenticated start/complete routes, explicit consent, CSRF and recent-authentication checks, and binds a five-minute transaction to the subject, HAPI session, application, client, nonce and audience. Ownership proof freshness is limited to 120 seconds; proof IDs are single-use. |
| Registry authority | The PostgreSQL link repository checks that the identity, tenant, application and client are active and that the client belongs to that application. |
| Production verifier | **Not configured.** The verifier interface requires trust to be specific to the application/client, but the production server does not inject a verifier or ceremony. Test verifiers are synthetic and are not evidence of Base44 signing or session capabilities. |
| Elite+ ownership proof and `pending_proof` | **Unverified.** This repository does not establish a Base44 server-side ownership-proof issuer, the `pending_proof` schema/lifecycle, or whether Base44 can prove the currently authenticated existing user. No Elite+ database or real member records were queried. Existing enrollment/profile documentation and client profiles do not establish that proof. |

Existing link reconciliation is idempotent for the same active owner and rejects a conflicting owner or a suspended record. It does not silently reactivate a suspended record. A failed or conflicting attempt must not trigger account creation, email-based matching, identity merging, role changes or entitlement changes.

The link schema does not retain revoked records, so it cannot enumerate historical revocations. Do not represent an absent row as proof that no pending or previously revoked relationship exists. Existing OIDC token regression checks assert that roles, membership and entitlement claims are absent; the link itself is not an application session or an entitlement.

Relevant HAPI implementation and evidence: [`ApplicationAccountLinkCeremony.ts`](../src/identity/ApplicationAccountLinkCeremony.ts), [`accountAuthenticationMethods.ts`](../src/routes/accountAuthenticationMethods.ts), [`ApplicationAccountLinks.ts`](../src/identity/ApplicationAccountLinks.ts), [`schema.sql`](../src/identity/schema.sql), [`AccountLinkingApi.test.ts`](../tests/AccountLinkingApi.test.ts), [`MultiClientFoundation.postgres.test.ts`](../tests/MultiClientFoundation.postgres.test.ts), and [`HAPI-ID-V2E-Stage5A-Build-Certification-Report.md`](./HAPI-ID-V2E-Stage5A-Build-Certification-Report.md).

## Verified binding protocol contract

1. The member starts from an authenticated HAPI account session. HAPI derives the identity subject and session server-side, requires CSRF protection, recent authentication and explicit consent, and issues a short-lived transaction and nonce.
2. The browser continues to Elite+ without asserting an account ID or email as proof. Elite+ must require its own authenticated session, verify that session's current user on the server, require confirmation, and select only an already-existing account. Expired sessions return the member to Elite+ authentication; they must not fall back to email matching or account creation.
3. Elite+ must return an ownership assertion bound to the exact HAPI transaction, nonce, audience, application and client, with its own stable existing account ID, unique proof ID, issue time and expiry. HAPI must validate the assertion through a trust mechanism approved for that application/client. The assertion must be current, one-time, replay-resistant and verifiable by HAPI independently of browser-supplied claims.
4. HAPI validates the registry mapping and active states, consumes the transaction/proof once, then creates the canonical association for the session-derived HAPI identity and verified Elite+ user ID. Repeating the same verified association is idempotent. A different existing owner or suspended relationship fails closed and goes to recovery; it is never overwritten or merged.
5. HAPI returns a safe confirmation to the member. Neither side returns provider tokens, Base44 privileged credentials, signing secrets, or an application session as a consequence of linking. Existing application roles and Commerce entitlements remain unchanged.

The final wire format and trust establishment are deliberately **not selected** until Base44 confirms its capabilities. A short-lived asymmetric signed assertion verified against a securely pinned/rotatable Base44 key is a candidate only if Base44 can issue it from its server-verified session. A one-time server-to-server exchange may be considered if Base44 cannot securely issue such an assertion. Browser-provided user IDs, email claims, `pending_proof`, and unsigned callback parameters are not acceptable substitutes.

The application and client identifiers must come from a server-controlled, approved configuration. The existing generic route accepts identifiers in its request and validates active registry membership; that alone does not establish a trusted Elite+ proof issuer or authorize a Base44 integration.

## Pending, conflicts, suspension and recovery

- **Pending proof:** treat as incomplete, expiring workflow state only. It must not be imported or promoted to an active HAPI link without a fresh, transaction-bound proof from the authoritative Elite+ session. Reconcile only through a member-initiated ceremony after Base44 confirms the record's meaning and lifecycle.
- **Expired or replayed proof:** reject; require a new transaction and fresh proof. Do not create a link.
- **Same-owner retry:** return the existing active link without creating another HAPI identity or link.
- **Different-owner conflict:** reject without disclosing the other owner's identity. Require verified account recovery; do not detach or transfer automatically.
- **Suspended link, app, client or tenant:** do not authorize a new link or data access. Preserve the state and audit. Reconciliation must not reactivate it.
- **Revocation:** the current link table has no `revoked` state or retained history. A future revocation design must define a terminal state, audit and safe rebinding/recovery policy before implementation; absence of a row is not a revocation record.
- **Audit:** retain the decision, authority, application/client, transaction reference, authentication method and outcome as appropriate. Never persist raw proofs, signing material, provider tokens or privileged credentials.

## Base44 Agent handoff

Please verify and implement these requirements in the existing Elite+ application before live HAPI binding is considered:

1. Identify the exact `pending_proof` schema, issuer, consumers, expiry and lifecycle. Confirm whether any records prove account ownership or are only enrollment hints; do not promote them based on email.
2. Show that the server resolves the Elite+ user ID from the current authenticated session, and that the selected account already exists and is active. Reject browser-submitted IDs, email-only lookup, account creation, role changes and entitlement changes.
3. Confirm a trusted backend-to-backend proof mechanism Base44 can support. It must bind the server-resolved user ID to HAPI's one-time transaction, nonce, audience, application/client, unique proof ID and short validity window. Agree on issuer/audience/key ownership, key rotation/revocation, replay storage, transport authentication and error behavior with HAPI before choosing a wire format.
4. Require explicit member confirmation, preserve existing Elite+ login/session state, and provide safe retry/cancel/recovery for expired sessions, duplicate links and ownership conflicts. Never disclose another account's ID.
5. Restrict callbacks to registered HTTPS origins and the expected linking transaction; prevent open redirects and CSRF. Return only a safe completion result to the browser, never a service credential, signing secret, provider token or new application session.

**Not verifiable from this HAPI repository:** Base44 session semantics and user-ID authority; `pending_proof` storage and issuer; whether server-side proof signing or a secure one-time backend exchange is available; Elite+ account state and callback/session behavior; and any production OAuth-client or member-record state. The Base44 Agent must supply evidence for these items. No live member data should be used for synthetic acceptance.

## Synthetic acceptance and release boundary

Focused HAPI tests exercise authenticated-session binding, explicit consent, missing/forged/wrong-owner proof rejection, replay/expiry handling, idempotent retry, conflicting ownership, active registry checks, suspended-link non-reactivation, and the PostgreSQL schema's lack of a `revoked` state. The PostgreSQL suite uses its existing disposable-schema gate and synthetic verifier. That verifier tests the HAPI contract only; it does not certify cryptographic trust or Base44.

Production verifier injection remains absent. All production data, feature gates, client permissions, Base44 configuration and entitlements remain unchanged. Packages 4B and 4C are out of scope.
