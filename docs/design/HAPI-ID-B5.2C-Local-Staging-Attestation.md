# HAPI ID B5.2C — Local staging attestation

B5.2C builds on certified B5.2A commit `b36092c4070f55c02e4e6358529dc7dd7842e908`. It implements a local service and an in-process OIDC integration. It does not register an enrollment HTTP route, run on normal server startup, or enable the production alias flags.

## Base44 contract

The **Elite+ HAPI SSO Staging** Base44 app (`6b1ebbd6a9e20dade5224901`) uses `issueAccountAttestation` in `src/lib/server-fns.js`, delegating to `issueAttestation` in `src/lib/attestation.server.js`. It takes only the HAPI challenge; `requireUser` and `auth.me()` supply the authenticated account ID and current email.

- Exact protected header: `{"alg":"ES256","typ":"JWT","kid":"stg-es256-ae008f38"}`.
- Pinned public JWK: `{"kty":"EC","crv":"P-256","x":"XiNtCBfe8rWYIeB_fuV_AIPRj6IRQWlnvNYZ5kDC8XU","y":"xQcjmvhGz33PrTpLnAUApBjSqV9LtddZ-85MytzdwtU"}`. No private key is required or accepted.
- Compact JWS uses unpadded base64url and a 64-byte raw `R || S` signature. Verification uses the original encoded header and payload.
- Payload fields in signing order: `iss=elite-plus-staging`, `aud=hapi-staging`, `sub` (Base44 User.id), `email`, `email_source=base44_session`, `challenge`, `challenge_source=hapi`, `jti` (UUID v4), `iat`, `exp`. Times are Unix seconds, `exp` is exactly `iat + 120`, and `iat` can be at most 60 seconds ahead of the verifier. Activation additionally respects B5.2A's rule against persisting a future attestation timestamp.
- The [test fixture](../../tests/fixtures/base44StagingAttestationVectors.ts) preserves the exact supplied compact tokens and clocks: V1 verifies, V2 verifies cryptographically but is expired at `1600000300`, and V3 fails signature verification.

## Local flow and boundaries

1. Supply the service with a trusted synthetic member approval and a context derived from an authenticated HAPI session. The service checks the active session, exact immutable subject, staging client, application, tenant, and B3-style ownership link. Context must never come from untrusted form fields.
2. `issueChallenge` creates a random 32-byte challenge, retaining only its digest with the exact scope and a 120-second expiry. `beginMailboxVerification` verifies the pinned signature, the approved Base44 account and email, and the issued challenge; it then starts an independent HAPI OTP through an in-memory mailbox. A signature alone cannot activate an alias.
3. Capture the user's explicit approval of the exact attested email and consent version. Pass that consent to `verifyMailbox` with the mailbox code, and to `activate` to record it. Abandon the challenge and start a new one if the OTP handoff fails or either the challenge or attestation expires.
4. `activate` rechecks active authorization and consumes the verified OTP and signed challenge. It writes the session-bound OTP proof, consent, and alias in one PostgreSQL transaction. The B5.2A unique attestation ID stores the `jti` for replay protection, even after revocation. Failure rolls back all acceptance writes.
5. The local-only client `eliteplus-attestation-local` denies alias-dependent authentication by default. Explicitly attach the local claim resolver only in the in-process harness. It reuses the B5.2A scoped live lookup, without falling back to the HAPI primary email. The synthetic alias expires at the signed expiration or becomes unusable when the ownership link is revoked. The immutable HAPI subject and primary email are never changed.

The local schema installer accepts only a disposable loopback database named `b52c_test_<32 lowercase hex digits>`. It enables the existing B5.2A test OTP purpose only there; the shared production schema and public email-verification purpose list remain unchanged. No real mailbox, browser, Base44 service, or live OIDC provider is needed.

## Verification

Run the pinned-vector suite first:

```sh
./node_modules/.bin/vitest run tests/Base44StagingAttestation.test.ts
```

Create a fresh PostgreSQL 16 database in a disposable container, published to a loopback-only port with random test credentials and no persistent volume. Set `HAPI_STAGING_ALIAS_TEST_DATABASE_URL` to that database for the test process only, then run:

```sh
./node_modules/.bin/vitest run tests/LocalStagingAliasEnrollment.postgres.test.ts
npm run build
```

The PostgreSQL suite checks the exact pinned V1 at its fixed clock against a database that never issued its challenge. The positive enrollment and other signed database-test scenarios use an ephemeral test signer confined to the test process; signing parameters for the real verifier and all three pinned vectors are unchanged. Remove the disposable database and credentials after testing.

The local certification run passed the TypeScript build and **289 tests across 33 suites**, with zero failures or skips. That includes 5 pinned-verifier tests, 8 disposable PostgreSQL enrollment tests, 91 B3, 11 B4B, 71 B5.2A, 62 OIDC, and 41 email-verification regressions. This certifies the local synthetic integration only, not a live Base44 staging login.
