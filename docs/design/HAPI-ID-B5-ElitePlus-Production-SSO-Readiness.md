# HAPI ID B5: Elite+ Production SSO Integration Readiness (B5.1)

| Field | Value |
|---|---|
| Status | **B5.2A isolated local foundation.** No activation, live migration, secret change, account change or deployment. |
| Prepared | 2026-12-13 (UTC) |
| Baseline SHA | `74d0aae2853e952e7b4385f90f0e6604c299bc2f` (`release/hapi-id-production`, running in production) |
| Regression baseline | B4B sandbox certification (`docs/certifications/HAPI-ID-B4B-2026-12-13.md` on branch `docs/b4b-certification-2026-12-13`, PR #24, open, not merged) |
| Production target | Railway `hapi-id-production` / `production` / `bookwrm-identity-services` |
| Goal | HAPI ID becomes the primary identity provider for Elite+. Existing Base44 member accounts, data, entitlements and the Base44 authentication fallback are preserved. |

Every statement in this document carries one of three labels:

- **[F] Proven fact.** Verified read-only on 2026-12-13 against production PostgreSQL, Railway configuration, the B4B controller, Base44 confirmation or code at the baseline SHA.
- **[A] Assumption.** Reasonable but unverified.
- **[Q] Open question.** It must be answered before the step that depends on it.

---

## 1. Executive objective and baseline

**Objective.** Build the isolated HAPI identity foundation for a future, explicitly approved production Elite+ SSO pilot. No production client activation or Base44 changes are part of B5.2A. The immutable HAPI `sub` and primary HAPI email stay unchanged. Production aliases use storage and claim logic separate from the B4B sandbox path. No production email-based account selection is permitted without every gate in section 5.

**Certified baseline, verified 2026-12-13 ~12:55Z:**

| Check | Result |
|---|---|
| [F] Controller preflight | PASS. Deployment `dbe91dc0-8ef9-41ad-9c96-fad7bfc245f3`, SHA `74d0aae…`, configuration `VALID`, B4B history fingerprint unchanged (`90b19e43…e7d0c6`). |
| [F] B4B Checkpoints A, B and C | Certified for `eliteplus-sso-sandbox` only (PR #24). |
| [F] Sandbox client | `suspended` |
| [F] `HAPI_B4B_SANDBOX_VERIFIED_EMAIL_ENABLED` | `"false"` |
| [F] Sandbox lease | `HAPI_SSO_SANDBOX_STARTS_AT` and `HAPI_SSO_SANDBOX_EXPIRES_AT` are empty |
| [F] Sandbox evidence | 2 proofs (0 live), 2 bindings (1 ACTIVE verified alias, 1 REVOKED), 4 audit rows, 0 pending codes, 0 sessions |
| [F] H2 configuration | Original pilot restored (`HAPI_EMAIL_PILOT_APPLICATION_ID=5716f2cc-…`); the controller reports configuration `VALID` |
| [F] B3 link | `b3: PRESERVED` (controller fingerprint `112793b6…586e`) |
| [F] `eliteplus-web` and `eliteplus-enrollment` | Both `suspended` |
| [F] Production health | `/health` and `/health/ready` return 200 |
| [F] PR #24 | OPEN, not merged, one file (`docs/certifications/HAPI-ID-B4B-2026-12-13.md`) |

The four-user B4B sandbox roster in the HAPI Auth Lab app **does not represent** production Elite+. Nothing in this design relies on it.

### 1.1 Authoritative Base44 findings for B5.2A

The following production facts were independently verified by the Base44 team and supplied for this design update:

| Item | Verified production fact |
|---|---|
| Base44 application | App ID `6a89a92c780c9ffa5ba886bc`; published domain `https://elitesports.ai` |
| Existing account | User.id `6a8b1d1982ab34d9b4d006c0`; email `jeffjani@gmail.com`; role `admin`; the account email is marked verified |
| Application population and data | 12 Base44 users; the admin account has substantial records and associations, including 282,988 `NativeObservation` rows |
| HAPI primary email | `jeff@hapiinc.com`; no separate production Base44 account exists for this address |
| B3 ownership link | ACTIVE for the intended Base44 User.id. It proves account ownership only; it does not attest email ownership |
| Production SSO | No SSO provider is configured. Current login methods are password, Google and Apple. The app is currently `public_without_login` |
| Default OIDC callback | `https://app.base44.com/api/apps/6a89a92c780c9ffa5ba886bc/auth/sso/callback` |
| Signup hook | No `auth.before_signup` hook exists. A proposed hook can read `email`, `full_name`, `auth_method` and `identity_verified`, but not OIDC subject or issuer |
| Existing-user matching | Matching an existing user by OIDC email is not directly certified in production. B4B sandbox testing demonstrated successful reuse only in the sandbox |
| Proposed signup denial | Base44 reports a Before signup deny hook can prevent new-account creation. Its SSO behavior and timeout effects still require isolated testing |

The proposed signup hook is **not implemented and is not an active security control**. Production admin-account protection therefore relies on HAPI's fail-closed claim gate as well as future Base44 controls; B5.2A does not enable SSO.

## 2. Certified versus uncertified capabilities

| Capability | Status |
|---|---|
| HAPI email (H2/H4) Universal Login | [F] Production; `HAPI_UNIVERSAL_LOGIN_ENABLED="true"`, scoped by the H2 pilot allowlist |
| B3: Base44 account-ownership link for `eliteplus-web` (signed server-to-server exchange) | [F] Production record exists, one pilot member. Configuration still present; `HAPI_ELITEPLUS_OWNERSHIP_PILOT_ENABLED="false"` and `HAPI_ACCOUNT_LINKING_API_ENABLED="false"` |
| B4B: signed Base44 proof plus `SANDBOX_ALIAS` mailbox OTP, giving a client-scoped verified alias in the standard `email` claim | [F] **Sandbox-certified only** (`eliteplus-sso-sandbox`) |
| B4B: native Base44 SSO reusing an existing account | [F] **Sandbox-certified only**, one account |
| Native SSO for `eliteplus-web` | **Not certified.** The client is suspended and has **no redirect URIs** |
| Verified alias for any client other than the sandbox | **Not implemented.** The client ID is hard-coded (`SANDBOX_EMAIL_ALIAS_CLIENT_ID`, `src/oidc/OIDCService.ts:2719`) |
| Separate flags for claims and for alias management | **Not implemented.** A single B4B flag gates both |
| Durable record of OIDC issuance and claim decisions | **Not implemented.** Only operational logs exist |
| `eliteplus-enrollment` and new-member provisioning | **Not certified.** Out of scope for the first pilot |

## 3. Production Elite+ identity and account-link inventory

Read-only on 2026-12-13. Secrets, proof hashes and nonces were not read or printed.

| Item | Value | Basis |
|---|---|---|
| HAPI identity subject (internal) | `3475df06-4279-412e-99ee-821cbf4effbf`, `ACTIVE`, provider `HAPI_EMAIL` | [F] `identity_subjects` |
| Immutable HAPI OIDC `sub` | `179434a0-5a02-4e98-8afd-64084de5ceda` | [F] `identity_subjects.oidc_subject` |
| HAPI primary email | `jeff@hapiinc.com`, `email_verified=true`, unchanged since `2026-12-01T14:22:34.405Z` | [F] |
| Tenant | `e550fc5d-bde2-4ce5-9b0b-a085ce0b4209` (`eliteplus-sports`, active). Shared by `eliteplus-web`, `eliteplus-enrollment` and `eliteplus-sso-sandbox` | [F] |
| HAPI application for `eliteplus-web` | `3e30e60d-b8c8-4b02-ab22-978f9785c0fc`, "Elite+ Sports (elitesports.ai)", active. Equals `HAPI_ELITEPLUS_APPLICATION_ID` | [F] |
| Production Elite+ Base44 app | `6a89a92c780c9ffa5ba886bc`; published domain `https://elitesports.ai` | [F] independently verified by Base44 |
| Sandbox Base44 app (contrast) | `6b0f0f1bb6e7a0bee2a8a8d5` (from the sandbox redirect URI) | [F] |
| **B3 canonical link** | `application_account_links.id=f99b421d-3571-4a42-bcc1-15447be48ec2`, `external_account_id` = **`6a8b1d1982ab34d9b4d006c0`**, `status=active`, created `2026-12-10T23:12:33.319Z`. The only link for that application | [F] |
| Production Base44 User.id | **`6a8b1d1982ab34d9b4d006c0`** | [F] From the B3 exchange, which Base44 signs with the B3 response key. It also equals the configured `HAPI_ELITEPLUS_ALLOWED_BASE44_MEMBER_ID` (equality check only). **It differs from the sandbox User.id `6b1c99158bcd9da0d7ef576b`**, which must not be reused. |
| Production account email | `jeffjani@gmail.com`, marked verified by Base44; not recorded in HAPI | [F] independently verified by Base44. B3 response contains `base44_user_id` only (`Base44OwnershipProofBridge.ts:114,133`); the link table has no email column |
| B3 audit provenance | `authority=APPLICATION_OWNERSHIP_PROOF`, `client_id=eliteplus-web`, `authentication_method=HAPI_EMAIL`, `result=created`, `2026-12-10T23:12:33.319Z` | [F] |
| B3 exchange intent | `4f6849b9-…`, `status=canonical_persisted`. Created 23:12:32.269Z; proof expiry 23:14:31.151Z; transaction expiry 23:17:13.668Z | [F] |
| B3 consent scope | `consent:true` to **link this Base44 account to this HAPI identity for this application and client** (`ApplicationAccountLinkCeremony.ts:24-29,132-154`) | [F] It does not cover sharing an alternate email in OIDC claims |
| `eliteplus-web` client | `suspended`; `redirect_uris = []`; scopes `openid email profile`; `authorization_code` / `code`; `client_secret_basic`; `require_pkce=true`; methods `HAPI_EMAIL` | [F] |
| `eliteplus-enrollment` client | `suspended`; redirect `https://eliteplus.life/api/hapi-id/callback`; application `8dd5d43e-…` | [F] |
| Base44 account role and population | Existing User.id `6a8b1d1982ab34d9b4d006c0` is `admin`; 12 users; 282,988 associated `NativeObservation` rows | [F] independently verified by Base44 |
| Production Base44 login | No SSO provider; password, Google and Apple enabled; app is `public_without_login` | [F] independently verified by Base44 |
| Default production callback | `https://app.base44.com/api/apps/6a89a92c780c9ffa5ba886bc/auth/sso/callback` | [F] independently verified by Base44 |
| Signup hook | No `auth.before_signup` exists. Proposed hook fields are `email`, `full_name`, `auth_method`, `identity_verified`; no OIDC subject or issuer | [F] independently verified by Base44 |
| Existing account match | Production OIDC-email matching is not directly certified; B4B successful reuse applies to sandbox only | [F] independently verified by Base44 |
| Signup-deny proposal | Base44 reports a Before signup deny hook could prevent account creation; SSO behavior and timeout effects are untested | [F] reported by Base44; not an active control |

**What B3 proves.** B3 proves **ownership of the Base44 account**: Base44 authenticated the member with `auth.me().id` and returned a signed `base44_user_id` bound to HAPI's transaction, nonce, subject, application and client. B3 proves **nothing about email ownership**. It carries no email and performs no mailbox verification.

**Can B3 alone support production alias enrollment? No.** B3 proves ownership of the exact Base44 User.id, not that the HAPI identity owns that account's email. Production claim issuance additionally requires all of the following:

1. Approved active HAPI identity and immutable OIDC subject on the production pilot allowlist.
2. Exact active client/application/tenant grant and active client, application and tenant.
3. ACTIVE B3 ownership link to the intended Base44 User.id.
4. Base44-attested email for that authenticated account, independently verified through HAPI, plus explicit consent to disclose it to this client and application.
5. Active, non-expired production alias binding. Email similarity, matching primary email, or B3 alone never authorizes account selection.

## 4. Data flow and identity trust architecture

```
Elite+ member browser
   │ 1. "Sign in with HAPI ID" (Base44 native SSO, production Elite+ app)
   ▼
HAPI /authorize  ── client eliteplus-web (active only in a pilot window), PKCE S256, nonce, exact redirect URI
   │ 2. HAPI email login (H4), admitted by the H2 allowlist grant for app 3e30e60d / tenant e550fc5d
   ▼
HAPI /token  ── client_secret_basic, code + verifier
   │ 3. resolveClaimsForClient(sub, client=eliteplus-web, scope ∋ email)
   │      decision = PRIMARY | VERIFIED_ALIAS(binding_id), written to the durable decision log (new)
   ▼
ID token { sub=179434a0…, email=<verified alias>, email_verified=true }   (UserInfo resolves the same way, live)
   │ 4. Base44 validates the token (issuer, audience, JWKS signature, nonce)
   ▼
Base44 selects the existing user by email == 6a8b1d…06c0's email  [A]; must not auto-create (section 8)
```

Trust boundaries:

- **HAPI is authoritative for:** the subject, authentication, client and application authorization, the alias decision and the claims.
- **Base44 is authoritative for:**
  - Which User.id owns which email, attested through a signed exchange.
  - Account selection at SSO.
  - Roles, entitlements and member data.
- **The browser is never trusted** for User.id, email, subject, application or client. This is already the case in B3 and B4B.

## 5. Production verified-alias design

**Principle.** A production alias binding is created **only** when all of the following hold. It is **never** created from an email string alone.

1. **[Ownership]** An `active` B3 `application_account_links` row exists for the same `(identity_subject_id, application_id)`. Its `external_account_id` is the target User.id.
2. **[Account email attestation]** Base44 returns, signed, the **current email of that same User.id**. Preferred: add a signed `base44_email` claim to a B3-style exchange response, using the production bridge key, never the sandbox key. Alternative: a production B4B-style proof with production-only key, ID, issuer and origin. The User.id in the attestation must equal the B3 link's `external_account_id`.
3. **[Mailbox]** The HAPI H2 OTP is sent to that exact email under a production alias purpose distinct from `SANDBOX_ALIAS`. It is consumed once by the same HAPI session.
4. **[Consent]** Explicit consent to present this alias to **this application and client only**. Recorded with session, time and client.
5. **[Pilot gate]** The subject is on the production alias pilot allowlist (section 6).

**Storage.** Add new production tables. Do not reuse or copy the sandbox tables.

- `application_verified_email_bindings`:
  - Columns include `identity_subject_id`, immutable `hapi_subject`, `tenant_id`, `application_id`, `client_id`, `account_link_id` (FK to `application_account_links`), `external_account_id`, `base44_email`, `base44_email_verified`, `verified_email`, `base44_attestation_id`, attestation timestamps/expiry, `hapi_verification_id`, `hapi_verified_at`, `consented_session_id`, `consent_version`, `consented_at`, `expires_at`, `status` (`ACTIVE` / `REVOKED`), `revoked_at` and `revocation_reason`.
  - Partial unique indexes on `ACTIVE` rows:
    - `(application_id, client_id, identity_subject_id)`.
    - `(application_id, client_id, external_account_id)`.
    - `(application_id, lower(verified_email))`, which is collision prevention.
- `application_verified_email_audit`: event types `ATTESTED`, `EMAIL_VERIFIED`, `CONSENTED`, `ACTIVATED`, `REVOKED`, `INVALIDATED`, `B3_LINK_REVOKED`.

The database guard rejects an alias unless the exact B3 link is ACTIVE and matches identity, app, tenant and external account; the HAPI subject must match that active HAPI_EMAIL identity. Subject, account, email and provenance fields are immutable. Updating the B3 link away from `active` atomically revokes linked aliases and records `B3_LINK_REVOKED`. A binding expires; an absent or expired attestation, consumed production-purpose HAPI OTP, or consent fails claim resolution.

**Integrity rules, all of which fail closed:**

- Every authorization-code completion, token issuance and UserInfo request re-checks the conditions below. For `eliteplus-web`, if any requirement fails, deny the OIDC operation with an appropriate error. **Never fall back to the HAPI primary email** for this client.
  - The binding is `ACTIVE`.
  - The B3 link is `active` and has the same `external_account_id`.
  - The client, application and tenant all match the request.
  - The HAPI subject is approved and matches the immutable OIDC `sub`.
  - The persisted Base44 attestation was cryptographically validated during enrollment; the independent HAPI OTP provenance is consumed for this email; the binding is unexpired; consent covers this exact client and application.
- Revoking the B3 link cascades to revoke the alias.
- A new alias for a different email or User.id requires revoking the old binding and running a new attestation. Nothing is overwritten silently.
- No merge, re-pointing or account replacement anywhere.

**Explicitly not done:** promoting sandbox bindings, keys or proofs; inferring an alias from the Base44 roster; auto-enrolling aliases.

## 6. Client, session and security separation

**Separate feature controls.** All are default-off or empty, and all fail closed.

| # | Control | Mechanism | Default |
|---|---|---|---|
| 1 | OIDC production-alias claim resolution | New `HAPI_PRODUCTION_ALIAS_CLAIMS_ENABLED`, plus `HAPI_PRODUCTION_ALIAS_CLIENT_GRANTS` JSON grants `[{clientId, applicationId, tenantId}]`. A grant matches only if all three match | off / `[]` |
| 2 | Production alias enrollment | New `HAPI_PRODUCTION_ALIAS_ENROLLMENT_ENABLED`, independent of #1. Enrollment remains unimplemented in B5.2A | off |
| 3 | Enrollment and new-account provisioning | `eliteplus-enrollment` stays `suspended`. HAPI issues no "create account" signal, and Base44 auto-signup must be off (section 8) | suspended |
| 4 | Client activation | Existing `oidc_clients.status` (`suspended`/`active`), changed only by the attended controller | suspended |
| 5 | Pilot identity allowlisting | Existing H2 `HAPI_EMAIL_APPLICATION_ALLOWLISTS` grant for app `3e30e60d` and tenant `e550fc5d`, plus new `HAPI_PRODUCTION_ALIAS_PILOT_SUBJECTS` (immutable HAPI OIDC subject UUIDs) for #1 and #2 | empty |
| 6 | Emergency rollback | Suspend `eliteplus-web`, set #1 off, or revoke the production binding. For `eliteplus-web`, rollback denies claim issuance; it never restores primary-email fallback | — |

The B4B sandbox flag and code path stay **unchanged**. They remain the frozen regression baseline. Production code paths must not accept `eliteplus-sso-sandbox`, and the sandbox path must not accept production clients.

**OIDC and session checklist for `eliteplus-web`:**

| Item | Current state | Required |
|---|---|---|
| Issuer | [F] `OIDC_ISSUER=https://id.hapiinc.com` | Base44 configures the exact issuer; discovery is used |
| Audience | [F] ID token `aud`=`client_id` (standard) | `eliteplus-web` only |
| Client credentials | [F] `client_secret_basic`; secrets stored hashed (production hardening) | **Rotate** to a fresh secret entered only into the Base44 production SSO settings. Never reuse the sandbox secret |
| Redirect URIs | [F] **empty** | Register only `https://app.base44.com/api/apps/6a89a92c780c9ffa5ba886bc/auth/sso/callback`, when separately authorized |
| State, nonce, PKCE | [F] Nonce required on all authorizations; `require_pkce=true`; S256 format enforced for the sandbox (`OIDCService.ts:577-588`) | Enforce **S256-only** for `eliteplus-web` too (generalize the sandbox rule into a per-client attribute) |
| Grants | [F] `authorization_code` only | Keep. Refresh grant stays disabled (`HAPI_REFRESH_GRANT_ENABLED="false"`) |
| Token lifetime | [F] Access token `expires_in: 300` (`OIDCService.ts:1100`) | Keep 300 s; [Q] confirm the ID-token `exp` matches |
| Sessions | [F] Persistent sessions off; HAPI sessions carry `client_id` | Alias enrollment requires recent (≤ 10 min) HAPI_EMAIL authentication, as in B4B |
| JWKS and keys | [F] Key-rotation service serves JWKS | No change; verify Base44 refetches on `kid` change |
| Revocation | [F] Client suspension and session revocation exist | Add alias revocation (section 5) and B3-link cascade |
| Secret rotation | [F] Documented for other clients | A runbook entry for `eliteplus-web` and the production attestation key |
| Leakage across boundaries | [F] Today the alias applies only to the sandbox client ID | Grants match on client, application and tenant together; resolver queries are keyed on all three; tests prove no cross-client leakage |

## 7. Required changes ranked by necessity

**R1. Without these, production is impossible or unsafe:**

1. **Generalize alias claim resolution** from the constant `SANDBOX_EMAIL_ALIAS_CLIENT_ID` to a grant-matched resolver behind the separate claims flag (#1). The sandbox path stays as-is.
2. **Production verified-alias bindings and audit tables**, with the uniqueness rules and B3-link cascade from section 5. Additive migration only.
3. **Production enrollment endpoints** (#2): consent, then Base44 email attestation for the B3 User.id, then H2 OTP to that email, then the binding. These reuse the B4B service logic, parameterized by client grant, with a new OTP purpose.
4. **Signed Base44 attestation of `email` for a B3-linked User.id**, using a production key. This needs work on the Base44 side (section 8).
5. **Base44 must not auto-provision on unknown email** for the production app, or else HAPI must be able to ensure that is impossible (section 8).

**R2. Required for certification:**

6. A durable, privacy-reviewed **claim-decision log** `oidc_claim_decisions` with these columns:
   - `occurred_at`, `request_id`, `correlation_id`, `client_id`, `application_id`, `tenant_id`, `identity_subject_id`.
   - `flow` (`token` / `userinfo`), `decision` (`PRIMARY` / `VERIFIED_ALIAS`), `binding_id`, `result` (`issued` / `failed` / `error_code`).
   - `alias_email_hash`, an HMAC with a dedicated key, never the raw email.
   It must never hold tokens, codes, OTPs or secrets.
7. Per-client **S256-only PKCE** for `eliteplus-web`.

**R3. Operational data and configuration changes, made by the attended controller and not by code:**

8. Register the exact `eliteplus-web` redirect URI.
9. Rotate the `eliteplus-web` client secret.
10. Generate production attestation keys.
11. Add the H2 allowlist grant for app `3e30e60d`.

**Not required:** new account-linking logic (B3 suffices), changes to the B4B sandbox, enrollment-client work, or a refresh grant.

## 8. Base44 dependencies and platform limitations

| # | Dependency | Why | Status |
|---|---|---|---|
| D1 | Production app ID and callback | App `6a89a92c780c9ffa5ba886bc`; default callback is exact and listed in section 1.1 | [F] verified; any custom-domain callback remains [Q] |
| D2 | **How native SSO selects the user.** Is it by OIDC `email`? Is `sub` stored and preferred on later logins? | Account-selection correctness; whether a later alias change could switch accounts | [Q] Production existing-user email matching remains uncertified; B4B success was sandbox-only |
| D3 | **Auto-provisioning control and hook behavior.** Does Before signup denial cover SSO, fail closed on timeout, and preserve existing accounts? | Prevents duplicate or unapproved users | [Q] Blocking. No hook currently exists; Base44 reports a deny hook can prevent new accounts, but the SSO path and timeout behavior require isolated tests. It is not an active control |
| D4 | **Signed email attestation for the B3-linked User.id** | Section 5 | [Q] Base44 endpoint/protocol is not implemented. Proposed hook cannot provide OIDC subject or issuer |
| D5 | Notify, or block SSO, when a member changes their Base44 email | Prevents stale alias/account mismatch | [Q] Need a signed current-email attestation or reliable revocation event before production activation |
| D6 | SSO must not modify roles, entitlements or profile fields | Existing-user protection | [Q] Confirm which fields Base44 writes from OIDC claims (for example name from `profile` scope); test with synthetic staging account |
| D7 | Keep Base44's native login as a fallback | Rollback path | [A] Unaffected by HAPI; [Q] confirm SSO is additive |
| D8 | Production roster snapshot before and after the pilot (IDs, emails, roles, entitlements, creation dates) | Duplicate and entitlement evidence | [Q] Base44 team process |
| D9 | Base44 audit or export of the SSO login event (User.id, time, `sub`) | Closes the B4B evidence gap | [Q] |
| D10 | JWKS caching and `kid` rotation behavior | Key rotation safety | [Q] |

**Known limitation:** Base44 custom account-ID mappings (`sub` to User.id) are **not assumed** to exist. Production authorization never treats an OIDC email match as sufficient; the independent HAPI gates in section 5 are mandatory.

## 9. Threat model and mitigations

| Threat | Mitigation |
|---|---|
| Unauthorized admin-account selection by email | Require exact allowlisted immutable HAPI `sub`, active client/application/tenant grant, ACTIVE B3 link to the intended User.id, current Base44 email attestation, independent HAPI verification and exact client consent. Never use primary-email fallback |
| Duplicate Base44 user | Send only a fully gated alias; test Base44's signup-deny hook in isolated staging (D3); roster diff before and after (D8). The proposed hook is not active in production |
| Unapproved first-time SSO provisioning | `eliteplus-enrollment` suspended; D3; pilot subject allowlist |
| Wrong account selected | The alias must equal the Base44-attested email of the B3 User.id; unique `(application, lower(alias))`; live re-check at issuance |
| Unauthorized role or entitlement change | D6; pilot scope `openid email`; before-and-after entitlement diff |
| Member data loss | No HAPI writes to Base44; SSO is additive; fallback login kept (D7) |
| Alias reused on another client | Grant matches client, application and tenant together; bindings keyed by client and application; cross-client tests |
| Email-collision takeover (attacker controls a mailbox matching another member's Base44 email) | Mailbox OTP alone is insufficient. The **B3 ownership proof of that exact User.id** is also required, plus Base44 attestation that the email belongs to it |
| Stale ownership proof | Proofs and attestations are single-use, short-lived (≤ 120 s) and transaction-bound; the B3 link must still be `active` at every issuance |
| Base44 email changes after binding | D5; re-attest on enrollment; on mismatch, revoke |
| Sandbox credentials or bindings used in production | Separate tables, keys and flags; sandbox key ID ≠ B3 key ID ([F] verified); production code rejects the sandbox client and the reverse |
| Leaked client secret | Rotation runbook; redirect URI exact match; PKCE S256 |
| Alias visible to other relying parties | Claims resolved per client; default primary email; tests |
| Insider or operator error during activation | Attended controller, single-use authorization IDs, a lease, automatic closeout and fingerprinted baselines (the B4B pattern) |

## 10. Regression and staging certification matrix

Staging uses a **non-production Base44 app** and **non-production members**. Every row needs HAPI DB and decision-log evidence plus a Base44 roster or audit export.

| ID | Test | PASS criteria | Evidence |
|---|---|---|---|
| S1 | Existing-account reuse | Same `sub`; `email`=attested alias; `email_verified=true`; same User.id; roster count unchanged | Decision log `VERIFIED_ALIAS` + binding ID; Base44 login event; roster diff = ∅ |
| S2 | HAPI email ≠ Base44 email | As S1; HAPI primary email unchanged | `identity_subjects` unchanged |
| S3 | Wrong account ownership (proof or attestation for a different User.id than the B3 link) | Binding refused; audit `FAILED`; no claims change | HTTP 4xx; no binding row |
| S4 | Missing, unverified, or expired alias | `eliteplus-web` token issuance and UserInfo fail closed; no primary-email claim and no new user | OIDC error; roster unchanged |
| S5 | Revoked alias or B3 link | The next authorization, token and UserInfo fail closed; no primary-email fallback | Audit `REVOKED`/`INVALIDATED`; OIDC error |
| S6 | Expired or replayed proof, attestation or OTP | Rejected; nothing consumed twice | Single `CONSUMED` row; 4xx |
| S7 | Email collision (alias already bound to another subject in the app) | Unique violation produces a refusal | No second ACTIVE row |
| S8 | Wrong OIDC client, tenant, application or subject | Reject for `eliteplus-web`; no alias leakage to any other client; B4B remains unchanged | OIDC error; unrelated-client claims unchanged |
| S9 | Expired authorization (code or lease) | `invalid_grant`; no session | Logs and decision `failed` |
| S10 | Attempted auto-provisioning (allowlisted subject, no binding, unknown email) | Base44 refuses or HAPI does not admit; **no new user** | Roster diff = ∅ |
| S11 | Duplicate-user prevention (repeated logins ×3) | One user; same User.id each time | Roster and login events |
| S12 | Role and entitlement preservation | Before == after for the test member | Base44 export diff |
| S13 | Rollback (claims flag off, grant removed, or client suspended) | `eliteplus-web` authorization/claim issuance is denied; no primary-email fallback; health PASS | OIDC error; HTTP 4xx |
| S14 | B3 regression | Existing B3 tests pass; the production B3 fingerprint is unchanged | Test output; controller |
| S15 | B4B regression | Sandbox tests pass; the sandbox fingerprint is unchanged; production grants never match the sandbox | Test output; preflight |
| S16 | B3 link cascade (suspend link) | Alias disabled at the next issuance | Audit `INVALIDATED` |

Automated tests (Vitest) should extend:

- `tests/OIDCLiveClaimResolution.test.ts`, `tests/OIDCUserInfo.test.ts`, `tests/OIDCEmailClaimValidation.test.ts`.
- `tests/SandboxVerifiedEmailService.test.ts` and `tests/SandboxVerifiedEmailRoutes.test.ts`, for regression only.
- `tests/ApplicationAccountLinkCeremony.redis.test.ts`, `tests/Base44OwnershipProofBridge.test.ts`, `tests/ElitePlusOwnershipProofIntegration.test.ts`.
- `tests/OIDCClientSuspension*.test.ts`, `tests/OIDCPKCETest.test.ts`.
- One new PostgreSQL-gated suite, `tests/ApplicationVerifiedEmail.postgres.test.ts`, using a random schema, following the repository convention.

### Base44 email-attestation contract required before enrollment

The proposed `auth.before_signup` hook is insufficient: it has no OIDC subject or issuer, and it does not attest the currently authenticated Base44 account. A separate authenticated Base44 endpoint or extension to the B3 exchange must return a production-key-signed, one-time assertion. Minimum signed claims:

- `iss`: the pinned production Base44 app issuer for `6a89a92c780c9ffa5ba886bc`.
- `aud`: the exact HAPI production email-attestation audience.
- `jti`, `challenge_id`, and `nonce`: unique, one-use values bound to a short-lived HAPI challenge.
- `hapi_subject`, `tenant_id`, `application_id`, and `client_id`: copied from the server-generated challenge, not browser input.
- `base44_user_id`: obtained server-side from the authenticated Base44 session and required to equal the ACTIVE B3 link's `external_account_id`.
- `email` and `email_verified=true`: obtained server-side from that same authenticated Base44 user; this is the current account email, not user-supplied input.
- `iat` and `exp`: bounded to the challenge lifetime (at most 120 seconds); replay and expiry are rejected.

The signing key and issuer must be production-specific and independent of B4B sandbox keys. HAPI must verify signature, key ID, issuer, audience, challenge, nonce, expiry, one-use status and the ACTIVE B3 link before recording the assertion. The endpoint must fail closed if the user's email is unverified or changes during the ceremony.

### Remaining HAPI enrollment workflow (not in B5.2A)

After the Base44 contract exists, HAPI must independently authenticate the member with a recent HAPI email session, display the exact Base44 User.id/email and client/application scope, capture explicit consent, send a HAPI OTP with the distinct `PRODUCTION_ALIAS` purpose to the attested email, and consume that OTP once in the same session. HAPI must recheck the B3 link and all grants before activation, reject account/email collisions, preserve immutable subject/email provenance, and support revocation. Enabling this OTP purpose in the shared verification subsystem is deferred with enrollment. No account alias is created by B5.2A.

The Base44 signup-deny hook needs isolated tests for existing-user SSO, unknown-user denial and timeout behavior. It remains unimplemented and is not an active security control.

## 11. Single-account production pilot plan

**Scope:**

- One HAPI subject `3475df06…` (`sub 179434a0…`).
- One Base44 User.id `6a8b1d1982ab34d9b4d006c0` (from B3).
- One client, `eliteplus-web`.
- `eliteplus-enrollment` stays suspended.

**Preconditions:**

- Staging S1–S16 all PASS.
- D1–D4 and D6 answered by Base44.
- Code reviewed, merged to `release/hapi-id-production` and deployed with every new flag off.
- B3 and B4B regressions pass on the new SHA.
- A separate **owner authorization** for each phase.

**Phases, each run as its own attended, controller-managed window:**

- **P1, enrollment window.** Enable #2 for the one subject. Attest the email of `6a8b1d…06c0`, run the OTP and get consent, producing one ACTIVE binding. Close #2.
- **P2, SSO window (≤ 25 min).**
  - Register the redirect URI and rotate the secret beforehand.
  - Enable #1 with a single grant, activate `eliteplus-web`, and allow one native SSO login.
  - Close: suspend the client, set #1 off, and verify.
- **P3, evidence.** Production roster and entitlement diff from Base44; decision-log row; update the controller fingerprint only with justification.

## 12. Activation, monitoring and rollback runbook (outline)

1. **Preflight.** SHA and health; B3 and B4B fingerprints; all clients suspended; flags off; no lease; H2 rollback file present; Base44 roster snapshot received.
2. **Stage.** Fresh single-use authorization ID. Configuration: #1 on with exactly one grant, pilot subject allowlist, H2 grant. Same-SHA redeploy. Watcher armed **before** OPEN.
3. **Activate.** Set `eliteplus-web` to `active`. Verify the resolver offline: alias for `eliteplus-web`, primary email for every other client.
4. **Monitor.** Decision log; OIDC request logs (`authorize`, `token`, `userinfo`); error rates; Base44 login event.
5. **Close** (on result, any anomaly, or expiry). Suspend the client; #1 off; clear grants; restore H2; revoke pilot sessions; redeploy the same SHA; health PASS.
6. **Rollback triggers:**
   - Wrong account.
   - New-account prompt.
   - Any roster or entitlement change.
   - Any decision `VERIFIED_ALIAS` for an unexpected client or subject.
   - Health failure.
   Rollback is step 5, run immediately, without a deploy.
7. **Post-checks.** B3 fingerprint unchanged; binding preserved; preflight PASS; Base44 roster diff.

## 13. Implementation work packages

| WP | Scope | Affected modules | Tests |
|---|---|---|---|
| WP1 | Separate flags and grants (#1, #2, pilot subjects) | `src/config/FeatureFlagService.ts`, a new `src/identity/verifiedAlias/VerifiedAliasGrants.ts` (pattern from `src/email/EmailPilotAllowlist.ts:35-68`) | Flag defaults off; malformed grants fail closed |
| WP2 | Production tables and read/revocation repository | New `src/identity/verifiedAlias/schema.sql` and `PostgresVerifiedAliasRepository.ts`; FK/trigger to enforce active B3 ownership and atomic revocation | Isolated postgres suite: uniqueness, cascade, collision, immutability |
| WP3 | Fail-closed production claim resolution | `src/oidc/OIDCService.ts` (preserve the sandbox branch; add exact-grant production branch), wiring with default-off flags | Token, UserInfo, no-fallback and cross-client leakage tests |
| WP4 | Base44 signed email attestation | Deferred; contract above requires current email and authenticated User.id bound to a HAPI challenge | Base44 isolated integration tests before production enrollment |
| WP5 | HAPI enrollment routes | Deferred; recent HAPI authentication, explicit consent and separate-purpose OTP | Route tests after the Base44 contract is available |
| WP6 | Claim-decision log | New `oidc_claim_decisions` table and writer at `OIDCService` token/UserInfo paths (`:750-765`, `:1000-1005`) | No raw tokens or emails stored; one row per issuance |
| WP7 | Per-client S256 enforcement | `src/oidc/OIDCService.ts:577-588` | `OIDCPKCETest.test.ts` |
| WP8 | Controller extension (operations, outside the repository) | A new production window mode in the operator controller, keeping the B4B mode intact | Dry-run preflight |

## 14. GO/NO-GO checklist

GO for the production pilot only if **every** item holds:

- [ ] WP1–WP7 merged; all new flags default off in production; B3 and B4B regressions PASS.
- [ ] Staging S1–S16 PASS with recorded evidence.
- [ ] Base44 D2–D6 answered in writing; D3's SSO behavior and timeout failure mode tested in isolated staging.
- [ ] Signed Base44 email attestation contract and HAPI OTP/consent workflow implemented and tested; the proposed hook is not treated as a control.
- [ ] Production Base44 email for `6a8b1d…06c0` attested by Base44 and verified by HAPI OTP (P1).
- [ ] `eliteplus-web` redirect URI registered; secret rotated; Base44 production SSO configured but not yet exposed to members.
- [ ] Pre-pilot production roster and entitlement snapshot received.
- [ ] Controller production mode preflight PASS; watcher and rollback tested.
- [ ] Separate owner START authorization.

NO-GO if any of these occur:

- Production User.id or email is unverified.
- Any production `eliteplus-web` flow can issue or disclose the primary HAPI email when the alias gate is absent.
- Base44 may auto-create users with no accepted mitigation.
- Any cross-client alias leakage appears in tests.
- The B3 or B4B fingerprint drifts without justification.

## 15. Decisions requiring owner approval

1. **Attestation source:** extend the B3 exchange response with a signed `base44_email` (recommended; reuses the certified B3 channel), or build a separate production B4B-style proof.
2. **Alias email:** confirm that the production alias should be whatever Base44 attests for `6a8b1d…06c0`, expected `jeffjani@gmail.com`.
3. **Auto-provisioning risk acceptance** if Base44 cannot disable SSO signup (D3).
4. **Pilot scope request:** `openid email` only (recommended) versus `openid email profile`.
5. **Decision-log retention period** and the HMAC key for `alias_email_hash`.
6. **Keep B4B sandbox code** as the frozen regression path (recommended), versus retiring it after production certification.
7. **Merge timing for PR #24.** Merging redeploys production with documentation-only changes.
8. The owner has authorized **B5.2A WP1–WP3** on an isolated local feature branch only; this does not authorize deployment, production migration, activation, or Base44 changes.

---

### Open questions summary

- [Q] Whether a custom-domain callback is required in addition to the verified default callback (D1).
- [Q] SSO matching basis (D2).
- [Q] Auto-signup deny hook's actual SSO behavior and timeout effects (D3).
- [Q] Signed current-email attestation endpoint and immutable identity binding (D4).
- [Q] Email-change handling (D5).
- [Q] Fields written by SSO (D6).
- [Q] Fallback (D7).
- [Q] Roster process (D8).
- [Q] Login audit export (D9).
- [Q] JWKS behavior (D10).
- [Q] ID-token `exp` value.
- [Q] Production alias expiry/freshness policy and email-change revocation mechanism.

### B5.2A boundary and next action

B5.2A implements only local HAPI flags/grants, isolated alias storage and fail-closed claim resolution. It does not create alias records, install the Base44 hook, register SSO, activate clients, run schema DDL, or deploy. **B5.2B recommendation:** obtain and test the signed Base44 current-email attestation endpoint contract in an isolated non-production Base44 app, including existing-user matching, signup-deny and timeout behavior, before implementing HAPI OTP/consent enrollment.

### B5.2A disposable PostgreSQL security verification (2026-12-13)

Local verification uses PostgreSQL 16 in a uniquely named Docker container and database,
random test-only credentials, a localhost-only ephemeral port and tmpfs storage.
The database URL is supplied only to test child processes; no live database is used.
The container, credentials and test data are removed after each run.
The production-alias harness rejects remote hosts and databases outside the disposable
`b52a_test_<random UUID without hyphens>` naming boundary.

The four previously skipped repository cases now execute. The collision fixture was
corrected to avoid another test's email and to assert the named case-insensitive unique
index, rather than accidentally failing the email-normalization CHECK.
The harness installs the real identity, session and email schemas before alias triggers.
Additional synthetic cases verify wrong subject/account, inactive B3 ownership,
client/application/tenant isolation, NULL evidence, revoked/expired/recent-authentication
session requirements, OTP purpose/destination/status/timing, provenance reuse, collisions,
immutable binding fields and terminal revocation with activation/revocation auditing.
Real OIDC authorization, token and UserInfo endpoints reject aliases revoked directly
or through the underlying PostgreSQL B3 link without disclosing the primary HAPI email.
Claims/grant/pilot removal and repository failure also fail closed in endpoint tests.

**OTP/consent session binding:** an additive, immutable `production_alias_otp_session_proofs`
table records which authenticated HAPI session consumed each `PRODUCTION_ALIAS` OTP. Its guard
accepts only a consumed, unexpired, recent `PRODUCTION_ALIAS` challenge and an active, unexpired
`HAPI_EMAIL` session of the same subject and client. Activation requires that proof to name the
exact consenting session, subject, client and consumption time, so a sibling session of the same
subject cannot silently supply consent. Live lookup re-checks the same proof.

**Certification boundary:** the shared production email schema still intentionally rejects
`PRODUCTION_ALIAS`, so no production alias can be created (fail-closed); that purpose is enabled
only in the disposable synthetic schema, with a separate test preserving the production boundary.
Signed Base44 attestation acquisition/verification, the enrollment flow that writes OTP session
proofs, and the explicit browser consent UI are B5.2B scope. Neither production alias flag,
production grant, live record nor deployment is activated by this verification.

Final local validation: **230 passed, 0 failed, 0 skipped** across 28 test files; TypeScript
build passes. The alias repository suite has **50 passed** (the original four plus
46 additional database security cases). The additional OIDC suspension database
regression uses its dedicated test URL pointed at the same disposable localhost
database, never a configured production database. The E1 tenant-isolation suite runs in a
separate disposable container under the name its harness pins. B3 and B4B regressions pass;
the protected B4B controller/ledger and production release ref are unchanged.

**B3 link reassignment (re-verification):** the B3 revocation trigger previously fired only on
`status` changes, so an in-place change of an active link's owner, application or Base44 account
left the alias `ACTIVE` (live lookup failed closed, but reverting the change revived the earlier
consent and the stale row blocked the new owner). The trigger now also fires on those columns and
revokes terminally with `B3_LINK_REVOKED`. New synthetic cases cover reassignment-and-revert,
the `application_verified_email_account_active_idx` collision index with the guard trigger
bypassed, and live-lookup fail-closed after post-activation tenant/application/client/subject
or OTP drift.
