# My HAPI ID Security Center: Package 3A

## Release controls

`/account/security` is read-only and requires `HAPI_SECURITY_CENTER_ENABLED`, `HAPI_MEMBER_PORTAL_ENABLED` and `HAPI_PERSISTENT_SESSIONS_ENABLED`; all default to false. It resolves the active member only from the HAPI session. No provider, client, session, credential or account-linking setting is enabled by these flags. No schema change is included.

Missing, expired, revoked or inactive-subject sessions receive a non-enumerating 401 page directing the member back to their application to sign in again. The page does not accept a return URL or redirect to an unvalidated destination. When account linking is enabled but its session-bound CSRF cookie is absent or invalid, the management link is withheld and the member receives the same safe sign-in guidance.

## Capability inventory

| Capability | Existing authority | Package 3A |
| --- | --- | --- |
| Member profile | Session-bound Identity Registry lookup with active-subject check | Verified email only; no profile mutation |
| Email, Apple and Google | Subject-scoped authentication-method registry and existing Manage Sign-In Methods page | Shows recorded connection and global off state; links to existing management only when its API is enabled and its session-bound CSRF cookie is valid |
| Provider linking and disconnection | Existing server-verified federation, CSRF, recent-authentication, transactional last-method and audit protections | Reuses the existing page and APIs without changing them |
| Passkeys | Active credential repository; named listing, add and revoke require an interaction-bound fresh email or passkey ceremony | Displays the active count only. A plain HAPI session cannot safely start or enter that ceremony, so no add/revoke action or credential identifier is exposed |
| Email recovery | Verified HAPI_EMAIL method and existing Email OTP authentication | Shows the verified email sign-in method where present; does not promise universal account recovery or create a recovery flow |
| HAPI sessions | Subject-scoped `listActiveSessions` applies idle and absolute expiry; internal revoke methods enforce subject ownership | Shows current and other active HAPI sessions with safe labels/dates. There is no member-facing session-revocation or logout route, so no action is offered. Base44 sessions are separate |
| Security activity | Subject-scoped federation link audit | Shows only successful Apple/Google connect or disconnect events and dates; no provider references, evidence, raw identifiers or rejected-event details |

## Connected Applications readiness

The existing application registry can describe a registered application, but registration alone is not a member relationship. `ApplicationAccountLinks.isAuthorized` verifies that the subject, application, tenant and client are active; it does not enumerate or prove an account link. `find` requires an already-known application and external account identifier. Stored application-account links have `active` or `suspended` status; a separate revoked relationship state is not currently modeled. The ownership-proof ceremony keeps pending, short-lived, session-bound transactions in Redis, but it does not provide member-scoped enumeration. Base44 application-session state is outside HAPI's session registry. Entitlements belong to a separate authority and are not available here.

Package 3A therefore retains the existing single informational Connected Applications state. A narrowly scoped Package 3B contract would need a session-subject-derived, paginated read interface that separately represents registered application metadata, a verified active or suspended identity relationship, and any safely enumerable pending proof; it must not infer a revoked state, Base44 session or entitlement. Any future mutation must preserve explicit consent, verified application ownership, subject isolation, CSRF, recent authentication and audit. This document proposes no implementation or migration.

## Verification

`npx vitest run tests/MemberPortal.test.ts tests/MemberPortal.browser.test.ts` exercises the default-off gates, subject isolation, revoked/expired sessions, safe method/activity rendering and six responsive viewports. Browser tests use synthetic in-memory subjects and sessions. The existing PostgreSQL/Redis passkey lifecycle suite remains infrastructure-dependent; Package 3A does not change passkey behavior.