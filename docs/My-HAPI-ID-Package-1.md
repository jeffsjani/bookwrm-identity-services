# My HAPI ID: portal foundation

The read-only `/account` page is disabled by default with `HAPI_MEMBER_PORTAL_ENABLED=false`. It additionally requires `HAPI_PERSISTENT_SESSIONS_ENABLED=true` and a valid HAPI session for an active subject. Do not enable the portal in production without separate approval. This flag does not enable any sign-in provider, application, or account-linking capability.

The page reads the subject only from the resolved session, displays an email only when the identity registry marks it verified, and reads sign-in methods from the federation repository and active passkeys from the passkey credential repository. A provider marked off has its global feature flag disabled; when the flag is on, actual availability still depends on application policy and configuration. The existing sign-in-methods page is linked only when its API flag is enabled; its CSRF and recent-authentication checks are unchanged. Responses are not cached and do not contain credentials or session tokens.

The identity registry does not expose a verification status for display names. The application-link interface does not provide a member-scoped enumeration of application connections or permissions. Member-facing profile editing and recovery settings are not available. These capabilities are not inferred or fabricated by the portal.

Focused checks: `npx vitest run tests/MemberPortal.test.ts tests/MemberPortal.browser.test.ts`. The browser test uses synthetic, in-memory identities and writes desktop and mobile screenshots to the system temporary directory under `my-hapi-id-preview`.