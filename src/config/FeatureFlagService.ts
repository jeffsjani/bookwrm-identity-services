import { configuration } from "./ConfigurationService.js";

export class FeatureFlagService {
		isOidcEnabled(): boolean {
				return configuration.getFeatureFlag("OIDC_ENABLED", true);
		}

		isPrivateIdMockMode(): boolean {
				return configuration.getFeatureFlag("PRIVATEID_MOCK_MODE", false);
		}

		isMockAuthEnabled(): boolean {
				return configuration.getFeatureFlag("MOCK_AUTH_ENABLED", true);
		}

		isRedisEnabled(): boolean {
				return configuration.getFeatureFlag("REDIS_ENABLED", true);
		}

		isCacheEnabled(): boolean {
				return configuration.getFeatureFlag("CACHE_ENABLED", true);
		}

		isMetricsEnabled(): boolean {
				return configuration.getFeatureFlag("METRICS_ENABLED", true);
		}

		// HAPI ID V2-C: persistent server-side HAPI sessions. Default OFF -- existing Bookwrm
		// authentication behavior is unchanged until this is explicitly enabled.
		isPersistentSessionsEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_PERSISTENT_SESSIONS_ENABLED", false);
		}

		// HAPI ID V2-C: rotating refresh-token families + grant_type=refresh_token. Default OFF --
		// the refresh grant is never active in production without an explicit opt-in.
		isRefreshGrantEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_REFRESH_GRANT_ENABLED", false);
		}

		// HAPI ID V2-D: HAPI-hosted "Continue with Apple" upstream federation. Default OFF -- no
		// Apple authorization is ever launched in production without an explicit opt-in.
		isAppleFederationEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_APPLE_FEDERATION_ENABLED", false);
		}

		// HAPI ID V2-D: HAPI-hosted "Continue with Google" upstream federation. Default OFF.
		isGoogleFederationEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_GOOGLE_FEDERATION_ENABLED", false);
		}

		isPasskeyAuthenticationEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_PASSKEY_AUTHENTICATION_ENABLED", false);
		}

		// HAPI ID V2-D: authenticated account-linking API (V2-C Phase 4 design). Default OFF.
		isAccountLinkingApiEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_ACCOUNT_LINKING_API_ENABLED", false);
		}

		isSandboxVerifiedEmailAliasEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_B4B_SANDBOX_VERIFIED_EMAIL_ENABLED", false);
		}

		isProductionAliasClaimsEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_PRODUCTION_ALIAS_CLAIMS_ENABLED", false);
		}

		isProductionAliasEnrollmentEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_PRODUCTION_ALIAS_ENROLLMENT_ENABLED", false);
		}

		isMemberPortalEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_MEMBER_PORTAL_ENABLED", false);
		}

		isSecurityCenterEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_SECURITY_CENTER_ENABLED", false);
		}

		isConnectedApplicationsEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_CONNECTED_APPLICATIONS_ENABLED", false);
		}

		isMagicalLoginUiEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_MAGICAL_LOGIN_UI_ENABLED", false);
		}

		// B8.2A: presentation-only Blue Wellness shell. Default OFF. It changes hosted-page styling
		// only and does not enable Universal Login, providers, sessions or account capabilities.
		isOneHapiBlueUiEnabled(): boolean {
				return configuration.getFeatureFlag("HAPI_ONE_HAPI_BLUE_UI_ENABLED", false);
		}

		// Default-empty allowlist of OIDC client ids for which an unlinked Google identity may NOT
		// register a new HAPI subject (sign-in succeeds only for an already linked identity).
		isGoogleLinkOnlyClient(clientId: string): boolean {
				const raw = configuration.get("HAPI_GOOGLE_LINK_ONLY_CLIENT_IDS") ?? "";
				return raw.split(",").map((value) => value.trim()).filter(Boolean).includes(clientId);
		}

		// Apple restricted certification mode: on listed OIDC clients, link only to an existing
		// HAPI account whose verified email AND permanent sub are both explicitly allowlisted.
		isAppleLinkOnlyClient(clientId: string): boolean {
				const raw = configuration.get("HAPI_APPLE_LINK_ONLY_CLIENT_IDS") ?? "";
				return raw.split(",").map((value) => value.trim()).filter(Boolean).includes(clientId);
		}

		isAppleLinkAllowedEmail(email: string | undefined): boolean {
				if (!email) return false;
				const raw = configuration.get("HAPI_APPLE_LINK_ONLY_ALLOWED_EMAILS") ?? "";
				return raw.split(",").map((value) => value.trim().toLowerCase()).filter(Boolean).includes(email.trim().toLowerCase());
		}

		isAppleLinkAllowedSubject(subject: string | undefined): boolean {
				if (!subject) return false;
				const raw = configuration.get("HAPI_APPLE_LINK_ONLY_ALLOWED_SUBJECTS") ?? "";
				return raw.split(",").map((value) => value.trim()).filter(Boolean).includes(subject);
		}
}

export const featureFlags = new FeatureFlagService();