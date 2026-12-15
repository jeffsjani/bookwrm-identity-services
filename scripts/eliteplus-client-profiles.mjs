// Fixed client profiles use exact approved callbacks with no command-line override.
const common = {
	grantTypes: ["authorization_code"], responseTypes: ["code"], scopes: ["openid", "email", "profile"],
	authMethod: "client_secret_basic", requirePkce: true, initialStatus: "suspended"
};
export const PROFILES = {
	"eliteplus-web": {
		application: { name: "Elite+ Sports", slug: "eliteplus-web", applicationKey: "ELITEPLUS" },
		client: { ...common, clientId: "eliteplus-web",
			redirectUris: ["https://app.base44.com/api/apps/6a89a92c780c9ffa5ba886bc/auth/sso/callback"] }
	},
	"eliteplus-sso-sandbox": {
		application: { name: "Elite+ SSO Sandbox", slug: "eliteplus-sso-sandbox", applicationKey: "ELITEPLUS_SSO_SANDBOX" },
		client: { ...common, clientId: "eliteplus-sso-sandbox",
			redirectUris: ["https://app.base44.com/api/apps/6b0f0f1bb6e7a0bee2a8a8d5/auth/sso/callback"] }
	},
	"eliteplus-enrollment": {
		application: { name: "Elite+ Enrollment", slug: "eliteplus-enrollment", applicationKey: "ELITEPLUS_ENROLLMENT" },
		client: { ...common, clientId: "eliteplus-enrollment",
			redirectUris: ["https://eliteplus.life/api/hapi-id/callback"] }
	}
};
export function planFor(profileName, tenantId, applicationId) {
	const profile = PROFILES[profileName];
	if (!profile) throw new Error(`unknown profile; expected one of: ${Object.keys(PROFILES).join(", ")}`);
	return {
		issuer: "https://id.hapiinc.com",
		tenant: { id: tenantId, name: "Elite+ Sports", slug: "eliteplus-sports" },
		application: { id: applicationId, ...profile.application, allowedAuthenticationMethods: ["HAPI_EMAIL"], allowedIdentityProviders: [] },
		client: { ...profile.client }
	};
}
