import Fastify from "fastify";
import { afterEach, describe, expect, it, vi } from "vitest";
import { EmailVerificationService } from "../src/email/EmailVerificationService.js";
import { InMemoryEmailDeliveryProvider } from "../src/email/EmailDeliveryProvider.js";
import { InMemoryVerificationChallengeRepository } from "../src/email/InMemoryVerificationChallengeRepository.js";
import { defaultVerificationPolicy } from "../src/email/VerificationPolicy.js";
import { VerificationSecrets } from "../src/email/VerificationSecrets.js";
import type { H1ClientAuthority } from "../src/identity/H1ClientAuthority.js";
import { HAPI_CSRF_HEADER } from "../src/routes/accountAuthenticationMethods.js";
import { registerSandboxVerifiedEmailRoutes } from "../src/routes/sandboxVerifiedEmail.js";
import {
	InMemorySandboxVerifiedEmailRepository,
	SandboxVerifiedEmailService
} from "../src/identity/sandboxVerifiedEmail/SandboxVerifiedEmailService.js";
import {
	SANDBOX_EMAIL_ALIAS_AUDIENCE,
	SANDBOX_EMAIL_ALIAS_CLIENT_ID,
	signSandboxProof,
	type SandboxProofClaims
} from "../src/identity/sandboxVerifiedEmail/SandboxProofContract.js";
import type { HapiSession } from "../src/models/HapiSession.js";
import type { IdentitySubject } from "../src/models/IdentitySubject.js";

const tenantId = "123e4567-e89b-42d3-a456-426614174000";
const applicationId = "123e4567-e89b-42d3-a456-426614174001";
const secret = Buffer.from("b4b-route-key-for-tests-32-bytes!!").subarray(0, 32).toString("base64url");
const now = Date.now();
const subject: IdentitySubject = {
	id: "hapi-subject-id", oidcSubject: "hapi-oidc-sub", primaryProvider: "HAPI_EMAIL",
	primaryProviderSubject: "jeff@hapiinc.com", email: "jeff@hapiinc.com", emailVerified: true,
	status: "ACTIVE", createdAt: new Date(now).toISOString(), updatedAt: new Date(now).toISOString()
};
const session: HapiSession = {
	id: "session-id", identitySubjectId: subject.id, tokenHash: "token-hash", csrfTokenHash: "csrf-hash",
	clientId: SANDBOX_EMAIL_ALIAS_CLIENT_ID, authenticationMethod: "HAPI_EMAIL",
	authenticatedAt: new Date(now).toISOString(), status: "active",
	idleExpiresAt: new Date(now + 60_000).toISOString(), absoluteExpiresAt: new Date(now + 60_000).toISOString(),
	lastSeenAt: new Date(now).toISOString(), createdAt: new Date(now).toISOString(), updatedAt: new Date(now).toISOString()
};

function setSandboxLease() {
	const start = new Date(Date.now() - 30_000).toISOString();
	const end = new Date(Date.now() + 10 * 60_000).toISOString();
	vi.stubEnv("HAPI_SSO_SANDBOX_STARTS_AT", start);
	vi.stubEnv("HAPI_SSO_SANDBOX_EXPIRES_AT", end);
	vi.stubEnv("HAPI_EMAIL_APPLICATION_ALLOWLISTS", JSON.stringify([{
		applicationId, tenantId, emails: ["jeffjani@gmail.com"], enabled: true
	}]));
}

function makeProof(challenge: Record<string, unknown>) {
	const issuedAt = Math.floor(Date.now() / 1000);
	const claims: SandboxProofClaims = {
		v: 1,
		kid: String(challenge.kid),
		iss: String(challenge.iss),
		aud: SANDBOX_EMAIL_ALIAS_AUDIENCE,
		hapi_subject: String(challenge.hapi_subject),
		tenant_id: String(challenge.tenant_id),
		application_id: String(challenge.application_id),
		client_id: String(challenge.client_id),
		base44_account_id: String(challenge.base44_account_id),
		email: String(challenge.email),
		challenge_id: String(challenge.challenge_id),
		nonce: String(challenge.nonce),
		iat: issuedAt,
		exp: Math.min(issuedAt + 60, Number(challenge.challenge_expires_at))
	};
	return { claims, signature: signSandboxProof(secret, claims) };
}

async function fixture(enabled = true) {
	setSandboxLease();
	const app = Fastify();
	const emailRepository = new InMemoryVerificationChallengeRepository();
	const provider = new InMemoryEmailDeliveryProvider();
	const verification = new EmailVerificationService(emailRepository, provider,
		new VerificationSecrets("sandbox-route-test-email-secret-32-bytes"), defaultVerificationPolicy);
	const aliasRepository = new InMemorySandboxVerifiedEmailRepository();
	const service = new SandboxVerifiedEmailService(aliasRepository, {
		issuer: "https://base44.example/sso-test",
		expectedBase44AccountId: "6b1c99158bcd9da0d7ef576b",
		expectedEmail: "jeffjani@gmail.com",
		keys: [{ kid: "route-test-key", secret }]
	});
	const authority = {
		clients: { findByClientId: async () => ({
			id: "client-record", applicationId, clientId: SANDBOX_EMAIL_ALIAS_CLIENT_ID,
			clientSecret: "", redirectUris: [], scopes: ["openid"], grantTypes: ["authorization_code"],
			responseTypes: ["code"], tokenEndpointAuthMethod: "none" as const, requirePkce: true,
			status: "active" as const, createdAt: new Date(now).toISOString(), updatedAt: new Date(now).toISOString()
		}) },
		applications: { findById: async () => ({
			id: applicationId, tenantId, name: "HAPI ID SSO Test", slug: "hapi-id-sso-test", status: "active" as const,
			applicationKey: "app-key", allowedAuthenticationMethods: ["HAPI_EMAIL" as const],
			allowedIdentityProviders: [], faceSetupEnabled: false, presentation: {},
			createdAt: new Date(now).toISOString(), updatedAt: new Date(now).toISOString()
		}) },
		tenants: { findById: async () => ({
			id: tenantId, name: "sandbox", slug: "sandbox", status: "active" as const,
			createdAt: new Date(now).toISOString(), updatedAt: new Date(now).toISOString()
		}) }
	} as unknown as H1ClientAuthority;
	const sessions = {
		resolveSession: async (token: string) => {
			if (token !== "session-token") throw new Error("unexpected session token");
			return session;
		},
		verifyCsrfToken: (_session: HapiSession, token: string) => {
			if (token !== "csrf-token") throw new Error("csrf mismatch");
		},
		isRecentlyAuthenticated: () => true
	};
	await registerSandboxVerifiedEmailRoutes(app, {
		sessions: sessions as never, authority, service, verification,
		subjects: { findById: async id => id === subject.id ? subject : undefined }, enabled: () => enabled
	});
	await app.ready();
	return { app, provider, service, aliasRepository };
}

const authorizedHeaders = {
	cookie: "__Host-hapi_sid=session-token",
	[HAPI_CSRF_HEADER]: "csrf-token"
};

afterEach(() => vi.unstubAllEnvs());

describe("B4B sandbox verified-email routes", () => {
	it("keeps routes unavailable while the feature flag is off", async () => {
		const { app } = await fixture(false);
		const response = await app.inject({ method: "POST", url: "/account/sandbox-verified-email/proof-challenges",
			headers: authorizedHeaders, payload: { consent: true } });
		expect(response.statusCode).toBe(404);
		await app.close();
	});

	it("binds the signed sandbox account, verifies its mailbox through H2, and revokes claims", async () => {
		const { app, provider, service, aliasRepository } = await fixture();
		const path = "/account/sandbox-verified-email";
		const missingConsent = await app.inject({ method: "POST", url: `${path}/proof-challenges`, headers: authorizedHeaders, payload: {} });
		expect(missingConsent.statusCode).toBe(400);
		const beforeProof = await app.inject({ method: "POST", url: `${path}/email`, headers: authorizedHeaders, payload: {} });
		expect(beforeProof.statusCode).toBe(403);

		const challengeResponse = await app.inject({ method: "POST", url: `${path}/proof-challenges`,
			headers: { cookie: `${authorizedHeaders.cookie}; __Host-hapi_csrf=csrf-token` }, payload: { consent: true } });
		expect(challengeResponse.statusCode).toBe(200);
		const challenge = challengeResponse.json() as Record<string, unknown>;
		expect(challenge).toMatchObject({
			hapi_subject: subject.oidcSubject, tenant_id: tenantId, application_id: applicationId,
			client_id: SANDBOX_EMAIL_ALIAS_CLIENT_ID, base44_account_id: "6b1c99158bcd9da0d7ef576b",
			email: "jeffjani@gmail.com"
		});
		const proof = makeProof(challenge);
		const completed = await app.inject({ method: "POST", url: `${path}/proof`, headers: authorizedHeaders,
			payload: proof });
		expect(completed.statusCode).toBe(200);
		expect(completed.json()).toEqual({ bound: true });
		expect(await service.resolveAlias({ identitySubjectId: subject.id, tenantId, applicationId,
			clientId: SANDBOX_EMAIL_ALIAS_CLIENT_ID })).toBeUndefined();

		const emailStart = await app.inject({ method: "POST", url: `${path}/email`, headers: authorizedHeaders, payload: {} });
		expect(emailStart.statusCode).toBe(200);
		const emailChallenge = emailStart.json() as { challengeId: string };
		expect(provider.messages[0]).toMatchObject({ destination: "jeffjani@gmail.com", purpose: "SANDBOX_ALIAS" });
		const verified = await app.inject({ method: "POST", url: `${path}/email/verify`, headers: authorizedHeaders,
			payload: { challengeId: emailChallenge.challengeId, code: provider.messages[0].code } });
		expect(verified.statusCode).toBe(200);
		expect(await service.resolveAlias({ identitySubjectId: subject.id, tenantId, applicationId,
			clientId: SANDBOX_EMAIL_ALIAS_CLIENT_ID })).toEqual({ email: "jeffjani@gmail.com", emailVerified: true });
		expect(aliasRepository.audit.map(event => event.type)).toEqual(["ACCOUNT_BOUND", "EMAIL_VERIFIED"]);

		const replay = await app.inject({ method: "POST", url: `${path}/proof`, headers: authorizedHeaders, payload: proof });
		expect(replay.statusCode).toBe(400);
		const revoked = await app.inject({ method: "POST", url: `${path}/revoke`, headers: authorizedHeaders, payload: {} });
		expect(revoked.statusCode).toBe(200);
		expect(await service.resolveAlias({ identitySubjectId: subject.id, tenantId, applicationId,
			clientId: SANDBOX_EMAIL_ALIAS_CLIENT_ID })).toBeUndefined();
		expect(aliasRepository.audit.map(event => event.type)).toEqual(["ACCOUNT_BOUND", "EMAIL_VERIFIED", "BINDING_REVOKED"]);
		await app.close();
	});
});