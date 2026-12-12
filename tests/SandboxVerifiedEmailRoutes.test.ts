import Fastify from "fastify";
import { randomUUID } from "node:crypto";
import { JSDOM } from "jsdom";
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
			if (token === "session-token") return session;
			if (token === "another-session-token") return { ...session, id: "another-session-id" };
			throw new Error("unexpected session token");
		},
		verifyCsrfToken: (_session: HapiSession, token: string) => {
			if (token !== "csrf-token") throw new Error("csrf mismatch");
		},
		isRecentlyAuthenticated: () => true
	};
	await registerSandboxVerifiedEmailRoutes(app, {
		sessions: sessions as never, authority, service, verification,
		subjects: { findById: async id => id === subject.id ? subject : undefined },
		base44Origin: "https://base44.example", enabled: () => enabled
	});
	await app.ready();
	return { app, provider, service, aliasRepository, verificationRepository: emailRepository };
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

	it("runs the HAPI browser ceremony and rejects messages outside the exact Base44 popup", async () => {
		const { app } = await fixture();
		const response = await app.inject({ method: "GET", url: "/account/sandbox-verified-email", headers: authorizedHeaders });
		const hapiChallenge = {
			v: 1, kid: "route-test-key", iss: "https://base44.example/sso-test",
			aud: SANDBOX_EMAIL_ALIAS_AUDIENCE, hapi_subject: subject.oidcSubject,
			tenant_id: tenantId, application_id: applicationId, client_id: SANDBOX_EMAIL_ALIAS_CLIENT_ID,
			base44_account_id: "6b1c99158bcd9da0d7ef576b", email: "jeffjani@gmail.com",
			challenge_id: randomUUID(), nonce: randomUUID() + randomUUID(),
			challenge_expires_at: Math.floor((Date.now() + 300_000) / 1000)
		};
		const otpChallengeId = randomUUID();
		const calls: Array<{ path: string; body?: Record<string, unknown> }> = [];
		const scriptErrors: string[] = [];
		let popupUrl = "";
		let popup!: { closed: boolean; location: { replace: (value: string) => void }; close: () => void };
		const flushBrowserTasks = async () => {
			for (let index = 0; index < 8; index++) await new Promise(resolve => setImmediate(resolve));
		};
		const apiResponse = (body: Record<string, unknown>) => ({ ok: true, status: 200, json: async () => body });
		const dom = new JSDOM(response.body, {
			url: "https://id.hapiinc.com/account/sandbox-verified-email",
			runScripts: "dangerously",
			beforeParse(window) {
				window.addEventListener("error", event => { scriptErrors.push(event.message); });
				popup = { closed: false, location: { replace: value => { popupUrl = value; } }, close() { this.closed = true; } };
				Object.defineProperty(window, "open", { value: () => popup });
				Object.defineProperty(window, "fetch", { value: async (url: string, init?: RequestInit) => {
					const path = new URL(url, window.location.origin).pathname;
					const body = init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : undefined;
					calls.push({ path, ...(body ? { body } : {}) });
					switch (path) {
						case "/account/sandbox-verified-email/status": return apiResponse({ bound: false, emailVerified: false });
						case "/account/sandbox-verified-email/proof-challenges": return apiResponse(hapiChallenge);
						case "/account/sandbox-verified-email/proof": return apiResponse({ bound: true });
						case "/account/sandbox-verified-email/email": return apiResponse({ challengeId: otpChallengeId, expiresIn: 600, resendAfter: 60 });
						case "/account/sandbox-verified-email/email/verify": return apiResponse({ verified: true });
						case "/account/sandbox-verified-email/revoke": return apiResponse({ revoked: true });
						default: return { ok: false, status: 404, json: async () => ({ error: "not_found" }) };
					}
				} });
				Object.defineProperty(window, "setInterval", { value: () => 1 });
				Object.defineProperty(window, "clearInterval", { value: () => {} });
			}
		});
		try {
			const consent = dom.window.document.getElementById("alias-consent") as HTMLInputElement;
			consent.checked = true;
			consent.dispatchEvent(new dom.window.Event("change"));
			const linkButton = dom.window.document.getElementById("link-base44") as HTMLButtonElement;
			expect(linkButton.disabled).toBe(false);
			linkButton.click();
			await flushBrowserTasks();
			expect(calls.some(call => call.path.endsWith("/proof-challenges")), scriptErrors.join("; ")).toBe(true);
			expect(popupUrl).not.toBe("");
			const destination = new URL(popupUrl);
			expect(destination.origin).toBe("https://base44.example");
			expect(destination.pathname).toBe("/sandbox-verified-email");
			expect(destination.searchParams.has("challenge")).toBe(true);

			const signed = makeProof(hapiChallenge);
			const wrongOrigin = new dom.window.MessageEvent("message", {
				origin: "https://attacker.example", source: popup as unknown as Window, data: {
				type: "HAPI_B4B_VERIFIED_EMAIL_PROOF", claims: signed.claims, signature: signed.signature
			} });
			dom.window.dispatchEvent(wrongOrigin);
			await flushBrowserTasks();
			expect(calls.some(call => call.path.endsWith("/proof"))).toBe(false);

			const wrongWindow = new dom.window.MessageEvent("message", {
				origin: "https://base44.example", source: dom.window as unknown as Window, data: {
				type: "HAPI_B4B_VERIFIED_EMAIL_PROOF", claims: signed.claims, signature: signed.signature
			} });
			dom.window.dispatchEvent(wrongWindow);
			await flushBrowserTasks();
			expect(calls.some(call => call.path.endsWith("/proof"))).toBe(false);

			const validWindow = new dom.window.MessageEvent("message", {
				origin: "https://base44.example", source: popup as unknown as Window, data: {
				type: "HAPI_B4B_VERIFIED_EMAIL_PROOF", claims: signed.claims, signature: signed.signature
			} });
			dom.window.dispatchEvent(validWindow);
			await flushBrowserTasks();
			expect(calls.some(call => call.path.endsWith("/proof"))).toBe(true);
			expect(calls.find(call => call.path.endsWith("/proof"))?.body).toMatchObject({
				claims: signed.claims, signature: signed.signature
			});

			(dom.window.document.getElementById("send-alias-code") as HTMLButtonElement).click();
			await flushBrowserTasks();
			expect(calls.some(call => call.path.endsWith("/email"))).toBe(true);
			const codeInput = dom.window.document.getElementById("alias-code") as HTMLInputElement;
			codeInput.value = "123456";
			dom.window.document.getElementById("alias-code-form")!.dispatchEvent(
				new dom.window.Event("submit", { bubbles: true, cancelable: true }));
			await flushBrowserTasks();
			expect(calls.some(call => call.path.endsWith("/email/verify"))).toBe(true);
			expect(calls.filter(call => call.path.endsWith("/email"))).toHaveLength(1);
			expect(calls.find(call => call.path.endsWith("/email/verify"))?.body)
				.toEqual({ challengeId: otpChallengeId, code: "123456" });
			(dom.window.document.getElementById("revoke-alias") as HTMLButtonElement).click();
			await flushBrowserTasks();
		expect(calls.some(call => call.path.endsWith("/revoke"))).toBe(true);
		expect((dom.window.document.getElementById("consent-stage") as HTMLElement).hidden).toBe(false);
		} finally {
			dom.window.close();
			await app.close();
		}
	});

	it("binds the signed sandbox account, verifies its mailbox through H2, and revokes claims", async () => {
		const { app, provider, service, aliasRepository, verificationRepository } = await fixture();
		const path = "/account/sandbox-verified-email";
		const browserPage = await app.inject({ method: "GET", url: path, headers: authorizedHeaders });
		expect(browserPage.statusCode).toBe(200);
		expect(browserPage.headers["cross-origin-opener-policy"]).toBe("same-origin-allow-popups");
		expect(browserPage.headers["referrer-policy"]).toBe("no-referrer");
		expect(browserPage.headers["content-security-policy"]).toContain("connect-src 'self'");
		expect(browserPage.body).toContain("I consent to link the authenticated Base44 sandbox account");
		expect(browserPage.body).toContain("https://base44.example");
		expect(browserPage.body).toContain("event.origin !== base44Origin");
		expect(browserPage.body).toContain("event.source !== popup");
		expect(browserPage.body).toContain("HAPI_B4B_VERIFIED_EMAIL_PROOF");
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
		const wrongSession = await app.inject({ method: "POST", url: `${path}/email/verify`,
			headers: { cookie: "__Host-hapi_sid=another-session-token; __Host-hapi_csrf=csrf-token" },
			payload: { challengeId: emailChallenge.challengeId, code: provider.messages[0].code } });
		expect(wrongSession.statusCode).toBe(400);
		expect((await verificationRepository.findById(emailChallenge.challengeId))?.status).toBe("PENDING");
		const verified = await app.inject({ method: "POST", url: `${path}/email/verify`, headers: authorizedHeaders,
			payload: { challengeId: emailChallenge.challengeId, code: provider.messages[0].code } });
		expect(verified.statusCode).toBe(200);
		const otpReplay = await app.inject({ method: "POST", url: `${path}/email/verify`, headers: authorizedHeaders,
			payload: { challengeId: emailChallenge.challengeId, code: provider.messages[0].code } });
		expect(otpReplay.statusCode).toBe(400);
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