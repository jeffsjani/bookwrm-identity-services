import Fastify from "fastify";
import { randomUUID } from "node:crypto";
import { JSDOM } from "jsdom";
import { chromium } from "playwright";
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
	SandboxVerifiedEmailService,
	type SandboxProofChallengeResponse
} from "../src/identity/sandboxVerifiedEmail/SandboxVerifiedEmailService.js";
import {
	SANDBOX_EMAIL_ALIAS_AUDIENCE,
	SANDBOX_EMAIL_ALIAS_CLIENT_ID,
	SANDBOX_EMAIL_ALIAS_PROOF_MESSAGE,
	signSandboxProof,
	type SandboxProofClaims
} from "../src/identity/sandboxVerifiedEmail/SandboxProofContract.js";
import {
	HAPI_SESSION_COOKIE, HAPI_CSRF_COOKIE, HapiSessionService, type EstablishedHapiSession
} from "../src/identity/sessions/HapiSessionService.js";
import { InMemoryHapiSessionRepository } from "../src/identity/sessions/InMemoryHapiSessionRepository.js";
import type { IdentitySubject } from "../src/models/IdentitySubject.js";

const path = "/account/sandbox-verified-email";
const hapiOrigin = "https://hapi.example";
const base44Origin = "https://base44.example";
const tenantId = "123e4567-e89b-42d3-a456-426614174000";
const applicationId = "123e4567-e89b-42d3-a456-426614174001";
const base44AccountId = "synthetic-base44-owner";
const base44Email = "owner@base44.example";
const secret = Buffer.from("b4b-route-key-for-tests-32-bytes!!").subarray(0, 32).toString("base64url");
const now = Date.now();
const subject: IdentitySubject = {
	id: "hapi-subject-id", oidcSubject: "hapi-oidc-sub", primaryProvider: "HAPI_EMAIL",
	primaryProviderSubject: "owner@hapi.example", email: "owner@hapi.example", emailVerified: true,
	status: "ACTIVE", createdAt: new Date(now).toISOString(), updatedAt: new Date(now).toISOString()
};
const otherSubject: IdentitySubject = {
	...subject, id: "another-hapi-subject", oidcSubject: "another-hapi-oidc-sub",
	email: "other@hapi.example", primaryProviderSubject: "other@hapi.example"
};
const sandboxSession = {
	identitySubjectId: subject.id, clientId: SANDBOX_EMAIL_ALIAS_CLIENT_ID, authenticationMethod: "HAPI_EMAIL" as const
};

function setSandboxLease() {
	const start = new Date(Date.now() - 30_000).toISOString();
	const end = new Date(Date.now() + 10 * 60_000).toISOString();
	vi.stubEnv("HAPI_SSO_SANDBOX_STARTS_AT", start);
	vi.stubEnv("HAPI_SSO_SANDBOX_EXPIRES_AT", end);
	vi.stubEnv("HAPI_EMAIL_APPLICATION_ALLOWLISTS", JSON.stringify([{
		applicationId, tenantId, emails: [base44Email], enabled: true
	}]));
}

function makeProof(challenge: Record<string, unknown>, issuedAt = Math.floor(Date.now() / 1000)) {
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

async function fixture(enabled = true, proofClock: () => number = Date.now) {
	setSandboxLease();
	const app = Fastify();
	const emailRepository = new InMemoryVerificationChallengeRepository();
	const provider = new InMemoryEmailDeliveryProvider();
	const verification = new EmailVerificationService(emailRepository, provider,
		new VerificationSecrets("sandbox-route-test-email-secret-32-bytes"), defaultVerificationPolicy);
	const aliasRepository = new InMemorySandboxVerifiedEmailRepository();
	const service = new SandboxVerifiedEmailService(aliasRepository, {
		issuer: `${base44Origin}/sso-test`,
		expectedBase44AccountId: base44AccountId,
		expectedEmail: base44Email,
		keys: [{ kid: "route-test-key", secret }]
	}, proofClock);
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
	const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
	const authorized = await sessions.establishSession(sandboxSession);
	await registerSandboxVerifiedEmailRoutes(app, {
		sessions, authority, service, verification,
		subjects: { findById: async id => [subject, otherSubject].find(candidate => candidate.id === id) },
		base44Origin, enabled: () => enabled
	});
	await app.ready();
	return { app, provider, service, aliasRepository, verificationRepository: emailRepository,
		sessions, authorized, authorizedHeaders: sessionHeaders(authorized) };
}

function sessionHeaders(session: EstablishedHapiSession) {
	return { cookie: `${HAPI_SESSION_COOKIE}=${session.sessionToken}`, [HAPI_CSRF_HEADER]: session.csrfToken };
}

afterEach(() => vi.unstubAllEnvs());

describe("B4B sandbox verified-email routes", () => {
	it("keeps routes unavailable while the feature flag is off", async () => {
		const { app, authorizedHeaders } = await fixture(false);
		const response = await app.inject({ method: "POST", url: "/account/sandbox-verified-email/proof-challenges",
			headers: authorizedHeaders, payload: { consent: true } });
		expect(response.statusCode).toBe(404);
		await app.close();
	});

	it("runs the HAPI browser ceremony and rejects messages outside the exact Base44 popup", async () => {
		const { app, authorizedHeaders } = await fixture();
		const response = await app.inject({ method: "GET", url: "/account/sandbox-verified-email", headers: authorizedHeaders });
		const hapiChallenge = {
			v: 1, kid: "route-test-key", iss: "https://base44.example/sso-test",
			aud: SANDBOX_EMAIL_ALIAS_AUDIENCE, hapi_subject: subject.oidcSubject,
			tenant_id: tenantId, application_id: applicationId, client_id: SANDBOX_EMAIL_ALIAS_CLIENT_ID,
			base44_account_id: base44AccountId, email: base44Email,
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

	it.each(["copied proof", "popup"] as const)("accepts an authentic %s in Chromium before permitting H2", async handoff => {
		const manual = handoff === "copied proof";
		let proofNow = Date.now();
		const { app, authorized, aliasRepository, provider } = await fixture(true, () => proofNow);
		const browser = await chromium.launch();
		try {
			const context = await browser.newContext();
			await context.addCookies([
				{ name: HAPI_SESSION_COOKIE, value: authorized.sessionToken },
				{ name: HAPI_CSRF_COOKIE, value: authorized.csrfToken }
			].map(cookie => ({ ...cookie, url: hapiOrigin, secure: true, httpOnly: true, sameSite: "Lax" })));
			let proofPosts = 0;
			await context.route("**/*", async route => {
				const request = route.request();
				const url = new URL(request.url());
				if (url.origin === base44Origin && url.pathname === "/sandbox-verified-email") {
					return route.fulfill({ contentType: "text/html", body: "<title>Synthetic Base44 consent</title>",
						headers: manual ? { "cross-origin-opener-policy": "same-origin" } : {} });
				}
				const method = request.method();
				if (url.origin !== hapiOrigin || !url.pathname.startsWith(path) || (method !== "GET" && method !== "POST")) {
					return route.abort();
				}
				if (url.pathname === `${path}/proof`) proofPosts++;
				const response = await app.inject({
					method, url: url.pathname, headers: await request.allHeaders(), payload: request.postData() ?? undefined
				});
				const headers = Object.fromEntries(Object.entries(response.headers)
					.filter((header): header is [string, string] => typeof header[1] === "string"));
				return route.fulfill({ status: response.statusCode, headers, body: response.payload });
			});
			const page = await context.newPage();
			const entry = `${hapiOrigin}${path}`;
			expect((await page.goto(entry))?.status()).toBe(200);
			const consent = page.getByRole("checkbox");
			const continueButton = page.getByRole("button", { name: "Continue to Base44 verification" });
			const startBase44 = async () => {
				const [popup, challengeResponse] = await Promise.all([
					page.waitForEvent("popup"), page.waitForResponse(`${entry}/proof-challenges`), continueButton.click()
				]);
				expect(challengeResponse.status()).toBe(200);
				await popup.waitForURL(`${base44Origin}/sandbox-verified-email?**`);
				const challenge = await challengeResponse.json() as SandboxProofChallengeResponse;
				const envelope = { type: SANDBOX_EMAIL_ALIAS_PROOF_MESSAGE, ...makeProof(challenge, Math.floor(proofNow / 1000)) };
				return { popup, envelope };
			};
			const field = page.getByLabel("Signed Base44 proof JSON");
			const verify = page.getByRole("button", { name: "Verify copied proof" });
			const importStatus = page.locator("#proof-import-status");
			const paste = async (text: string) => {
				await field.fill(text);
				await verify.click();
				expect(await field.inputValue()).toBe("");
				expect(page.url()).toBe(entry);
			};

			if (manual) {
				await page.getByText("Paste signed Base44 proof", { exact: true }).click();
				await paste("{}");
				expect(await importStatus.textContent()).toContain("Confirm your consent");
			}
			await consent.check();
			let { popup, envelope } = await startBase44();
			expect(await popup.evaluate(() => window.opener === null)).toBe(manual);
			if (manual) {
				for (const text of [
					"{", JSON.stringify({ ...envelope, type: "unrecognized" }),
					JSON.stringify({ type: envelope.type, claims: envelope.claims }),
					JSON.stringify({ ...envelope, sessionId: "browser-supplied" })
				]) {
					await paste(text);
					expect(await importStatus.textContent()).toContain("Paste the complete signed JSON");
				}
				await paste(JSON.stringify(envelope) + " ".repeat(8192));
				expect(await importStatus.textContent()).toContain("too large");
				expect(proofPosts).toBe(0);

				proofNow += 61_000;
				const [expired] = await Promise.all([
					page.waitForResponse(`${entry}/proof`), paste(JSON.stringify(envelope, null, 2))
				]);
				expect(expired.status()).toBe(400);
				await expect.poll(() => importStatus.textContent()).toContain("fresh challenge");
				expect((await aliasRepository.findChallenge(envelope.claims.challenge_id))?.status).toBe("PENDING");
				expect(aliasRepository.audit).toHaveLength(0);
				await popup.close();
				const fresh = await startBase44();
				expect(fresh.envelope.claims.challenge_id).not.toBe(envelope.claims.challenge_id);
				({ popup, envelope } = fresh);
			}

			const [proofResponse] = await Promise.all([
				page.waitForResponse(`${entry}/proof`),
				manual ? paste(JSON.stringify(envelope, null, 2)) : popup.evaluate(({ proof, origin }) => {
					window.opener.postMessage(proof, origin);
				}, { proof: envelope, origin: hapiOrigin })
			]);
			expect(proofResponse.status()).toBe(200);
			expect((await aliasRepository.findChallenge(envelope.claims.challenge_id))?.status).toBe("CONSUMED");
			expect(aliasRepository.audit.map(event => event.type)).toEqual(["ACCOUNT_BOUND"]);
			expect(provider.messages).toHaveLength(0);

			const [emailResponse] = await Promise.all([
				page.waitForResponse(`${entry}/email`), page.getByRole("button", { name: "Send HAPI email code" }).click()
			]);
			expect(emailResponse.status()).toBe(200);
			await page.getByLabel("HAPI verification code").waitFor();
			expect(provider.messages[0]).toMatchObject({ destination: base44Email, purpose: "SANDBOX_ALIAS" });
		} finally {
			await browser.close();
			await app.close();
		}
	}, 20_000);

	it("binds the signed sandbox account, verifies its mailbox through H2, and revokes claims", async () => {
		const { app, provider, service, aliasRepository, verificationRepository, sessions, authorized, authorizedHeaders } = await fixture();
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
			headers: { cookie: `${authorizedHeaders.cookie}; ${HAPI_CSRF_COOKIE}=${authorized.csrfToken}` }, payload: { consent: true } });
		expect(challengeResponse.statusCode).toBe(200);
		const challenge = challengeResponse.json() as Record<string, unknown>;
		expect(challenge).toMatchObject({
			hapi_subject: subject.oidcSubject, tenant_id: tenantId, application_id: applicationId,
			client_id: SANDBOX_EMAIL_ALIAS_CLIENT_ID, base44_account_id: base44AccountId, email: base44Email
		});
		const proof = makeProof(challenge);
		const submit = (headers: Record<string, string>, payload = proof) =>
			app.inject({ method: "POST", url: `${path}/proof`, headers, payload });
		const sameSubjectOtherSession = await sessions.establishSession(sandboxSession);
		const anotherSubjectSession = await sessions.establishSession({ ...sandboxSession, identitySubjectId: otherSubject.id });
		const wrongClientSession = await sessions.establishSession({ ...sandboxSession, clientId: "another-client" });
		const staleSession = await sessions.establishSession({ ...sandboxSession, authenticatedAt: new Date(0).toISOString() });
		for (const [headers, status, error] of [
			[{}, 401, "authentication_required"],
			[{ cookie: authorizedHeaders.cookie }, 403, "csrf_invalid"],
			[sessionHeaders(wrongClientSession), 403, "application_not_authorized"],
			[sessionHeaders(staleSession), 428, "step_up_required"],
			[sessionHeaders(sameSubjectOtherSession), 400, "invalid_proof"],
			[sessionHeaders(anotherSubjectSession), 400, "invalid_proof"]
		] as const) {
			const result = await submit(headers);
			expect(result.statusCode).toBe(status);
			expect(result.json()).toEqual({ error });
		}
		for (const change of [
			{ base44_account_id: "another-base44-owner" }, { email: "other@base44.example" },
			{ hapi_subject: otherSubject.oidcSubject }, { client_id: "another-client" },
			{ application_id: randomUUID() }, { iss: "https://other.example" }, { kid: "another-key" },
			{ nonce: randomUUID() }, { iat: proof.claims.iat + 45 }
		]) {
			const claims = { ...proof.claims, ...change };
			const result = await submit(authorizedHeaders, { claims, signature: signSandboxProof(secret, claims) });
			expect(result.statusCode, Object.keys(change).join()).toBe(400);
			expect(result.json()).toEqual({ error: "invalid_proof" });
		}
		const modifiedSignature = (proof.signature[0] === "0" ? "1" : "0") + proof.signature.slice(1);
		expect((await submit(authorizedHeaders, { ...proof, signature: modifiedSignature })).statusCode).toBe(400);
		expect((await aliasRepository.findChallenge(proof.claims.challenge_id))?.status).toBe("PENDING");
		expect(aliasRepository.audit).toHaveLength(0);

		const [completed, duplicate] = (await Promise.all([submit(authorizedHeaders), submit(authorizedHeaders)]))
			.sort((a, b) => a.statusCode - b.statusCode);
		expect(completed.statusCode).toBe(200);
		expect(completed.json()).toEqual({ bound: true });
		expect(duplicate.statusCode).toBe(400);
		expect((await aliasRepository.findChallenge(proof.claims.challenge_id))?.status).toBe("CONSUMED");
		expect(await service.resolveAlias({ identitySubjectId: subject.id, tenantId, applicationId,
			clientId: SANDBOX_EMAIL_ALIAS_CLIENT_ID })).toBeUndefined();

		const emailStart = await app.inject({ method: "POST", url: `${path}/email`, headers: authorizedHeaders, payload: {} });
		expect(emailStart.statusCode).toBe(200);
		const emailChallenge = emailStart.json() as { challengeId: string };
		expect(provider.messages[0]).toMatchObject({ destination: base44Email, purpose: "SANDBOX_ALIAS" });
		const wrongSession = await app.inject({ method: "POST", url: `${path}/email/verify`,
			headers: sessionHeaders(sameSubjectOtherSession),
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
			clientId: SANDBOX_EMAIL_ALIAS_CLIENT_ID })).toEqual({ email: base44Email, emailVerified: true });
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