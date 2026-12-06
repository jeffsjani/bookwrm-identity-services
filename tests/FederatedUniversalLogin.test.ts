import { exportJWK, generateKeyPair, SignJWT, type JSONWebKeySet } from "jose";
import { randomBytes, randomUUID } from "node:crypto";
import { Writable } from "node:stream";
import Fastify, { type FastifyInstance, type LightMyRequestResponse } from "fastify";
import formbody from "@fastify/formbody";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { JSDOM } from "jsdom";

import { configuration } from "../src/config/ConfigurationService.js";
import { resolveConfiguredIssuer } from "../src/config/IssuerPolicy.js";
import { OIDCService, type OIDCClient } from "../src/oidc/OIDCService.js";
import type { AuthenticationProvider, PendingAuthorizationContext } from "../src/authentication/AuthenticationProvider.js";
import { InMemoryTenantRepository } from "../src/identity/InMemoryTenantRepository.js";
import { InMemoryApplicationRepository } from "../src/identity/InMemoryApplicationRepository.js";
import { InMemoryOIDCClientRepository } from "../src/identity/InMemoryOIDCClientRepository.js";
import { InMemoryIdentitySubjectRepository } from "../src/identity/InMemoryIdentitySubjectRepository.js";
import { InMemoryExternalIdentityRepository } from "../src/identity/InMemoryExternalIdentityRepository.js";
import { IdentityFederationService } from "../src/identity/IdentityFederationService.js";
import { identityRegistry, IdentityRegistry } from "../src/identity/IdentityRegistry.js";
import { AppleIdentityTokenVerifier, APPLE_ISSUER } from "../src/identity/federation/AppleIdentityTokenVerifier.js";
import { GoogleIdentityTokenVerifier, GOOGLE_ISSUER } from "../src/identity/federation/GoogleIdentityTokenVerifier.js";
import {
		APPLE_AUTHORIZATION_ENDPOINT,
		APPLE_TOKEN_ENDPOINT,
		FederatedAuthorizationService,
		GOOGLE_AUTHORIZATION_ENDPOINT,
		GOOGLE_TOKEN_ENDPOINT,
		HttpAuthorizationCodeExchanger,
		type AuthorizationCodeExchanger
} from "../src/identity/federation/FederatedAuthorizationService.js";
import { FederationTransactionStore } from "../src/identity/federation/FederationTransactionStore.js";
import { FederatedIdentityResolutionService } from "../src/identity/federation/FederatedIdentityResolutionService.js";
import { HapiSessionService, HAPI_SESSION_COOKIE, HAPI_CSRF_COOKIE, hashSessionToken } from "../src/identity/sessions/HapiSessionService.js";
import { InMemoryHapiSessionRepository } from "../src/identity/sessions/InMemoryHapiSessionRepository.js";
import type { AuthenticationMethod } from "../src/models/Application.js";
import { ensureOidcTestEnvironment, pkceChallengeFromVerifier } from "./oidcTestHarness.js";
import { serializeRequestForLog } from "../src/security/RequestLogging.js";
import { AuthorizationInteractionStore } from "../src/oidc/AuthorizationInteractionStore.js";
import { EmailVerificationService } from "../src/email/EmailVerificationService.js";
import { InMemoryVerificationChallengeRepository } from "../src/email/InMemoryVerificationChallengeRepository.js";
import { InMemoryEmailDeliveryProvider } from "../src/email/EmailDeliveryProvider.js";
import { VerificationSecrets } from "../src/email/VerificationSecrets.js";
import { defaultVerificationPolicy } from "../src/email/VerificationPolicy.js";
import { EmailAuthenticationService } from "../src/authentication/email/EmailAuthenticationService.js";
import { EmailAuthenticationError, type EmailAuthenticationRepository, type EmailPrincipal } from "../src/authentication/email/EmailAuthenticationTypes.js";
import { interactiveEmailAuthentication } from "../src/adapters/email/EmailVerificationComposition.js";
import { InMemoryRegistrationRepository } from "../src/registration/InMemoryRegistrationRepository.js";
import { RegistrationService } from "../src/registration/RegistrationService.js";
import { getRedisClient, oidcRedisKey } from "../src/oidc/infrastructure/RedisInfrastructure.js";
import pg from "pg";
import { PostgresExternalIdentityRepository } from "../src/identity/PostgresExternalIdentityRepository.js";
import { registerAccountAuthenticationMethodRoutes } from "../src/routes/accountAuthenticationMethods.js";
import type { InteractiveEmailAuthentication } from "../src/authentication/InteractiveEmailAuthentication.js";

// HAPI ID V2-D Phases 4/6: HAPI-hosted Apple/Google Universal Login certification. Every provider
// artifact (keys, codes, tokens, endpoints) is synthetic; no live provider is ever contacted.

const REDIRECT = "https://rp.example/callback";
const CLIENT_ID = "fed-client";
const CLIENT_SECRET = "fed-client-secret";
const COOKIE = "__Host-hapi_login";
const APPLE_CLIENT = "com.hapi.id.synthetic";
const GOOGLE_CLIENT = "synthetic.apps.googleusercontent.com";
const APPLE_CALLBACK = "https://id.example.test/federation/apple/callback";
const GOOGLE_CALLBACK = "https://id.example.test/federation/google/callback";

let appleKey: CryptoKey | import("node:crypto").KeyObject;
let appleJwks: JSONWebKeySet;
let googleKey: CryptoKey | import("node:crypto").KeyObject;
let googleJwks: JSONWebKeySet;

beforeAll(async () => {
	const apple = await generateKeyPair("RS256");
	appleKey = apple.privateKey;
	appleJwks = { keys: [{ ...(await exportJWK(apple.publicKey)), kid: "a1", alg: "RS256", use: "sig" }] };
	const google = await generateKeyPair("RS256");
	googleKey = google.privateKey;
	googleJwks = { keys: [{ ...(await exportJWK(google.publicKey)), kid: "g1", alg: "RS256", use: "sig" }] };
});

function setFlags(flags: Record<string, boolean | undefined>): void {
	for (const [key, value] of Object.entries(flags)) {
		if (value === undefined) delete process.env[key];
		else process.env[key] = String(value);
	}
	configuration.reload();
}

const DEFAULT_FLAGS = {
	HAPI_UNIVERSAL_LOGIN_ENABLED: true,
	HAPI_APPLE_FEDERATION_ENABLED: true,
	HAPI_GOOGLE_FEDERATION_ENABLED: true
};

function cookieFrom(response: LightMyRequestResponse, name = COOKIE): string | undefined {
	const header = response.headers["set-cookie"];
	const cookies = Array.isArray(header) ? header : header ? [header] : [];
	return cookies.find(value => value.startsWith(`${name}=`))?.split(";")[0].slice(name.length + 1) || undefined;
}

function csrfFrom(html: string): string {
	const match = /name="csrf" value="([^"]+)"/.exec(html);
	if (!match) throw new Error("csrf field missing");
	return match[1];
}

function form(payload: Record<string, string>, cookie?: string): { headers: Record<string, string>; payload: string } {
	return {
		headers: { "content-type": "application/x-www-form-urlencoded", ...(cookie ? { cookie } : {}) },
		payload: new URLSearchParams(payload).toString()
	};
}

type ProviderIdentity = { sub: string; email?: string; emailVerified?: unknown; isPrivateEmail?: unknown };

async function federatedFixture(options: {
	allowExternal?: boolean;
	flags?: Record<string, boolean | undefined>;
	appleClientSecret?: () => Promise<string>;
	appleExchanger?: AuthorizationCodeExchanger;
} = {}) {
	ensureOidcTestEnvironment();
	setFlags({ ...DEFAULT_FLAGS, ...(options.flags ?? {}) });
	await getRedisClient().del(oidcRedisKey("ratelimit:ip:127.0.0.1"), oidcRedisKey(`ratelimit:client:${CLIENT_ID}`));

	const tenantId = randomUUID();
	const applicationId = randomUUID();
	const tenants = new InMemoryTenantRepository();
	const applications = new InMemoryApplicationRepository();
	const clients = new InMemoryOIDCClientRepository();
	const allowed: AuthenticationMethod[] = options.allowExternal === false
		? ["HAPI_EMAIL", "PRIVATEID_FACE"] : ["HAPI_EMAIL", "EXTERNAL_OIDC", "PRIVATEID_FACE"];
	await tenants.upsert({ id: tenantId, name: "Bookwrm", slug: `bookwrm-${tenantId}`, status: "active" });
	await applications.upsert({ id: applicationId, tenantId, name: "Bookwrm Web", slug: "web", status: "active",
		allowedAuthenticationMethods: allowed });
	await clients.upsert({ id: randomUUID(), applicationId, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET,
		redirectUris: [REDIRECT], scopes: ["openid", "profile", "email"], grantTypes: ["authorization_code"],
		responseTypes: ["code"], tokenEndpointAuthMethod: "client_secret_basic", requirePkce: true });
	const h1 = { clients, applications, tenants };
	const oidcClient: OIDCClient = { client_id: CLIENT_ID, client_secret: CLIENT_SECRET, redirect_uris: [REDIRECT],
		scope: "openid profile email", grant_types: ["authorization_code"], response_types: ["code"],
		token_endpoint_auth_method: "client_secret_basic", require_pkce: true };

	// Authoritative in-memory identity registry shared by federation resolution and /token claims.
	const subjects = new InMemoryIdentitySubjectRepository();
	const registry = new IdentityRegistry(subjects);
	const externalRepository = new InMemoryExternalIdentityRepository(async (id) => subjects.findById(id));
	const federation = new IdentityFederationService(externalRepository);
	const resolution = new FederatedIdentityResolutionService(federation, registry);
	const transactions = new FederationTransactionStore();
	const sessionRepository = new InMemoryHapiSessionRepository();
	const sessions = new HapiSessionService(sessionRepository);

	// Synthetic providers: authorization codes registered by the test, id_tokens minted on exchange.
	const identities: Record<"APPLE" | "GOOGLE", ProviderIdentity> = {
		APPLE: { sub: "001234.synthetic.5678", email: "apple-user@example.com", emailVerified: "true" },
		GOOGLE: { sub: "110000000000000000001", email: "google-user@example.com", emailVerified: true }
	};
	const codes = new Map<string, { provider: "APPLE" | "GOOGLE"; nonce: string }>();
	const mintProviderToken = async (provider: "APPLE" | "GOOGLE", nonce: string) => {
		const identity = identities[provider];
		const now = Math.floor(Date.now() / 1000);
		return new SignJWT({ sub: identity.sub, nonce,
			...(identity.email !== undefined ? { email: identity.email } : {}),
			...(identity.emailVerified !== undefined ? { email_verified: identity.emailVerified } : {}),
			...(identity.isPrivateEmail !== undefined ? { is_private_email: identity.isPrivateEmail } : {}) })
			.setProtectedHeader({ alg: "RS256", kid: provider === "APPLE" ? "a1" : "g1" })
			.setIssuer(provider === "APPLE" ? APPLE_ISSUER : GOOGLE_ISSUER)
			.setAudience(provider === "APPLE" ? APPLE_CLIENT : GOOGLE_CLIENT)
			.setIssuedAt(now).setExpirationTime(now + 600)
			.sign(provider === "APPLE" ? appleKey : googleKey);
	};
	const exchanger = (provider: "APPLE" | "GOOGLE"): AuthorizationCodeExchanger => ({
		async exchange(_endpoint, params) {
			const redeemed = codes.get(params.get("code") ?? "");
			if (!redeemed || redeemed.provider !== provider) throw new Error("invalid_grant");
			codes.delete(params.get("code") ?? "");
			return { idToken: await mintProviderToken(provider, redeemed.nonce) };
		}
	});
	const apple = new FederatedAuthorizationService(
		{ provider: "APPLE", clientId: APPLE_CLIENT, redirectUri: APPLE_CALLBACK, scope: "name email",
			authorizationEndpoint: APPLE_AUTHORIZATION_ENDPOINT, tokenEndpoint: APPLE_TOKEN_ENDPOINT,
			responseMode: "form_post", clientSecret: options.appleClientSecret ?? (async () => "synthetic-apple-secret") },
		new AppleIdentityTokenVerifier({ expectedAudiences: [APPLE_CLIENT], jwks: appleJwks }),
		transactions, options.appleExchanger ?? exchanger("APPLE"));
	const google = new FederatedAuthorizationService(
		{ provider: "GOOGLE", clientId: GOOGLE_CLIENT, redirectUri: GOOGLE_CALLBACK, scope: "openid email profile",
			authorizationEndpoint: GOOGLE_AUTHORIZATION_ENDPOINT, tokenEndpoint: GOOGLE_TOKEN_ENDPOINT,
			clientSecret: async () => "synthetic-google-secret" },
		new GoogleIdentityTokenVerifier({ expectedAudiences: [GOOGLE_CLIENT], jwks: googleJwks }),
		transactions, exchanger("GOOGLE"));

	const provider: AuthenticationProvider = {
		authenticate: vi.fn(async () => { throw new Error("must not authenticate synchronously"); }),
		cancel: vi.fn(async () => {}), status: vi.fn(async () => ({ state: "idle" as const })), logout: vi.fn(async () => {}),
		setPendingAuthorizationContext: vi.fn((_context: PendingAuthorizationContext) => {}),
		beginAsyncAuthentication: vi.fn(async (correlationId: string) => ({
			sessionId: `face-${correlationId}`, launchUrl: "https://privateid.example.com/launch" }))
	} as unknown as AuthenticationProvider;
	const oidc = new OIDCService({ authenticationProvider: provider, clients: [oidcClient], oidcClients: clients,
		clientAuthority: h1, federation: { apple, google, transactions, resolution, sessions } });
	const logs: string[] = [];
	const app = Fastify({ logger: { level: "info",
		stream: new Writable({ write(chunk, _encoding, done) { logs.push(String(chunk)); done(); } }),
		serializers: { req: serializeRequestForLog } } });
	await app.register(formbody);
	let interactiveEmail: InteractiveEmailAuthentication | undefined;
	const linkCallback = await registerAccountAuthenticationMethodRoutes(app, {
		sessions, federation, transactions, authorization: { GOOGLE: google, APPLE: apple },
		appleVerifiedAccountIdentity: async (identitySubjectId) => {
			const subject = await subjects.findById(identitySubjectId);
			return subject ? {
				email: subject.email, emailVerified: subject.emailVerified, oidcSubject: subject.oidcSubject
			} : undefined;
		},
		interactiveEmail: () => interactiveEmail,
		verifiers: {
			APPLE: new AppleIdentityTokenVerifier({ expectedAudiences: [APPLE_CLIENT], jwks: appleJwks }),
			GOOGLE: new GoogleIdentityTokenVerifier({ expectedAudiences: [GOOGLE_CLIENT], jwks: googleJwks })
		}
	});
	oidc.configureFederatedLinkCallback(linkCallback);
	await oidc.registerEndpoints(app);
	await app.ready();

	// /token and session continuation consult the global registry singleton; route them to this
	// fixture's subjects store.
	vi.spyOn(identityRegistry, "findByOidcSubject").mockImplementation(sub => subjects.findByOidcSubject(sub));
	vi.spyOn(identityRegistry, "findById").mockImplementation(id => subjects.findById(id));

	return { app, oidc, h1, subjects, registry, federation, externalRepository, transactions, sessions, sessionRepository,
		identities, codes, tenantId, applicationId, logs,
		setInteractiveEmail: (interactive: InteractiveEmailAuthentication) => { interactiveEmail = interactive; } };
}

type Fixture = Awaited<ReturnType<typeof federatedFixture>>;

async function enableEmail(f: Fixture) {
	const email = "existing@example.test";
	const subject = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(), applicationId: f.applicationId,
		primaryProvider: "HAPI_EMAIL", primaryProviderSubject: email, email, emailVerified: true, status: "ACTIVE" });
	const challenges = new InMemoryVerificationChallengeRepository();
	const delivery = new InMemoryEmailDeliveryProvider();
	const verification = new EmailVerificationService(challenges, delivery,
		new VerificationSecrets("synthetic-secret".repeat(4)), defaultVerificationPolicy);
	const results = new Map<string, EmailPrincipal>();
	const repository: EmailAuthenticationRepository = {
		audit: async () => {},
		async establish(_authority, challengeId) {
			const challenge = await challenges.findById(challengeId);
			if (challenge?.destinationNormalized !== email) throw new EmailAuthenticationError();
			const authenticatedAt = new Date().toISOString();
			const authenticationResult = randomBytes(32).toString("base64url");
			results.set(authenticationResult, { id: subject.id, sub: subject.oidcSubject, email, emailVerified: true,
				authenticationMethod: "HAPI_EMAIL", authenticatedAt, assurance: "email_otp" });
			return { authenticated: true, subject: subject.oidcSubject, authenticationResult, expiresIn: 60,
				authenticationMethod: "HAPI_EMAIL", authenticatedAt, assurance: "email_otp" };
		},
		async consumeResult(_authority, result) {
			const principal = results.get(result);
			results.delete(result);
			if (!principal) throw new EmailAuthenticationError();
			return principal;
		}
	};
	const authentication = new EmailAuthenticationService(verification, challenges, repository);
	const registration = new RegistrationService(new InMemoryRegistrationRepository(challenges, f.subjects));
	const register = vi.spyOn(registration, "complete");
	const interactive = interactiveEmailAuthentication(authentication, f.h1, {
		verification, challenges, registration, subjects: f.registry
	});
	f.oidc.configureEmailAuthentication({
		interactive,
		consume: async () => { throw new Error("unexpected legacy email flow"); }
	});
	f.setInteractiveEmail(interactive);
	return { email, subject, delivery, interactive, register };
}

async function chooseAppleEmail(f: Fixture, interaction: Awaited<ReturnType<typeof beginInteraction>>) {
	const { state, code } = await launchProvider(f, interaction, "APPLE");
	const choice = await appleCallback(f, { state, code });
	expect(choice.statusCode).toBe(200);
	expect(choice.body).toContain("Finish setting up your account");
	expect(choice.body).toContain("confirm that you want to connect Apple");
	const selected = await f.app.inject({ method: "POST", url: "/login/federated/complete",
		...form({ csrf: interaction.csrf, choice: "email" }, interaction.cookie) });
	expect(selected.statusCode).toBe(303);
}

async function startLinkEmail(f: Fixture, interaction: Awaited<ReturnType<typeof beginInteraction>>, email: string) {
	return f.app.inject({ method: "POST", url: "/login/email",
		...form({ csrf: interaction.csrf, email }, interaction.cookie) });
}

async function submitLinkCode(f: Fixture, interaction: Awaited<ReturnType<typeof beginInteraction>>,
	code: string, consent = true) {
	return f.app.inject({ method: "POST", url: "/login/email/code",
		...form({ csrf: interaction.csrf, code, ...(consent ? { connect_apple: "yes" } : {}) }, interaction.cookie) });
}

async function beginInteraction(f: Pick<Fixture, "app">, verifier: string, extraCookies = "") {
	const query = new URLSearchParams({
		response_type: "code", client_id: CLIENT_ID, redirect_uri: REDIRECT,
		scope: "openid profile email", state: "rp-state", nonce: "rp-nonce",
		code_challenge_method: "S256", code_challenge: pkceChallengeFromVerifier(verifier)
	}).toString();
	const authorize = await f.app.inject({ method: "GET", url: `/authorize?${query}` });
	expect(authorize.statusCode, authorize.body).toBe(302);
	const handle = cookieFrom(authorize)!;
	const cookie = `${COOKIE}=${handle}${extraCookies}`;
	const chooser = await f.app.inject({ method: "GET", url: "/login", headers: { cookie } });
	expect(chooser.statusCode).toBe(200);
	return { handle, cookie, chooser, csrf: csrfFrom(chooser.body) };
}

// Launches the provider flow and returns the redirect URL + a registered synthetic code.
async function launchProvider(f: Fixture, interaction: Awaited<ReturnType<typeof beginInteraction>>,
	provider: "APPLE" | "GOOGLE") {
	const started = await f.app.inject({ method: "POST", url: `/login/federated/${provider.toLowerCase()}`,
		...form({ csrf: interaction.csrf }, interaction.cookie) });
	expect(started.statusCode, started.body).toBe(303);
	const url = new URL(started.headers.location as string);
	const state = url.searchParams.get("state")!;
	const nonce = url.searchParams.get("nonce")!;
	const code = `provider-code-${randomUUID()}`;
	f.codes.set(code, { provider, nonce });
	return { url, state, nonce, code };
}

async function appleCallback(f: Fixture, params: Record<string, string>) {
	// Apple form_post arrives WITHOUT cookies (cross-site POST): no cookie header on purpose.
	return f.app.inject({ method: "POST", url: "/federation/apple/callback", ...form(params) });
}

async function exchangeCode(f: Fixture, location: string, verifier: string) {
	const code = new URL(location).searchParams.get("code")!;
	return f.app.inject({ method: "POST", url: "/token",
		headers: { "content-type": "application/x-www-form-urlencoded",
			authorization: `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64")}` },
		payload: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: REDIRECT,
			code_verifier: verifier }).toString() });
}

function decodeJwt(token: string): Record<string, unknown> {
	return JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8")) as Record<string, unknown>;
}

afterEach(() => {
	delete process.env.HAPI_GOOGLE_LINK_ONLY_CLIENT_IDS;
	delete process.env.HAPI_APPLE_LINK_ONLY_CLIENT_IDS;
	delete process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_EMAILS;
	delete process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_SUBJECTS;
	configuration.reload();
	setFlags({ HAPI_UNIVERSAL_LOGIN_ENABLED: undefined, HAPI_APPLE_FEDERATION_ENABLED: undefined,
		HAPI_GOOGLE_FEDERATION_ENABLED: undefined, HAPI_PERSISTENT_SESSIONS_ENABLED: undefined,
		HAPI_PASSKEY_AUTHENTICATION_ENABLED: undefined, HAPI_ACCOUNT_LINKING_API_ENABLED: undefined,
		HAPI_MAGICAL_LOGIN_UI_ENABLED: undefined });
	vi.restoreAllMocks();
});

describe("V2-D federated Universal Login (synthetic providers)", () => {
	it.each(["APPLE", "GOOGLE"] as const)("shows a recoverable cancellation for %s with the premium UI", async provider => {
		const f = await federatedFixture({ flags: { HAPI_MAGICAL_LOGIN_UI_ENABLED: true } });
		try {
			const interaction = await beginInteraction(f, `premium-cancel-${provider.toLowerCase()}`);
			const launch = await launchProvider(f, interaction, provider);
			const callback = provider === "APPLE" ? await appleCallback(f, { state: launch.state, error: "access_denied" })
				: await f.app.inject({ method: "GET", url: `/federation/google/callback?${new URLSearchParams({ state: launch.state, error: "access_denied" })}` });
			expect(callback.statusCode).toBe(400);
			expect(callback.body).toContain("Sign-in was cancelled");
			expect(callback.body).toContain("universal-card");
			expect(callback.body).toContain('action="/login/federated/');
			expect(await f.subjects.list()).toHaveLength(0);
		} finally { await f.app.close(); }
	});

	it.each(["APPLE", "GOOGLE"] as const)("preserves synthetic %s sign-in with the premium UI", async provider => {
		const f = await federatedFixture({ flags: { HAPI_MAGICAL_LOGIN_UI_ENABLED: true } });
		try {
			const subject = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(), primaryProvider: "HAPI_EMAIL",
				primaryProviderSubject: "premium@example.test", email: "premium@example.test", emailVerified: true, status: "ACTIVE" });
			await f.federation.linkExternalIdentity({ identitySubjectId: subject.id, provider,
				providerIssuer: provider === "APPLE" ? APPLE_ISSUER : GOOGLE_ISSUER, providerSubject: f.identities[provider].sub });
			const verifier = `premium-${provider.toLowerCase()}-verifier`;
			const interaction = await beginInteraction(f, verifier);
			expect(interaction.chooser.body).toContain("Welcome to HAPI ID");
			const launch = await launchProvider(f, interaction, provider);
			const callback = provider === "APPLE" ? await appleCallback(f, { state: launch.state, code: launch.code })
				: await f.app.inject({ method: "GET", url: `/federation/google/callback?${new URLSearchParams({ state: launch.state, code: launch.code })}` });
			expect(callback.statusCode, callback.body).toBe(303);
			expect(new URL(callback.headers.location as string).searchParams.get("state")).toBe("rp-state");
			const token = await exchangeCode(f, callback.headers.location as string, verifier);
			expect(token.statusCode).toBe(200);
			expect(decodeJwt(token.json().id_token).sub).toBe(subject.oidcSubject);
			expect(await f.subjects.list()).toHaveLength(1);
		} finally { await f.app.close(); }
	});

	it("confirms Google disconnection and preserves the existing subject, recovery method and audit", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_ACCOUNT_LINKING_API_ENABLED: true
		} });
		try {
			const email = await enableEmail(f);
			const linked = await f.federation.linkExternalIdentity({ identitySubjectId: email.subject.id,
				provider: "GOOGLE", providerIssuer: GOOGLE_ISSUER, providerSubject: "google-disconnect-test",
				correlationId: randomUUID() });
			expect(linked.status).toBe("linked");
			const [identity] = await f.federation.listExternalIdentities(email.subject.id);
			const session = await f.sessions.establishSession({ identitySubjectId: email.subject.id,
				authenticationMethod: "HAPI_EMAIL", clientId: CLIENT_ID });
			const cookie = `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=${session.csrfToken}`;
			const page = await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie } });
			expect(page.body).toContain("Disconnect Google");
			expect(page.headers["content-security-policy"]).toContain("connect-src 'self'");
			const fetch = vi.fn(async () => ({ ok: false, status: 409 }));
			const confirm = vi.fn(() => false);
			const dom = new JSDOM(page.body, { runScripts: "dangerously", beforeParse(window) {
				window.confirm = confirm;
				Object.defineProperty(window, "fetch", { value: fetch });
			} });
			const disconnect = dom.window.document.querySelector<HTMLFormElement>("#disconnect-google")!;
			disconnect.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
			expect(confirm).toHaveBeenCalledOnce();
			expect(fetch).not.toHaveBeenCalled();
			confirm.mockReturnValue(true);
			disconnect.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
			await vi.waitFor(() => expect(fetch).toHaveBeenCalledOnce());
			expect(fetch).toHaveBeenCalledWith(`/account/authentication-methods/${identity.id}`, {
				method: "DELETE", headers: { "x-hapi-csrf": session.csrfToken }
			});
			await vi.waitFor(() => expect(dom.window.document.querySelector("#disconnect-status")?.textContent)
				.toContain("last sign-in method"));
			dom.window.close();

			expect((await f.app.inject({ method: "DELETE", url: `/account/authentication-methods/${identity.id}` })).statusCode).toBe(401);
			expect((await f.app.inject({ method: "DELETE", url: `/account/authentication-methods/${identity.id}`,
				headers: { cookie, "x-hapi-csrf": "invalid" } })).statusCode).toBe(403);
			const other = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
				primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "other@example.test", email: "other@example.test",
				emailVerified: true, status: "ACTIVE" });
			const foreign = await f.sessions.establishSession({ identitySubjectId: other.id, authenticationMethod: "HAPI_EMAIL" });
			expect((await f.app.inject({ method: "DELETE", url: `/account/authentication-methods/${identity.id}`,
				headers: { cookie: `${HAPI_SESSION_COOKIE}=${foreign.sessionToken}`, "x-hapi-csrf": foreign.csrfToken } })).statusCode).toBe(404);
			const unlinked = await f.app.inject({ method: "DELETE", url: `/account/authentication-methods/${identity.id}`,
				headers: { cookie, "x-hapi-csrf": session.csrfToken } });
			expect(unlinked.statusCode, unlinked.body).toBe(200);
			expect(unlinked.json().methods.map((method: { type: string }) => method.type)).toEqual(["HAPI_EMAIL"]);
			const refreshed = await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie } });
			expect(refreshed.body).toContain("Email OTP");
			expect(refreshed.body).not.toContain("Disconnect Google");
			expect(await f.subjects.list()).toHaveLength(2);
			expect((await f.subjects.findById(email.subject.id))?.oidcSubject).toBe(email.subject.oidcSubject);
			expect((await f.federation.listLinkAudit(email.subject.id)).map(entry => [entry.action, entry.outcome]))
				.toContainEqual(["UNLINK", "SUCCEEDED"]);
			expect(email.register).not.toHaveBeenCalled();
		} finally { await f.app.close(); }
	});

	it("connects and disconnects Apple from Manage Sign-In Methods without changing the HAPI subject or recovery method", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_ACCOUNT_LINKING_API_ENABLED: true
		} });
		try {
			const email = await enableEmail(f);
			process.env.HAPI_APPLE_LINK_ONLY_CLIENT_IDS = CLIENT_ID;
			process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_EMAILS = email.email;
			process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_SUBJECTS = email.subject.oidcSubject;
			configuration.reload();
			f.identities.APPLE.email = "opaque@privaterelay.appleid.com";
			const relayOwner = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
				primaryProvider: "HAPI_EMAIL", primaryProviderSubject: f.identities.APPLE.email,
				email: f.identities.APPLE.email, emailVerified: true, status: "ACTIVE" });
			const initialSubjectCount = (await f.subjects.list()).length;
			const applicationBefore = await f.h1.applications.findById(f.applicationId);
			const session = await f.sessions.establishSession({ identitySubjectId: email.subject.id,
				authenticationMethod: "HAPI_EMAIL", clientId: CLIENT_ID });
			const cookie = `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=${session.csrfToken}`;
			const page = await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie } });
			expect(page.body).toContain("Connect Apple");
			expect(page.headers["content-security-policy"]).toContain(
				"form-action 'self' https://accounts.google.com https://appleid.apple.com");
			const start = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/apple",
				...form({ csrf: session.csrfToken }, cookie) });
			expect(start.statusCode, start.body).toBe(303);
			const authorization = new URL(start.headers.location as string);
			expect(authorization.searchParams.get("client_id")).toBe(APPLE_CLIENT);
			expect(authorization.searchParams.get("response_mode")).toBe("form_post");
			const state = authorization.searchParams.get("state")!;
			const nonce = authorization.searchParams.get("nonce")!;
			const code = `provider-code-${randomUUID()}`;
			f.codes.set(code, { provider: "APPLE", nonce });
			const callback = await appleCallback(f, { state, code });
			expect(callback.statusCode, callback.body).toBe(303);
			expect(callback.headers.location).toBe("/account/sign-in-methods");
			const [identity] = await f.federation.listExternalIdentities(email.subject.id);
			expect(identity).toMatchObject({ provider: "APPLE", providerSubject: f.identities.APPLE.sub, status: "linked" });
			expect(await f.federation.listExternalIdentities(relayOwner.id)).toHaveLength(0);
			expect((await f.subjects.list()).length).toBe(initialSubjectCount);
			expect((await f.subjects.findById(email.subject.id))?.oidcSubject).toBe(email.subject.oidcSubject);
			expect(await f.h1.applications.findById(f.applicationId)).toEqual(applicationBefore);
			expect(email.register).not.toHaveBeenCalled();

			const connectedPage = await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie } });
			expect(connectedPage.body).toContain("Apple is connected to this HAPI ID.");
			expect(connectedPage.body).toContain("Disconnect Apple");
			const confirm = vi.fn(() => false);
			const fetch = vi.fn();
			const dom = new JSDOM(connectedPage.body, { runScripts: "dangerously", beforeParse(window) {
				window.confirm = confirm;
				Object.defineProperty(window, "fetch", { value: fetch });
			} });
			dom.window.document.querySelector<HTMLFormElement>("#disconnect-apple")!
				.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
			expect(confirm).toHaveBeenCalledOnce();
			expect(fetch).not.toHaveBeenCalled();
			dom.window.close();

			const disconnected = await f.app.inject({ method: "DELETE", url: `/account/authentication-methods/${identity.id}`,
				headers: { cookie, "x-hapi-csrf": session.csrfToken } });
			expect(disconnected.statusCode, disconnected.body).toBe(200);
			expect(disconnected.json().methods.map((method: { type: string }) => method.type)).toContain("HAPI_EMAIL");
			expect(disconnected.json().methods.map((method: { type: string }) => method.type)).not.toContain("APPLE");
			expect((await f.federation.listExternalIdentities(email.subject.id)).filter(item => item.status === "linked"))
				.toHaveLength(0);
			expect((await f.subjects.findById(email.subject.id))?.oidcSubject).toBe(email.subject.oidcSubject);
			expect((await f.subjects.list()).length).toBe(initialSubjectCount);
			expect((await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie } })).body)
				.toContain("Email OTP");

			const recovery = await beginInteraction(f, "apple-unlink-email-recovery");
			const started = await f.app.inject({ method: "POST", url: "/login/email",
				...form({ csrf: recovery.csrf, email: email.email }, recovery.cookie) });
			expect(started.statusCode, started.body).toBe(303);
			const completed = await f.app.inject({ method: "POST", url: "/login/email/code",
				...form({ csrf: recovery.csrf, code: email.delivery.messages.at(-1)!.code }, recovery.cookie) });
			expect(completed.statusCode, completed.body).toBe(303);
			const token = await exchangeCode(f, completed.headers.location as string, "apple-unlink-email-recovery");
			expect(token.statusCode, token.body).toBe(200);
			expect(decodeJwt(token.json().id_token).sub).toBe(email.subject.oidcSubject);
		} finally { await f.app.close(); }
	});

	it("requires fresh Email OTP step-up for Apple linking and restricts the certification identity", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_ACCOUNT_LINKING_API_ENABLED: true
		} });
		try {
			const email = await enableEmail(f);
			process.env.HAPI_APPLE_LINK_ONLY_CLIENT_IDS = CLIENT_ID;
			process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_EMAILS = email.email;
			process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_SUBJECTS = email.subject.oidcSubject;
			configuration.reload();
			const stale = await f.sessions.establishSession({ identitySubjectId: email.subject.id,
				authenticationMethod: "HAPI_EMAIL", clientId: CLIENT_ID,
				authenticatedAt: new Date(Date.now() - 601_000).toISOString() });
			const staleCookie = `${HAPI_SESSION_COOKIE}=${stale.sessionToken}; ${HAPI_CSRF_COOKIE}=${stale.csrfToken}`;
			expect((await f.app.inject({ method: "POST", url: "/account/sign-in-methods/apple",
				...form({ csrf: stale.csrfToken }, staleCookie) })).statusCode).toBe(428);
			const reauth = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/reauthenticate",
				...form({ csrf: stale.csrfToken, email: email.email }, staleCookie) });
			expect(reauth.statusCode).toBe(200);
			const document = new JSDOM(reauth.body).window.document;
			const verified = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/reauthenticate/code",
				...form({ csrf: stale.csrfToken,
					challenge: document.querySelector<HTMLInputElement>('input[name="challenge"]')!.value,
					proof: document.querySelector<HTMLInputElement>('input[name="proof"]')!.value,
					code: email.delivery.messages.at(-1)!.code }, staleCookie) });
			expect(verified.statusCode, verified.body).toBe(303);
			const freshCookie = `${HAPI_SESSION_COOKIE}=${cookieFrom(verified, HAPI_SESSION_COOKIE)}; ${HAPI_CSRF_COOKIE}=${cookieFrom(verified, HAPI_CSRF_COOKIE)}`;
			const freshCsrf = cookieFrom(verified, HAPI_CSRF_COOKIE)!;
			const start = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/apple",
				...form({ csrf: freshCsrf }, freshCookie) });
			expect(start.statusCode, start.body).toBe(303);

			const other = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
				primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "another@example.test",
				email: "another@example.test", emailVerified: true, status: "ACTIVE" });
			const otherSession = await f.sessions.establishSession({ identitySubjectId: other.id,
				authenticationMethod: "HAPI_EMAIL", clientId: CLIENT_ID });
			const otherCookie = `${HAPI_SESSION_COOKIE}=${otherSession.sessionToken}; ${HAPI_CSRF_COOKIE}=${otherSession.csrfToken}`;
			const otherPage = await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie: otherCookie } });
			expect(otherPage.body).not.toContain('action="/account/sign-in-methods/apple"');
			expect((await f.app.inject({ method: "POST", url: "/account/sign-in-methods/apple",
				...form({ csrf: otherSession.csrfToken }, otherCookie) })).statusCode).toBe(403);
			expect(await f.federation.listExternalIdentities(other.id)).toHaveLength(0);
			expect(await f.subjects.list()).toHaveLength(2);
		} finally { await f.app.close(); }
	});

	it("requires a fresh, session-bound email OTP rather than session continuation for disconnection", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_ACCOUNT_LINKING_API_ENABLED: true
		} });
		try {
			const email = await enableEmail(f);
			await f.federation.linkExternalIdentity({ identitySubjectId: email.subject.id, provider: "GOOGLE",
				providerIssuer: GOOGLE_ISSUER, providerSubject: "google-step-up-test", correlationId: randomUUID() });
			const [identity] = await f.federation.listExternalIdentities(email.subject.id);
			const session = await f.sessions.establishSession({ identitySubjectId: email.subject.id,
				authenticationMethod: "HAPI_EMAIL", clientId: CLIENT_ID,
				authenticatedAt: new Date(Date.now() - 601_000).toISOString() });
			const cookie = `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=${session.csrfToken}`;
			const unlink = (cookieHeader: string, csrf: string) => f.app.inject({ method: "DELETE",
				url: `/account/authentication-methods/${identity.id}`, headers: { cookie: cookieHeader, "x-hapi-csrf": csrf } });
			expect((await unlink(cookie, session.csrfToken)).statusCode).toBe(428);
			const page = await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie } });
			expect(page.body).toContain('href="/account/sign-in-methods/reauthenticate">Reauthenticate');
			const interaction = await beginInteraction(f, "continue-not-step-up", `; ${cookie}`);
			expect(interaction.chooser.body).toContain("Continue as");
			expect((await f.app.inject({ method: "POST", url: "/login/continue",
				...form({ csrf: interaction.csrf }, interaction.cookie) })).statusCode).toBe(303);
			expect((await unlink(cookie, session.csrfToken)).statusCode).toBe(428);
			expect((await f.app.inject({ method: "POST", url: "/account/sign-in-methods/reauthenticate",
				...form({ csrf: "invalid", email: email.email }, cookie) })).statusCode).toBe(403);
			const started = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/reauthenticate",
				...form({ csrf: session.csrfToken, email: email.email }, cookie) });
			expect(started.statusCode, started.body).toBe(200);
			const document = new JSDOM(started.body).window.document;
			const challenge = document.querySelector<HTMLInputElement>('input[name="challenge"]')!.value;
			const proof = document.querySelector<HTMLInputElement>('input[name="proof"]')!.value;
			const codePayload = { csrf: session.csrfToken, challenge, proof, code: email.delivery.messages.at(-1)!.code };
			expect((await f.app.inject({ method: "POST", url: "/account/sign-in-methods/reauthenticate/code",
				...form({ ...codePayload, proof: "forged" }, cookie) })).statusCode).toBe(400);
			const otherSession = await f.sessions.establishSession({ identitySubjectId: email.subject.id,
				authenticationMethod: "HAPI_EMAIL", clientId: CLIENT_ID });
			const otherCookie = `${HAPI_SESSION_COOKIE}=${otherSession.sessionToken}; ${HAPI_CSRF_COOKIE}=${otherSession.csrfToken}`;
			expect((await f.app.inject({ method: "POST", url: "/account/sign-in-methods/reauthenticate/code",
				...form({ ...codePayload, csrf: otherSession.csrfToken }, otherCookie) })).statusCode).toBe(400);
			const verified = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/reauthenticate/code",
				...form(codePayload, cookie) });
			expect(verified.statusCode, verified.body).toBe(303);
			expect(verified.headers.location).toBe("/account/sign-in-methods");
			const freshCookie = `${HAPI_SESSION_COOKIE}=${cookieFrom(verified, HAPI_SESSION_COOKIE)}; ${HAPI_CSRF_COOKIE}=${cookieFrom(verified, HAPI_CSRF_COOKIE)}`;
			expect((await unlink(cookie, session.csrfToken)).statusCode).toBe(401);
			expect((await unlink(freshCookie, cookieFrom(verified, HAPI_CSRF_COOKIE)!)).statusCode).toBe(200);
			expect(await f.subjects.list()).toHaveLength(1);
			expect((await f.subjects.findById(email.subject.id))?.oidcSubject).toBe(email.subject.oidcSubject);
			expect(email.register).not.toHaveBeenCalled();
		} finally { await f.app.close(); }
	});

	it("does not reauthenticate as a different subject or register an unknown email", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_ACCOUNT_LINKING_API_ENABLED: true
		} });
		try {
			const email = await enableEmail(f);
			const session = await f.sessions.establishSession({ identitySubjectId: email.subject.id,
				authenticationMethod: "HAPI_EMAIL", clientId: CLIENT_ID,
				authenticatedAt: new Date(Date.now() - 601_000).toISOString() });
			const cookie = `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=${session.csrfToken}`;
			expect((await f.app.inject({ method: "GET", url: "/account/sign-in-methods/reauthenticate" })).statusCode).toBe(401);
			const unknown = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/reauthenticate",
				...form({ csrf: session.csrfToken, email: "new@example.test" }, cookie) });
			expect(unknown.statusCode).toBe(400);
			expect(email.register).not.toHaveBeenCalled();
			const started = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/reauthenticate",
				...form({ csrf: session.csrfToken, email: email.email }, cookie) });
			const document = new JSDOM(started.body).window.document;
			const consume = email.interactive.consumeResult.bind(email.interactive);
			vi.spyOn(email.interactive, "consumeResult").mockImplementationOnce(async (...args) =>
				({ ...await consume(...args), id: randomUUID() }));
			const verified = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/reauthenticate/code",
				...form({ csrf: session.csrfToken,
					challenge: document.querySelector<HTMLInputElement>('input[name="challenge"]')!.value,
					proof: document.querySelector<HTMLInputElement>('input[name="proof"]')!.value,
					code: email.delivery.messages.at(-1)!.code }, cookie) });
			expect(verified.statusCode).toBe(400);
			expect(verified.headers["set-cookie"]).toBeUndefined();
			const listed = await f.app.inject({ method: "GET", url: "/account/authentication-methods", headers: { cookie } });
			expect(listed.json().recentAuthentication.satisfied).toBe(false);
			expect(await f.subjects.list()).toHaveLength(1);
			expect(email.register).not.toHaveBeenCalled();
		} finally { await f.app.close(); }
	});

	it("links Google after email OTP and signs back in with the unchanged HAPI subject", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_ACCOUNT_LINKING_API_ENABLED: true
		} });
		try {
			const email = await enableEmail(f);
			const interaction = await beginInteraction(f, "email-link-verifier");
			expect((await startLinkEmail(f, interaction, email.email)).statusCode).toBe(303);
			const completed = await submitLinkCode(f, interaction, email.delivery.messages[0].code, false);
			expect(completed.statusCode, completed.body).toBe(303);
			const emailToken = await exchangeCode(f, completed.headers.location as string, "email-link-verifier");
			expect(decodeJwt(emailToken.json().id_token).sub).toBe(email.subject.oidcSubject);
			const session = cookieFrom(completed, HAPI_SESSION_COOKIE);
			const csrf = cookieFrom(completed, HAPI_CSRF_COOKIE);
			expect(session).toBeTruthy();
			expect(csrf).toBeTruthy();
			const cookie = `${HAPI_SESSION_COOKIE}=${session}; ${HAPI_CSRF_COOKIE}=${csrf}`;
			const page = await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie } });
			expect(page.statusCode, page.body).toBe(200);
			expect(page.body).toContain("Email OTP");
			expect(page.body).toContain("Connect Google");
			expect(page.headers["content-security-policy"]).toContain("form-action 'self' https://accounts.google.com");
			expect((await f.app.inject({ method: "POST", url: "/account/sign-in-methods/google",
				...form({ csrf: "invalid" }, cookie) })).statusCode).toBe(403);
			const started = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/google",
				...form({ csrf: csrf! }, cookie) });
			expect(started.statusCode, started.body).toBe(303);
			const authorization = new URL(started.headers.location as string);
			const state = authorization.searchParams.get("state")!;
			const nonce = authorization.searchParams.get("nonce")!;
			const code = `provider-code-${randomUUID()}`;
			f.codes.set(code, { provider: "GOOGLE", nonce });
			const callbackUrl = `/federation/google/callback?${new URLSearchParams({ state, code })}`;
			const linked = await f.app.inject({ method: "GET", url: callbackUrl, headers: { cookie } });
			expect(linked.statusCode, linked.body).toBe(303);
			expect(linked.headers.location).toBe("/account/sign-in-methods");
			expect((await f.app.inject({ method: "GET", url: callbackUrl, headers: { cookie } })).statusCode).toBe(400);
			expect(await f.subjects.list()).toHaveLength(1);
			expect((await f.subjects.findById(email.subject.id))?.oidcSubject).toBe(email.subject.oidcSubject);
			expect((await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie } })).body)
				.toContain("Google is connected");
			expect((await f.app.inject({ method: "POST", url: "/account/sign-in-methods/google",
				...form({ csrf: csrf! }, cookie) })).statusCode).toBe(409);
			const returning = await beginInteraction(f, "google-link-verifier");
			const google = await launchProvider(f, returning, "GOOGLE");
			const signedIn = await f.app.inject({ method: "GET",
				url: `/federation/google/callback?${new URLSearchParams({ state: google.state, code: google.code })}` });
			expect(signedIn.statusCode, signedIn.body).toBe(303);
			const token = await exchangeCode(f, signedIn.headers.location as string, "google-link-verifier");
			expect(token.statusCode, token.body).toBe(200);
			expect(decodeJwt(token.json().id_token).sub).toBe(email.subject.oidcSubject);
			expect(await f.subjects.list()).toHaveLength(1);
			const [external] = await f.federation.listExternalIdentities(email.subject.id);
			const unlinked = await f.app.inject({ method: "DELETE", url: `/account/authentication-methods/${external.id}`,
				headers: { cookie, "x-hapi-csrf": csrf! } });
			expect(unlinked.statusCode, unlinked.body).toBe(200);
			expect(unlinked.json().methods.map((method: { type: string }) => method.type)).toEqual(["HAPI_EMAIL"]);
			expect((await f.subjects.findById(email.subject.id))?.oidcSubject).toBe(email.subject.oidcSubject);
		} finally { await f.app.close(); }
	});

	it("rejects Google callbacks without the initiating session or with a bad nonce", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_ACCOUNT_LINKING_API_ENABLED: true
		} });
		try {
			const email = await enableEmail(f);
			const session = await f.sessions.establishSession({ identitySubjectId: email.subject.id, authenticationMethod: "HAPI_EMAIL" });
			const cookie = `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=${session.csrfToken}`;
			expect((await f.app.inject({ method: "GET", url: "/account/sign-in-methods" })).statusCode).toBe(401);
			for (const scenario of ["missing-session", "wrong-session", "wrong-csrf", "wrong-nonce"] as const) {
				const started = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/google",
					...form({ csrf: session.csrfToken }, cookie) });
				expect(started.statusCode, started.body).toBe(303);
				const authorization = new URL(started.headers.location as string);
				const code = `provider-code-${randomUUID()}`;
				f.codes.set(code, { provider: "GOOGLE", nonce: scenario === "wrong-nonce" ? "wrong" : authorization.searchParams.get("nonce")! });
				const otherSession = await f.sessions.establishSession({ identitySubjectId: email.subject.id, authenticationMethod: "HAPI_EMAIL" });
				const otherCookie = `${HAPI_SESSION_COOKIE}=${otherSession.sessionToken}; ${HAPI_CSRF_COOKIE}=${otherSession.csrfToken}`;
				const callback = await f.app.inject({ method: "GET",
					url: `/federation/google/callback?${new URLSearchParams({ state: authorization.searchParams.get("state")!, code })}`,
					headers: scenario === "missing-session" ? {} : { cookie: scenario === "wrong-csrf"
						? `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=wrong`
						: scenario === "wrong-session" ? otherCookie : cookie } });
				expect(callback.statusCode).toBe(scenario === "missing-session" ? 401 : scenario === "wrong-csrf" ? 403 : 400);
			}
			expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(0);
			const stale = await f.sessions.establishSession({ identitySubjectId: email.subject.id, authenticationMethod: "HAPI_EMAIL",
				authenticatedAt: new Date(Date.now() - 601_000).toISOString() });
			const staleCookie = `${HAPI_SESSION_COOKIE}=${stale.sessionToken}; ${HAPI_CSRF_COOKIE}=${stale.csrfToken}`;
			expect((await f.app.inject({ method: "POST", url: "/account/sign-in-methods/google",
				...form({ csrf: stale.csrfToken }, staleCookie) })).statusCode).toBe(428);
		} finally { await f.app.close(); }
	});

	it("refuses a Google identity owned by another member and concurrent duplicate links", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_ACCOUNT_LINKING_API_ENABLED: true
		} });
		try {
			const email = await enableEmail(f);
			const other = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(), primaryProvider: "HAPI_EMAIL",
				primaryProviderSubject: "other@example.test", emailVerified: true, status: "ACTIVE" });
			const session = await f.sessions.establishSession({ identitySubjectId: email.subject.id, authenticationMethod: "HAPI_EMAIL" });
			const cookie = `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=${session.csrfToken}`;
			const start = async () => {
				const response = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/google",
					...form({ csrf: session.csrfToken }, cookie) });
				expect(response.statusCode, response.body).toBe(303);
				const url = new URL(response.headers.location as string);
				const code = `provider-code-${randomUUID()}`;
				f.codes.set(code, { provider: "GOOGLE", nonce: url.searchParams.get("nonce")! });
				return `/federation/google/callback?${new URLSearchParams({ state: url.searchParams.get("state")!, code })}`;
			};
			await f.federation.linkExternalIdentity({ identitySubjectId: other.id, provider: "GOOGLE",
				providerIssuer: GOOGLE_ISSUER, providerSubject: f.identities.GOOGLE.sub });
			const conflict = await f.app.inject({ method: "GET", url: await start(), headers: { cookie } });
			expect(conflict.statusCode).toBe(409);
			expect(conflict.json().error).toBe("provider_identity_in_use");
			expect(conflict.body).not.toContain(other.id);
			expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(0);
			f.identities.GOOGLE.sub = "different-google-subject";
			const first = await start();
			const second = await start();
			expect((await f.app.inject({ method: "GET", url: first, headers: { cookie } })).statusCode).toBe(303);
			const duplicate = await f.app.inject({ method: "GET", url: second, headers: { cookie } });
			expect(duplicate.statusCode).toBe(409);
			expect(duplicate.json().error).toBe("provider_already_linked");
			expect(await f.subjects.list()).toHaveLength(2);
		} finally { await f.app.close(); }
	});

	it("keeps the management page and Google initiation behind their feature flags", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_ACCOUNT_LINKING_API_ENABLED: true
		} });
		try {
			const email = await enableEmail(f);
			const session = await f.sessions.establishSession({ identitySubjectId: email.subject.id, authenticationMethod: "HAPI_EMAIL" });
			const cookie = `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=${session.csrfToken}`;
			for (const flag of ["HAPI_PERSISTENT_SESSIONS_ENABLED", "HAPI_ACCOUNT_LINKING_API_ENABLED"]) {
				setFlags({ [flag]: false });
				expect((await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie } })).statusCode).toBe(404);
				setFlags({ [flag]: true });
			}
			setFlags({ HAPI_GOOGLE_FEDERATION_ENABLED: false });
			const page = await f.app.inject({ method: "GET", url: "/account/sign-in-methods", headers: { cookie } });
			expect(page.statusCode).toBe(200);
			expect(page.body).not.toContain("Connect Google");
			expect((await f.app.inject({ method: "POST", url: "/account/sign-in-methods/google",
				...form({ csrf: session.csrfToken }, cookie) })).statusCode).toBe(404);
		} finally { await f.app.close(); }
	});

	it("limits PostgreSQL Google linking writes to the identity, method, and audit records", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_ACCOUNT_LINKING_API_ENABLED: true
		} });
		const pool = new pg.Pool();
		try {
			const email = await enableEmail(f);
			const session = await f.sessions.establishSession({ identitySubjectId: email.subject.id, authenticationMethod: "HAPI_EMAIL" });
			const cookie = `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=${session.csrfToken}`;
			const client = Object.assign(new pg.Client(), { release: vi.fn() });
			const statements: string[] = [];
			vi.spyOn(pool, "connect").mockResolvedValue(client);
			vi.spyOn(client, "query").mockImplementation(async (text, values) => {
				if (typeof text !== "string") throw new Error("unexpected query");
				const statement = text.trim();
				statements.push(statement);
				if (statement.includes("FROM identity_subjects")) {
					return { rows: [{ id: email.subject.id, status: "ACTIVE", primary_provider: "HAPI_EMAIL", email_verified: true }] };
				}
				if (statement.startsWith("INSERT INTO external_identities")) {
					const now = new Date();
					return { rows: [{ id: values![0], identity_subject_id: values![1], provider: values![2],
						provider_issuer: values![3], provider_subject: values![4], provider_client_context: values![5],
						status: "linked", linked_at: now, revoked_at: null, last_authenticated_at: null, created_at: now, updated_at: now }] };
				}
				return { rows: [] };
			});
			const postgres = new PostgresExternalIdentityRepository(pool);
			vi.spyOn(f.externalRepository, "link").mockImplementation(command => postgres.link(command));
			const started = await f.app.inject({ method: "POST", url: "/account/sign-in-methods/google",
				...form({ csrf: session.csrfToken }, cookie) });
			const url = new URL(started.headers.location as string);
			const code = `provider-code-${randomUUID()}`;
			f.codes.set(code, { provider: "GOOGLE", nonce: url.searchParams.get("nonce")! });
			const callback = await f.app.inject({ method: "GET", headers: { cookie },
				url: `/federation/google/callback?${new URLSearchParams({ state: url.searchParams.get("state")!, code })}` });
			expect(callback.statusCode, callback.body).toBe(303);
			const writes = statements.filter(sql => /^(INSERT|UPDATE|DELETE)\b/i.test(sql));
			expect(writes.map(sql => /^INSERT INTO (\w+)/.exec(sql)?.[1]))
				.toEqual(["external_identities", "identity_authentication_methods", "identity_link_audit"]);
		} finally { await pool.end(); await f.app.close(); }
	});
	it("offers enrollment after Apple linking has committed and completes as the email-authenticated subject", async () => {
		const f = await federatedFixture({ flags: { HAPI_PASSKEY_AUTHENTICATION_ENABLED: true } });
		try {
			const application = (await f.h1.applications.findById(f.applicationId))!;
			await f.h1.applications.upsert({ ...application, allowedAuthenticationMethods: [...application.allowedAuthenticationMethods, "PASSKEY"] });
			const email = await enableEmail(f);
			const verifier = "verifier-link-then-offer";
			const interaction = await beginInteraction(f, verifier);
			await chooseAppleEmail(f, interaction);
			await startLinkEmail(f, interaction, email.email);
			const offered = await submitLinkCode(f, interaction, email.delivery.messages[0].code);
			expect(offered.statusCode, offered.body).toBe(303);
			expect(offered.headers.location).toBe("/login/passkey");
			expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(1);
			const proof = cookieFrom(offered, "__Host-hapi_passkey")!;
			const cookies = `${interaction.cookie}; __Host-hapi_passkey=${proof}`;
			const skip = await f.app.inject({ method: "POST", url: "/login/passkey/skip",
				...form({ csrf: interaction.csrf }, cookies), headers: { ...form({}).headers, cookie: cookies, origin: resolveConfiguredIssuer() } });
			expect(skip.statusCode, skip.body).toBe(303);
			const token = await exchangeCode(f, skip.headers.location as string, verifier);
			expect(token.statusCode, token.body).toBe(200);
			expect(decodeJwt(token.json().id_token).sub).toBe(email.subject.oidcSubject);
		} finally { await f.app.close(); }
	});

	it.each(["APPLE", "GOOGLE"] as const)("offers the same-subject enrollment bridge for returning %s login", async provider => {
		const f = await federatedFixture({ flags: { HAPI_PASSKEY_AUTHENTICATION_ENABLED: true } });
		try {
			const application = (await f.h1.applications.findById(f.applicationId))!;
			await f.h1.applications.upsert({ ...application, allowedAuthenticationMethods: [...application.allowedAuthenticationMethods, "PASSKEY"] });
			const subject = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
				primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "member@example.test",
				emailVerified: true, status: "ACTIVE" });
			await f.federation.linkExternalIdentity({ identitySubjectId: subject.id, provider,
				providerIssuer: provider === "APPLE" ? APPLE_ISSUER : GOOGLE_ISSUER, providerSubject: f.identities[provider].sub });
			const verifier = `verifier-return-${provider}`;
			const interaction = await beginInteraction(f, verifier);
			const { state, code } = await launchProvider(f, interaction, provider);
			const callback = provider === "APPLE" ? await appleCallback(f, { state, code })
				: await f.app.inject({ method: "GET", url: `/federation/google/callback?state=${encodeURIComponent(state)}&code=${encodeURIComponent(code)}` });
			expect(callback.statusCode, callback.body).toBe(303);
			expect(callback.headers.location).toBe("/login/passkey");
			const proof = cookieFrom(callback, "__Host-hapi_passkey")!;
			expect(proof).toMatch(/^[A-Za-z0-9_-]{43}$/);
			// Apple's cross-site callback does not carry the original browser cookie; the offer
			// can only be opened after the browser returns with both cookies.
			expect((await f.app.inject({ method: "GET", url: "/login/passkey",
				headers: { cookie: `__Host-hapi_passkey=${proof}` } })).statusCode).toBe(400);
			const cookies = `${interaction.cookie}; __Host-hapi_passkey=${proof}`;
			const page = await f.app.inject({ method: "GET", url: "/login/passkey", headers: { cookie: cookies } });
			expect(page.statusCode).toBe(200);
			const skip = await f.app.inject({ method: "POST", url: "/login/passkey/skip",
				...form({ csrf: interaction.csrf }, cookies), headers: { ...form({}).headers, cookie: cookies, origin: resolveConfiguredIssuer() } });
			expect(skip.statusCode, skip.body).toBe(303);
			const token = await exchangeCode(f, skip.headers.location as string, verifier);
			expect(token.statusCode, token.body).toBe(200);
			expect(decodeJwt(token.json().id_token).sub).toBe(subject.oidcSubject);
		} finally { await f.app.close(); }
	});

	it("links Apple only after email OTP and explicit consent, and returns the same subject on later Apple login", async () => {
		const f = await federatedFixture();
		const email = await enableEmail(f);
		const verifier = "verifier-apple-existing";
		const interaction = await beginInteraction(f, verifier);
		await chooseAppleEmail(f, interaction);
		expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(0);
		expect((await startLinkEmail(f, interaction, email.email)).statusCode).toBe(303);
		const page = await f.app.inject({ method: "GET", url: "/login/email/code", headers: { cookie: interaction.cookie } });
		expect(page.body).toContain("I authorize connecting this Apple sign-in");
		const missing = await submitLinkCode(f, interaction, email.delivery.messages[0].code, false);
		expect(missing.statusCode).toBe(400);
		expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(0);
		const completed = await submitLinkCode(f, interaction, email.delivery.messages[0].code);
		expect(completed.statusCode).toBe(303);
		const token = await exchangeCode(f, completed.headers.location as string, verifier);
		expect(token.statusCode).toBe(200);
		expect(decodeJwt(token.json().id_token).sub).toBe(email.subject.oidcSubject);
		expect(await f.federation.listExternalIdentities(email.subject.id)).toMatchObject([{
			provider: "APPLE", providerIssuer: APPLE_ISSUER, providerSubject: f.identities.APPLE.sub, status: "linked"
		}]);
		expect((await submitLinkCode(f, interaction, email.delivery.messages[0].code)).statusCode).toBe(400);
		const returning = await beginInteraction(f, "verifier-apple-return");
		const next = await launchProvider(f, returning, "APPLE");
		const callback = await appleCallback(f, { state: next.state, code: next.code });
		expect(callback.statusCode).toBe(303);
		expect(callback.body).not.toContain("Finish setting up your account");
		const repeat = await exchangeCode(f, callback.headers.location as string, "verifier-apple-return");
		expect(repeat.statusCode).toBe(200);
		expect(decodeJwt(repeat.json().id_token).sub).toBe(email.subject.oidcSubject);
		expect(email.delivery.messages).toHaveLength(1);
		expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(1);
	});

	it("rejects bad OTP and does not create an account for an unknown email", async () => {
		const f = await federatedFixture();
		const email = await enableEmail(f);
		const interaction = await beginInteraction(f, "verifier-bad-otp");
		await chooseAppleEmail(f, interaction);
		await startLinkEmail(f, interaction, email.email);
		const wrongCode = email.delivery.messages[0].code === "000000" ? "999999" : "000000";
		expect((await submitLinkCode(f, interaction, wrongCode)).statusCode).toBe(401);
		expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(0);

		const unknown = await beginInteraction(f, "verifier-unknown-email");
		await chooseAppleEmail(f, unknown);
		await startLinkEmail(f, unknown, "unknown@example.test");
		expect(email.delivery.messages.at(-1)?.purpose).toBe("AUTHENTICATION");
		expect((await submitLinkCode(f, unknown, email.delivery.messages.at(-1)!.code)).statusCode).toBe(401);
		expect(await f.registry.findByProvider("HAPI_EMAIL", "unknown@example.test")).toBeUndefined();
		expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(0);
	});

	it("allows restricted Apple email-OTP linking only to the exact allowlisted permanent HAPI sub", async () => {
		for (const allowedSub of ["different-permanent-sub", "the-existing-sub"]) {
			const f = await federatedFixture();
			try {
				const email = await enableEmail(f);
				process.env.HAPI_APPLE_LINK_ONLY_CLIENT_IDS = CLIENT_ID;
				process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_EMAILS = email.email;
				process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_SUBJECTS =
					allowedSub === "the-existing-sub" ? email.subject.oidcSubject : allowedSub;
				configuration.reload();
				const interaction = await beginInteraction(f, `verifier-apple-restricted-${allowedSub}`);
				await chooseAppleEmail(f, interaction);
				expect((await startLinkEmail(f, interaction, email.email)).statusCode).toBe(303);
				const result = await submitLinkCode(f, interaction, email.delivery.messages[0].code);
				expect(result.statusCode).toBe(allowedSub === "the-existing-sub" ? 303 : 409);
				const identities = await f.federation.listExternalIdentities(email.subject.id);
				expect(identities.filter(identity => identity.status === "linked")).toHaveLength(
					allowedSub === "the-existing-sub" ? 1 : 0);
				expect((await f.subjects.list()).length).toBe(1);
				expect((await f.subjects.findById(email.subject.id))?.oidcSubject).toBe(email.subject.oidcSubject);
				expect(email.register).not.toHaveBeenCalled();
			} finally { await f.app.close(); }
		}
	});

	it("rejects a conflicting binding and never reports success on a database failure", async () => {
		for (const scenario of ["conflict", "failure"] as const) {
			const f = await federatedFixture();
			const email = await enableEmail(f);
			const interaction = await beginInteraction(f, `verifier-${scenario}`);
			await chooseAppleEmail(f, interaction);
			await startLinkEmail(f, interaction, email.email);
			if (scenario === "conflict") {
				const other = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
					primaryProvider: "PrivateID", primaryProviderSubject: randomUUID(), status: "ACTIVE" });
				await f.federation.linkExternalIdentity({ identitySubjectId: other.id, provider: "APPLE",
					providerIssuer: APPLE_ISSUER, providerSubject: f.identities.APPLE.sub });
			} else {
				vi.spyOn(f.externalRepository, "link").mockRejectedValue(new Error("synthetic database failure"));
			}
			const result = await submitLinkCode(f, interaction, email.delivery.messages[0].code);
			expect(result.statusCode).toBe(scenario === "conflict" ? 409 : 503);
			expect(result.headers.location).toBeUndefined();
			expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(0);
			expect((await submitLinkCode(f, interaction, email.delivery.messages[0].code)).statusCode).toBe(400);
		}
	});

	it("accepts an identical binding committed by the same subject during verification without duplicating it", async () => {
		const f = await federatedFixture();
		const email = await enableEmail(f);
		const interaction = await beginInteraction(f, "verifier-idempotent-link");
		await chooseAppleEmail(f, interaction);
		await startLinkEmail(f, interaction, email.email);
		await f.federation.linkExternalIdentity({ identitySubjectId: email.subject.id, provider: "APPLE",
			providerIssuer: APPLE_ISSUER, providerSubject: f.identities.APPLE.sub });
		expect((await submitLinkCode(f, interaction, email.delivery.messages[0].code)).statusCode).toBe(303);
		expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(1);
	});

	it.each(["commit", "rollback"] as const)("waits for PostgreSQL %s before responding", async outcome => {
		const f = await federatedFixture();
		const email = await enableEmail(f);
		const interaction = await beginInteraction(f, `verifier-transaction-${outcome}`);
		await chooseAppleEmail(f, interaction);
		await startLinkEmail(f, interaction, email.email);
		const pool = new pg.Pool();
		const client = Object.assign(new pg.Client(), { release: vi.fn() });
		const statements: string[] = [];
		let commitStarted!: () => void;
		const atCommit = new Promise<void>(resolve => { commitStarted = resolve; });
		let finishCommit!: () => void;
		const commitGate = new Promise<void>(resolve => { finishCommit = resolve; });
		vi.spyOn(pool, "connect").mockResolvedValue(client);
		vi.spyOn(client, "query").mockImplementation(async (text, values) => {
			if (typeof text !== "string") throw new Error("unexpected query");
			const statement = text.trim();
			statements.push(statement);
			if (statement === "COMMIT") {
				commitStarted();
				await commitGate;
				if (outcome === "rollback") throw new Error("synthetic commit failure");
			}
			if (statement.includes("FROM identity_subjects")) {
				return { rows: [{ id: email.subject.id, status: "ACTIVE", primary_provider: "HAPI_EMAIL", email_verified: true }] };
			}
			if (statement.startsWith("INSERT INTO external_identities")) {
				const now = new Date();
				return { rows: [{ id: values![0], identity_subject_id: values![1], provider: values![2],
					provider_issuer: values![3], provider_subject: values![4], provider_client_context: values![5],
					status: "linked", linked_at: now, revoked_at: null, last_authenticated_at: null, created_at: now, updated_at: now }] };
			}
			return { rows: [] };
		});
		const postgres = new PostgresExternalIdentityRepository(pool);
		vi.spyOn(f.externalRepository, "link").mockImplementation(command => postgres.link(command));
		let responded = false;
		const response = submitLinkCode(f, interaction, email.delivery.messages[0].code).then(result => {
			responded = true;
			return result;
		});
		await atCommit;
		expect(responded).toBe(false);
		expect(statements.some(sql => sql.startsWith("INSERT INTO identity_authentication_methods"))).toBe(true);
		expect(statements.some(sql => sql.startsWith("INSERT INTO identity_link_audit"))).toBe(true);
		finishCommit();
		const result = await response;
		expect(result.statusCode).toBe(outcome === "commit" ? 303 : 503);
		expect(statements.includes("ROLLBACK")).toBe(outcome === "rollback");
		expect(client.release).toHaveBeenCalledOnce();
		await pool.end();
	});

	it("rejects forged CSRF, expired interactions and creation after choosing an existing account", async () => {
		const f = await federatedFixture();
		const email = await enableEmail(f);
		const interaction = await beginInteraction(f, "verifier-expired-link");
		await chooseAppleEmail(f, interaction);
		const forged = await f.app.inject({ method: "POST", url: "/login/email",
			...form({ csrf: "forged", email: email.email }, interaction.cookie) });
		expect(forged.statusCode).toBe(400);
		const create = await f.app.inject({ method: "POST", url: "/login/federated/complete",
			...form({ csrf: interaction.csrf, choice: "create" }, interaction.cookie) });
		expect(create.statusCode).toBe(400);
		await startLinkEmail(f, interaction, email.email);
		const store = new AuthorizationInteractionStore();
		const saved = await store.find(interaction.handle);
		expect(saved).not.toBeNull();
		vi.spyOn(Date, "now").mockReturnValue(saved!.expiresAt + 1);
		expect((await submitLinkCode(f, interaction, email.delivery.messages[0].code)).statusCode).toBe(400);
		expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(0);
	});

	it("keeps federation invisible and inert while the default-off flags are off", async () => {
		const f = await federatedFixture({ flags: {
			HAPI_APPLE_FEDERATION_ENABLED: undefined, HAPI_GOOGLE_FEDERATION_ENABLED: undefined } });
		const interaction = await beginInteraction(f, "verifier-flags-off");
		expect(interaction.chooser.body).not.toContain("Continue with Apple");
		expect(interaction.chooser.body).not.toContain("Continue with Google");
		const started = await f.app.inject({ method: "POST", url: "/login/federated/apple",
			...form({ csrf: interaction.csrf }, interaction.cookie) });
		expect(started.statusCode).toBe(404);
		const callback = await appleCallback(f, { state: "F".repeat(43), code: "x" });
		expect(callback.statusCode).toBe(404);
	});

	it("offers Apple and Google only when the application allows EXTERNAL_OIDC", async () => {
		const f = await federatedFixture();
		const interaction = await beginInteraction(f, "verifier-buttons");
		expect(interaction.chooser.body).toContain("Continue with Apple");
		expect(interaction.chooser.body).toContain("Continue with Google");

		const restricted = await federatedFixture({ allowExternal: false });
		const restrictedInteraction = await beginInteraction(restricted, "verifier-restricted");
		expect(restrictedInteraction.chooser.body).not.toContain("Continue with Apple");
		const started = await restricted.app.inject({ method: "POST", url: "/login/federated/apple",
			...form({ csrf: restrictedInteraction.csrf }, restrictedInteraction.cookie) });
		expect(started.statusCode).toBe(403);
	});

	it("launches Apple with exact registered values, form_post, and server-generated state/nonce", async () => {
		const f = await federatedFixture();
		const interaction = await beginInteraction(f, "verifier-launch");
		const { url, state, nonce } = await launchProvider(f, interaction, "APPLE");
		expect(`${url.origin}${url.pathname}`).toBe(APPLE_AUTHORIZATION_ENDPOINT);
		expect(url.searchParams.get("client_id")).toBe(APPLE_CLIENT);
		expect(url.searchParams.get("redirect_uri")).toBe(APPLE_CALLBACK);
		expect(url.searchParams.get("response_mode")).toBe("form_post");
		expect(state).toMatch(/^[A-Za-z0-9_-]{43}$/);
		expect(nonce).toMatch(/^[A-Za-z0-9_-]{43}$/);
		// CSRF protection on the launch itself.
		const forged = await f.app.inject({ method: "POST", url: "/login/federated/apple",
			...form({ csrf: "forged" }, interaction.cookie) });
		expect(forged.statusCode).toBe(400);
	});

	it("signs in a returning linked Apple identity end-to-end with honest amr/auth_time claims", async () => {
		const f = await federatedFixture();
		// Pre-link the provider identity to an existing HAPI subject.
		const subject = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
			primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "member@example.com",
			email: "member@example.com", emailVerified: true, status: "ACTIVE" });
		const linked = await f.federation.linkExternalIdentity({ identitySubjectId: subject.id, provider: "APPLE",
			providerIssuer: APPLE_ISSUER, providerSubject: f.identities.APPLE.sub });
		expect(linked.status).toBe("linked");

		const verifier = "verifier-linked-login";
		const interaction = await beginInteraction(f, verifier);
		const { state, code } = await launchProvider(f, interaction, "APPLE");
		const callback = await appleCallback(f, { state, code });
		expect(callback.statusCode, callback.body).toBe(303);
		const location = callback.headers.location as string;
		expect(location.startsWith(REDIRECT)).toBe(true);
		expect(new URL(location).searchParams.get("state")).toBe("rp-state");

		const token = await exchangeCode(f, location, verifier);
		expect(token.statusCode, token.body).toBe(200);
		const idToken = decodeJwt(JSON.parse(token.body).id_token);
		expect(idToken.sub).toBe(subject.oidcSubject);
		expect(idToken.amr).toEqual(["apple", "fed"]);
		expect(idToken.nonce).toBe("rp-nonce");
		expect(idToken.email).toBe("member@example.com");

		// The link records the authentication.
		const identities = await f.federation.listExternalIdentities(subject.id);
		expect(identities[0].lastAuthenticatedAt).toBeDefined();
	});

	it("refuses to create a subject for an unlinked Google identity on a link-only client", async () => {
		const f = await federatedFixture();
		process.env.HAPI_GOOGLE_LINK_ONLY_CLIENT_IDS = ` other-client , ${CLIENT_ID}`;
		configuration.reload();
		const before = (await f.subjects.list()).length;
		const interaction = await beginInteraction(f, "verifier-link-only");
		const { state, code } = await launchProvider(f, interaction, "GOOGLE");
		const callback = await f.app.inject({ method: "GET",
			url: `/federation/google/callback?state=${encodeURIComponent(state)}&code=${encodeURIComponent(code)}` });
		expect(callback.statusCode, callback.body).toBe(403);
		expect(callback.body).not.toContain("isn't connected to an account here yet");
		expect(callback.headers.location).toBeUndefined();
		// Forged completion cannot register: no federated identity was persisted on the interaction.
		const forged = await f.app.inject({ method: "POST", url: "/login/federated/complete",
			...form({ csrf: interaction.csrf, choice: "create" }, interaction.cookie) });
		expect(forged.statusCode).not.toBe(303);
		expect(forged.headers.location).toBeUndefined();
		expect((await f.subjects.list()).length).toBe(before);
	});

	it("on an Apple link-only client links only the allowlisted existing account and never registers", async () => {
		const f = await federatedFixture();
		const email = await enableEmail(f);
		process.env.HAPI_APPLE_LINK_ONLY_CLIENT_IDS = ` other-client , ${CLIENT_ID}`;
		process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_EMAILS = ` ${email.email.toUpperCase()} `;
		process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_SUBJECTS = email.subject.oidcSubject;
		configuration.reload();
		const before = (await f.subjects.list()).length;
		const interaction = await beginInteraction(f, "verifier-apple-link-only");
		const { state, code } = await launchProvider(f, interaction, "APPLE");
		const callback = await appleCallback(f, { state, code });
		expect(callback.statusCode, callback.body).toBe(200);
		expect(callback.body).not.toContain("Create a new account");
		const forged = await f.app.inject({ method: "POST", url: "/login/federated/complete",
			...form({ csrf: interaction.csrf, choice: "create" }, interaction.cookie) });
		expect(forged.statusCode).toBe(403);
		expect(forged.headers.location).toBeUndefined();
		expect((await f.subjects.list()).length).toBe(before);
		const selected = await f.app.inject({ method: "POST", url: "/login/federated/complete",
			...form({ csrf: interaction.csrf, choice: "email" }, interaction.cookie) });
		expect(selected.statusCode).toBe(303);
		expect((await startLinkEmail(f, interaction, email.email)).statusCode).toBe(303);
		const completed = await submitLinkCode(f, interaction, email.delivery.messages[0].code);
		expect(completed.statusCode, completed.body).toBe(303);
		expect(await f.federation.listExternalIdentities(email.subject.id)).toMatchObject([{
			provider: "APPLE", providerSubject: f.identities.APPLE.sub, status: "linked" }]);
		expect((await f.subjects.list()).length).toBe(before);
	});

	it("refuses to link Apple to a non-allowlisted account on a link-only client, including with an empty allowlist", async () => {
		for (const allowed of ["someone-else@example.test", ""]) {
			const f = await federatedFixture();
			const email = await enableEmail(f);
			process.env.HAPI_APPLE_LINK_ONLY_CLIENT_IDS = CLIENT_ID;
			process.env.HAPI_APPLE_LINK_ONLY_ALLOWED_EMAILS = allowed;
			configuration.reload();
			const interaction = await beginInteraction(f, "verifier-apple-not-allowed");
			await chooseAppleEmail(f, interaction);
			await startLinkEmail(f, interaction, email.email);
			const result = await submitLinkCode(f, interaction, email.delivery.messages[0].code);
			expect(result.statusCode).toBe(409);
			expect(result.headers.location).toBeUndefined();
			expect(await f.federation.listExternalIdentities(email.subject.id)).toHaveLength(0);
		}
	});

	it("offers explicit account choice for an unknown provider identity and registers a NEW subject on consent", async () => {
		const f = await federatedFixture();
		// An existing HAPI subject with the SAME email: it must never be merged or resolved.
		const existing = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
			primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "google-user@example.com",
			email: "google-user@example.com", emailVerified: true, status: "ACTIVE" });

		const verifier = "verifier-first-time";
		const interaction = await beginInteraction(f, verifier);
		const { state, code } = await launchProvider(f, interaction, "GOOGLE");
		const callback = await f.app.inject({ method: "GET",
			url: `/federation/google/callback?state=${encodeURIComponent(state)}&code=${encodeURIComponent(code)}` });
		expect(callback.statusCode, callback.body).toBe(200);
		expect(callback.body).toContain("isn't connected to an account here yet");

		const completed = await f.app.inject({ method: "POST", url: "/login/federated/complete",
			...form({ csrf: interaction.csrf, choice: "create" }, interaction.cookie) });
		expect(completed.statusCode, completed.body).toBe(303);
		const token = await exchangeCode(f, completed.headers.location as string, verifier);
		expect(token.statusCode, token.body).toBe(200);
		const idToken = decodeJwt(JSON.parse(token.body).id_token);
		expect(idToken.amr).toEqual(["google", "fed"]);
		// A brand-new subject was minted; the email-matching subject was never touched.
		expect(idToken.sub).not.toBe(existing.oidcSubject);
		const created = await f.subjects.findByOidcSubject(idToken.sub as string);
		expect(created?.primaryProvider).toBe("Google");
		expect(created?.id).not.toBe(existing.id);
		const linkedIdentities = await f.federation.listExternalIdentities(created!.id);
		expect(linkedIdentities[0]).toMatchObject({ provider: "GOOGLE", providerSubject: f.identities.GOOGLE.sub, status: "linked" });
		const googleLog = f.logs.map(line => JSON.parse(line)).find(entry =>
			entry.event === "APPLICATION_AUTHENTICATION" && entry.authenticationMethod === "GOOGLE" && entry.result === "success");
		expect(googleLog).toBeDefined();
		expect(googleLog).not.toHaveProperty("appleExchangeCategory");
	});

	it("registers an unknown Apple identity only after consent and keeps its subject on later login", async () => {
		const f = await federatedFixture();
		const existing = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
			primaryProvider: "HAPI_EMAIL", primaryProviderSubject: f.identities.APPLE.email,
			email: f.identities.APPLE.email, emailVerified: true, status: "ACTIVE" });

		const verifier = "verifier-first-time-apple";
		const firstInteraction = await beginInteraction(f, verifier);
		const firstProvider = await launchProvider(f, firstInteraction, "APPLE");
		const firstCallback = await appleCallback(f, { state: firstProvider.state, code: firstProvider.code });
		expect(firstCallback.statusCode, firstCallback.body).toBe(200);
		expect(firstCallback.body).toContain("isn't connected to an account here yet");

		const completed = await f.app.inject({ method: "POST", url: "/login/federated/complete",
			...form({ csrf: firstInteraction.csrf, choice: "create" }, firstInteraction.cookie) });
		expect(completed.statusCode, completed.body).toBe(303);
		const firstToken = await exchangeCode(f, completed.headers.location as string, verifier);
		expect(firstToken.statusCode, firstToken.body).toBe(200);
		const firstSubject = decodeJwt(JSON.parse(firstToken.body).id_token).sub as string;
		expect(firstSubject).not.toBe(existing.oidcSubject);

		const created = await f.subjects.findByOidcSubject(firstSubject);
		expect(created?.primaryProvider).toBe("Apple");
		const links = await f.federation.listExternalIdentities(created!.id);
		expect(links).toHaveLength(1);
		expect(links[0]).toMatchObject({ provider: "APPLE", providerSubject: f.identities.APPLE.sub, status: "linked" });

		const returningInteraction = await beginInteraction(f, "verifier-returning-apple");
		const returningProvider = await launchProvider(f, returningInteraction, "APPLE");
		const returningCallback = await appleCallback(f, { state: returningProvider.state, code: returningProvider.code });
		expect(returningCallback.statusCode, returningCallback.body).toBe(303);
		const returningToken = await exchangeCode(f, returningCallback.headers.location as string, "verifier-returning-apple");
		expect(returningToken.statusCode, returningToken.body).toBe(200);
		expect(decodeJwt(JSON.parse(returningToken.body).id_token).sub).toBe(firstSubject);
		expect(await f.subjects.list()).toHaveLength(2);
	});

	it("keeps the Google switch to email sign-in unchanged", async () => {
		const f = await federatedFixture();
		const interaction = await beginInteraction(f, "verifier-switch-email");
		const { state, code } = await launchProvider(f, interaction, "GOOGLE");
		await f.app.inject({ method: "GET",
			url: `/federation/google/callback?state=${encodeURIComponent(state)}&code=${encodeURIComponent(code)}` });
		const completed = await f.app.inject({ method: "POST", url: "/login/federated/complete",
			...form({ csrf: interaction.csrf, choice: "email" }, interaction.cookie) });
		expect(completed.statusCode).toBe(303);
		expect(completed.headers.location).toBe("/login/email");
		// The pending identity is gone: a create retry fails safe.
		const retried = await f.app.inject({ method: "POST", url: "/login/federated/complete",
			...form({ csrf: interaction.csrf, choice: "create" }, interaction.cookie) });
		expect(retried.statusCode).toBe(400);
	});

	it("requires the interaction CSRF token to complete account creation", async () => {
		const f = await federatedFixture();
		const interaction = await beginInteraction(f, "verifier-csrf");
		const { state, code } = await launchProvider(f, interaction, "APPLE");
		await appleCallback(f, { state, code });
		const forged = await f.app.inject({ method: "POST", url: "/login/federated/complete",
			...form({ csrf: "forged", choice: "create" }, interaction.cookie) });
		expect(forged.statusCode).toBe(400);
		// No subject was registered.
		expect((await f.subjects.list()).length).toBe(0);
	});

	it("fails closed on state replay, forged states, and link-purpose transactions at the login callback", async () => {
		const f = await federatedFixture();
		const subject = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
			primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "replay@example.com",
			email: "replay@example.com", emailVerified: true, status: "ACTIVE" });
		await f.federation.linkExternalIdentity({ identitySubjectId: subject.id, provider: "APPLE",
			providerIssuer: APPLE_ISSUER, providerSubject: f.identities.APPLE.sub });
		const interaction = await beginInteraction(f, "verifier-replay");
		const { state, code } = await launchProvider(f, interaction, "APPLE");
		const first = await appleCallback(f, { state, code });
		expect(first.statusCode).toBe(303);
		// Replaying the captured callback (same state) is rejected.
		const replay = await appleCallback(f, { state, code });
		expect(replay.statusCode).toBe(400);
		// Forged state is rejected.
		expect((await appleCallback(f, { state: "F".repeat(43), code })).statusCode).toBe(400);
		// A link-purpose transaction cannot complete a login.
		const linkTxn = await f.transactions.create({ purpose: "link", provider: "APPLE",
			identitySubjectId: subject.id, sessionId: randomUUID() });
		f.codes.set("link-code", { provider: "APPLE", nonce: linkTxn.nonce });
		expect((await appleCallback(f, { state: linkTxn.state, code: "link-code" })).statusCode).toBe(400);
	});

	it("recovers gracefully from provider denial, exchange failure, and nonce-mismatched tokens", async () => {
		const f = await federatedFixture();
		const interaction = await beginInteraction(f, "verifier-recovery");

		// User cancelled at the provider: back to the chooser with a friendly message.
		const denied = await launchProvider(f, interaction, "APPLE");
		const deniedCallback = await appleCallback(f, { state: denied.state, error: "user_cancelled_authorize" });
		expect(deniedCallback.statusCode).toBe(400);
		expect(deniedCallback.body).toContain("Sign-in was cancelled");
		expect(deniedCallback.body).toContain("Continue with Apple");

		// Invalid/stolen code fails the server-side exchange.
		const exchange = await launchProvider(f, interaction, "APPLE");
		const exchangeCallback = await appleCallback(f, { state: exchange.state, code: "stolen-code" });
		expect(exchangeCallback.statusCode).toBe(400);
		expect(exchangeCallback.body).toContain("Choose another way to continue.");

		// A token bound to a different nonce (callback injection) fails verification.
		const injected = await launchProvider(f, interaction, "APPLE");
		f.codes.set("injected-code", { provider: "APPLE", nonce: "attacker-nonce" });
		const injectedCallback = await appleCallback(f, { state: injected.state, code: "injected-code" });
		expect(injectedCallback.statusCode).toBe(400);
		// The interaction survives: the user can still sign in with email.
		const chooser = await f.app.inject({ method: "GET", url: "/login", headers: { cookie: interaction.cookie } });
		expect(chooser.statusCode).toBe(200);
	});

	it.each([
		{ name: "signing", category: "signing", signingFails: true },
		{ name: "network", category: "network", networkFails: true },
		{ name: "Apple rejection", category: "provider_rejection", status: 400, oauthError: "invalid_client" },
		{ name: "invalid grant", category: "provider_rejection", status: 400, oauthError: "invalid_grant" },
		{ name: "unknown Apple error", category: "provider_rejection", status: 401, responseError: "private-response-value" },
		{ name: "non-JSON rejection", category: "provider_rejection", status: 503, body: "private-response-value" },
		{ name: "malformed JSON", category: "malformed_response", status: 200, body: "private-response-value" },
		{ name: "missing id_token", category: "malformed_response", status: 200, body: "{}" }
	])("logs sanitized Apple exchange diagnostics for $name", async (scenario) => {
		const sensitive = ["private-key-value", "client-secret-value", "authorization-code-value",
			"access-token-value", "id-token-value", "private-response-value", "private-user@example.com", "private-subject-value"];
		const fetchImpl = vi.fn<typeof fetch>(async () => {
			if (scenario.networkFails) throw new Error(sensitive.join(" "));
			return new Response(scenario.body ?? JSON.stringify({
				error: scenario.oauthError ?? scenario.responseError,
				error_description: sensitive.join(" "),
				access_token: "access-token-value",
				id_token: "id-token-value",
				email: "private-user@example.com",
				sub: "private-subject-value"
			}), { status: scenario.status ?? 200 });
		});
		const f = await federatedFixture({
			appleClientSecret: async () => {
				if (scenario.signingFails) throw new Error(sensitive.join(" "));
				return "client-secret-value";
			},
			appleExchanger: new HttpAuthorizationCodeExchanger(fetchImpl)
		});
		const interaction = await beginInteraction(f, `verifier-diagnostic-${scenario.name}`);
		const { state } = await launchProvider(f, interaction, "APPLE");
		const logStart = f.logs.length;
		const callback = await appleCallback(f, { state, code: "authorization-code-value" });
		expect(callback.statusCode).toBe(400);
		expect(callback.body).toContain("We couldn&#39;t complete that sign-in. Choose another way to continue.");
		const callbackLogs = f.logs.slice(logStart);
		const authenticationLog = callbackLogs.map(line => JSON.parse(line)).find(entry =>
			entry.event === "APPLICATION_AUTHENTICATION" && entry.reasonCode === "code_exchange_failed");
		expect(authenticationLog).toMatchObject({
			event: "APPLICATION_AUTHENTICATION", authenticationMethod: "APPLE", result: "rejected",
			reasonCode: "code_exchange_failed", appleExchangeCategory: scenario.category,
			...(scenario.category === "provider_rejection" ? { appleExchangeStatus: scenario.status } : {}),
			...(scenario.oauthError ? { appleOAuthError: scenario.oauthError } : {})
		});
		if (!scenario.oauthError) expect(authenticationLog).not.toHaveProperty("appleOAuthError");
		for (const value of sensitive) {
			expect(callbackLogs.join("")).not.toContain(value);
			expect(callback.body).not.toContain(value);
		}
		expect(fetchImpl).toHaveBeenCalledTimes(scenario.signingFails ? 0 : 1);
		expect((await appleCallback(f, { state, code: "authorization-code-value" })).statusCode).toBe(400);
	});

	it("refuses linked identities whose HAPI subject is locked or disabled", async () => {
		const f = await federatedFixture();
		const subject = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
			primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "locked@example.com",
			email: "locked@example.com", emailVerified: true, status: "ACTIVE" });
		await f.federation.linkExternalIdentity({ identitySubjectId: subject.id, provider: "APPLE",
			providerIssuer: APPLE_ISSUER, providerSubject: f.identities.APPLE.sub });
		await f.subjects.update(subject.oidcSubject, { status: "LOCKED" });

		const interaction = await beginInteraction(f, "verifier-locked");
		const { state, code } = await launchProvider(f, interaction, "APPLE");
		const callback = await appleCallback(f, { state, code });
		expect(callback.statusCode).toBe(403);
		expect(callback.body).toContain("unavailable");
	});

	it("fails authorization-code redemption when the provider link is revoked before /token (revocation handling)", async () => {
		const f = await federatedFixture();
		const subject = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
			primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "revoked@example.com",
			email: "revoked@example.com", emailVerified: true, status: "ACTIVE" });
		const linked = await f.federation.linkExternalIdentity({ identitySubjectId: subject.id, provider: "APPLE",
			providerIssuer: APPLE_ISSUER, providerSubject: f.identities.APPLE.sub });
		if (linked.status !== "linked") throw new Error("expected linked");

		const verifier = "verifier-revoked";
		const interaction = await beginInteraction(f, verifier);
		const { state, code } = await launchProvider(f, interaction, "APPLE");
		const callback = await appleCallback(f, { state, code });
		expect(callback.statusCode).toBe(303);

		// Unlink (user- or provider-initiated revocation) between code issuance and redemption.
		await f.federation.unlinkExternalIdentity({ identitySubjectId: subject.id,
			externalIdentityId: linked.externalIdentity.id });
		const token = await exchangeCode(f, callback.headers.location as string, verifier);
		expect(token.statusCode).toBe(400);
		expect(JSON.parse(token.body).error).toBe("invalid_grant");
	});

	it("shows only eligible returning identity and preserves the bound authorization", async () => {
		const f = await federatedFixture({ flags: { HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_MAGICAL_LOGIN_UI_ENABLED: true } });
		try {
			const email = await enableEmail(f);
			const authenticatedAt = new Date(Date.now() - 120_000).toISOString();
			const session = await f.sessions.establishSession({ identitySubjectId: email.subject.id,
				authenticationMethod: "HAPI_EMAIL", authenticatedAt });
			const interaction = await beginInteraction(f, "premium-continuation", `; ${HAPI_SESSION_COOKIE}=${session.sessionToken}`);
			expect(interaction.chooser.body).toContain(`Continue as ${email.email}`);
			expect(interaction.chooser.body).toContain("Use another account");
			expect(interaction.chooser.body).toContain('action="/login/federated/apple"');
			const response = await f.app.inject({ method: "POST", url: "/login/continue",
				...form({ csrf: interaction.csrf }, interaction.cookie) });
			expect(response.statusCode).toBe(303);
			expect(new URL(response.headers.location as string).origin).toBe(new URL(REDIRECT).origin);
			const token = await exchangeCode(f, response.headers.location as string, "premium-continuation");
			const idToken = decodeJwt(JSON.parse(token.body).id_token);
			expect(idToken.sub).toBe(email.subject.oidcSubject);
			expect(idToken.auth_time).toBe(Math.floor(Date.parse(authenticatedAt) / 1000));
			await f.sessions.logout(session.sessionToken);
			const revoked = await beginInteraction(f, "premium-revoked", `; ${HAPI_SESSION_COOKIE}=${session.sessionToken}`);
			expect(revoked.chooser.body).not.toContain("Continue as");
		} finally { await f.app.close(); }
	});

	it("does not reveal an unverified email or offer a disabled provider session", async () => {
		const f = await federatedFixture({ flags: { HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_MAGICAL_LOGIN_UI_ENABLED: true,
			HAPI_GOOGLE_FEDERATION_ENABLED: false } });
		try {
			const subject = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(), primaryProvider: "Google",
				primaryProviderSubject: "synthetic", email: "unverified@example.test", emailVerified: false, status: "ACTIVE" });
			const session = await f.sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "GOOGLE" });
			const disabled = await beginInteraction(f, "premium-disabled", `; ${HAPI_SESSION_COOKIE}=${session.sessionToken}`);
			expect(disabled.chooser.body).not.toContain("Continue as");
			expect(disabled.chooser.body).not.toContain("unverified@example.test");
			expect(disabled.chooser.body).not.toContain('action="/login/federated/google"');
			setFlags({ HAPI_GOOGLE_FEDERATION_ENABLED: true });
			const eligible = await beginInteraction(f, "premium-unverified", `; ${HAPI_SESSION_COOKIE}=${session.sessionToken}`);
			expect(eligible.chooser.body).toContain("Continue as your account");
			expect(eligible.chooser.body).not.toContain("unverified@example.test");
		} finally { await f.app.close(); }
	});

	it("does not offer continuation for a method excluded by the requesting application", async () => {
		const f = await federatedFixture({ allowExternal: false, flags: { HAPI_PERSISTENT_SESSIONS_ENABLED: true, HAPI_MAGICAL_LOGIN_UI_ENABLED: true } });
		try {
			const subject = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(), primaryProvider: "Google",
				primaryProviderSubject: "synthetic", email: "verified@example.test", emailVerified: true, status: "ACTIVE" });
			const session = await f.sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "GOOGLE" });
			const interaction = await beginInteraction(f, "premium-app-denied", `; ${HAPI_SESSION_COOKIE}=${session.sessionToken}`);
			expect(interaction.chooser.body).not.toContain("Continue as");
			expect(interaction.chooser.body).not.toContain("verified@example.test");
			expect(interaction.chooser.body).not.toContain('action="/login/federated/google"');
			expect((await f.app.inject({ method: "POST", url: "/login/continue",
				...form({ csrf: interaction.csrf }, interaction.cookie) })).statusCode).toBe(403);
		} finally { await f.app.close(); }
	});

	it("establishes a fixation-safe persistent session and supports returning-user continuation", async () => {
		const f = await federatedFixture({ flags: { HAPI_PERSISTENT_SESSIONS_ENABLED: true } });
		const subject = await f.subjects.create({ id: randomUUID(), oidcSubject: randomUUID(),
			primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "returning@example.com",
			email: "returning@example.com", emailVerified: true, status: "ACTIVE" });
		await f.federation.linkExternalIdentity({ identitySubjectId: subject.id, provider: "APPLE",
			providerIssuer: APPLE_ISSUER, providerSubject: f.identities.APPLE.sub });

		// A pre-planted (attacker-chosen) session that must never become authenticated.
		const planted = await f.sessions.establishSession({ identitySubjectId: subject.id,
			authenticationMethod: "HAPI_EMAIL" });

		const verifier = "verifier-session";
		const interaction = await beginInteraction(f, verifier,
			`; ${HAPI_SESSION_COOKIE}=${planted.sessionToken}`);
		const { state, code } = await launchProvider(f, interaction, "APPLE");
		const callback = await appleCallback(f, { state, code });
		expect(callback.statusCode).toBe(303);
		const sessionToken = cookieFrom(callback, HAPI_SESSION_COOKIE);
		expect(sessionToken).toBeDefined();
		expect(sessionToken).not.toBe(planted.sessionToken);

		// NOTE: the cross-site Apple form_post carries no cookies, so the planted token cannot be
		// superseded there; it is still revoked the moment it is presented on a same-site login.
		const session = await f.sessionRepository.findByTokenHash(hashSessionToken(sessionToken!));
		expect(session).toMatchObject({ identitySubjectId: subject.id, authenticationMethod: "APPLE", status: "active" });

		// Returning user: a NEW authorization shows "Continue as" from the live session.
		const next = await beginInteraction(f, "verifier-continue", `; ${HAPI_SESSION_COOKIE}=${sessionToken}`);
		expect(next.chooser.body).toContain("Continue as returning@example.com");
		const continued = await f.app.inject({ method: "POST", url: "/login/continue",
			...form({ csrf: next.csrf }, `${next.cookie}; ${HAPI_SESSION_COOKIE}=${sessionToken}`) });
		expect(continued.statusCode, continued.body).toBe(303);
		const token = await exchangeCode(f, continued.headers.location as string, "verifier-continue");
		expect(token.statusCode, token.body).toBe(200);
		const idToken = decodeJwt(JSON.parse(token.body).id_token);
		expect(idToken.sub).toBe(subject.oidcSubject);
		// Honest claims: the ORIGINAL federated authentication, not the continuation.
		expect(idToken.amr).toEqual(["apple", "fed"]);
		expect(idToken.auth_time).toBe(Math.floor(Date.parse(session!.authenticatedAt) / 1000));

		// A stale/revoked session cannot continue.
		await f.sessions.revokeAllSessions(subject.id, "test_revoked");
		const stale = await beginInteraction(f, "verifier-stale", `; ${HAPI_SESSION_COOKIE}=${sessionToken}`);
		expect(stale.chooser.body).not.toContain("Continue as");
		const refused = await f.app.inject({ method: "POST", url: "/login/continue",
			...form({ csrf: stale.csrf }, `${stale.cookie}; ${HAPI_SESSION_COOKIE}=${sessionToken}`) });
		expect(refused.statusCode).toBe(401);
	});

	it("keeps the pre-federation chooser surface operational alongside federation", async () => {
		const f = await federatedFixture();
		const interaction = await beginInteraction(f, "verifier-email-coexists");
		// The pre-existing non-federated option still renders with the same interaction CSRF, and
		// the email route remains reachable (full OTP coverage lives in UniversalLogin.test.ts).
		expect(interaction.chooser.body).toContain("Continue with Face");
		const emailPage = await f.app.inject({ method: "GET", url: "/login/email",
			headers: { cookie: interaction.cookie } });
		expect([200, 303]).toContain(emailPage.statusCode);
	});
});
