import { randomUUID } from "node:crypto";
import Fastify from "fastify";
import formbody from "@fastify/formbody";
import { describe, expect, it } from "vitest";
import type { AuthenticationProvider } from "../src/authentication/AuthenticationProvider.js";
import { identityRegistry } from "../src/identity/IdentityRegistry.js";
import { InMemoryApplicationRepository } from "../src/identity/InMemoryApplicationRepository.js";
import { InMemoryOIDCClientRepository } from "../src/identity/InMemoryOIDCClientRepository.js";
import { InMemoryTenantRepository } from "../src/identity/InMemoryTenantRepository.js";
import { OIDCService } from "../src/oidc/OIDCService.js";
import {
	ProductionAliasClaimDenied,
	ProductionAliasClaimResolver,
	type ProductionAliasLookup,
	type ProductionAliasPolicy,
	type ProductionAliasRepository
} from "../src/identity/verifiedAlias/ProductionAliasClaimResolver.js";
import { PRODUCTION_ALIAS_CLIENT_ID, type ProductionAliasGrant } from "../src/identity/verifiedAlias/VerifiedAliasGrants.js";
import { ensureOidcTestEnvironment, pkceChallengeFromVerifier } from "./oidcTestHarness.js";

const authenticationProvider: AuthenticationProvider = {
	async authenticate() { throw new Error("not used"); },
	async cancel() {},
	async status() { return { state: "idle" }; },
	async logout() {}
};

class TestableOIDCService extends OIDCService {
	resolveClientClaims(
		oidcSubject: string,
		clientId: string,
		scope: string,
		authenticationMethod: "HAPI_EMAIL" | "PRIVATEID_FACE" | "APPLE" | "GOOGLE" | "PASSKEY"
	) {
		return this.resolveClaimsForClient(oidcSubject, clientId, scope, authenticationMethod);
	}
}

async function createService(alias?: { email: string; emailVerified: boolean }) {
	const tenantId = randomUUID();
	const applicationId = randomUUID();
	const tenantRepository = new InMemoryTenantRepository();
	const applicationRepository = new InMemoryApplicationRepository();
	const clientRepository = new InMemoryOIDCClientRepository();
	await tenantRepository.upsert({ id: tenantId, name: "Synthetic tenant", slug: `test-${tenantId}`, status: "active" });
	await applicationRepository.upsert({
		id: applicationId, tenantId, name: "Synthetic app", slug: `test-${applicationId}`, status: "active",
		allowedAuthenticationMethods: ["HAPI_EMAIL"]
	});
	await clientRepository.upsert({
		id: randomUUID(), applicationId, clientId: PRODUCTION_ALIAS_CLIENT_ID, clientSecret: "unused",
		redirectUris: ["https://synthetic.test/callback"], scopes: ["openid", "email"],
		grantTypes: ["authorization_code"], responseTypes: ["code"],
		tokenEndpointAuthMethod: "client_secret_basic", requirePkce: true, status: "active"
	});
	const primaryEmail = `primary-${randomUUID()}@synthetic.test`;
	const subject = await identityRegistry.resolveOrCreate({
		provider: "HAPI_EMAIL", providerSubject: primaryEmail,
		email: primaryEmail, emailVerified: true, applicationId
	});

	const repositoryCalls: ProductionAliasLookup[] = [];
	const state = { alias, enabled: true, granted: true, pilot: true, repositoryFailure: false };
	const repository: ProductionAliasRepository = {
		async resolveActiveAlias(context) {
			repositoryCalls.push(context);
			if (state.repositoryFailure) throw new Error("synthetic repository unavailable");
			return state.alias;
		}
	};
	const grant: ProductionAliasGrant = { clientId: PRODUCTION_ALIAS_CLIENT_ID, applicationId, tenantId };
	const policy: ProductionAliasPolicy = {
		claimsEnabled: () => state.enabled,
		grants: () => state.granted ? [grant] : [],
		pilotSubjects: () => new Set(state.pilot ? [subject.oidcSubject] : [])
	};
	const service = new TestableOIDCService({
		authenticationProvider,
		oidcClients: clientRepository,
		clientAuthority: {
			clients: clientRepository,
			applications: applicationRepository,
			tenants: tenantRepository
		}
	});
	service.configureProductionAliasClaimResolver(new ProductionAliasClaimResolver(repository, policy));
	return { service, subject, repositoryCalls, state, tenantRepository, applicationRepository, clientRepository,
		tenantId, applicationId };
}

async function createEndpointFixture() {
	ensureOidcTestEnvironment();
	const fixture = await createService({ email: "endpoint-alias@synthetic.test", emailVerified: true });
	fixture.service.configureEmailAuthentication({
		async consume() {
			return { id: fixture.subject.id, sub: fixture.subject.oidcSubject, email: fixture.subject.email!,
				emailVerified: true, authenticationMethod: "HAPI_EMAIL", assurance: "email_otp",
				authenticatedAt: new Date().toISOString() };
		}
	});
	const app = Fastify();
	await app.register(formbody);
	await fixture.service.registerEndpoints(app);
	await app.ready();
	const verifier = "production-alias-endpoint-verifier-123456789";
	const authorize = () => app.inject({
		method: "POST", url: "/authorize",
		payload: { client_id: PRODUCTION_ALIAS_CLIENT_ID, redirect_uri: "https://synthetic.test/callback",
			response_type: "code", scope: "openid email", nonce: randomUUID(),
			code_challenge: pkceChallengeFromVerifier(verifier), code_challenge_method: "S256",
			authentication_result: "a".repeat(43) }
	});
	const exchange = (code: string) => app.inject({
		method: "POST", url: "/token",
		headers: { authorization: `Basic ${Buffer.from(`${PRODUCTION_ALIAS_CLIENT_ID}:unused`).toString("base64")}`,
			"content-type": "application/x-www-form-urlencoded" },
		payload: new URLSearchParams({ grant_type: "authorization_code", code,
			redirect_uri: "https://synthetic.test/callback", code_verifier: verifier }).toString()
	});
	return { ...fixture, app, authorize, exchange };
}

describe("production OIDC alias claims", () => {
	it("emits the approved email as the standard claim without changing the HAPI subject or primary email", async () => {
		const alias = { email: "base44-user@synthetic.test", emailVerified: true };
		const { service, subject, repositoryCalls } = await createService(alias);
		const claims = await service.resolveClientClaims(subject.oidcSubject, PRODUCTION_ALIAS_CLIENT_ID,
			"openid email", "HAPI_EMAIL");
		expect(claims).toMatchObject({
			email: alias.email,
			emailVerified: true,
			primaryEmail: subject.email,
			primaryEmailVerified: true
		});
		expect(repositoryCalls[0]?.oidcSubject).toBe(subject.oidcSubject);
	});

	it("rejects a missing binding rather than falling back to the verified HAPI primary email", async () => {
		const { service, subject } = await createService(undefined);
		await expect(service.resolveClientClaims(subject.oidcSubject, PRODUCTION_ALIAS_CLIENT_ID,
			"openid email", "HAPI_EMAIL")).rejects.toBeInstanceOf(ProductionAliasClaimDenied);
	});

	it("rejects an otherwise alias-authorized subject authenticated through another provider", async () => {
		const { service, subject, repositoryCalls } = await createService({
			email: "base44-user@synthetic.test", emailVerified: true
		});
		await expect(service.resolveClientClaims(subject.oidcSubject, PRODUCTION_ALIAS_CLIENT_ID,
			"openid email", "GOOGLE")).rejects.toBeInstanceOf(ProductionAliasClaimDenied);
		expect(repositoryCalls).toEqual([]);
	});

	it("keeps an approved alias isolated from unrelated OIDC clients", async () => {
		const { service, subject, repositoryCalls } = await createService({
			email: "base44-user@synthetic.test", emailVerified: true
		});
		const claims = await service.resolveClientClaims(subject.oidcSubject, "another-client",
			"openid email", "HAPI_EMAIL");
		expect(claims.email).toBe(subject.email);
		expect(claims.email).not.toBe("base44-user@synthetic.test");
		expect(repositoryCalls).toEqual([]);
	});

	it("issues alias-only ID Token and UserInfo claims through real endpoints", async () => {
		const f = await createEndpointFixture();
		try {
			const authorized = await f.authorize();
			expect(authorized.statusCode).toBe(200);
			const code = new URL(authorized.json().redirectUri).searchParams.get("code")!;
			const response = await f.exchange(code);
			expect(response.statusCode).toBe(200);
			const tokens = response.json();
			const claims = JSON.parse(Buffer.from(tokens.id_token.split(".")[1], "base64url").toString());
			expect(claims).toMatchObject({ sub: f.subject.oidcSubject,
				email: "endpoint-alias@synthetic.test", email_verified: true });
			expect(tokens.refresh_token).toBeUndefined();
			const info = await f.app.inject({ method: "GET", url: "/userinfo",
				headers: { authorization: `Bearer ${tokens.access_token}` } });
			expect(info.statusCode).toBe(200);
			expect(info.json()).toMatchObject({ sub: f.subject.oidcSubject,
				email: "endpoint-alias@synthetic.test", email_verified: true });
			expect(info.body).not.toContain(f.subject.email);
		} finally { await f.app.close(); }
	});

	it.each(["binding revoked", "claims disabled", "grant removed", "pilot removed", "repository failure"] as const)(
		"fails closed at authorization, code redemption and UserInfo after %s", async reason => {
			const f = await createEndpointFixture();
			try {
				const authorized = await f.authorize();
				expect(authorized.statusCode).toBe(200);
				const pending = await f.authorize();
				expect(pending.statusCode).toBe(200);
				const tokens = await f.exchange(new URL(authorized.json().redirectUri).searchParams.get("code")!);
				expect(tokens.statusCode).toBe(200);
				if (reason === "binding revoked") f.state.alias = undefined;
				if (reason === "claims disabled") f.state.enabled = false;
				if (reason === "grant removed") f.state.granted = false;
				if (reason === "pilot removed") f.state.pilot = false;
				if (reason === "repository failure") f.state.repositoryFailure = true;
				const denied = await f.authorize();
				expect(denied.statusCode).toBe(reason === "repository failure" ? 503 : 403);
				expect(denied.json().redirectUri).toBeUndefined();
				const redemption = await f.exchange(new URL(pending.json().redirectUri).searchParams.get("code")!);
				expect(redemption.statusCode).toBe(reason === "repository failure" ? 500 : 400);
				expect(redemption.json().access_token).toBeUndefined();
				expect(redemption.json().id_token).toBeUndefined();
				if (reason !== "repository failure") expect(redemption.json().error).toBe("invalid_grant");
				const info = await f.app.inject({ method: "GET", url: "/userinfo",
					headers: { authorization: `Bearer ${tokens.json().access_token}` } });
				expect(info.statusCode).toBe(reason === "repository failure" ? 500 : 401);
				if (reason !== "repository failure") expect(info.json()).toEqual({ error: "invalid_token" });
				for (const response of [denied, redemption, info]) {
					expect(response.body).not.toContain(f.subject.email);
					expect(response.body).not.toContain("endpoint-alias@synthetic.test");
				}
			} finally { await f.app.close(); }
		});
});
