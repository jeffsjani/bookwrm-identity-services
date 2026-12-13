import { randomUUID } from "node:crypto";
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
	const repository: ProductionAliasRepository = {
		async resolveActiveAlias(context) {
			repositoryCalls.push(context);
			return alias;
		}
	};
	const grant: ProductionAliasGrant = { clientId: PRODUCTION_ALIAS_CLIENT_ID, applicationId, tenantId };
	const policy: ProductionAliasPolicy = {
		claimsEnabled: () => true,
		grants: () => [grant],
		pilotSubjects: () => new Set([subject.oidcSubject])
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
	return { service, subject, repositoryCalls };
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
});
