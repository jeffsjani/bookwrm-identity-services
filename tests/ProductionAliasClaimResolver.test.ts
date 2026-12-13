import { describe, expect, it } from "vitest";
import {
	ProductionAliasClaimDenied,
	ProductionAliasClaimResolver,
	type ProductionAliasLookup,
	type ProductionAliasPolicy,
	type ProductionAliasRepository
} from "../src/identity/verifiedAlias/ProductionAliasClaimResolver.js";
import {
	InvalidProductionAliasConfiguration,
	PRODUCTION_ALIAS_CLIENT_ID,
	PRODUCTION_ALIAS_GRANTS_ENV,
	type ProductionAliasGrant
} from "../src/identity/verifiedAlias/VerifiedAliasGrants.js";

const context: ProductionAliasLookup = {
	oidcSubject: "00000000-0000-4000-8000-000000000001",
	identitySubjectId: "00000000-0000-4000-8000-000000000002",
	tenantId: "00000000-0000-4000-8000-000000000003",
	applicationId: "00000000-0000-4000-8000-000000000004",
	clientId: PRODUCTION_ALIAS_CLIENT_ID
};
const grant: ProductionAliasGrant = {
	clientId: PRODUCTION_ALIAS_CLIENT_ID,
	applicationId: context.applicationId,
	tenantId: context.tenantId
};
const approvedAlias = { email: "member@synthetic.test", emailVerified: true };

function createResolver(input: {
	enabled?: boolean;
	grants?: ProductionAliasGrant[];
	subjects?: Set<string>;
	alias?: { email: string; emailVerified: boolean };
} = {}) {
	const calls: ProductionAliasLookup[] = [];
	const repository: ProductionAliasRepository = {
		async resolveActiveAlias(request) {
			calls.push(request);
			return input.alias;
		}
	};
	const policy: ProductionAliasPolicy = {
		claimsEnabled: () => input.enabled ?? true,
		grants: () => input.grants ?? [grant],
		pilotSubjects: () => input.subjects ?? new Set([context.oidcSubject])
	};
	return { resolver: new ProductionAliasClaimResolver(repository, policy), calls };
}

describe("production alias claim gates", () => {
	it("resolves only the approved alias with all exact grant and subject values", async () => {
		const { resolver, calls } = createResolver({ alias: approvedAlias });
		await expect(resolver.resolve(context)).resolves.toEqual(approvedAlias);
		expect(calls).toEqual([context]);
	});

	it("denies claims when the independent claims flag is disabled", async () => {
		const { resolver, calls } = createResolver({ enabled: false, alias: approvedAlias });
		await expect(resolver.resolve(context)).rejects.toBeInstanceOf(ProductionAliasClaimDenied);
		expect(calls).toEqual([]);
	});

	it("denies missing grants or pilot subject membership before repository lookup", async () => {
		for (const options of [{ grants: [] }, { subjects: new Set<string>() }]) {
			const { resolver, calls } = createResolver({ ...options, alias: approvedAlias });
			await expect(resolver.resolve(context)).rejects.toBeInstanceOf(ProductionAliasClaimDenied);
			expect(calls).toEqual([]);
		}
	});

	it("denies wrong client, tenant, application, or immutable subject", async () => {
		const { resolver, calls } = createResolver({ alias: approvedAlias });
		const wrongContexts: ProductionAliasLookup[] = [
			{ ...context, clientId: "another-client" },
			{ ...context, tenantId: "00000000-0000-4000-8000-000000000005" },
			{ ...context, applicationId: "00000000-0000-4000-8000-000000000006" },
			{ ...context, oidcSubject: "00000000-0000-4000-8000-000000000007" }
		];
		for (const wrongContext of wrongContexts) {
			await expect(resolver.resolve(wrongContext)).rejects.toBeInstanceOf(ProductionAliasClaimDenied);
		}
		expect(calls).toEqual([]);
	});

	it("denies absent B3 ownership, missing alias, unverified alias, and revoked bindings", async () => {
		for (const alias of [undefined, { email: "", emailVerified: true }, { email: "member@synthetic.test", emailVerified: false }]) {
			const { resolver } = createResolver({ alias });
			await expect(resolver.resolve(context)).rejects.toBeInstanceOf(ProductionAliasClaimDenied);
		}
	});

	it("does not allow an unapproved HAPI subject to select a synthetic existing admin email", async () => {
		const { resolver, calls } = createResolver({
			subjects: new Set(["00000000-0000-4000-8000-000000000008"]),
			alias: { email: "admin@synthetic.test", emailVerified: true }
		});
		await expect(resolver.resolve(context)).rejects.toBeInstanceOf(ProductionAliasClaimDenied);
		expect(calls).toEqual([]);
	});

	it("fails closed on malformed grant configuration", async () => {
		const malformed = new ProductionAliasClaimResolver(
			{ async resolveActiveAlias() { return approvedAlias; } },
			{
				claimsEnabled: () => true,
				grants: () => { throw new InvalidProductionAliasConfiguration(PRODUCTION_ALIAS_GRANTS_ENV); },
				pilotSubjects: () => new Set([context.oidcSubject])
			}
		);
		await expect(malformed.resolve(context)).rejects.toBeInstanceOf(ProductionAliasClaimDenied);
	});
});
