import { describe, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import { featureFlags } from "../src/config/FeatureFlagService.js";
import {
	parseProductionAliasGrants,
	parseProductionAliasPilotSubjects,
	PRODUCTION_ALIAS_CLIENT_ID,
	PRODUCTION_ALIAS_GRANTS_ENV,
	PRODUCTION_ALIAS_PILOT_SUBJECTS_ENV
} from "../src/identity/verifiedAlias/VerifiedAliasGrants.js";

describe("production alias flags and grants", () => {
	it("keeps claims and enrollment flags independently default-off", () => {
		const keys = ["HAPI_PRODUCTION_ALIAS_CLAIMS_ENABLED", "HAPI_PRODUCTION_ALIAS_ENROLLMENT_ENABLED"];
		const prior = keys.map(key => process.env[key]);
		try {
			for (const key of keys) delete process.env[key];
			configuration.reload();
			expect(featureFlags.isProductionAliasClaimsEnabled()).toBe(false);
			expect(featureFlags.isProductionAliasEnrollmentEnabled()).toBe(false);

			process.env.HAPI_PRODUCTION_ALIAS_CLAIMS_ENABLED = "true";
			configuration.reload();
			expect(featureFlags.isProductionAliasClaimsEnabled()).toBe(true);
			expect(featureFlags.isProductionAliasEnrollmentEnabled()).toBe(false);
			process.env.HAPI_PRODUCTION_ALIAS_ENROLLMENT_ENABLED = "true";
			configuration.reload();
			expect(featureFlags.isProductionAliasEnrollmentEnabled()).toBe(true);
		} finally {
			keys.forEach((key, index) => {
				if (prior[index] === undefined) delete process.env[key];
				else process.env[key] = prior[index]!;
			});
			configuration.reload();
		}
	});

	it("accepts only exact production client/application/tenant grants", () => {
		const applicationId = "00000000-0000-4000-8000-000000000001";
		const tenantId = "00000000-0000-4000-8000-000000000002";
		expect(parseProductionAliasGrants(JSON.stringify([{
			clientId: PRODUCTION_ALIAS_CLIENT_ID, applicationId, tenantId
		}]))).toEqual([{ clientId: PRODUCTION_ALIAS_CLIENT_ID, applicationId, tenantId }]);
		expect(parseProductionAliasGrants("")).toEqual([]);
	});

	it("rejects malformed, sandbox, duplicate, or extra-field grants", () => {
		const valid = {
			clientId: PRODUCTION_ALIAS_CLIENT_ID,
			applicationId: "00000000-0000-4000-8000-000000000001",
			tenantId: "00000000-0000-4000-8000-000000000002"
		};
		for (const value of [
			"{bad",
			JSON.stringify([{ ...valid, clientId: "eliteplus-sso-sandbox" }]),
			JSON.stringify([{ ...valid, extra: true }]),
			JSON.stringify([valid, valid])
		]) {
			expect(() => parseProductionAliasGrants(value)).toThrow(PRODUCTION_ALIAS_GRANTS_ENV);
		}
	});

	it("accepts only UUID pilot subjects", () => {
		const subject = "00000000-0000-4000-8000-000000000001";
		expect(parseProductionAliasPilotSubjects(subject)).toEqual(new Set([subject]));
		expect(parseProductionAliasPilotSubjects("")).toEqual(new Set());
		expect(() => parseProductionAliasPilotSubjects("not-a-subject")).toThrow(PRODUCTION_ALIAS_PILOT_SUBJECTS_ENV);
	});
});
