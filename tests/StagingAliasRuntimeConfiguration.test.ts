import { describe, expect, it } from "vitest";
import { HAPI_PRODUCTION_ISSUER } from "../src/config/IssuerPolicy.js";
import {
	B5_STAGING_ISSUER,
	InvalidStagingAliasConfiguration,
	pinnedStagingAttestationThumbprint,
	STAGING_ALIAS_ENV as key,
	stagingAliasRuntimeConfiguration
} from "../src/identity/verifiedAlias/StagingAliasRuntimeConfiguration.js";

const valid = (): NodeJS.ProcessEnv => ({
	OIDC_ISSUER: B5_STAGING_ISSUER,
	[key.enrollmentEnabled]: "true",
	[key.claimsEnabled]: "false",
	[key.clientId]: "eliteplus-staging-sso",
	[key.applicationId]: "6f1d3c1a-1111-4111-8111-111111111111",
	[key.tenantId]: "6f1d3c1a-2222-4222-8222-222222222222",
	[key.identitySubjectId]: "6f1d3c1a-3333-4333-8333-333333333333",
	[key.oidcSubject]: "6f1d3c1a-4444-4444-8444-444444444444",
	[key.externalAccountId]: "synthetic-base44-user",
	[key.email]: "staging-mailbox@example.test",
	[key.attestationKid]: "stg-es256-ae008f38",
	[key.attestationThumbprint]: pinnedStagingAttestationThumbprint(),
	[key.databaseSystemIdentifier]: "7719151197349638180",
	[key.databaseName]: "staging_test",
	[key.databaseSchema]: "public"
});

function refused(env: NodeJS.ProcessEnv, setting: string) {
	let error: unknown;
	try { stagingAliasRuntimeConfiguration(env); } catch (caught) { error = caught; }
	expect(error).toBeInstanceOf(InvalidStagingAliasConfiguration);
	expect((error as InvalidStagingAliasConfiguration).setting).toBe(setting);
}

describe("B5.3A staging alias runtime configuration", () => {
	it("is off by default, even under the production issuer, and parses an exact staging allowlist", () => {
		expect(stagingAliasRuntimeConfiguration({})).toBeUndefined();
		expect(stagingAliasRuntimeConfiguration({ OIDC_ISSUER: HAPI_PRODUCTION_ISSUER, [key.enrollmentEnabled]: "false" })).toBeUndefined();
		expect(stagingAliasRuntimeConfiguration(valid())).toMatchObject({
			enrollmentEnabled: true, claimsEnabled: false, databaseSystemIdentifier: "7719151197349638180",
			approval: { clientId: "eliteplus-staging-sso", externalAccountId: "synthetic-base44-user", email: "staging-mailbox@example.test" }
		});
	});

	it("can never be enabled under the production issuer or any non-staging issuer", () => {
		for (const issuer of [HAPI_PRODUCTION_ISSUER, undefined, "https://id-staging.hapiinc.com/", "https://evil.example"]) {
			refused({ ...valid(), OIDC_ISSUER: issuer }, "OIDC_ISSUER");
			refused({ ...valid(), OIDC_ISSUER: issuer, [key.enrollmentEnabled]: "false", [key.claimsEnabled]: "true" }, "OIDC_ISSUER");
		}
	});

	it("fails closed on malformed flags and every missing or incorrect allowlist value", () => {
		refused({ ...valid(), [key.enrollmentEnabled]: "TRUE" }, key.enrollmentEnabled);
		refused({ ...valid(), [key.claimsEnabled]: "1" }, key.claimsEnabled);
		for (const setting of [key.clientId, key.applicationId, key.tenantId, key.identitySubjectId, key.oidcSubject,
			key.externalAccountId, key.email, key.attestationKid, key.attestationThumbprint, key.databaseSystemIdentifier,
			key.databaseName, key.databaseSchema]) {
			refused({ ...valid(), [setting]: undefined }, setting);
		}
		refused({ ...valid(), [key.clientId]: "eliteplus-web" }, key.clientId);
		refused({ ...valid(), [key.applicationId]: "not-a-uuid" }, key.applicationId);
		refused({ ...valid(), [key.externalAccountId]: "user id with spaces" }, key.externalAccountId);
		refused({ ...valid(), [key.email]: "Staging-Mailbox@Example.test" }, key.email);
		refused({ ...valid(), [key.email]: " staging-mailbox@example.test" }, key.email);
		refused({ ...valid(), [key.attestationKid]: "other-kid" }, key.attestationKid);
		refused({ ...valid(), [key.attestationThumbprint]: "A".repeat(43) }, key.attestationThumbprint);
		refused({ ...valid(), [key.databaseSystemIdentifier]: "0" }, key.databaseSystemIdentifier);
		refused({ ...valid(), [key.databaseName]: "wrong name" }, key.databaseName);
		refused({ ...valid(), [key.databaseSchema]: "Public" }, key.databaseSchema);
		refused({ ...valid(), [key.identitySubjectId]: valid()[key.applicationId] }, key.identitySubjectId);
	});
});
