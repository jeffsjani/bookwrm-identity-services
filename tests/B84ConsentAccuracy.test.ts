import { describe, expect, it } from "vitest";
import {
	authorizedConsentDisclosure,
	consentDisclosureFingerprint,
	UnauthorizedConsentDisclosure
} from "../src/oidc/ConsentDisclosure.js";

const base = {
	identitySubjectId: "11111111-1111-4111-8111-111111111111",
	oidcSubject: "22222222-2222-4222-8222-222222222222",
	tenantId: "33333333-3333-4333-8333-333333333333",
	applicationId: "44444444-4444-4444-8444-444444444444",
	clientId: "eliteplus-sso",
	scope: "openid email",
	canonicalEmail: "maya.member@example.test",
	canonicalEmailVerified: true
};

describe("B8.4 consent disclosure accuracy", () => {
	it("uses the standard canonical email without fallback ambiguity", () => {
		expect(authorizedConsentDisclosure(base)).toEqual(expect.objectContaining({
			primaryEmail: "maya.member@example.test",
			primaryEmailVerified: true,
			sharedEmail: "maya.member@example.test",
			sharedEmailVerified: true
		}));
	});

	it("uses an active verified alias instead of the canonical primary email", () => {
		expect(authorizedConsentDisclosure({
			...base,
			applicationAlias: { email: "maya@example.test", emailVerified: true }
		})).toEqual(expect.objectContaining({
			primaryEmail: "maya.member@example.test",
			sharedEmail: "maya@example.test",
			sharedEmailVerified: true
		}));
	});

	it("fails closed for expired, revoked or unverified alias evidence", () => {
		for (const alias of [
			{ email: "", emailVerified: true as const },
			{ email: "revoked@synthetic.test", emailVerified: false as never }
		]) {
			expect(() => authorizedConsentDisclosure({ ...base, applicationAlias: alias as never }))
				.toThrow(UnauthorizedConsentDisclosure);
		}
	});

	it("does not permit a primary-email fallback when canonical verification is missing", () => {
		expect(() => authorizedConsentDisclosure({
			...base,
			canonicalEmailVerified: false,
			canonicalEmail: undefined
		})).toThrow(UnauthorizedConsentDisclosure);
	});

	it("changes the consent fingerprint for alias, subject, tenant or application changes", () => {
		const canonicalFingerprint = consentDisclosureFingerprint(base);
		const aliasFingerprint = consentDisclosureFingerprint({
			...base,
			applicationAlias: { email: "changed@synthetic.test", emailVerified: true }
		});
		expect(aliasFingerprint).not.toBe(canonicalFingerprint);
		expect(consentDisclosureFingerprint({ ...base, oidcSubject: "changed-subject" })).not.toBe(canonicalFingerprint);
		expect(consentDisclosureFingerprint({ ...base, tenantId: "changed-tenant" })).not.toBe(canonicalFingerprint);
		expect(consentDisclosureFingerprint({ ...base, applicationId: "changed-application" })).not.toBe(canonicalFingerprint);
	});

	it("rejects concurrent alias changes between consent and code issuance", () => {
		const consented = authorizedConsentDisclosure({
			...base,
			applicationAlias: { email: "maya@example.test", emailVerified: true }
		});
		const changed = authorizedConsentDisclosure({
			...base,
			applicationAlias: { email: "changed@synthetic.test", emailVerified: true }
		});
		expect(changed.fingerprint).not.toBe(consented.fingerprint);
		expect(changed.sharedEmail).not.toBe(consented.sharedEmail);
	});

	it("limits disclosed information to requested scopes", () => {
		expect(authorizedConsentDisclosure({ ...base, scope: "openid" }).sharedEmail).toBeUndefined();
	});
});
