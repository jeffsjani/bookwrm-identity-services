import { describe, expect, it } from "vitest";
import {
	evaluateProductionAliasLifecycle,
	PRODUCTION_ALIAS_LIFETIME_POLICY,
	type ProductionAliasLifecycleState
} from "../src/identity/verifiedAlias/ProductionAliasLifecycle.js";

const now = 1_800_000_000_000;
const state: ProductionAliasLifecycleState = {
	identitySubjectId: "11111111-1111-4111-8111-111111111111",
	oidcSubject: "22222222-2222-4222-8222-222222222222",
	tenantId: "33333333-3333-4333-8333-333333333333",
	applicationId: "44444444-4444-4444-8444-444444444444",
	clientId: "eliteplus-web",
	externalAccountId: "base44-synthetic-member",
	email: "member@synthetic.test",
	status: "ACTIVE",
	expiresAt: now + 180 * 24 * 60 * 60 * 1000,
	consentFingerprint: "synthetic-consent",
	relationshipProofId: "synthetic-proof"
};

describe("inactive production alias lifecycle domain", () => {
	it("distinguishes durable, bounded and session lifetimes", () => {
		expect(PRODUCTION_ALIAS_LIFETIME_POLICY).toMatchObject({
			canonical_identity: "durable",
			application_relationship: "durable_until_disconnect",
			verification_evidence: "owner_approved",
			authorization_code: "60_seconds",
			access_token: "5_minutes"
		});
	});

	it("allows renewal only with fresh proof and consent", () => {
		expect(evaluateProductionAliasLifecycle(state, {
			type: "RENEW",
			identitySubjectId: state.identitySubjectId,
			proofId: "renewal-proof",
			email: state.email,
			consentFingerprint: "renewal-consent",
			expiresAt: now + 180 * 24 * 60 * 60 * 1000
		}, now)).toEqual({ allowed: true, status: "ACTIVE", reason: "renewed" });
	});

	it("requires re-verification for changed and recycled mailboxes", () => {
		for (const type of ["CHANGE_EMAIL", "RECYCLE_MAILBOX"] as const) {
			expect(evaluateProductionAliasLifecycle(state, {
				type,
				identitySubjectId: state.identitySubjectId,
				proofId: "fresh-proof",
				email: "new@synthetic.test",
				consentFingerprint: "fresh-consent",
				expiresAt: now + 180 * 24 * 60 * 60 * 1000
			}, now)).toEqual({ allowed: true, status: "ACTIVE", reason: "reverified" });
		}
	});

	it("fails closed for wrong subject, application, email and concurrent proof", () => {
		expect(evaluateProductionAliasLifecycle(state, {
			type: "CONCURRENT_ACTIVATE",
			identitySubjectId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			proofId: "synthetic-proof",
			externalAccountId: state.externalAccountId,
			email: state.email
		}, now)).toEqual({ allowed: false, reason: "subject_collision" });
		expect(evaluateProductionAliasLifecycle(state, {
			type: "CONCURRENT_ACTIVATE",
			identitySubjectId: state.identitySubjectId,
			proofId: "synthetic-proof",
			externalAccountId: "different-account",
			email: state.email
		}, now)).toEqual({ allowed: false, reason: "application_collision" });
		expect(evaluateProductionAliasLifecycle(state, {
			type: "CONCURRENT_ACTIVATE",
			identitySubjectId: state.identitySubjectId,
			proofId: "different-proof",
			externalAccountId: state.externalAccountId,
			email: state.email
		}, now)).toEqual({ allowed: false, reason: "concurrency_conflict" });
	});

	it("routes lost-session and SSO-only recovery through re-verification", () => {
		for (const type of ["LOST_SESSION_RECOVERY", "SSO_ONLY_RECOVERY"] as const) {
			expect(evaluateProductionAliasLifecycle(state, {
				type,
				identitySubjectId: state.identitySubjectId,
				proofId: "recovery-proof",
				consentFingerprint: "recovery-consent"
			}, now)).toEqual({ allowed: true, status: "PENDING", reason: "recovery_requires_reverification" });
		}
	});

	it("does not permit revocation, disconnection or disputes to authorize alias use", () => {
		expect(evaluateProductionAliasLifecycle(state, { type: "REVOKE", identitySubjectId: state.identitySubjectId, reason: "security" }, now))
			.toEqual({ allowed: false, reason: "terminal_state" });
		expect(evaluateProductionAliasLifecycle(state, { type: "DISCONNECT", identitySubjectId: state.identitySubjectId, reason: "application" }, now))
			.toEqual({ allowed: false, reason: "terminal_state" });
		expect(evaluateProductionAliasLifecycle(state, { type: "ACCOUNT_OWNERSHIP_DISPUTE", identitySubjectId: state.identitySubjectId }, now))
			.toEqual({ allowed: false, reason: "dispute" });
	});

	it("never merges identities or activates from missing evidence", () => {
		expect(evaluateProductionAliasLifecycle(undefined, {
			type: "ACTIVATE",
			identitySubjectId: state.identitySubjectId,
			oidcSubject: state.oidcSubject,
			tenantId: state.tenantId,
			applicationId: state.applicationId,
			clientId: state.clientId,
			externalAccountId: state.externalAccountId,
			email: state.email,
			consentFingerprint: "",
			proofId: "proof",
			expiresAt: now + 1000
		}, now)).toEqual({ allowed: false, reason: "consent_missing" });
	});
});
