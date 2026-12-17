export type ProductionAliasLifecycleObject =
	"canonical_identity" | "application_relationship" | "verification_evidence" |
	"authentication_session" | "authorization_interaction" | "authorization_code" | "access_token";

export type ProductionAliasLifetimePolicy = Record<ProductionAliasLifecycleObject, "durable" | "durable_until_disconnect" | "owner_approved" | "existing_policy" | "10_minutes" | "60_seconds" | "5_minutes">;

export const PRODUCTION_ALIAS_LIFETIME_POLICY: ProductionAliasLifetimePolicy = Object.freeze({
	canonical_identity: "durable",
	application_relationship: "durable_until_disconnect",
	verification_evidence: "owner_approved",
	authentication_session: "existing_policy",
	authorization_interaction: "10_minutes",
	authorization_code: "60_seconds",
	access_token: "5_minutes"
});

export type ProductionAliasLifecycleState = {
	identitySubjectId: string;
	oidcSubject: string;
	tenantId: string;
	applicationId: string;
	clientId: string;
	externalAccountId: string;
	email: string;
	status: "PENDING" | "ACTIVE" | "EXPIRED" | "REVOKED" | "DISCONNECTED";
	expiresAt?: number;
	consentFingerprint?: string;
	relationshipProofId?: string;
};

export type ProductionAliasLifecycleEvent =
	| { type: "ACTIVATE"; identitySubjectId: string; oidcSubject: string; tenantId: string; applicationId: string; clientId: string; externalAccountId: string; email: string; consentFingerprint: string; proofId: string; expiresAt: number }
	| { type: "RENEW"; identitySubjectId: string; proofId: string; email: string; consentFingerprint: string; expiresAt: number }
	| { type: "CHANGE_EMAIL"; identitySubjectId: string; proofId: string; email: string; consentFingerprint: string; expiresAt: number }
	| { type: "RECYCLE_MAILBOX"; identitySubjectId: string; proofId: string; email: string; consentFingerprint: string; expiresAt: number }
	| { type: "REVOKE"; identitySubjectId: string; reason: "owner" | "dispute" | "security" }
	| { type: "DISCONNECT"; identitySubjectId: string; reason: "application" | "owner" }
	| { type: "LOST_SESSION_RECOVERY"; identitySubjectId: string; proofId: string; consentFingerprint: string }
	| { type: "SSO_ONLY_RECOVERY"; identitySubjectId: string; proofId: string; consentFingerprint: string }
	| { type: "CONCURRENT_ACTIVATE"; identitySubjectId: string; proofId: string; externalAccountId: string; email: string }
	| { type: "ACCOUNT_OWNERSHIP_DISPUTE"; identitySubjectId: string };

export type ProductionAliasLifecycleDecision =
	| { allowed: true; status: ProductionAliasLifecycleState["status"]; reason: "activated" | "renewed" | "reverified" | "recovery_requires_reverification" }
	| { allowed: false; reason: "subject_collision" | "application_collision" | "email_collision" | "concurrency_conflict" | "evidence_missing" | "consent_missing" | "dispute" | "terminal_state" };

export function evaluateProductionAliasLifecycle(
	state: ProductionAliasLifecycleState | undefined,
	event: ProductionAliasLifecycleEvent,
	now: number
): ProductionAliasLifecycleDecision {
	if (event.type === "ACCOUNT_OWNERSHIP_DISPUTE") {
		return { allowed: false, reason: "dispute" };
	}
	if (event.type === "REVOKE" || event.type === "DISCONNECT") {
		if (state && state.identitySubjectId !== event.identitySubjectId) return { allowed: false, reason: "subject_collision" };
		return { allowed: false, reason: "terminal_state" };
	}
	if (event.type === "LOST_SESSION_RECOVERY" || event.type === "SSO_ONLY_RECOVERY") {
		if (!event.proofId.trim() || !event.consentFingerprint.trim()) return { allowed: false, reason: "evidence_missing" };
		if (!state || state.identitySubjectId !== event.identitySubjectId) return { allowed: false, reason: "subject_collision" };
		return { allowed: true, status: "PENDING", reason: "recovery_requires_reverification" };
	}
	if (event.type === "CONCURRENT_ACTIVATE") {
		if (!state) return { allowed: false, reason: "evidence_missing" };
		if (state.identitySubjectId !== event.identitySubjectId) return { allowed: false, reason: "subject_collision" };
		if (state.externalAccountId !== event.externalAccountId) return { allowed: false, reason: "application_collision" };
		if (state.email !== event.email) return { allowed: false, reason: "email_collision" };
		if (state.relationshipProofId !== event.proofId) return { allowed: false, reason: "concurrency_conflict" };
		return state.status === "ACTIVE" && (state.expiresAt === undefined || state.expiresAt > now)
			? { allowed: true, status: "ACTIVE", reason: "activated" }
			: { allowed: false, reason: "terminal_state" };
	}
	if (event.type === "ACTIVATE") {
		if (!event.consentFingerprint.trim() || !event.proofId.trim()) return { allowed: false, reason: "consent_missing" };
		if (state && (
			state.identitySubjectId !== event.identitySubjectId ||
			state.oidcSubject !== event.oidcSubject ||
			state.tenantId !== event.tenantId ||
			state.applicationId !== event.applicationId ||
			state.clientId !== event.clientId ||
			state.externalAccountId !== event.externalAccountId
		)) return { allowed: false, reason: "application_collision" };
		if (state?.status === "ACTIVE" || state?.status === "REVOKED" || state?.status === "DISCONNECTED") {
			return { allowed: false, reason: "terminal_state" };
		}
		return { allowed: true, status: "ACTIVE", reason: "activated" };
	}
	if (!state || state.identitySubjectId !== event.identitySubjectId) return { allowed: false, reason: "subject_collision" };
	if (!event.consentFingerprint.trim() || !event.proofId.trim()) return { allowed: false, reason: "consent_missing" };
	if (event.type === "CHANGE_EMAIL" || event.type === "RECYCLE_MAILBOX") {
		if (!event.email.trim()) return { allowed: false, reason: "email_collision" };
		return { allowed: true, status: "ACTIVE", reason: "reverified" };
	}
	if (state.status === "REVOKED" || state.status === "DISCONNECTED") return { allowed: false, reason: "terminal_state" };
	return { allowed: true, status: "ACTIVE", reason: "renewed" };
}
