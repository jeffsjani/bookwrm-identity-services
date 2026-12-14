export const verificationPurposes = ["REGISTRATION", "INVITATION", "RECOVERY", "EMAIL_CHANGE", "AUTHENTICATION", "SANDBOX_ALIAS"] as const;
// PRODUCTION_ALIAS is used only by the local B5.2C integration and the staging-only B5.3A migration; the public API and live schema never accept it.
export type VerificationPurpose = typeof verificationPurposes[number] | "PRODUCTION_ALIAS";
export type VerificationStatus = "PENDING" | "VERIFIED" | "EXPIRED" | "LOCKED" | "CONSUMED";

export interface VerificationContext {
	tenantId: string;
	applicationId: string | null;
}

export interface VerificationChallenge extends VerificationContext {
	id: string;
	channel: "EMAIL";
	purpose: VerificationPurpose;
	destinationNormalized: string;
	destinationHash: string;
	codeHash: string;
	status: VerificationStatus;
	expiresAt: string;
	attemptCount: number;
	maxAttempts: number;
	sendCount: number;
	lastSentAt: string;
	verifiedAt: string | null;
	consumedAt: string | null;
	createdAt: string;
	updatedAt: string;
}

export class VerificationError extends Error {
	constructor(public readonly code: string, public readonly statusCode = 400) {
		super(code);
	}
}