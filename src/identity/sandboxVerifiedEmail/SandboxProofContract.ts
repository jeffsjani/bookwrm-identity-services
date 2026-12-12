import { createHmac, timingSafeEqual } from "node:crypto";

export const SANDBOX_EMAIL_ALIAS_AUDIENCE = "urn:hapi:identity:verified-email-alias:eliteplus-sso-sandbox";
export const SANDBOX_EMAIL_ALIAS_CLIENT_ID = "eliteplus-sso-sandbox";
export const SANDBOX_EMAIL_ALIAS_PROOF_VERSION = 1;
export const SANDBOX_EMAIL_ALIAS_PROOF_MESSAGE = "HAPI_B4B_VERIFIED_EMAIL_PROOF";

export type SandboxProofClaims = {
	v: 1;
	kid: string;
	iss: string;
	aud: string;
	hapi_subject: string;
	tenant_id: string;
	application_id: string;
	client_id: string;
	base44_account_id: string;
	email: string;
	challenge_id: string;
	nonce: string;
	iat: number;
	exp: number;
};

export type SandboxProofKey = { kid: string; secret: string };

function sandboxProofKeyBytes(secret: string): Buffer {
	if (!/^[A-Za-z0-9_-]{43}$/.test(secret)) {
		throw new Error("B4B sandbox proof key must be a canonical base64url-encoded 256-bit key");
	}
	const key = Buffer.from(secret, "base64url");
	if (key.length !== 32 || key.toString("base64url") !== secret) {
		throw new Error("B4B sandbox proof key must be a canonical base64url-encoded 256-bit key");
	}
	return key;
}

export function sandboxProofCanonicalString(claims: SandboxProofClaims): string {
	return [
		"HAPI-B4B-SANDBOX-VERIFIED-EMAIL-V1",
		claims.kid,
		claims.iss,
		claims.aud,
		claims.hapi_subject,
		claims.tenant_id,
		claims.application_id,
		claims.client_id,
		claims.base44_account_id,
		claims.email,
		claims.challenge_id,
		claims.nonce,
		String(claims.iat),
		String(claims.exp)
	].join("\n");
}

export function signSandboxProof(secret: string, claims: SandboxProofClaims): string {
	return createHmac("sha256", sandboxProofKeyBytes(secret)).update(sandboxProofCanonicalString(claims), "utf8").digest("hex");
}

export function verifySandboxProofSignature(
	claims: SandboxProofClaims,
	signature: string,
	keys: readonly SandboxProofKey[]
): boolean {
	const key = keys.find(candidate => candidate.kid === claims.kid);
	if (!key || !/^[0-9a-f]{64}$/.test(signature)) return false;
	try {
		assertSandboxProofSecret(key.secret);
	} catch {
		return false;
	}
	const expected = Buffer.from(signSandboxProof(key.secret, claims), "hex");
	const actual = Buffer.from(signature, "hex");
	return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export function assertSandboxProofSecret(secret: string): void {
	sandboxProofKeyBytes(secret);
}