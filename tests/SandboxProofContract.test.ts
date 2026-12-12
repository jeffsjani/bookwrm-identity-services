import { describe, expect, it } from "vitest";
import {
	SANDBOX_EMAIL_ALIAS_AUDIENCE,
	signSandboxProof,
	verifySandboxProofSignature,
	type SandboxProofClaims
} from "../src/identity/sandboxVerifiedEmail/SandboxProofContract.js";

const claims: SandboxProofClaims = {
	v: 1,
	kid: "base44-sandbox-2026-01",
	iss: "https://base44.example/sso-test",
	aud: SANDBOX_EMAIL_ALIAS_AUDIENCE,
	hapi_subject: "hapi-subject-stable",
	tenant_id: "tenant-sandbox-id",
	application_id: "application-sandbox-id",
	client_id: "eliteplus-sso-sandbox",
	base44_account_id: "6b1c99158bcd9da0d7ef576b",
	email: "jeffjani@gmail.com",
	challenge_id: "challenge-123",
	nonce: "unpredictable-server-nonce",
	iat: 1_798_000_000,
	exp: 1_798_000_060
};
const secret = Buffer.from("b4b-proof-key-for-tests-32-bytes!!").subarray(0, 32).toString("base64url");

describe("B4B sandbox proof HMAC contract", () => {
	it("verifies a canonical HMAC-SHA256 signature with its key identifier", () => {
		const signature = signSandboxProof(secret, claims);
		expect(signature).toMatch(/^[0-9a-f]{64}$/);
		expect(verifySandboxProofSignature(claims, signature, [{ kid: claims.kid, secret }])).toBe(true);
	});

	it("rejects changes to signed identity, challenge, audience, or signing key", () => {
		const signature = signSandboxProof(secret, claims);
		expect(verifySandboxProofSignature({ ...claims, base44_account_id: "browser-controlled" }, signature,
			[{ kid: claims.kid, secret }])).toBe(false);
		expect(verifySandboxProofSignature({ ...claims, hapi_subject: "another-subject" }, signature,
			[{ kid: claims.kid, secret }])).toBe(false);
		expect(verifySandboxProofSignature({ ...claims, aud: "other-client" }, signature,
			[{ kid: claims.kid, secret }])).toBe(false);
		expect(verifySandboxProofSignature(claims, signature, [{ kid: "wrong-kid", secret }])).toBe(false);
	});

	it("rejects keys shorter than 256 bits", () => {
		expect(() => signSandboxProof("short", claims)).toThrow("256-bit key");
	});
});