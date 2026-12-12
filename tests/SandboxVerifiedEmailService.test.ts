import { describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import {
	InMemorySandboxVerifiedEmailRepository,
	SandboxVerifiedEmailError,
	SandboxVerifiedEmailService,
	type SandboxProofChallengeResponse
} from "../src/identity/sandboxVerifiedEmail/SandboxVerifiedEmailService.js";
import {
	SANDBOX_EMAIL_ALIAS_AUDIENCE,
	SANDBOX_EMAIL_ALIAS_CLIENT_ID,
	signSandboxProof,
	type SandboxProofClaims
} from "../src/identity/sandboxVerifiedEmail/SandboxProofContract.js";

const secret = Buffer.from("b4b-proof-key-for-tests-32-bytes!!").subarray(0, 32).toString("base64url");
const config = {
	issuer: "https://base44.example/sso-test",
	expectedBase44AccountId: "6b1c99158bcd9da0d7ef576b",
	expectedEmail: "jeffjani@gmail.com",
	keys: [{ kid: "base44-sandbox-2026-01", secret }]
};
const context = {
	identitySubjectId: "hapi-identity-subject",
	tenantId: "sandbox-tenant",
	applicationId: "sandbox-application",
	clientId: SANDBOX_EMAIL_ALIAS_CLIENT_ID
};
const hapiSubject = "hapi-oidc-subject-stable";
const hapiSessionId = randomUUID();

function proof(challenge: SandboxProofChallengeResponse, issuedAt: number): { claims: SandboxProofClaims; signature: string } {
	const claims: SandboxProofClaims = {
		v: 1,
		kid: challenge.kid,
		iss: challenge.iss,
		aud: SANDBOX_EMAIL_ALIAS_AUDIENCE,
		hapi_subject: challenge.hapi_subject,
		tenant_id: challenge.tenant_id,
		application_id: challenge.application_id,
		client_id: challenge.client_id,
		base44_account_id: challenge.base44_account_id,
		email: challenge.email,
		challenge_id: challenge.challenge_id,
		nonce: challenge.nonce,
		iat: issuedAt,
		exp: Math.min(issuedAt + 60, challenge.challenge_expires_at)
	};
	return { claims, signature: signSandboxProof(secret, claims) };
}

describe("B4B sandbox verified-email proof lifecycle", () => {
	it("binds the signed Base44 account to server-held HAPI context and consumes proof once", async () => {
		let now = 2_000_000_000_000;
		const repository = new InMemorySandboxVerifiedEmailRepository();
		const service = new SandboxVerifiedEmailService(repository, config, () => now);
		const challenge = await service.startProofChallenge({ ...context, hapiSubject, sessionId: hapiSessionId, consent: true });
		const signed = proof(challenge, Math.floor(now / 1000));
		for (const wrongContext of [
			{ ...context, sessionId: randomUUID() },
			{ ...context, identitySubjectId: "another-member", sessionId: hapiSessionId },
			{ ...context, applicationId: "another-application", sessionId: hapiSessionId },
			{ ...context, clientId: "another-client", sessionId: hapiSessionId }
		]) {
			await expect(service.completeProofChallenge(signed.claims, signed.signature, wrongContext))
				.rejects.toMatchObject({ code: "INVALID_PROOF" });
			expect((await repository.findChallenge(challenge.challenge_id))?.status).toBe("PENDING");
		}

		const binding = await service.completeProofChallenge(signed.claims, signed.signature,
			{ ...context, sessionId: hapiSessionId });
		expect(binding).toMatchObject({
			identitySubjectId: context.identitySubjectId,
			tenantId: context.tenantId,
			applicationId: context.applicationId,
			clientId: context.clientId,
			hapiSubject,
			base44AccountId: config.expectedBase44AccountId,
			base44Email: config.expectedEmail,
			status: "ACTIVE"
		});
		await expect(service.completeProofChallenge(signed.claims, signed.signature,
			{ ...context, sessionId: hapiSessionId }))
			.rejects.toBeInstanceOf(SandboxVerifiedEmailError);
		expect(repository.audit.map(event => event.type)).toEqual(["ACCOUNT_BOUND"]);
	});

	it("rejects consent omission, other clients, and signed context substitution", async () => {
		const repository = new InMemorySandboxVerifiedEmailRepository();
		const service = new SandboxVerifiedEmailService(repository, config, () => 2_000_000_000_000);
		await expect(service.startProofChallenge({ ...context, hapiSubject, sessionId: hapiSessionId, consent: false }))
			.rejects.toMatchObject({ code: "CONSENT_REQUIRED" });
		await expect(service.startProofChallenge({ ...context, hapiSubject, sessionId: hapiSessionId, clientId: "another-client", consent: true }))
			.rejects.toMatchObject({ code: "INVALID_PROOF" });

		const challenge = await service.startProofChallenge({ ...context, hapiSubject, sessionId: hapiSessionId, consent: true });
		const signed = proof(challenge, Math.floor(2_000_000_000_000 / 1000));
		await expect(service.completeProofChallenge({ ...signed.claims, hapi_subject: "browser-substituted" }, signed.signature,
			{ ...context, sessionId: hapiSessionId }))
			.rejects.toMatchObject({ code: "INVALID_PROOF" });
	});

	it("refuses expired challenges and exposes a verified alias only to the sandbox client until revocation", async () => {
		let now = 2_000_000_000_000;
		const repository = new InMemorySandboxVerifiedEmailRepository();
		const service = new SandboxVerifiedEmailService(repository, config, () => now);
		const challenge = await service.startProofChallenge({ ...context, hapiSubject, sessionId: hapiSessionId, consent: true });
		const signed = proof(challenge, Math.floor(now / 1000));
		now = challenge.challenge_expires_at * 1000 + 1;
		await expect(service.completeProofChallenge(signed.claims, signed.signature,
			{ ...context, sessionId: hapiSessionId }))
			.rejects.toMatchObject({ code: "CHALLENGE_EXPIRED" });

		now = 2_000_000_000_000;
		const freshChallenge = await service.startProofChallenge({ ...context, hapiSubject, sessionId: hapiSessionId, consent: true });
		const freshProof = proof(freshChallenge, Math.floor(now / 1000));
		await service.completeProofChallenge(freshProof.claims, freshProof.signature,
			{ ...context, sessionId: hapiSessionId });
		const otpChallengeId = randomUUID();
		await service.recordEmailChallenge(context, hapiSessionId, otpChallengeId);
		expect(await service.emailChallengeMatchesSession(context, randomUUID(), otpChallengeId)).toBe(false);
		await service.setVerifiedAlias(context, hapiSessionId, otpChallengeId, randomUUID());
		await expect(service.resolveAlias(context)).resolves.toEqual({ email: config.expectedEmail, emailVerified: true });
		await expect(service.resolveAlias({ ...context, clientId: "another-client" })).resolves.toBeUndefined();
		await service.revoke(context);
		await expect(service.resolveAlias(context)).resolves.toBeUndefined();
		expect(repository.audit.map(event => event.type)).toEqual(["ACCOUNT_BOUND", "EMAIL_VERIFIED", "BINDING_REVOKED"]);
	});
});