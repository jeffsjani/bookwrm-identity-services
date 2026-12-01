import { describe, expect, it, vi } from "vitest";
import { emailPilotAllowlistFromEnvironment } from "../src/email/EmailPilotAllowlist.js";
import { InMemoryVerificationChallengeRepository } from "../src/email/InMemoryVerificationChallengeRepository.js";
import { InMemoryEmailDeliveryProvider } from "../src/email/EmailDeliveryProvider.js";
import { EmailVerificationService } from "../src/email/EmailVerificationService.js";
import { VerificationSecrets } from "../src/email/VerificationSecrets.js";
import { defaultVerificationPolicy } from "../src/email/VerificationPolicy.js";
import { interactiveEmailAuthentication } from "../src/adapters/email/EmailVerificationComposition.js";
import { inMemoryIdentitySubjectRepository } from "../src/identity/InMemoryIdentitySubjectRepository.js";

const pilotApp = "123e4567-e89b-42d3-a456-426614174000";
const pilotTenant = "c04e7cf0-9e90-49cb-b26f-9ec8e3e7fd18";
const eliteApp = "5d9e2a46-8a3b-4f7c-8e21-7c4b9a0d3f66";
const eliteTenant = "0b8f7d52-3f1c-4c1e-9b7a-2f6a1d0e5c11";
const grants = (enabled = true) => JSON.stringify([{ applicationId: eliteApp, tenantId: eliteTenant, emails: ["tester@Example.com"], enabled }]);
const env = (extra: Record<string, string> = {}) => ({
	HAPI_EMAIL_PILOT_ALLOWLIST: "pilot@example.com", HAPI_EMAIL_PILOT_APPLICATION_ID: pilotApp, ...extra
});
const pilotCtx = { tenantId: pilotTenant, applicationId: pilotApp };
const eliteCtx = { tenantId: eliteTenant, applicationId: eliteApp };

describe("application-scoped Email OTP eligibility (additive to the pilot allowlist)", () => {
	it("preserves the existing pilot restriction exactly when no application grants are configured", () => {
		const { allows } = emailPilotAllowlistFromEnvironment(env(), true);
		expect(allows("pilot@example.com", pilotCtx)).toBe(true);
		expect(allows("pilot@example.com", eliteCtx)).toBe(false);
		expect(allows("tester@example.com", eliteCtx)).toBe(false);
		expect(allows("anyone@example.com", pilotCtx)).toBe(false);
	});
	it("grants only the exact email, application and tenant; everything else is rejected", () => {
		const { allows } = emailPilotAllowlistFromEnvironment(env({ HAPI_EMAIL_APPLICATION_ALLOWLISTS: grants() }), true);
		expect(allows("tester@EXAMPLE.com", eliteCtx)).toBe(true);
		expect(allows("other@example.com", eliteCtx)).toBe(false);
		expect(allows("tester@example.com", { ...eliteCtx, tenantId: pilotTenant })).toBe(false);
		expect(allows("tester@example.com", { tenantId: eliteTenant, applicationId: "9d9e2a46-8a3b-4f7c-8e21-7c4b9a0d3f66" })).toBe(false);
		expect(allows("tester@example.com", { tenantId: eliteTenant, applicationId: null })).toBe(false);
		expect(allows("tester@example.com", pilotCtx)).toBe(false);
		expect(allows("pilot@example.com", pilotCtx)).toBe(true);
		expect(allows("pilot@example.com", eliteCtx)).toBe(false);
	});
	it("supports independent suspension of the application grant without touching the pilot", () => {
		const { allows } = emailPilotAllowlistFromEnvironment(env({ HAPI_EMAIL_APPLICATION_ALLOWLISTS: grants(false) }), true);
		expect(allows("tester@example.com", eliteCtx)).toBe(false);
		expect(allows("pilot@example.com", pilotCtx)).toBe(true);
	});
	it("keeps a sandbox application grant isolated from the production Elite+ application and the pilot", () => {
		const sandboxApp = "7a1c9e42-5b3d-4e8f-9a10-2c6d8b4f1e33";
		const raw = JSON.stringify([
			{ applicationId: sandboxApp, tenantId: eliteTenant, emails: ["sandbox@example.com"], enabled: true },
			{ applicationId: eliteApp, tenantId: eliteTenant, emails: ["member@example.com"], enabled: false }
		]);
		const { allows } = emailPilotAllowlistFromEnvironment(env({ HAPI_EMAIL_APPLICATION_ALLOWLISTS: raw }), true);
		const sandboxCtx = { tenantId: eliteTenant, applicationId: sandboxApp };
		expect(allows("sandbox@example.com", sandboxCtx)).toBe(true);
		expect(allows("sandbox@example.com", eliteCtx)).toBe(false);
		expect(allows("sandbox@example.com", pilotCtx)).toBe(false);
		expect(allows("member@example.com", eliteCtx)).toBe(false);
		expect(allows("member@example.com", sandboxCtx)).toBe(false);
		expect(allows("pilot@example.com", sandboxCtx)).toBe(false);
		expect(allows("pilot@example.com", pilotCtx)).toBe(true);
	});
	it.each([
		"not json", "{}", '[{"applicationId":"x"}]',
		JSON.stringify([{ applicationId: eliteApp, tenantId: eliteTenant, emails: ["*"], enabled: true }]),
		JSON.stringify([{ applicationId: eliteApp, tenantId: eliteTenant, emails: ["a@example.com"], enabled: true, extra: 1 }]),
		JSON.stringify([{ applicationId: eliteApp, tenantId: eliteTenant, emails: ["a@example.com"], enabled: true },
			{ applicationId: eliteApp, tenantId: eliteTenant, emails: ["b@example.com"], enabled: true }])
	])("fails closed on a malformed grant list: %s", raw => {
		expect(() => emailPilotAllowlistFromEnvironment(env({ HAPI_EMAIL_APPLICATION_ALLOWLISTS: raw }), true)).toThrow(/HAPI_EMAIL_APPLICATION_ALLOWLISTS/);
	});

	function service() {
		const repository = new InMemoryVerificationChallengeRepository();
		const provider = new InMemoryEmailDeliveryProvider();
		const { allows } = emailPilotAllowlistFromEnvironment(env({ HAPI_EMAIL_APPLICATION_ALLOWLISTS: grants() }), true);
		const verification = new EmailVerificationService(repository, provider, new VerificationSecrets("grant-test-secret".repeat(3)),
			defaultVerificationPolicy, Date.now, allows);
		return { repository, provider, verification };
	}

	it("dispatches no OTP and creates no challenge or identity for rejected applications and emails", async () => {
		const { provider, verification } = service();
		const before = await inMemoryIdentitySubjectRepository.list();
		for (const [ctx, email] of [[eliteCtx, "other@example.com"], [pilotCtx, "tester@example.com"],
			[{ tenantId: eliteTenant, applicationId: "9d9e2a46-8a3b-4f7c-8e21-7c4b9a0d3f66" }, "tester@example.com"]] as const) {
			await expect(verification.start(ctx, email, "REGISTRATION")).rejects.toMatchObject({ code: "PILOT_ACCESS_DENIED", statusCode: 403 });
			await expect(verification.start(ctx, email, "AUTHENTICATION")).rejects.toMatchObject({ code: "PILOT_ACCESS_DENIED" });
		}
		expect(provider.messages).toHaveLength(0);
		expect(await inMemoryIdentitySubjectRepository.list()).toEqual(before);
		await expect(verification.start(eliteCtx, "tester@example.com", "REGISTRATION")).resolves.toMatchObject({ challengeId: expect.any(String) });
		expect(provider.messages).toHaveLength(1);
	});

	it("audits a rejected registration-mode start durably and a permitted one, without exposing the address", async () => {
		const { verification, repository } = service();
		const record = vi.fn().mockResolvedValue(undefined);
		const authentication = { recordRegistrationStart: record, start: vi.fn() } as never;
		const flow = { verification, challenges: repository,
			registration: {} as never,
			subjects: { findByEmail: async () => [], findByProvider: async () => undefined, findByOidcSubject: async () => undefined } };
		const interactive = interactiveEmailAuthentication(authentication, {} as never, flow as never);
		await expect(interactive.start({ context: eliteCtx, clientId: "eliteplus-web" } as never, "other@example.com"))
			.rejects.toMatchObject({ code: "PILOT_ACCESS_DENIED" });
		expect(record).toHaveBeenLastCalledWith({ context: eliteCtx, clientId: "eliteplus-web" }, null, "PILOT_ACCESS_DENIED", "EMAIL_AUTHENTICATION_FAILED");
		const started = await interactive.start({ context: eliteCtx, clientId: "eliteplus-web" } as never, "tester@example.com");
		expect(started.mode).toBe("REGISTRATION");
		expect(record).toHaveBeenLastCalledWith({ context: eliteCtx, clientId: "eliteplus-web" }, started.challengeId,
			"REGISTRATION_CHALLENGE_SENT", "EMAIL_AUTHENTICATION_STARTED");
		expect(JSON.stringify(record.mock.calls)).not.toContain("example.com");
	});
});
