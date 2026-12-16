import type pg from "pg";
import type { FastifyInstance } from "fastify";
import { getPostgresPool } from "../../identity/infrastructure/PostgresInfrastructure.js";
import { PostgresApplicationRepository } from "../../identity/PostgresApplicationRepository.js";
import { PostgresTenantRepository } from "../../identity/PostgresTenantRepository.js";
import { PostgresOIDCClientRepository } from "../../identity/PostgresOIDCClientRepository.js";
import { EmailVerificationService } from "../../email/EmailVerificationService.js";
import { VerificationSecrets } from "../../email/VerificationSecrets.js";
import { verificationPolicyFromEnvironment } from "../../email/VerificationPolicy.js";
import { registerEmailVerificationRoutes } from "../../routes/emailVerification.js";
import { PostgresVerificationChallengeRepository } from "./PostgresVerificationChallengeRepository.js";
import { ResendEmailDeliveryProvider } from "./resend/ResendEmailDeliveryProvider.js";
import { registerResendWebhook } from "./resend/ResendWebhookAdapter.js";
import { authorizeH1Client, resolveH1ClientAuthority, type H1ClientAuthority } from "../../identity/H1ClientAuthority.js";
import type { InteractiveEmailAuthentication, InteractiveEmailAuthority } from "../../authentication/InteractiveEmailAuthentication.js";
import { PostgresEmailAuthenticationRepository } from "../../authentication/email/PostgresEmailAuthenticationRepository.js";
import { EmailAuthenticationService } from "../../authentication/email/EmailAuthenticationService.js";
import { EmailAuthenticationError } from "../../authentication/email/EmailAuthenticationTypes.js";
import { VerificationError } from "../../email/VerificationChallenge.js";
import type { EmailOIDCHandoff } from "../../authentication/EmailOIDCHandoff.js";
import { registerEmailAuthenticationRoutes } from "../../routes/emailAuthentication.js";
import type { VerificationChallengeRepository } from "../../email/VerificationChallengeRepository.js";
import { normalizeEmail } from "../../email/EmailNormalizationService.js";
import { emailPilotAllowlistFromEnvironment } from "../../email/EmailPilotAllowlist.js";
import { HAPI_PRODUCTION_ISSUER } from "../../config/IssuerPolicy.js";
import { configuration } from "../../config/ConfigurationService.js";
import { RegistrationError } from "../../registration/RegistrationTypes.js";
import type { RegistrationService } from "../../registration/RegistrationService.js";
import { identityRegistry, type IdentityRegistry } from "../../identity/IdentityRegistry.js";
import type { IdentitySubject } from "../../models/IdentitySubject.js";
import { HapiSessionService } from "../../identity/sessions/HapiSessionService.js";
import { PostgresSandboxVerifiedEmailRepository } from "../../identity/sandboxVerifiedEmail/PostgresSandboxVerifiedEmailRepository.js";
import { SandboxVerifiedEmailService } from "../../identity/sandboxVerifiedEmail/SandboxVerifiedEmailService.js";
import { SANDBOX_EMAIL_ALIAS_CLIENT_ID } from "../../identity/sandboxVerifiedEmail/SandboxProofContract.js";
import { registerSandboxVerifiedEmailRoutes } from "../../routes/sandboxVerifiedEmail.js";
import { registerStagingVerifiedAliasRoutes } from "../../routes/stagingVerifiedAlias.js";
import {
	B5_STAGING_ISSUER,
	STAGING_ALIAS_ENROLLMENT_PATH,
	stagingAliasRuntimeConfiguration
} from "../../identity/verifiedAlias/StagingAliasRuntimeConfiguration.js";
import { verifyStagingAliasDatabase } from "../../identity/verifiedAlias/StagingAliasMigration.js";
import { StagingAliasEnrollment } from "../../identity/verifiedAlias/StagingAliasEnrollment.js";
import type { ProductionAliasClaimResolver } from "../../identity/verifiedAlias/ProductionAliasClaimResolver.js";
import type { StagingAliasEnrollmentEntry } from "../../oidc/OIDCService.js";

export async function configureEmailVerification(app: FastifyInstance, env = process.env): Promise<ConfiguredEmailOIDCHandoff | undefined> {
	const production = env.OIDC_ISSUER?.trim() === HAPI_PRODUCTION_ISSUER;
	// B5.3A: parsed first so a staging control under any non-staging issuer refuses to boot.
	const stagingAlias = stagingAliasRuntimeConfiguration(env);
	if (stagingAlias && (env.HAPI_EMAIL_AUTHENTICATION_ENABLED !== "true" || !env.HAPI_EMAIL_PROVIDER)) {
		throw new Error("B5.3A staging alias requires HAPI email authentication and H2 verification");
	}
	if (env.HAPI_B4B_SANDBOX_VERIFIED_EMAIL_ENABLED !== undefined &&
		!["true", "false"].includes(env.HAPI_B4B_SANDBOX_VERIFIED_EMAIL_ENABLED)) {
		throw new Error("HAPI_B4B_SANDBOX_VERIFIED_EMAIL_ENABLED must be true or false");
	}
	const sandboxAliasEnabled = env.HAPI_B4B_SANDBOX_VERIFIED_EMAIL_ENABLED === "true";
	if (env.HAPI_EMAIL_AUTHENTICATION_ENABLED !== undefined &&
		!["true", "false"].includes(env.HAPI_EMAIL_AUTHENTICATION_ENABLED)) {
		throw new Error("HAPI_EMAIL_AUTHENTICATION_ENABLED must be true or false");
	}
	if (sandboxAliasEnabled && env.HAPI_EMAIL_AUTHENTICATION_ENABLED !== "true") {
		throw new Error("B4B sandbox verified email requires HAPI email authentication and H2 verification");
	}
	if (production && env.HAPI_EMAIL_AUTHENTICATION_ENABLED !== "true") return;
	if (env.HAPI_EMAIL_AUTHENTICATION_ENABLED === "true" && !env.HAPI_EMAIL_PROVIDER) {
		throw new Error("Email authentication requires H2 email verification");
	}
	if (!env.HAPI_EMAIL_PROVIDER) return;
	if (env.HAPI_EMAIL_PROVIDER !== "resend") throw new Error("Unsupported HAPI_EMAIL_PROVIDER");
	const pilotAllowlist = emailPilotAllowlistFromEnvironment(
		env,
		production
	);
	if (production && !pilotAllowlist.configured) {
		throw new Error("HAPI_EMAIL_PILOT_ALLOWLIST and HAPI_EMAIL_PILOT_APPLICATION_ID are required for production Email OTP");
	}
	const requireSetting = (key: string): string => {
		if (!env[key]) throw new Error(`Missing required ${key}`);
		return env[key]!;
	};
	const secrets = new VerificationSecrets(requireSetting("HAPI_EMAIL_VERIFICATION_SECRET"));
	const policy = verificationPolicyFromEnvironment(env);
	const provider = new ResendEmailDeliveryProvider(requireSetting("RESEND_API_KEY"), requireSetting("HAPI_EMAIL_FROM"));
	const webhookSecret = env.RESEND_WEBHOOK_SECRET;
	requireSetting("DATABASE_URL");
	const pool = getPostgresPool() as pg.Pool;
	const repository = new PostgresVerificationChallengeRepository(pool);
	const service = new EmailVerificationService(repository, provider, secrets, policy, Date.now, pilotAllowlist.allows);
	const authority = {
		clients: new PostgresOIDCClientRepository(), applications: new PostgresApplicationRepository(), tenants: new PostgresTenantRepository()
	};
	await registerEmailVerificationRoutes(app, service, authority);
	await registerResendWebhook(app, service, webhookSecret);
	let sandboxEmailAliasResolver: ConfiguredEmailOIDCHandoff["sandboxEmailAliasResolver"];
	if (sandboxAliasEnabled) {
		const sandboxKeyId = requireSetting("HAPI_B4B_SANDBOX_PROOF_KEY_ID").trim();
		const sandboxSecret = requireSetting("HAPI_B4B_SANDBOX_PROOF_SECRET");
		const b3KeyIds = [env.HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID, env.HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID_NEXT];
		const b3Secrets = [env.HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET, env.HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET_NEXT];
		if (!sandboxKeyId || b3KeyIds.includes(sandboxKeyId) || b3Secrets.includes(sandboxSecret)) {
			throw new Error("B4B sandbox proof key must be fresh and distinct from B3 bridge keys");
		}
		const sandboxRepository = new PostgresSandboxVerifiedEmailRepository(pool);
		const expectedBase44AccountId = requireSetting("HAPI_B4B_BASE44_USER_ID");
		const expectedEmail = requireSetting("HAPI_B4B_BASE44_EMAIL");
		const base44Origin = requireSetting("HAPI_B4B_BASE44_ORIGIN").trim();
		const sandboxService = new SandboxVerifiedEmailService(sandboxRepository, {
			issuer: requireSetting("HAPI_B4B_BASE44_ISSUER"),
			expectedBase44AccountId,
			expectedEmail,
			keys: [{ kid: sandboxKeyId, secret: sandboxSecret }]
		});
		await registerSandboxVerifiedEmailRoutes(app, {
			sessions: new HapiSessionService(), authority, service: sandboxService, verification: service,
			subjects: identityRegistry, base44Origin,
			enabled: () => configuration.getFeatureFlag("HAPI_B4B_SANDBOX_VERIFIED_EMAIL_ENABLED", false)
		});
		sandboxEmailAliasResolver = (oidcSubject, clientId) =>
			sandboxRepository.resolveAliasForOidcSubject(oidcSubject, clientId,
				expectedBase44AccountId, sandboxService.getAliasEmail());
	}
	let stagingAliasIntegration: ConfiguredEmailOIDCHandoff["stagingAlias"];
	if (stagingAlias) {
		await verifyStagingAliasDatabase(pool, stagingAlias);
		const { approval } = stagingAlias;
		if (stagingAlias.enrollmentEnabled &&
			!pilotAllowlist.allows(approval.email, { applicationId: approval.applicationId, tenantId: approval.tenantId })) {
			throw new Error("B5.3A staging mailbox is not permitted by the HAPI email allowlist");
		}
		const enrollment = new StagingAliasEnrollment(pool, service, stagingAlias);
		if (stagingAlias.enrollmentEnabled) {
			await registerStagingVerifiedAliasRoutes(app, {
				sessions: new HapiSessionService(), authority, enrollment, approval, subjects: identityRegistry,
				issuer: B5_STAGING_ISSUER, enabled: () => true
			});
		}
		stagingAliasIntegration = {
			claimResolver: enrollment.claimResolver(() => stagingAlias.claimsEnabled),
			...(stagingAlias.enrollmentEnabled ? { enrollmentEntry: {
				identitySubjectId: approval.identitySubjectId, oidcSubject: approval.oidcSubject, path: STAGING_ALIAS_ENROLLMENT_PATH
			} } : {})
		};
	}
	const authenticationRepository = new PostgresEmailAuthenticationRepository(pool);
	if (env.HAPI_EMAIL_AUTHENTICATION_ENABLED !== "true") return;
	const authentication = new EmailAuthenticationService(service, repository, authenticationRepository);
	await registerEmailAuthenticationRoutes(app, authentication, authority);
	const registrationFlow: InteractiveEmailRegistration = {
		verification: service,
		challenges: repository,
		subjects: identityRegistry
	};
	return {
		...(sandboxEmailAliasResolver ? { sandboxEmailAliasResolver } : {}),
		...(stagingAliasIntegration ? { stagingAlias: stagingAliasIntegration } : {}),
		async consume(request, result, clientId) {
			const authorized = await authorizeH1Client(request, authority);
			if (authorized.clientId !== clientId) throw new EmailAuthenticationError();
			return authentication.consumeResult(authorized, result);
		},
		configureRegistration(registration) {
			registrationFlow.registration = registration;
		},
		interactive: interactiveEmailAuthentication(authentication, authority, registrationFlow)
	};
}

export type ConfiguredEmailOIDCHandoff = EmailOIDCHandoff & {
	configureRegistration(registration?: RegistrationService): void;
	sandboxEmailAliasResolver?: (oidcSubject: string, clientId: string) =>
		Promise<{ email: string; emailVerified: true } | undefined>;
	stagingAlias?: { claimResolver: ProductionAliasClaimResolver; enrollmentEntry?: StagingAliasEnrollmentEntry };
};

export type InteractiveEmailRegistration = {
	verification: EmailVerificationService;
	challenges: Pick<VerificationChallengeRepository, "findById">;
	registration?: RegistrationService;
	subjects: Pick<IdentityRegistry, "findByEmail" | "findByOidcSubject" | "findByProvider">;
};

export function interactiveEmailAuthentication(authentication: EmailAuthenticationService,
	authority: H1ClientAuthority, registrationFlow?: InteractiveEmailRegistration): InteractiveEmailAuthentication {
	// H4 receives exactly the H1 client authority shape it is certified with; tenantName is presentation-only.
	const h1 = ({ context, clientId }: InteractiveEmailAuthority) => ({ context, clientId });
	return {
		authority: clientId => resolveH1ClientAuthority(clientId, authority),
		async start(authorized, email, options) {
			const normalizedEmail = normalizeEmail(email);
			let mode: "AUTHENTICATION" | "REGISTRATION" | "INELIGIBLE" = "AUTHENTICATION";
			if (registrationFlow?.registration) {
				const [byEmail, byProviderSubject] = await Promise.all([
					registrationFlow.subjects.findByEmail(normalizedEmail),
					registrationFlow.subjects.findByProvider("HAPI_EMAIL", normalizedEmail)
				]);
				const claimed = [...new Map([...byEmail, ...(byProviderSubject ? [byProviderSubject] : [])]
					.map(subject => [subject.id, subject])).values()];
				if (claimed.length === 0) {
					mode = options?.authenticationOnly ? "INELIGIBLE" : "REGISTRATION";
				} else if (claimed.length !== 1 || !isEligibleEmailSubject(claimed[0], normalizedEmail)) {
					mode = "INELIGIBLE";
				}
			}
			if (mode === "REGISTRATION") {
				let registration;
				try {
					registration = await registrationFlow!.verification.start(authorized.context, normalizedEmail, "REGISTRATION");
				} catch (error) {
					// Rejections (for example PILOT_ACCESS_DENIED) happen before any OTP is sent or identity exists.
					await authentication.recordRegistrationStart(h1(authorized), null,
						error instanceof VerificationError ? error.code : "AUTHENTICATION_UNAVAILABLE",
						error instanceof VerificationError && error.code === "RATE_LIMITED"
							? "EMAIL_AUTHENTICATION_RATE_LIMITED" : "EMAIL_AUTHENTICATION_FAILED").catch(() => undefined);
					throw error;
				}
				await authentication.recordRegistrationStart(h1(authorized), registration.challengeId,
					"REGISTRATION_CHALLENGE_SENT", "EMAIL_AUTHENTICATION_STARTED");
				return { ...registration, mode };
			}
			const started = await authentication.start(h1(authorized), normalizedEmail);
			return { ...started, mode };
		},
		async resend(authorized, challengeId, mode) {
			if (mode === "REGISTRATION") {
				if (!registrationFlow?.registration) throw new EmailAuthenticationError();
				const challenge = await registrationFlow.challenges.findById(challengeId);
				if (!challenge || challenge.tenantId !== authorized.context.tenantId ||
					challenge.applicationId !== authorized.context.applicationId || challenge.channel !== "EMAIL" ||
					challenge.purpose !== "REGISTRATION") {
					throw new VerificationError("INVALID_CHALLENGE");
				}
				return registrationFlow.verification.resend(authorized.context, challengeId);
			}
			return authentication.resend(h1(authorized), challengeId);
		},
		async resendStatus(authorized, challengeId, mode) {
			if (mode === "REGISTRATION") {
				if (!registrationFlow?.registration) throw new EmailAuthenticationError();
				return registrationFlow.verification.resendStatus(authorized.context, challengeId);
			}
			return authentication.resendStatus(h1(authorized), challengeId);
		},
		async verify(authorized, challengeId, code, mode) {
			return verifyInteractiveEmail(authentication, authorized, challengeId, code, mode, registrationFlow);
		},
		consumeResult: (authorized, result) => authentication.consumeResult(h1(authorized), result)
	};
}

function isEligibleEmailSubject(subject: IdentitySubject | undefined, email: string): subject is IdentitySubject {
	return Boolean(subject && subject.primaryProvider === "HAPI_EMAIL" && subject.primaryProviderSubject === email &&
		subject.email === email && subject.status === "ACTIVE" && subject.emailVerified === true);
}

async function verifyInteractiveEmail(authentication: EmailAuthenticationService,
	authorized: InteractiveEmailAuthority, challengeId: string, code: string, mode: "AUTHENTICATION" | "REGISTRATION" | "INELIGIBLE",
	options?: InteractiveEmailRegistration) {
	const h1 = ({ context, clientId }: InteractiveEmailAuthority) => ({ context, clientId });
	if (mode === "REGISTRATION" && !options?.registration) throw new EmailAuthenticationError();
	if (mode === "REGISTRATION" && options?.registration) {
		const proof = await options.verification.verify(authorized.context, challengeId, code, "REGISTRATION");
		try {
			const outcome = await options.registration.complete({ context: authorized.context, verificationId: proof.verificationId });
			if (outcome.idempotentReplay) throw new EmailAuthenticationError();
			const subject = await options.subjects.findByOidcSubject(outcome.subject);
			if (!isEligibleEmailSubject(subject, outcome.email)) throw new EmailAuthenticationError();
			return {
				mode: "REGISTRATION" as const,
				principal: {
					id: subject.id, sub: subject.oidcSubject, email: subject.email, emailVerified: true,
					authenticationMethod: "HAPI_EMAIL" as const, authenticatedAt: new Date().toISOString(),
					assurance: "email_otp" as const
				}
			};
		} catch (error) {
			if (error instanceof RegistrationError && error.code !== "REGISTRATION_UNAVAILABLE") {
				throw new EmailAuthenticationError();
			}
			throw error;
		}
	}
	if (mode === "INELIGIBLE" && options) {
		const proof = await options.verification.verify(authorized.context, challengeId, code, "AUTHENTICATION");
		const challenge = await options.challenges.findById(proof.verificationId);
		if (!challenge || challenge.tenantId !== authorized.context.tenantId ||
			challenge.applicationId !== authorized.context.applicationId || challenge.channel !== "EMAIL" ||
			challenge.purpose !== "AUTHENTICATION") {
			throw new EmailAuthenticationError();
		}
		await options.verification.consume(authorized.context, proof.verificationId,
			challenge.destinationNormalized, "AUTHENTICATION");
		throw new EmailAuthenticationError("NO_ELIGIBLE_IDENTITY", 401);
	}
	const { authenticationResult } = await authentication.verify(h1(authorized), challengeId, code);
	return { mode: "AUTHENTICATION" as const, authenticationResult };
}
