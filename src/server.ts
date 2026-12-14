import Fastify from "fastify";
import helmet from "@fastify/helmet";
import formbody from "@fastify/formbody";

import { configuration } from "./config/ConfigurationService.js";
import { featureFlags } from "./config/FeatureFlagService.js";
import { GoogleIdentityTokenVerifier } from "./identity/federation/GoogleIdentityTokenVerifier.js";
import { AppleIdentityTokenVerifier } from "./identity/federation/AppleIdentityTokenVerifier.js";
import { identityRegistry } from "./identity/IdentityRegistry.js";
import { registerHealthRoutes } from "./routes/health.js";
import { registerDiagnosticsRoutes } from "./routes/diagnostics.js";
import { registerPrivateIdRoutes } from "./routes/privateid.js";
import { registerIdentityRoutes } from "./routes/identity.js";
import { registerIdentityAdminRoutes } from "./routes/identityAdmin.js";
import { registerHapiIdentityBridgeRoutes } from "./routes/hapiIdentityBridge.js";
import { registerPrivateIDEnrollmentRoutes } from "./routes/privateidEnrollment.js";
import { registerIdentityAccountLinkRoutes } from "./routes/identityAccountLink.js";
import { registerAccountAuthenticationMethodRoutes } from "./routes/accountAuthenticationMethods.js";
import { registerMemberPortal } from "./routes/memberPortal.js";
import { registerAuthenticatorStatusRoutes } from "./routes/authenticatorStatus.js";
import { ensureIdentitySchema, getPostgresPool } from "./identity/infrastructure/PostgresInfrastructure.js";
import { ensureBookwrmApplicationSeed } from "./adapters/base44/Base44ApplicationSeed.js";
import { rotateStagingWebSecretAtBoot } from "./identity/StagingWebSecretRotation.js";
import { registerStagingConsoleCallbackAtBoot } from "./identity/StagingConsoleClientRegistration.js";
import { oidcService } from "./oidc/oidcServiceInstance.js";
import { metricsContentType, renderMetrics } from "./oidc/infrastructure/OIDCMetrics.js";
import { closeRedisClient } from "./oidc/infrastructure/RedisInfrastructure.js";
import { configureEmailVerification, type ConfiguredEmailOIDCHandoff } from "./adapters/email/EmailVerificationComposition.js";
import { configureRegistration } from "./registration/RegistrationComposition.js";
import { configureFaceEnrollment } from "./authenticators/FaceEnrollmentComposition.js";
import { configureFaceSetupCeremony } from "./authenticators/FaceSetupComposition.js";
import { configureElitePlusOwnershipProof } from "./identity/ownershipProof/ElitePlusOwnershipProofComposition.js";
import { ProductionAliasClaimResolver } from "./identity/verifiedAlias/ProductionAliasClaimResolver.js";
import { PostgresProductionAliasRepository } from "./identity/verifiedAlias/PostgresProductionAliasRepository.js";
import { stagingAliasRuntimeConfiguration } from "./identity/verifiedAlias/StagingAliasRuntimeConfiguration.js";
import { verifyStagingAliasDatabase } from "./identity/verifiedAlias/StagingAliasMigration.js";
import { registerCorsPolicy } from "./security/CorsPolicy.js";
import { enforceDeploymentIssuerPin, HAPI_PRODUCTION_ISSUER } from "./config/IssuerPolicy.js";
import { registerStagingTestConsole, STAGING_ISSUER } from "./oidc/StagingTestConsole.js";
import { protectStagingConsoleInternalLogs } from "./oidc/StagingConsoleInternal.js";
import { registerPathOnlyNotFoundHandler, serializeRequestForLog } from "./security/RequestLogging.js";

const isStagingIssuer = configuration.get("OIDC_ISSUER")?.trim() === STAGING_ISSUER;
const app = Fastify({
		logger: {
					level: configuration.getLogLevel(),
					serializers: { req: serializeRequestForLog }
		}
});
registerPathOnlyNotFoundHandler(app);
if (isStagingIssuer) protectStagingConsoleInternalLogs(app);

configuration.validatePrivateIdConfiguration();

// HAPI ID V2-E Stage 1: fail closed at boot on issuer-environment misconfiguration. Non-default
// issuers (staging/canonical HAPI services) require an exact single-issuer OIDC_ALLOWED_ISSUERS
// pin and an explicit CORS_TRUSTED_ORIGINS allowlist; the default Bookwrm issuer is unchanged.
const issuer = enforceDeploymentIssuerPin();
const stagingAliasConfiguration = stagingAliasRuntimeConfiguration(process.env);
if (stagingAliasConfiguration) {
		if (configuration.getIdentityRegistryDriver() !== "postgres") {
				throw new Error("B5.3A staging alias requires the PostgreSQL identity registry");
		}
		await verifyStagingAliasDatabase(getPostgresPool(), stagingAliasConfiguration);
}

// The isolated HAPI production issuer must not serve with an incomplete database.
const isHapiProductionIssuer = issuer === HAPI_PRODUCTION_ISSUER;
if (isHapiProductionIssuer && configuration.getIdentityRegistryDriver() !== "postgres") {
		throw new Error("HAPI production requires the PostgreSQL identity registry");
}

// Preserve the existing non-fatal bootstrap behavior for other issuers.
if (configuration.getIdentityRegistryDriver() === "postgres") {
		try {
				await ensureIdentitySchema();
		} catch (error) {
				app.log.error({ error }, "Failed to bootstrap Identity Registry schema at startup");
				if (isHapiProductionIssuer) throw error;
		}

		// HAPI ID H1: idempotently seeds Tenant #1 (Bookwrm) + Application #1 + its OIDCClient row,
		// and backfills any pre-H1 IdentitySubjects onto that Application.
		try {
				await ensureBookwrmApplicationSeed();
		} catch (error) {
				app.log.error({ error }, "Failed to seed Bookwrm Tenant/Application at startup");
				if (isHapiProductionIssuer) throw error;
		}
}

// HAPI ID V2-E Stage 3: one-time, flag-gated staging-web client-secret rotation. No-op unless
// STAGING_WEB_SECRET_ROTATION_ENABLED=true on the staging deployment (see the Stage 3 runbook §7).
// Non-fatal on failure: the old secret keeps working and the service stays up; the operator must
// verify the rotation log line (or this error) before removing the flag.
try {
		await rotateStagingWebSecretAtBoot(app.log);
} catch (error) {
		app.log.error({ error }, "STAGING-WEB SECRET ROTATION FAILED — fail closed, no change persisted; resolve the guard before retrying");
}
const callbackRegistration = await registerStagingConsoleCallbackAtBoot({ issuer });
if (callbackRegistration !== "disabled") app.log.info({ result: callbackRegistration }, "Staging console callback registration");

// Security
await app.register(helmet);

// CORS
await registerCorsPolicy(app);

// OAuth token requests commonly use application/x-www-form-urlencoded bodies.
await app.register(formbody);

// Routes
registerHealthRoutes(app);
await registerDiagnosticsRoutes(app);
const faceEnrollment = await configureFaceEnrollment(app);
await registerPrivateIdRoutes(app, faceEnrollment);
await registerIdentityRoutes(app);
await registerIdentityAdminRoutes(app);
await registerHapiIdentityBridgeRoutes(app);
await registerPrivateIDEnrollmentRoutes(app);
// The legacy Bookwrm service-key mapping has no HAPI session or ownership-proof ceremony.
// Keep existing consumers intact, but do not expose this bypass on HAPI staging or production.
await registerIdentityAccountLinkRoutes(app, { enabled: !isStagingIssuer && !isHapiProductionIssuer });
// HAPI ID V2-D: authenticated account-linking API (default-off HAPI_ACCOUNT_LINKING_API_ENABLED).
let googleLinkVerifier: GoogleIdentityTokenVerifier | undefined;
let appleLinkVerifier: AppleIdentityTokenVerifier | undefined;
let emailAuthentication: ConfiguredEmailOIDCHandoff | undefined;
const elitePlusOwnership = configureElitePlusOwnershipProof(issuer);
if (elitePlusOwnership?.pilot) oidcService.configureElitePlusOwnershipPilot(elitePlusOwnership.pilot);
if (configuration.getIdentityRegistryDriver() === "postgres") {
	oidcService.configureProductionAliasClaimResolver(
		new ProductionAliasClaimResolver(new PostgresProductionAliasRepository())
	);
}
const federatedLinkCallback = await registerAccountAuthenticationMethodRoutes(app, {
		sessionsProvider: () => oidcService.getSessionService(),
		transactionsProvider: () => oidcService.getFederationTransactions(),
		googleAuthorization: () => oidcService.googleAuthorizationForLinking(),
		appleAuthorization: () => oidcService.appleAuthorizationForLinking(),
		appleVerifiedAccountIdentity: async (identitySubjectId) => {
				const subject = await identityRegistry.findById(identitySubjectId);
				return subject ? {
						email: subject.email, emailVerified: subject.emailVerified, oidcSubject: subject.oidcSubject
				} : undefined;
		},
		interactiveEmail: () => emailAuthentication?.interactive,
		googleVerifier: () => {
				if (!featureFlags.isGoogleFederationEnabled()) return null;
				const config = configuration.getGoogleFederationConfiguration();
				if (!config) return null;
				return googleLinkVerifier ??= new GoogleIdentityTokenVerifier({ expectedAudiences: [config.clientId] });
		},
		...(elitePlusOwnership ? { applicationAccountLinkCeremony: elitePlusOwnership.ceremony,
				elitePlusOwnershipPilot: elitePlusOwnership.pilot } : {}),
		appleVerifier: () => {
				if (!featureFlags.isAppleFederationEnabled()) return null;
				const config = configuration.getAppleFederationConfiguration();
				if (!config) return null;
				return appleLinkVerifier ??= new AppleIdentityTokenVerifier({ expectedAudiences: [config.servicesId] });
		}
});
oidcService.configureFederatedLinkCallback(federatedLinkCallback);
await registerMemberPortal(app, { sessions: () => oidcService.getSessionService() });
await registerAuthenticatorStatusRoutes(app);
emailAuthentication = await configureEmailVerification(app);
const registration = await configureRegistration(app);
emailAuthentication?.configureRegistration(registration);
if (emailAuthentication) oidcService.configureEmailAuthentication(emailAuthentication);
if (emailAuthentication?.sandboxEmailAliasResolver) {
	 oidcService.configureSandboxVerifiedEmailAliasResolver(emailAuthentication.sandboxEmailAliasResolver);
}
if (emailAuthentication?.stagingAlias) oidcService.configureStagingAlias(emailAuthentication.stagingAlias);
await configureFaceSetupCeremony(app, faceEnrollment, emailAuthentication);
await oidcService.registerEndpoints(app);
await registerStagingTestConsole(app, { issuer, env: process.env });

app.get("/metrics", async (_request, reply) => {
		if (!configuration.getFeatureFlag("METRICS_ENABLED", true)) {
				reply.code(404);
				return { status: "disabled" };
		}
		reply.type(metricsContentType());
		return renderMetrics();
});

app.get("/", async () => {
		return {
				service: "Bookwrm Identity Services",
				version: "SPRINT-7.75-VERIFY",
				build: "2026-08-10-verify",
				status: "healthy",
				environment: configuration.getEnvironment()
		};
});

const port = configuration.getPort();

let shuttingDown = false;

async function shutdown(signal: NodeJS.Signals): Promise<void> {
		if (shuttingDown) {
				return;
		}

		shuttingDown = true;
		app.log.info({ signal }, "Shutting down Bookwrm Identity Services");
		try {
				await app.close();
				await closeRedisClient();
		} catch (error) {
				app.log.error(error);
		} finally {
				process.exit(0);
		}
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

try {

		await app.listen({
				host: "0.0.0.0",
				port
		});

		app.log.info(`Bookwrm Identity Services running on ${port}`);

} catch (err) {

		app.log.error(err);

		process.exit(1);

}
