import { createHash } from "node:crypto";
import { normalizeEmail } from "../../email/EmailNormalizationService.js";
import { HAPI_PRODUCTION_ISSUER } from "../../config/IssuerPolicy.js";
import { stagingAttestationPublicJwk } from "./Base44StagingContract.js";
import type { StagingApproval } from "./StagingAliasEnrollmentCore.js";
import { STAGING_ALIAS_CLIENT_ID } from "./VerifiedAliasGrants.js";

// B5.3A staging runtime: exact, default-off configuration. Every value is an operator-supplied allowlist entry;
// nothing about the real staging account or mailbox is compiled in.
export const B5_STAGING_ISSUER = "https://id-staging.hapiinc.com";
export const STAGING_ALIAS_CONSENT_VERSION = "staging-alias-v1";
export const STAGING_ALIAS_ENROLLMENT_PATH = "/account/staging-verified-alias";
export const STAGING_ATTESTATION_KID = "stg-es256-ae008f38";

export const STAGING_ALIAS_ENV = {
	enrollmentEnabled: "HAPI_B5_STAGING_ALIAS_ENROLLMENT_ENABLED",
	claimsEnabled: "HAPI_B5_STAGING_ALIAS_CLAIMS_ENABLED",
	clientId: "HAPI_B5_STAGING_CLIENT_ID",
	applicationId: "HAPI_B5_STAGING_APPLICATION_ID",
	tenantId: "HAPI_B5_STAGING_TENANT_ID",
	identitySubjectId: "HAPI_B5_STAGING_IDENTITY_SUBJECT_ID",
	oidcSubject: "HAPI_B5_STAGING_OIDC_SUBJECT",
	externalAccountId: "HAPI_B5_STAGING_BASE44_USER_ID",
	email: "HAPI_B5_STAGING_MAILBOX",
	attestationKid: "HAPI_B5_STAGING_ATTESTATION_KID",
	attestationThumbprint: "HAPI_B5_STAGING_ATTESTATION_JWK_THUMBPRINT",
	databaseSystemIdentifier: "HAPI_B5_STAGING_DATABASE_SYSTEM_IDENTIFIER",
	databaseName: "HAPI_B5_STAGING_DATABASE_NAME",
	databaseSchema: "HAPI_B5_STAGING_DATABASE_SCHEMA"
} as const;

export type StagingAliasRuntimeConfiguration = {
	enrollmentEnabled: boolean;
	claimsEnabled: boolean;
	approval: Readonly<StagingApproval>;
	databaseSystemIdentifier: string;
	databaseName: string;
	databaseSchema: string;
};

export class InvalidStagingAliasConfiguration extends Error {
	constructor(readonly setting: string) {
		super(`Invalid B5.3A staging alias configuration: ${setting}`);
	}
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const base44UserId = /^[A-Za-z0-9_-]{1,128}$/;

// RFC 7638 thumbprint of the code-pinned Base44 staging verification key.
export function pinnedStagingAttestationThumbprint(): string {
	const { crv, kty, x, y } = stagingAttestationPublicJwk;
	return createHash("sha256").update(JSON.stringify({ crv, kty, x, y })).digest("base64url");
}

function flag(env: NodeJS.ProcessEnv, key: string): boolean {
	const value = env[key];
	if (value === undefined || value === "false") return false;
	if (value === "true") return true;
	throw new InvalidStagingAliasConfiguration(key);
}

function exact(env: NodeJS.ProcessEnv, key: string, valid: (value: string) => boolean): string {
	const value = env[key];
	if (typeof value !== "string" || value !== value.trim() || !valid(value)) throw new InvalidStagingAliasConfiguration(key);
	return value;
}

// Returns undefined only when both staging controls are off. Any enabled control with a wrong issuer or
// a missing/malformed allowlist value throws, so the service refuses to boot rather than degrading.
export function stagingAliasRuntimeConfiguration(env: NodeJS.ProcessEnv): StagingAliasRuntimeConfiguration | undefined {
	const enrollmentEnabled = flag(env, STAGING_ALIAS_ENV.enrollmentEnabled);
	const claimsEnabled = flag(env, STAGING_ALIAS_ENV.claimsEnabled);
	if (!enrollmentEnabled && !claimsEnabled) return undefined;

	const issuer = env.OIDC_ISSUER?.trim();
	if (issuer === HAPI_PRODUCTION_ISSUER || issuer !== B5_STAGING_ISSUER) {
		throw new InvalidStagingAliasConfiguration("OIDC_ISSUER");
	}
	const key = STAGING_ALIAS_ENV;
	const clientId = exact(env, key.clientId, value => value === STAGING_ALIAS_CLIENT_ID) as typeof STAGING_ALIAS_CLIENT_ID;
	const applicationId = exact(env, key.applicationId, value => uuid.test(value));
	const tenantId = exact(env, key.tenantId, value => uuid.test(value));
	const identitySubjectId = exact(env, key.identitySubjectId, value => uuid.test(value));
	const oidcSubject = exact(env, key.oidcSubject, value => uuid.test(value));
	const externalAccountId = exact(env, key.externalAccountId, value => base44UserId.test(value));
	const email = exact(env, key.email, value => {
		try {
			return normalizeEmail(value).toLowerCase() === value;
		} catch {
			return false;
		}
	});
	exact(env, key.attestationKid, value => value === STAGING_ATTESTATION_KID);
	exact(env, key.attestationThumbprint, value => value === pinnedStagingAttestationThumbprint());
	const databaseSystemIdentifier = exact(env, key.databaseSystemIdentifier, value => /^[1-9][0-9]{0,19}$/.test(value));
	const databaseName = exact(env, key.databaseName, value => /^[a-z_][a-z0-9_]{0,62}$/.test(value));
	const databaseSchema = exact(env, key.databaseSchema, value => /^[a-z_][a-z0-9_]{0,62}$/.test(value));
	if (new Set([applicationId, tenantId, identitySubjectId]).size !== 3) {
		throw new InvalidStagingAliasConfiguration(key.identitySubjectId);
	}
	return {
		enrollmentEnabled,
		claimsEnabled,
		databaseSystemIdentifier,
		databaseName,
		databaseSchema,
		approval: Object.freeze({ clientId, applicationId, tenantId, identitySubjectId, oidcSubject, externalAccountId, email })
	};
}
