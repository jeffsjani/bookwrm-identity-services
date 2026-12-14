import { provisionApplicationClient, activateClient, ProvisioningError } from "./application-client-provisioning.mjs";

// HAPI ID B5.3A: repeatable, fail-closed seed for the isolated Elite+ HAPI SSO Staging client.
// The client is always created SUSPENDED (activation is a separate guarded call) and every check
// re-verifies that the connection is the marked HAPI staging database, never production.
export const STAGING_ISSUER = "https://id-staging.hapiinc.com";
export const STAGING_SSO_CLIENT_ID = "eliteplus-staging-sso";
export const STAGING_SSO_CALLBACK = "https://app.base44.com/api/apps/6b1ebbd6a9e20dade5224901/auth/sso/callback";
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function stagingSsoPlan(tenantId, applicationId) {
	return {
		issuer: STAGING_ISSUER,
		tenant: { id: tenantId, name: "Elite+ HAPI SSO Staging", slug: "eliteplus-hapi-sso-staging" },
		application: { id: applicationId, name: "Elite+ HAPI SSO Staging", slug: "eliteplus-staging-sso",
			applicationKey: "ELITEPLUS_STAGING_SSO", allowedAuthenticationMethods: ["HAPI_EMAIL"], allowedIdentityProviders: [] },
		client: { clientId: STAGING_SSO_CLIENT_ID, redirectUris: [STAGING_SSO_CALLBACK], scopes: ["openid", "email"],
			grantTypes: ["authorization_code"], responseTypes: ["code"], authMethod: "client_secret_basic", requirePkce: true }
	};
}

export function validateStagingSeedInput(input) {
	const ok = input && uuid.test(input.tenantId) && uuid.test(input.applicationId) && uuid.test(input.identitySubjectId) &&
		uuid.test(input.oidcSubject) && /^[A-Za-z0-9_-]{1,128}$/.test(input.base44UserId ?? "") &&
		/^[1-9][0-9]{0,19}$/.test(input.databaseSystemIdentifier ?? "") &&
		new Set([input.tenantId, input.applicationId, input.identitySubjectId]).size === 3 &&
		/^[a-z_][a-z0-9_]{0,62}$/.test(input.databaseName ?? "") && /^[a-z_][a-z0-9_]{0,62}$/.test(input.databaseSchema ?? "");
	if (!ok) throw new ProvisioningError("staging seed requires explicit UUIDs, a Base44 User.id and the approved system identifier");
	return input;
}

export async function assertStagingDatabase(db, { databaseSystemIdentifier, databaseName, databaseSchema }) {
	const result = await db.query(`SELECT
		to_regclass('hapi_environment_marker') IS NOT NULL AS marked,
		(SELECT system_identifier::text FROM pg_control_system()) = $1 AS same_system,
		EXISTS (SELECT 1 FROM tenants t JOIN applications a ON a.tenant_id = t.id
			WHERE t.slug = 'hapi-staging' AND a.application_key = 'HAPI_STAGING'
			AND (SELECT count(*) FROM oidc_clients c WHERE c.application_id = a.id
				AND c.client_id IN ('staging-web', 'staging-native')) = 2) AS fingerprint,
		NOT EXISTS (SELECT 1 FROM oidc_clients
			WHERE client_id IN ('eliteplus-web', 'eliteplus-enrollment', 'eliteplus-sso-sandbox')) AS no_foreign_clients`,
	[databaseSystemIdentifier]);
	const row = result.rows[0];
	if (!row?.marked || !row.same_system || !row.fingerprint || !row.no_foreign_clients) {
		throw new ProvisioningError("connected database is not the approved, migrated HAPI staging database; refusing mutation");
	}
	const marker = await db.query("SELECT 1 FROM hapi_environment_marker WHERE singleton AND issuer=$1 AND system_identifier=$2",
		[STAGING_ISSUER, databaseSystemIdentifier]);
	if (marker.rows.length !== 1) throw new ProvisioningError("staging environment marker differs; refusing mutation");
	const target = await db.query("SELECT current_database() AS database_name, current_schema() AS schema_name");
	if (target.rows[0]?.database_name !== databaseName || target.rows[0]?.schema_name !== databaseSchema) {
		throw new ProvisioningError("connected database or schema differs from approved target; refusing mutation");
	}
}

async function requireStagingAccountLink(db, input) {
	const result = await db.query(`SELECT l.id FROM application_account_links l
		JOIN identity_subjects s ON s.id=l.identity_subject_id
		WHERE l.application_id=$1 AND l.external_account_id=$2 AND l.identity_subject_id=$3
			AND l.status='active' AND s.oidc_subject=$4 AND s.status='ACTIVE'
			AND s.primary_provider='HAPI_EMAIL' AND s.email_verified IS TRUE AND s.email=s.primary_provider_subject
			AND EXISTS (SELECT 1 FROM staging_alias_challenges ch
				JOIN application_verified_email_bindings b ON b.account_link_id=l.id
					AND b.base44_attestation_id=ch.attestation_id::text AND b.hapi_verification_id=ch.verification_id
				JOIN application_account_link_audit au ON au.id=l.id AND au.authority='APPLICATION_OWNERSHIP_PROOF'
					AND au.client_id=$5 AND au.result='created'
					AND au.identity_subject_id=l.identity_subject_id AND au.application_id=l.application_id
					AND au.external_account_id=l.external_account_id
				JOIN staging_alias_challenges ownership ON au.request_id='b53b:' || ownership.challenge_hash
					AND ownership.account_link_id=l.id AND ownership.consumed_at IS NOT NULL
					AND ownership.identity_subject_id=l.identity_subject_id AND ownership.application_id=l.application_id
					AND ownership.tenant_id=$6 AND ownership.client_id=$5 AND ownership.external_account_id=l.external_account_id
				WHERE ch.account_link_id=l.id AND ch.identity_subject_id=l.identity_subject_id
					AND ch.application_id=l.application_id AND ch.tenant_id=$6 AND ch.client_id=$5
					AND ch.external_account_id=l.external_account_id AND ch.consumed_at IS NOT NULL
					AND b.status='ACTIVE' AND b.expires_at > clock_timestamp())`,
	[input.applicationId, input.base44UserId, input.identitySubjectId, input.oidcSubject, STAGING_SSO_CLIENT_ID, input.tenantId]);
	if (result.rows.length !== 1) throw new ProvisioningError("approved active staging account link is required before activation");
}

export async function seedStagingSsoClient(db, input, secret) {
	validateStagingSeedInput(input);
	await assertStagingDatabase(db, input);
	return provisionApplicationClient(db, stagingSsoPlan(input.tenantId, input.applicationId), secret,
		input.databaseName, input.databaseSchema);
}

export async function activateStagingSsoClient(db, input) {
	validateStagingSeedInput(input);
	await assertStagingDatabase(db, input);
	await requireStagingAccountLink(db, input);
	return activateClient(db, { clientId: STAGING_SSO_CLIENT_ID, applicationId: input.applicationId },
		input.databaseName, input.databaseSchema);
}
