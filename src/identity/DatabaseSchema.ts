import { readFileSync } from "node:fs";
import { ensureBookwrmApplicationSeed } from "../adapters/base44/Base44ApplicationSeed.js";
import { featureFlags } from "../config/FeatureFlagService.js";
import { PostgresApplicationRepository } from "./PostgresApplicationRepository.js";
import { PostgresOIDCClientRepository } from "./PostgresOIDCClientRepository.js";
import { PostgresTenantRepository } from "./PostgresTenantRepository.js";
import {
	ensureIdentitySchema, getMissingRequiredSchema, getPostgresPool, SCHEMA_INSTALL_VERSION,
	type PostgresClient, withPostgresTransaction
} from "./infrastructure/PostgresInfrastructure.js";

const baseFiles = [
	"../email/schema.sql", "../authentication/email/schema.sql", "../registration/schema.sql", "../authenticators/schema.sql"
];
const coreTables = [
	"identity_subjects", "tenants", "applications", "oidc_clients", "external_identities",
	"identity_authentication_methods", "identity_link_audit", "passkey_user_handles", "passkey_credentials",
	"hapi_sessions", "refresh_token_families", "refresh_tokens", "user_authenticators",
	"privateid_enrollment_transactions", "authenticator_login_transactions", "identity_claim_provenance",
	"privateid_webhook_diagnostics", "identity_account_links", "application_account_links",
	"application_account_link_audit", "application_ownership_exchange_intents"
];

function optionalSchemas() {
	return [
		...(featureFlags.isSandboxVerifiedEmailAliasEnabled() ? [{
			file: "sandboxVerifiedEmail/schema.sql",
			tables: ["b4b_sandbox_proof_challenges", "b4b_sandbox_verified_email_bindings", "b4b_sandbox_verified_email_audit"]
		}] : [])
	];
}

export async function verifyDatabaseSchema(client: PostgresClient = getPostgresPool()): Promise<void> {
	const relation = await client.query<{ present: boolean }>(
		"SELECT to_regclass(format('%I.schema_migrations', current_schema())) IS NOT NULL AS present");
	if (!relation.rows[0]?.present) throw schemaError("missing schema_migrations");
	const missing = await getMissingRequiredSchema(true, client);
	const installed = await client.query("SELECT 1 FROM schema_migrations WHERE version = $1 AND applied_at IS NOT NULL",
		[SCHEMA_INSTALL_VERSION]);
	if (!installed.rows.length) missing.versions.push(SCHEMA_INSTALL_VERSION);
	const tables = await client.query<{ name: string }>(`
		SELECT name FROM unnest($1::text[]) AS required(name) WHERE NOT EXISTS (
			SELECT 1 FROM pg_class WHERE oid = to_regclass(format('%I.%I', current_schema(), name))
			AND relkind IN ('r', 'p'))`, [[...coreTables, ...optionalSchemas().flatMap(schema => schema.tables)]]);
	const columns = await client.query<{ name: string }>(`
		SELECT t || '.' || c AS name FROM (VALUES
			('identity_subjects','oidc_subject','uuid'), ('applications','application_key','text'),
			('oidc_clients','redirect_uris','text[]'), ('oidc_clients','require_pkce','boolean'),
			('application_account_links','identity_subject_id','uuid'), ('application_account_link_audit','authority','text'),
			('verification_challenges','purpose','text'), ('email_authentication_results','token_hash','text'),
			('hapi_sessions','identity_subject_id','uuid')
		) AS required(t,c,typ) WHERE NOT EXISTS (
			SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), t))
			AND attname = c AND attnum > 0 AND NOT attisdropped AND format_type(atttypid, atttypmod) = typ)`);
	const problems = [
		...missing.versions.map(version => `migration ${version}`),
		...missing.tables, ...tables.rows.map(row => row.name), ...columns.rows.map(row => row.name)
	];
	if (problems.length) throw schemaError(problems.join(", "));
}

export async function verifyProductionDatabaseRuntimeRole(client: PostgresClient = getPostgresPool()): Promise<void> {
	const result = await client.query<{
		rolname: string;
		rolsuper: boolean;
		migratorMember: boolean;
		publicCreate: boolean;
	}>(
		`SELECT current_user AS rolname,
		        r.rolsuper,
		        EXISTS (
		                SELECT 1
		                  FROM pg_roles m
		                 WHERE m.rolname = 'hapi_migrator'
		                   AND pg_has_role(r.oid, m.oid, 'MEMBER')
		        ) AS migratorMember,
		        has_schema_privilege(current_user, 'public', 'CREATE') AS publicCreate
		   FROM pg_roles r
		  WHERE r.rolname = current_user`
	);
	const role = result.rows[0];
	if (!role || role.rolname !== "hapi_runtime" || role.rolsuper ||
			role.migratorMember || role.publicCreate) {
		throw new Error(
			"HAPI production runtime role restriction failed: expected non-superuser hapi_runtime without hapi_migrator membership or public CREATE"
		);
	}
}

function schemaError(details: string): Error {
	return new Error(`HAPI database schema is missing or incompatible (${details}); run npm run migrate with the schema-owner role.`);
}

export async function migrateDatabaseSchema(): Promise<void> {
	await withPostgresTransaction(async client => {
		await client.query("SELECT pg_advisory_xact_lock(hashtextextended(current_schema()::text, 25))");
		await ensureIdentitySchema(client);
		for (const file of [...baseFiles, ...optionalSchemas().map(schema => schema.file)]) {
			await client.query(readFileSync(new URL(file, import.meta.url), "utf8"));
		}
		await ensureBookwrmApplicationSeed({
			postgresClient: client, preserveExisting: true,
			tenants: new PostgresTenantRepository(client),
			applications: new PostgresApplicationRepository(client),
			oidcClients: new PostgresOIDCClientRepository(client)
		});
		await client.query(`INSERT INTO schema_migrations (version, description, applied_at)
			VALUES ($1, 'Explicit HAPI schema installation', clock_timestamp()) ON CONFLICT (version) DO NOTHING`,
		[SCHEMA_INSTALL_VERSION]);
		await verifyDatabaseSchema(client);
	});
}
