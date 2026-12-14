import { readFileSync } from "node:fs";
import type pg from "pg";
import { withPostgresTransaction, type PostgresClient } from "../infrastructure/PostgresInfrastructure.js";
import { B5_STAGING_ISSUER, type StagingAliasRuntimeConfiguration } from "./StagingAliasRuntimeConfiguration.js";

export class StagingAliasDatabaseRefused extends Error {}

const sql = (file: string) => readFileSync(new URL(file, import.meta.url), "utf8");

// Applies only additive staging objects. The SQL itself re-verifies issuer, system identifier, staging
// registry fingerprint and environment marker inside the same transaction before any DDL.
export async function applyStagingAliasMigration(pool: pg.Pool,
	input: { issuer: string; databaseSystemIdentifier: string; databaseName: string; databaseSchema: string }): Promise<void> {
	if (input.issuer !== B5_STAGING_ISSUER || !/^[1-9][0-9]{0,19}$/.test(input.databaseSystemIdentifier) ||
		!/^[a-z_][a-z0-9_]{0,62}$/.test(input.databaseName) || !/^[a-z_][a-z0-9_]{0,62}$/.test(input.databaseSchema)) {
		throw new StagingAliasDatabaseRefused("B5.3A migration requires the staging issuer and an approved system identifier");
	}
	await withPostgresTransaction(async client => {
		await client.query(`SELECT set_config('hapi.b53a_expected_issuer', $1, true),
			set_config('hapi.b53a_expected_system_identifier', $2, true),
			set_config('hapi.b53a_expected_database', $3, true), set_config('hapi.b53a_expected_schema', $4, true)`,
		[input.issuer, input.databaseSystemIdentifier, input.databaseName, input.databaseSchema]);
		await client.query(sql("./staging-migration.sql"));
		await client.query(sql("./schema.sql"));
	}, pool);
}

// Read-only boot check: the configured staging runtime must be attached to the migrated, marked staging database
// and the configured client must belong to the configured application and tenant.
export async function verifyStagingAliasDatabase(client: PostgresClient, config: StagingAliasRuntimeConfiguration): Promise<void> {
	const present = await client.query<{ ready: boolean }>(`SELECT
		to_regclass('hapi_environment_marker') IS NOT NULL AND to_regclass('staging_alias_challenges') IS NOT NULL AND
		to_regclass('application_verified_email_bindings') IS NOT NULL AND
		to_regclass('production_alias_otp_session_proofs') IS NOT NULL AS ready`);
	if (!present.rows[0]?.ready) throw new StagingAliasDatabaseRefused("B5.3A staging migration has not been applied");
	const { clientId, applicationId, tenantId } = config.approval;
	const result = await client.query<{ matches: boolean }>(`SELECT
		(SELECT system_identifier::text FROM pg_control_system()) = $1 AND current_database() = $6 AND current_schema() = $7 AND
		EXISTS (SELECT 1 FROM hapi_environment_marker WHERE singleton AND issuer = $2 AND system_identifier = $1) AND
		EXISTS (SELECT 1 FROM oidc_clients c JOIN applications a ON a.id = c.application_id
			WHERE c.client_id = $3 AND a.id = $4 AND a.tenant_id = $5) AS matches`,
	[config.databaseSystemIdentifier, B5_STAGING_ISSUER, clientId, applicationId, tenantId, config.databaseName, config.databaseSchema]);
	if (result.rows[0]?.matches !== true) {
		throw new StagingAliasDatabaseRefused("B5.3A staging database identity or client registration differs from configuration");
	}
}
