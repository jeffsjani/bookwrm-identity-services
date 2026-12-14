#!/usr/bin/env node
import pg from "pg";

// HAPI ID B5.3A staging-only migration. Requires `npm run build`. Plan-only unless --execute; the SQL
// itself refuses unless the database system identifier, issuer and HAPI staging fingerprint all match.
const STAGING_ISSUER = "https://id-staging.hapiinc.com";
const env = process.env;
const execute = process.argv.includes("--execute");
if (process.argv.length > 3 || (process.argv.length === 3 && !execute)) throw new Error("usage: migrate-b53a-staging-alias.mjs [--execute]");
const databaseSystemIdentifier = env.HAPI_B5_STAGING_DATABASE_SYSTEM_IDENTIFIER?.trim() ?? "";
const databaseName = env.HAPI_B5_STAGING_DATABASE_NAME ?? "";
const databaseSchema = env.HAPI_B5_STAGING_DATABASE_SCHEMA ?? "";
if (!execute) {
	console.log(JSON.stringify({ action: "plan-only", issuer: STAGING_ISSUER,
		creates: ["hapi_environment_marker", "staging_alias_challenges", "B5.2A verified-alias tables (idempotent)"],
		alters: ["verification_challenges_purpose_check (+PRODUCTION_ALIAS, additive)"] }, null, 2));
	console.log("No database changes made.");
	process.exit(0);
}
if (env.HAPI_B53A_STAGING_MIGRATION_ACKNOWLEDGED !== "true" || env.OIDC_ISSUER !== STAGING_ISSUER ||
	!/^[1-9][0-9]{0,19}$/.test(databaseSystemIdentifier) || !/^[a-z_][a-z0-9_]{0,62}$/.test(databaseName) ||
	!/^[a-z_][a-z0-9_]{0,62}$/.test(databaseSchema)) {
	throw new Error("Execution refused: requires staging acknowledgment, issuer, system identifier, database name and schema");
}
const { applyStagingAliasMigration } = await import("../dist/identity/verifiedAlias/StagingAliasMigration.js");
const pool = new pg.Pool({ connectionString: env.DATABASE_URL, max: 1 });
try {
	await applyStagingAliasMigration(pool, { issuer: STAGING_ISSUER, databaseSystemIdentifier, databaseName, databaseSchema });
	console.log(JSON.stringify({ action: "migrated", issuer: STAGING_ISSUER }));
} finally {
	await pool.end();
}
