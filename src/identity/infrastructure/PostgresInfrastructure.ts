import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import pg from "pg";

import { configuration } from "../../config/ConfigurationService.js";

const { Pool } = pg;

export interface PostgresClient {
		query<T extends Record<string, unknown> = Record<string, unknown>>(
				text: string,
				values?: unknown[]
		): Promise<{ rows: T[] }>;
}

let pool: pg.Pool | undefined;

// Current Identity Registry schema version (Task 3, Sprint 5.1; bumped by HAPI ID V2-B, V2-C).
export const CURRENT_SCHEMA_VERSION = "1.4.0";
export const SCHEMA_INSTALL_VERSION = "1.5.1";
export const CURRENT_SCHEMA_DESCRIPTION = "Passkey display names (V2-E)";
export const B3_TRIGGER_REPAIR_DESCRIPTION = "B3 account-link trigger security hardening";
const PASSKEY_SCHEMA_VERSION = "1.3.0";
const PASSKEY_SCHEMA_DESCRIPTION = "Passkey credential enrollment (V2-E)";
const V2C_SCHEMA_VERSION = "1.2.0";
const V2C_SCHEMA_DESCRIPTION = "Persistent HAPI sessions and refresh-token families (V2-C)";
const V2B_SCHEMA_VERSION = "1.1.0";
const V2B_SCHEMA_DESCRIPTION = "Universal identity federation foundation (V2-B)";
const V150_SCHEMA_VERSION = "1.5.0";
const V150_SCHEMA_DESCRIPTION = "Passkey display names (V2-E)";
const INITIAL_SCHEMA_VERSION = "1.0.0";
const INITIAL_SCHEMA_DESCRIPTION = "Initial Identity Registry";
const IDENTITY_SCHEMA_MIGRATIONS = [
		[INITIAL_SCHEMA_VERSION, INITIAL_SCHEMA_DESCRIPTION],
		[V2B_SCHEMA_VERSION, V2B_SCHEMA_DESCRIPTION],
		[V2C_SCHEMA_VERSION, V2C_SCHEMA_DESCRIPTION],
		[PASSKEY_SCHEMA_VERSION, PASSKEY_SCHEMA_DESCRIPTION],
		[CURRENT_SCHEMA_VERSION, CURRENT_SCHEMA_DESCRIPTION],
		[V150_SCHEMA_VERSION, V150_SCHEMA_DESCRIPTION],
		[SCHEMA_INSTALL_VERSION, B3_TRIGGER_REPAIR_DESCRIPTION]
] as const;

const REQUIRED_UNVERSIONED_TABLES = [
		"registration_evidence", "identity_registration_audit",
		"hapi_face_enrollment_bindings", "hapi_face_authentication_consents", "authenticator_enrollment_audit"
];
const EMAIL_TABLES = [
		"verification_challenges", "verification_delivery_events", "email_verification_audit",
		"email_authentication_results", "email_authentication_audit"
];

export type SchemaVersionInfo = {
		schemaVersion: string | null;
		migrationStatus: "current" | "pending" | "unknown";
};

function buildPool(): pg.Pool {
		const connectionString = configuration.require("DATABASE_URL");
		return new Pool({ connectionString });
}

export function getPostgresPool(): PostgresClient {
		if (!pool) {
				pool = buildPool();
		}

		return pool;
}

// Idempotent Identity Registry migration; callers can supply a transaction client.
export async function ensureIdentitySchema(client: PostgresClient = getPostgresPool()): Promise<void> {
		const schemaDirectory = join(dirname(fileURLToPath(import.meta.url)), "..");
		// Ordered, additive-only DDL files; each must remain individually idempotent.
		// schema-sessions.sql precedes schema-refresh.sql: refresh_token_families references hapi_sessions.
		for (const file of ["schema.sql", "schema-federation.sql", "schema-sessions.sql", "schema-refresh.sql", "schema-passkeys.sql", "schema-b3-trigger.sql"]) {
				const ddl = readFileSync(join(schemaDirectory, file), "utf8");
				await client.query(ddl);
		}

		// Record each version exactly once; never duplicated on subsequent startups.
		for (const [version, description] of IDENTITY_SCHEMA_MIGRATIONS) {
				await client.query(
						`INSERT INTO schema_migrations (version, description, applied_at)
						 VALUES ($1, $2, $3)
						 ON CONFLICT (version) DO NOTHING`,
						[version, description, new Date()]
				);
		}

}

export async function getMissingRequiredSchema(
		emailConfigured: boolean,
		client: PostgresClient = getPostgresPool()
): Promise<{ versions: string[]; tables: string[] }> {
		const versions = IDENTITY_SCHEMA_MIGRATIONS.map(([version]) => version);
		const tables = emailConfigured ? [...REQUIRED_UNVERSIONED_TABLES, ...EMAIL_TABLES] : REQUIRED_UNVERSIONED_TABLES;
		const [applied, present] = await Promise.all([
				client.query<{ version: string }>(
						"SELECT version FROM schema_migrations WHERE version = ANY($1::text[]) AND applied_at IS NOT NULL",
						[versions]
				),
				client.query<{ name: string }>(
						`SELECT name FROM unnest($1::text[]) AS names(name)
						 WHERE EXISTS (SELECT 1 FROM pg_class
						 WHERE oid = to_regclass(format('%I.%I', current_schema(), name)) AND relkind IN ('r', 'p'))`,
						[tables]
				)
		]);
		const appliedVersions = new Set(applied.rows.map(row => row.version));
		const presentTables = new Set(present.rows.map(row => row.name));
		return {
				versions: versions.filter(version => !appliedVersions.has(version)),
				tables: tables.filter(table => !presentTables.has(table))
		};
}

// Read-only for health reporting (Task 4); never mutates schema_migrations.
export async function getSchemaVersionInfo(client: PostgresClient = getPostgresPool()): Promise<SchemaVersionInfo> {
		const result = await client.query<{ version: string }>(
				`SELECT version FROM schema_migrations ORDER BY applied_at DESC, version DESC LIMIT 1`
		);

		const latestVersion = result.rows[0]?.version ?? null;
		if (!latestVersion) {
				return { schemaVersion: null, migrationStatus: "unknown" };
		}

		return {
				schemaVersion: latestVersion,
				migrationStatus: [CURRENT_SCHEMA_VERSION, "1.5.0", SCHEMA_INSTALL_VERSION].includes(latestVersion) ? "current" : "pending"
		};
}

// Runs fn inside a single BEGIN/COMMIT transaction on one dedicated connection. Required by
// operations whose invariants cannot be expressed in a single statement (e.g. V2-B account
// linking: lock subject row -> validate -> mutate -> audit, all-or-nothing).
export type TransactionRunner = <T>(fn: (client: PostgresClient) => Promise<T>) => Promise<T>;

export async function withPostgresTransaction<T>(
		fn: (client: PostgresClient) => Promise<T>,
		transactionPool?: pg.Pool,
		limits?: { acquisitionTimeoutMs: number; queryTimeoutMs: number }
): Promise<T> {
		if (!transactionPool) {
				getPostgresPool();
				transactionPool = pool as pg.Pool;
		}
		const connection = transactionPool.connect();
		const client = limits ? await new Promise<pg.PoolClient>((resolve, reject) => {
				let timedOut = false;
				const timer = setTimeout(() => {
						timedOut = true;
						reject(new Error("PostgreSQL connection acquisition timed out"));
				}, limits.acquisitionTimeoutMs);
				connection.then(value => {
						if (timedOut) value.release();
						else { clearTimeout(timer); resolve(value); }
				}, error => { clearTimeout(timer); if (!timedOut) reject(error); });
		}) : await connection;
		const query = async <R extends Record<string, unknown> = Record<string, unknown>>(text: string, values?: unknown[]) => {
				if (!limits) return client.query<R>(text, values);
				const config = { text, values, query_timeout: limits.queryTimeoutMs };
				return client.query<R>(config);
		};
		const transaction: PostgresClient = { query };
		let discard = false;
		try {
				await query("BEGIN");
				const result = await fn(transaction);
				await query("COMMIT");
				return result;
		} catch (error) {
				try {
						await query("ROLLBACK");
				} catch {
						discard = true;
				}
				throw error;
		} finally {
				client.release(discard);
		}
}

export async function closePostgresPool(): Promise<void> {
		if (pool) {
				await pool.end();
				pool = undefined;
		}
}
