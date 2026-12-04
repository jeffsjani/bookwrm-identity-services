import { fileURLToPath } from "node:url";
import { Pool } from "pg";
import { withPostgresTransaction, type PostgresClient, type TransactionRunner } from "../src/identity/infrastructure/PostgresInfrastructure.js";
import { hashOIDCClientSecret, isHashedOIDCClientSecret, verifyOIDCClientSecret } from "../src/security/OIDCClientSecret.js";

const CLIENT_ID = "eliteplus-enrollment";
const APPLICATION_ID = "8dd5d43e-3f2b-4818-83b4-e3eec38f7f44";
const APPROVAL_VARIABLE = "HAPI_ENROLLMENT_SECRET_ROTATION_APPROVED";
const ISSUER = "https://id.hapiinc.com";

type ClientSnapshot = {
		id: string;
		application_id: string;
		client_id: string;
		redirect_uris: string[];
		scopes: string[];
		grant_types: string[];
		response_types: string[];
		token_endpoint_auth_method: string;
		require_pkce: boolean;
		status: string;
		created_at: Date | string;
		updated_at: Date | string;
};

type DatabaseTarget = { databaseName: string; schemaName: string };

const snapshotQuery = `SELECT id, application_id, client_id, redirect_uris, scopes, grant_types,
		response_types, token_endpoint_auth_method, require_pkce, status, created_at, updated_at
	FROM oidc_clients ORDER BY client_id`;

function registrationFields(row: ClientSnapshot): unknown[] {
		return [row.id, row.application_id, row.client_id, row.redirect_uris, row.scopes, row.grant_types,
				row.response_types, row.token_endpoint_auth_method, row.require_pkce, row.status, row.created_at, row.updated_at];
}

function assertClientShape(row: ClientSnapshot | undefined): asserts row is ClientSnapshot {
		if (!row || row.application_id !== APPLICATION_ID || row.client_id !== CLIENT_ID || row.status !== "suspended" ||
				!(["client_secret_basic", "client_secret_post"].includes(row.token_endpoint_auth_method)) ||
				row.require_pkce !== true || !row.grant_types.includes("authorization_code") || !row.response_types.includes("code")) {
				throw new Error("Target client is missing, not suspended, or does not match the confidential Authorization Code + PKCE profile");
		}
}

export async function rotateEnrollmentClientSecret(secret: string, target: DatabaseTarget,
		runTransaction: TransactionRunner = withPostgresTransaction): Promise<void> {
		if (!/^[A-Za-z0-9_-]{64}$/.test(secret)) throw new Error("Secret must be a 48-byte base64url value");
		const replacementHash = await hashOIDCClientSecret(secret);

		await runTransaction(async client => {
				await client.query("SET LOCAL lock_timeout = '1s'");
				await client.query("SET LOCAL statement_timeout = '8s'");
				const context = await client.query<{ database_name: string; schema_name: string }>(
						"SELECT current_database() AS database_name, current_schema() AS schema_name");
				if (context.rows.length !== 1 || context.rows[0].database_name !== target.databaseName ||
						context.rows[0].schema_name !== target.schemaName) {
						throw new Error("Connected database or schema differs from the approved production target");
				}
				const logging = await client.query<{ name: string; setting: string }>(
						`SELECT name, setting FROM pg_settings
						 WHERE name IN ('log_statement', 'log_min_duration_statement', 'log_parameter_max_length_on_error')`);
				for (const { name, setting } of logging.rows) {
						if ((name === "log_statement" && setting !== "none") ||
								(name === "log_min_duration_statement" && setting !== "-1") ||
								(name === "log_parameter_max_length_on_error" && setting !== "0")) {
								throw new Error("Database logging configuration may retain rotation credential material");
						}
				}
				const lockedTarget = await client.query<ClientSnapshot>(
						`SELECT id, application_id, client_id, redirect_uris, scopes, grant_types,
								response_types, token_endpoint_auth_method, require_pkce, status, created_at, updated_at
						 FROM oidc_clients
						 WHERE client_id = $1 AND application_id = $2 AND status = 'suspended'
						 FOR UPDATE`, [CLIENT_ID, APPLICATION_ID]);
				if (lockedTarget.rows.length !== 1) throw new Error("Expected exactly one suspended client for the approved application");
				assertClientShape(lockedTarget.rows[0]);
				const before = (await client.query<ClientSnapshot>(snapshotQuery)).rows;
				const targetMatches = before.filter(row => row.client_id === CLIENT_ID);
				if (targetMatches.length !== 1) throw new Error("Expected exactly one target client");
				assertClientShape(targetMatches[0]);

				const updated = await client.query<{ client_id: string }>(
						`UPDATE oidc_clients SET client_secret = $3
						 WHERE client_id = $1 AND application_id = $2 AND status = 'suspended'
						 AND token_endpoint_auth_method IN ('client_secret_basic', 'client_secret_post')
						 AND require_pkce IS TRUE RETURNING client_id`,
						[CLIENT_ID, APPLICATION_ID, replacementHash]);
				if (updated.rows.length !== 1 || updated.rows[0].client_id !== CLIENT_ID) {
						throw new Error("Guarded update did not affect exactly the suspended target client");
				}

				const stored = await client.query<{ client_secret: string }>(
						"SELECT client_secret FROM oidc_clients WHERE client_id = $1 AND application_id = $2",
						[CLIENT_ID, APPLICATION_ID]);
				if (stored.rows.length !== 1 || !isHashedOIDCClientSecret(stored.rows[0].client_secret) ||
						!(await verifyOIDCClientSecret(stored.rows[0].client_secret, secret))) {
						throw new Error("Stored credential hash failed local verification");
				}

				const after = (await client.query<ClientSnapshot>(snapshotQuery)).rows;
				if (before.length !== after.length) throw new Error("OAuth client count changed during rotation");
				for (let index = 0; index < before.length; index++) {
						const beforeRow = before[index];
						const afterRow = after[index];
						if (JSON.stringify(registrationFields(beforeRow)) !== JSON.stringify(registrationFields(afterRow))) {
							throw new Error("OAuth registration metadata changed outside the target secret update");
						}
				}
		});
}

async function readSecretFromStdin(): Promise<string> {
		if (process.stdin.isTTY) throw new Error("Provide the secret through the approved secret manager's non-echoing stdin integration");
		const chunks: Buffer[] = [];
		let length = 0;
		for await (const chunk of process.stdin) {
				const value = Buffer.from(chunk);
				length += value.length;
				if (length > 128) throw new Error("Invalid secret input");
				chunks.push(value);
		}
		const input = Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
		if (!/^[A-Za-z0-9_-]{64}$/.test(input)) throw new Error("Invalid secret input");
		return input;
}

function assertProductionTarget(env: NodeJS.ProcessEnv): DatabaseTarget {
		if (env[APPROVAL_VARIABLE] !== "true" || env.OIDC_ISSUER !== ISSUER || env.PGOPTIONS) {
				throw new Error("Explicit production approval, exact issuer, and clean PGOPTIONS are required");
		}
		const rawUrl = env.DATABASE_URL;
		const approvedHost = env.HAPI_ENROLLMENT_ROTATION_DB_HOST;
		const approvedPort = env.HAPI_ENROLLMENT_ROTATION_DB_PORT;
		const approvedName = env.HAPI_ENROLLMENT_ROTATION_DB_NAME;
		const approvedSchema = env.HAPI_ENROLLMENT_ROTATION_DB_SCHEMA;
		if (!rawUrl || !approvedHost || !approvedPort || !approvedName || !approvedSchema) {
				throw new Error("Approved production database target is incomplete");
		}
		const url = new URL(rawUrl);
		const databaseName = decodeURIComponent(url.pathname.slice(1));
		if (url.hostname !== approvedHost || url.port !== approvedPort || databaseName !== approvedName ||
				!(["require", "verify-full"].includes(url.searchParams.get("sslmode") ?? ""))) {
				throw new Error("DATABASE_URL does not match the explicitly approved TLS production target");
		}
		return { databaseName: approvedName, schemaName: approvedSchema };
}

async function main(): Promise<void> {
		if (process.argv.length !== 2) throw new Error("No command-line arguments are accepted");
		const target = assertProductionTarget(process.env);
		const secret = await readSecretFromStdin();
		const pool = new Pool({ connectionString: process.env.DATABASE_URL });
		try {
				await rotateEnrollmentClientSecret(secret, target, async operation => {
						const client = await pool.connect();
						try {
								await client.query("BEGIN");
								const result = await operation(client);
								await client.query("COMMIT");
								return result;
						} catch (error) {
								try { await client.query("ROLLBACK"); } catch { /* Preserve the original failure. */ }
								throw error;
						} finally {
								client.release();
						}
				});
		} finally {
				await pool.end();
		}
		process.stdout.write("Secret rotation completed and verified; client remains suspended.\n");
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
		main().catch(() => {
				process.stderr.write("Rotation failed; transaction rolled back where possible. Inspect target state securely.\n");
				process.exitCode = 1;
		});
}