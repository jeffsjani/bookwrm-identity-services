import pg from "pg";
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { PostgresClient, TransactionRunner } from "../src/identity/infrastructure/PostgresInfrastructure.js";
import { rotateEnrollmentClientSecret } from "../scripts/rotate-production-enrollment-client-secret.js";
import { verifyOIDCClientSecret } from "../src/security/OIDCClientSecret.js";

const clientId = "eliteplus-enrollment";
const applicationId = "8dd5d43e-3f2b-4818-83b4-e3eec38f7f44";
const secret = "A".repeat(64);
const databaseTarget = { databaseName: "production", schemaName: "public" };
const postgresUrl = process.env.HAPI_ENROLLMENT_ROTATION_TEST_DATABASE_URL;

function fakeDatabase(status = "suspended", appId = applicationId) {
		const rows = [{
				id: "client-row-id", application_id: appId, client_id: clientId,
				redirect_uris: ["https://eliteplus.life/oidc/callback"], scopes: ["openid", "email"],
				grant_types: ["authorization_code"], response_types: ["code"],
				token_endpoint_auth_method: "client_secret_basic", require_pkce: true,
				status, created_at: "2026-01-01T00:00:00.000Z", updated_at: "2026-01-02T00:00:00.000Z",
				client_secret: "old-secret"
		}, {
				id: "other-client-row", application_id: "other-application", client_id: "other-client",
				redirect_uris: ["https://other.example/callback"], scopes: ["openid"],
				grant_types: ["authorization_code"], response_types: ["code"],
				token_endpoint_auth_method: "client_secret_basic", require_pkce: true,
				status: "suspended", created_at: "2026-01-01T00:00:00.000Z", updated_at: "2026-01-02T00:00:00.000Z",
				client_secret: "other-client-secret"
		}];
		const client: PostgresClient = {
				async query<T extends Record<string, unknown>>(text: string, values: unknown[] = []) {
						if (text.startsWith("SET LOCAL")) return { rows: [] as T[] };
						if (text.startsWith("SELECT current_database()")) {
								return { rows: [{ database_name: "production", schema_name: "public" }] as unknown as T[] };
						}
						if (text.includes("FROM pg_settings")) {
								return { rows: [
										{ name: "log_statement", setting: "none" },
										{ name: "log_min_duration_statement", setting: "-1" },
										{ name: "log_parameter_max_length_on_error", setting: "0" }
								] as unknown as T[] };
						}
						if (text.startsWith("SELECT") && text.includes("WHERE client_id = $1 AND application_id = $2 AND status = 'suspended'")) {
								const row = rows.find(item => item.client_id === values[0] && item.application_id === values[1] && item.status === "suspended");
								return { rows: row ? [{ ...row, client_secret: undefined }] as unknown as T[] : [] };
						}
						if (text.includes("FROM oidc_clients ORDER BY client_id")) {
								return { rows: rows.map(({ client_secret: _secret, ...row }) => ({ ...row })) as unknown as T[] };
						}
						if (text.startsWith("UPDATE oidc_clients")) {
								const row = rows.find(item => item.client_id === values[0] && item.application_id === values[1] && item.status === "suspended");
								if (!row) return { rows: [] as T[] };
								row.client_secret = String(values[2]);
								return { rows: [{ client_id: row.client_id }] as unknown as T[] };
						}
						if (text.startsWith("SELECT client_secret")) {
								const row = rows.find(item => item.client_id === values[0] && item.application_id === values[1]);
								return { rows: row ? [{ client_secret: row.client_secret }] as unknown as T[] : [] };
						}
						throw new Error("Unexpected query");
				}
		};
		return { client, rows };
}

function transaction(client: PostgresClient) {
		return async <T>(operation: (tx: PostgresClient) => Promise<T>): Promise<T> => operation(client);
}

describe("production enrollment client secret rotation", () => {
		it("changes only the suspended target credential and verifies its scrypt hash", async () => {
				const database = fakeDatabase();
				const otherClientBefore = { ...database.rows[1] };
				await rotateEnrollmentClientSecret(secret, databaseTarget, transaction(database.client));
				expect(database.rows[0]).toMatchObject({
						client_id: clientId, application_id: applicationId, status: "suspended",
						redirect_uris: ["https://eliteplus.life/oidc/callback"],
						grant_types: ["authorization_code"], require_pkce: true
				});
				expect(database.rows[0].updated_at).toBe("2026-01-02T00:00:00.000Z");
				expect(database.rows[1]).toEqual(otherClientBefore);
				expect(await verifyOIDCClientSecret(database.rows[0].client_secret, secret)).toBe(true);
		});

		it.each([
				["active client", "active", applicationId],
				["wrong application", "suspended", "00000000-0000-4000-8000-000000000000"]
		])("refuses %s before updating", async (_label, status, appId) => {
				const database = fakeDatabase(status, appId);
				const before = database.rows[0].client_secret;
				await expect(rotateEnrollmentClientSecret(secret, databaseTarget, transaction(database.client))).rejects.toThrow();
				expect(database.rows[0].client_secret).toBe(before);
		});

		it("rejects malformed or non-64-character secret input", async () => {
				const database = fakeDatabase();
				await expect(rotateEnrollmentClientSecret("not-a-generated-secret", databaseTarget,
						transaction(database.client))).rejects.toThrow();
		});
});

const postgresDescribe = postgresUrl ? describe : describe.skip;

postgresDescribe("production enrollment client secret rotation (PostgreSQL)", () => {
		let admin: pg.Pool;
		let pool: pg.Pool;
		let schema: string;
		let rotate: (secretToUse: string, target?: { databaseName: string; schemaName: string }) => Promise<void>;

		const targetForSchema = () => ({ databaseName: "postgres", schemaName: schema });
		const transaction: TransactionRunner = async operation => {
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
		};

		async function seedRows() {
				await pool.query("TRUNCATE oidc_clients");
				await pool.query(`INSERT INTO oidc_clients VALUES
						('10000000-0000-4000-8000-000000000001',$1,$2,'old-target-secret',ARRAY['https://eliteplus.life/oidc/callback'],ARRAY['openid','email'],ARRAY['authorization_code'],ARRAY['code'],'client_secret_basic',true,'suspended','2026-01-01','2026-01-02'),
						('10000000-0000-4000-8000-000000000002','20000000-0000-4000-8000-000000000002','other-client','other-secret',ARRAY['https://other.example/callback'],ARRAY['openid'],ARRAY['authorization_code'],ARRAY['code'],'client_secret_basic',true,'suspended','2026-01-01','2026-01-02')`,
						[applicationId, clientId]);
		}

		async function getCredential(client = pool) {
				return (await client.query<{ client_secret: string }>(
						"SELECT client_secret FROM oidc_clients WHERE client_id = $1 AND application_id = $2", [clientId, applicationId])).rows[0]?.client_secret;
		}

		async function getRegistrationSnapshot() {
				return (await pool.query(`SELECT id, application_id, client_id, redirect_uris, scopes, grant_types,
						response_types, token_endpoint_auth_method, require_pkce, status, created_at, updated_at
						FROM oidc_clients ORDER BY client_id`)).rows;
		}

		beforeAll(async () => {
				admin = new pg.Pool({ connectionString: postgresUrl });
				schema = `rotation_${randomUUID().replaceAll("-", "")}`;
				await admin.query(`CREATE SCHEMA "${schema}"`);
				pool = new pg.Pool({ connectionString: postgresUrl, options: `-c search_path=${schema}` });
				await pool.query(`CREATE TABLE oidc_clients (
						id uuid PRIMARY KEY, application_id uuid NOT NULL, client_id text UNIQUE NOT NULL,
						client_secret text NOT NULL, redirect_uris text[] NOT NULL, scopes text[] NOT NULL,
						grant_types text[] NOT NULL, response_types text[] NOT NULL,
						token_endpoint_auth_method text NOT NULL, require_pkce boolean NOT NULL,
						status text NOT NULL, created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL)`);
				rotate = (secretToUse, target = targetForSchema()) =>
						rotateEnrollmentClientSecret(secretToUse, target, transaction);
		});

		beforeEach(seedRows);

		afterAll(async () => {
				if (pool) await pool.end();
				if (admin && schema) {
						await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
						await admin.end();
				}
		});

		it("rotates exactly one credential and preserves all registration fields and clients", async () => {
				const before = await getRegistrationSnapshot();
				const otherBefore = (await pool.query("SELECT * FROM oidc_clients WHERE client_id = 'other-client'")).rows;
				await rotate("C".repeat(64));
				expect(await getRegistrationSnapshot()).toEqual(before);
				expect((await pool.query("SELECT * FROM oidc_clients WHERE client_id = 'other-client'")).rows).toEqual(otherBefore);
				expect(await verifyOIDCClientSecret(await getCredential() ?? "", "C".repeat(64))).toBe(true);
		});

		it("does not block on a lock held by another client", async () => {
				const blocker = await pool.connect();
				try {
						await blocker.query("BEGIN");
						await blocker.query("SELECT 1 FROM oidc_clients WHERE client_id = 'other-client' FOR UPDATE");
						await rotate("D".repeat(64));
				} finally {
						try { await blocker.query("ROLLBACK"); } finally { blocker.release(); }
				}
				expect(await verifyOIDCClientSecret(await getCredential() ?? "", "D".repeat(64))).toBe(true);
		});

		it("times out within the lock bound on a target-row lock and rolls back", async () => {
				const blocker = await pool.connect();
				const startedAt = Date.now();
				try {
						await blocker.query("BEGIN");
						await blocker.query("SELECT 1 FROM oidc_clients WHERE client_id = $1 FOR UPDATE", [clientId]);
						await expect(rotate("E".repeat(64))).rejects.toMatchObject({ code: "55P03" });
				} finally {
						try { await blocker.query("ROLLBACK"); } finally { blocker.release(); }
				}
				expect(Date.now() - startedAt).toBeLessThan(4000);
				expect(await getCredential()).toBe("old-target-secret");
		});

		it.each([
				["client", "UPDATE oidc_clients SET client_id = 'other-id' WHERE client_id = $1"],
				["application", "UPDATE oidc_clients SET application_id = '20000000-0000-4000-8000-000000000002' WHERE client_id = $1"],
				["status", "UPDATE oidc_clients SET status = 'active' WHERE client_id = $1"]
		])("refuses an incorrect target %s without changing its credential", async (_kind, update) => {
				await pool.query(update, [clientId]);
				await expect(rotate("F".repeat(64))).rejects.toThrow();
				expect((await pool.query("SELECT client_secret FROM oidc_clients WHERE id = '10000000-0000-4000-8000-000000000001'")).rows[0].client_secret)
						.toBe("old-target-secret");
		});

		it("fails closed on database or schema mismatch", async () => {
				await expect(rotate("G".repeat(64), { databaseName: "wrong", schemaName: schema })).rejects.toThrow();
				await expect(rotate("H".repeat(64), { databaseName: "postgres", schemaName: "wrong" })).rejects.toThrow();
				expect(await getCredential()).toBe("old-target-secret");
		});

		it("rolls back a simulated failure after the update", async () => {
				const before = (await pool.query("SELECT * FROM oidc_clients ORDER BY client_id")).rows;
				const failAfterRotation: TransactionRunner = operation => transaction(async client => {
						await operation(client);
						throw new Error("synthetic failure after update");
				});
				await expect(rotateEnrollmentClientSecret("I".repeat(64), targetForSchema(), failAfterRotation))
						.rejects.toThrow("synthetic failure after update");
				expect(await getCredential()).toBe("old-target-secret");
				expect((await pool.query("SELECT * FROM oidc_clients ORDER BY client_id")).rows).toEqual(before);
		});
});