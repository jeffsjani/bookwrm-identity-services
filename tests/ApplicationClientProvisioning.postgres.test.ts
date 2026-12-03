import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import pg from "pg";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { verifyOIDCClientSecret } from "../src/security/OIDCClientSecret.js";
import { activateClient, provisionApplicationClient } from "../scripts/application-client-provisioning.mjs";

const databaseUrl = process.env.HAPI_APPCLIENT_TEST_DATABASE_URL;
const tenantId = "0b8f7d52-3f1c-4c1e-9b7a-2f6a1d0e5c11";
const applicationId = "5d9e2a46-8a3b-4f7c-8e21-7c4b9a0d3f66";
const secret = "B".repeat(64);
const callback = "https://app.base44.com/api/apps/6a89a92c780c9ffa5ba886bc/auth/sso/callback";

const sandboxAppId = "7a1c9e42-5b3d-4e8f-9a10-2c6d8b4f1e33";
const sandboxCallback = "https://app.base44.com/api/apps/6b0f0f1bb6e7a0bee2a8a8d5/auth/sso/callback";
const enrollmentAppId = "45fe331e-88b6-44d0-8389-05d74848f4e3";
const enrollmentCallback = "https://eliteplus.life/api/hapi-id/callback";

function cliPlan(profile?: string, appId = applicationId) {
	const run = spawnSync(process.execPath, ["scripts/provision-eliteplus-web.mjs", ...(profile ? ["--profile", profile] : []),
		"--tenant-id", tenantId, "--application-id", appId],
		{ encoding: "utf8", env: { PATH: process.env.PATH, HOME: process.env.HOME } });
	expect(run.status).toBe(0);
	return JSON.parse(run.stdout.split("\nNo database changes made.")[0]).plan;
}

it("plans the enrollment client with the approved tenant, distinct application, and fixed security settings", () => {
	const enrollment = cliPlan("eliteplus-enrollment", enrollmentAppId);
	expect(enrollment.tenant).toMatchObject({ id: tenantId, slug: "eliteplus-sports" });
	expect(enrollment.application).toMatchObject({ id: enrollmentAppId, slug: "eliteplus-enrollment", applicationKey: "ELITEPLUS_ENROLLMENT" });
	expect(enrollment.client).toMatchObject({ clientId: "eliteplus-enrollment", redirectUris: [enrollmentCallback],
		grantTypes: ["authorization_code"], responseTypes: ["code"], scopes: ["openid", "email", "profile"],
		authMethod: "client_secret_basic", requirePkce: true, initialStatus: "suspended" });
	expect(enrollment.application.id).not.toBe(sandboxAppId);
});

describe.skipIf(!databaseUrl)("eliteplus-web provisioning on disposable PostgreSQL", () => {
	const schema = `app_${randomUUID().replaceAll("-", "")}`;
	let admin: pg.Client;
	let db: pg.Client;
	let dbName: string;
	let plan: ReturnType<typeof cliPlan>;
	const run = (p = plan, s = secret) => provisionApplicationClient(db, p, s, dbName, schema);
	const count = async (table: string) => Number((await db.query(`SELECT count(*) FROM ${table}`)).rows[0].count);

	beforeAll(async () => {
		const url = new URL(databaseUrl!);
		dbName = decodeURIComponent(url.pathname.slice(1));
		if (!["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) || !dbName.startsWith("hapi_disposable_") || url.search || process.env.PGOPTIONS) {
			throw new Error("Tests require a loopback-only database named hapi_disposable_*");
		}
		plan = cliPlan();
		admin = new pg.Client({ connectionString: databaseUrl });
		await admin.connect();
		await admin.query(`CREATE SCHEMA ${schema}`);
		db = new pg.Client({ connectionString: databaseUrl, options: `-c search_path=${schema}` });
		await db.connect();
		await db.query(readFileSync(new URL("../src/identity/schema.sql", import.meta.url), "utf8"));
	});
	afterEach(async () => {
		await db.query("DROP TRIGGER IF EXISTS fail_client ON oidc_clients");
		await db.query("DROP FUNCTION IF EXISTS fail_client()");
		await db.query("TRUNCATE oidc_clients, applications, tenants CASCADE");
	});
	afterAll(async () => {
		await db?.end();
		if (admin) { await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`); await admin.end(); }
	});

	const clientRow = async () => (await db.query("SELECT * FROM oidc_clients WHERE client_id='eliteplus-web'")).rows[0];

	it("creates the tenant, application and client with the client SUSPENDED and a hashed secret", async () => {
		expect(await run()).toEqual({ action: "created", clientId: "eliteplus-web", status: "suspended" });
		const row = await clientRow();
		expect(row).toMatchObject({ application_id: applicationId, redirect_uris: [callback], scopes: ["openid", "email", "profile"],
			grant_types: ["authorization_code"], response_types: ["code"], token_endpoint_auth_method: "client_secret_basic",
			require_pkce: true, status: "suspended" });
		expect(row.client_secret).not.toContain(secret);
		expect(await verifyOIDCClientSecret(row.client_secret, secret)).toBe(true);
		expect(await verifyOIDCClientSecret(row.client_secret, "C".repeat(64))).toBe(false);
		expect([await count("tenants"), await count("applications"), await count("oidc_clients")]).toEqual([1, 1, 1]);
	});

	it("the CLI plan pins the single approved Base44 callback and offers no override", () => {
		expect(plan.client.redirectUris).toEqual([callback]);
		const run = spawnSync(process.execPath, ["scripts/provision-eliteplus-web.mjs", "--tenant-id", tenantId, "--application-id", applicationId,
			"--redirect-uri", "https://evil.example/cb"], { encoding: "utf8", env: { PATH: process.env.PATH } });
		expect(run.status).not.toBe(0);
	});

	it("never inserts an active client, even when the plan asks for it (regression for the pilot provisioner)", async () => {
		await run({ ...plan, client: { ...plan.client, initialStatus: "active", status: "active" } });
		expect((await clientRow()).status).toBe("suspended");
		const source = readFileSync(new URL("../scripts/application-client-provisioning.mjs", import.meta.url), "utf8");
		const insert = source.slice(source.indexOf("INSERT INTO oidc_clients"), source.indexOf("INSERT INTO oidc_clients") + 400);
		expect(insert).toContain("'suspended'");
		expect(insert).not.toContain("'active'");
		expect(source.match(/UPDATE oidc_clients/g)).toHaveLength(1); // only the guarded activation updates a client row
	});

	it("is idempotent and never changes an existing client's status", async () => {
		await run();
		expect((await run()).action).toBe("unchanged");
		expect([await count("tenants"), await count("applications"), await count("oidc_clients")]).toEqual([1, 1, 1]);
		await activateClient(db, { clientId: "eliteplus-web", applicationId }, dbName, schema);
		expect(await run()).toEqual({ action: "unchanged", clientId: "eliteplus-web", status: "active" });
		expect((await clientRow()).status).toBe("active");
	});

	it.each([
		["non-HTTPS redirect URI", (p: typeof plan) => ({ ...p, client: { ...p.client, redirectUris: ["http://evil.example/cb"] } })],
		["wildcard redirect URI", (p: typeof plan) => ({ ...p, client: { ...p.client, redirectUris: ["https://*.example/cb"] } })],
		["redirect URI with fragment", (p: typeof plan) => ({ ...p, client: { ...p.client, redirectUris: [callback + "#x"] } })],
		["extra redirect URI", (p: typeof plan) => ({ ...p, client: { ...p.client, redirectUris: [...p.client.redirectUris, "https://x.example/cb"] } })],
		["refresh grant", (p: typeof plan) => ({ ...p, client: { ...p.client, grantTypes: ["authorization_code", "refresh_token"] } })],
		["public client", (p: typeof plan) => ({ ...p, client: { ...p.client, authMethod: "none" } })],
		["PKCE disabled", (p: typeof plan) => ({ ...p, client: { ...p.client, requirePkce: false } })],
		["non-UUID application id", (p: typeof plan) => ({ ...p, application: { ...p.application, id: "not-a-uuid" } })]
	])("refuses an invalid plan before touching the database: %s", async (_name, mutate) => {
		await expect(run(mutate(plan) as typeof plan)).rejects.toThrow();
		expect([await count("tenants"), await count("applications"), await count("oidc_clients")]).toEqual([0, 0, 0]);
	});

	it("refuses conflicting existing records and leaves them untouched", async () => {
		await run();
		await expect(run(plan, "D".repeat(64))).rejects.toThrow(/credential differs/);
		await db.query("UPDATE oidc_clients SET redirect_uris=ARRAY['https://other.example/cb'] WHERE client_id='eliteplus-web'");
		await expect(run()).rejects.toThrow(/differs/);
		await db.query("UPDATE oidc_clients SET redirect_uris=$1", [[callback]]);
		await db.query("UPDATE applications SET name='Renamed'");
		await expect(run()).rejects.toThrow(/application differs/);
		await db.query("UPDATE applications SET name='Elite+ Sports'");
		await expect(run({ ...plan, application: { ...plan.application, id: randomUUID() } })).rejects.toThrow(/multiple application|differs/);
		await expect(run({ ...plan, tenant: { ...plan.tenant, id: randomUUID() } })).rejects.toThrow(/tenant/);
		expect([await count("tenants"), await count("applications"), await count("oidc_clients")]).toEqual([1, 1, 1]);
	});

	it("refuses a client id already owned by another application", async () => {
		await run();
		const otherApp = randomUUID();
		await db.query(`INSERT INTO applications (id, tenant_id, name, slug, status, created_at, updated_at, application_key)
			VALUES ($1,$2,'Other','other','active',now(),now(),'OTHER')`, [otherApp, tenantId]);
		await db.query("UPDATE oidc_clients SET application_id=$1", [otherApp]);
		await expect(run()).rejects.toThrow(/differs/);
	});

	it("rolls back everything when the client insert fails", async () => {
		await db.query(`CREATE FUNCTION fail_client() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'boom'; END $$`);
		await db.query("CREATE TRIGGER fail_client BEFORE INSERT ON oidc_clients FOR EACH ROW EXECUTE FUNCTION fail_client()");
		await expect(run()).rejects.toThrow(/not confirmed/);
		expect([await count("tenants"), await count("applications"), await count("oidc_clients")]).toEqual([0, 0, 0]);
	});

	it("refuses to run against a different database or schema than the approved target", async () => {
		await expect(provisionApplicationClient(db, plan, secret, "some_other_db", schema)).rejects.toThrow(/approved target/);
		await expect(provisionApplicationClient(db, plan, secret, dbName, "public")).rejects.toThrow(/approved target/);
		expect(await count("tenants")).toBe(0);
	});

	it("activation is a separate, single-row, guarded operation that leaves other clients untouched", async () => {
		await run();
		await db.query(`INSERT INTO oidc_clients (id, application_id, client_id, client_secret, redirect_uris, scopes, grant_types, response_types, token_endpoint_auth_method, require_pkce, created_at, updated_at, status)
			VALUES (gen_random_uuid(), $1, 'unrelated', 'x', ARRAY['https://u.example/cb'], ARRAY['openid'], ARRAY['authorization_code'], ARRAY['code'], 'client_secret_basic', true, now(), now(), 'suspended')`, [applicationId]);
		await expect(activateClient(db, { clientId: "eliteplus-web", applicationId: randomUUID() }, dbName, schema)).rejects.toThrow(/exactly one suspended/);
		await expect(activateClient(db, { clientId: "eliteplus-web", applicationId }, "wrong_db", schema)).rejects.toThrow(/approved target/);
		expect((await clientRow()).status).toBe("suspended");
		expect(await activateClient(db, { clientId: "eliteplus-web", applicationId }, dbName, schema)).toEqual({ action: "activated", clientId: "eliteplus-web" });
		expect((await clientRow()).status).toBe("active");
		expect((await db.query("SELECT status FROM oidc_clients WHERE client_id='unrelated'")).rows[0].status).toBe("suspended");
		await expect(activateClient(db, { clientId: "eliteplus-web", applicationId }, dbName, schema)).rejects.toThrow(/exactly one suspended/);
	});

	describe("sandbox profile eliteplus-sso-sandbox", () => {
		it("is pinned to the sandbox callback, suspended, and offers no override or unknown profile", () => {
			const sandbox = cliPlan("eliteplus-sso-sandbox", sandboxAppId);
			expect(sandbox.client).toMatchObject({ clientId: "eliteplus-sso-sandbox", redirectUris: [sandboxCallback], grantTypes: ["authorization_code"],
				scopes: ["openid", "email", "profile"], authMethod: "client_secret_basic", requirePkce: true, initialStatus: "suspended" });
			expect(sandbox.application).toMatchObject({ slug: "eliteplus-sso-sandbox", applicationKey: "ELITEPLUS_SSO_SANDBOX" });
			expect(sandbox.tenant.slug).toBe("eliteplus-sports");
			const bad = spawnSync(process.execPath, ["scripts/provision-eliteplus-web.mjs", "--profile", "nope", "--tenant-id", tenantId, "--application-id", sandboxAppId],
				{ encoding: "utf8", env: { PATH: process.env.PATH } });
			expect(bad.status).not.toBe(0);
		});

		it("creates enrollment alongside existing clients without changing them and rejects conflicts", async () => {
			const sandbox = cliPlan("eliteplus-sso-sandbox", sandboxAppId);
			const enrollment = cliPlan("eliteplus-enrollment", enrollmentAppId);
			await run();
			await run(sandbox, "E".repeat(64));
			const before = (await db.query("SELECT * FROM oidc_clients ORDER BY client_id")).rows;
			expect(await run(enrollment, "F".repeat(64))).toEqual({ action: "created", clientId: "eliteplus-enrollment", status: "suspended" });
			const row = (await db.query("SELECT * FROM oidc_clients WHERE client_id=$1", [enrollment.client.clientId])).rows[0];
			expect(row).toMatchObject({ application_id: enrollmentAppId, redirect_uris: [enrollmentCallback],
				scopes: ["openid", "email", "profile"], grant_types: ["authorization_code"], response_types: ["code"],
				token_endpoint_auth_method: "client_secret_basic", require_pkce: true, status: "suspended" });
			expect((await db.query("SELECT tenant_id FROM applications WHERE id=$1", [enrollmentAppId])).rows[0].tenant_id).toBe(tenantId);
			expect((await db.query("SELECT * FROM oidc_clients WHERE client_id <> $1 ORDER BY client_id", [enrollment.client.clientId])).rows).toEqual(before);
			await expect(run(enrollment, "G".repeat(64))).rejects.toThrow(/credential differs/);
			await expect(run({ ...enrollment, application: { ...enrollment.application, id: randomUUID() } }, "F".repeat(64))).rejects.toThrow(/application differs/);
			expect([await count("tenants"), await count("applications"), await count("oidc_clients")]).toEqual([1, 3, 3]);
		});

		it("coexists with eliteplus-web in one tenant without modifying it, and activates independently", async () => {
			const sandbox = cliPlan("eliteplus-sso-sandbox", sandboxAppId);
			await run();
			const before = await clientRow();
			expect(await run(sandbox, "E".repeat(64))).toEqual({ action: "created", clientId: "eliteplus-sso-sandbox", status: "suspended" });
			expect([await count("tenants"), await count("applications"), await count("oidc_clients")]).toEqual([1, 2, 2]);
			expect(await clientRow()).toEqual(before);
			expect((await run(sandbox, "E".repeat(64))).action).toBe("unchanged");
			await expect(run(sandbox, secret)).rejects.toThrow(/credential differs/);
			await expect(run({ ...sandbox, client: { ...sandbox.client, redirectUris: [callback] } }, "E".repeat(64))).rejects.toThrow(/differs/);
			await activateClient(db, { clientId: "eliteplus-sso-sandbox", applicationId: sandboxAppId }, dbName, schema);
			const statuses = (await db.query("SELECT client_id, status FROM oidc_clients ORDER BY client_id")).rows;
			expect(statuses).toEqual([{ client_id: "eliteplus-sso-sandbox", status: "active" }, { client_id: "eliteplus-web", status: "suspended" }]);
			await expect(activateClient(db, { clientId: "eliteplus-web", applicationId: sandboxAppId }, dbName, schema)).rejects.toThrow(/exactly one suspended/);
		});
	});

	it("CLI plans without writing, and execution and activation refuse without explicit approvals", () => {
		const clean = { PATH: process.env.PATH, HOME: process.env.HOME };
		const exec = spawnSync(process.execPath, ["scripts/provision-eliteplus-web.mjs", "--tenant-id", tenantId, "--application-id", applicationId, "--execute"],
			{ encoding: "utf8", env: clean, input: secret });
		expect(exec.status).not.toBe(0);
		expect(exec.stderr).toMatch(/HAPI_APP_PROVISIONING_ACKNOWLEDGED/);
		expect(exec.stdout + exec.stderr).not.toContain(secret);
		const act = spawnSync(process.execPath, ["scripts/activate-eliteplus-web.mjs", "--profile", "eliteplus-web", "--application-id", applicationId], { encoding: "utf8", env: clean });
		expect(act.status).not.toBe(0);
		expect(act.stderr).toMatch(/HAPI_APP_ACTIVATION_ACKNOWLEDGED/);
		const sandboxAct = spawnSync(process.execPath, ["scripts/activate-eliteplus-web.mjs", "--profile", "eliteplus-sso-sandbox", "--application-id", sandboxAppId],
			{ encoding: "utf8", env: { ...clean, HAPI_APP_ACTIVATION_ACKNOWLEDGED: "ACTIVATE_eliteplus-web" } });
		expect(sandboxAct.status).not.toBe(0);
		expect(sandboxAct.stderr).toMatch(/HAPI_APP_ACTIVATION_ACKNOWLEDGED/);
		const spoof = spawnSync(process.execPath, ["scripts/provision-eliteplus-web.mjs", "--tenant-id", tenantId, "--application-id", applicationId, "--execute"],
			{ encoding: "utf8", input: secret, env: { ...clean, HAPI_APP_PROVISIONING_ACKNOWLEDGED: "true", HAPI_APP_PROVISIONING_TARGET: "https://id.hapiinc.com",
				OIDC_ISSUER: "https://id.hapiinc.com", DATABASE_URL: databaseUrl!, HAPI_APP_PROVISIONING_DATABASE_HOST: "localhost" } });
		expect(spoof.status).not.toBe(0);
		expect(spoof.stderr).toMatch(/refused/);
		expect(spoof.stdout + spoof.stderr).not.toContain(secret);
	});
});
