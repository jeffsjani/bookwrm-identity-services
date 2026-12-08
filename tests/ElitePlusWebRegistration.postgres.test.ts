import { spawn, type ChildProcess } from "node:child_process";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import pg from "pg";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { LINK_ONLY_PLAN, registerLinkOnlyClient } from "../scripts/link-only-client-registration.mjs";
import { activateClient } from "../scripts/application-client-provisioning.mjs";
import { PostgresApplicationAccountLinks } from "../src/identity/ApplicationAccountLinks.js";

// Disposable, loopback-only database named hapi_disposable_* only.
const databaseUrl = process.env.HAPI_APPCLIENT_TEST_DATABASE_URL;
const tenantId = LINK_ONLY_PLAN.tenant.id;

describe.skipIf(!databaseUrl)("eliteplus-web link-only registration on disposable PostgreSQL", () => {
	const schema = `reg_${randomUUID().replaceAll("-", "")}`;
	let admin: pg.Client, db: pg.Client, dbName: string;
	const children: ChildProcess[] = [];
	const privateKey = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
	const register = () => registerLinkOnlyClient(db, dbName, schema);
	const rows = async (sql: string, params: unknown[] = []) => (await db.query(sql, params)).rows;
	const count = async (table: string) => Number((await db.query(`SELECT count(*) FROM ${table}`)).rows[0].count);
	const snapshot = async () => JSON.stringify(await rows("SELECT * FROM oidc_clients WHERE client_id <> 'eliteplus-web' ORDER BY client_id"));

	async function seedTenantAndSiblings() {
		await db.query(`INSERT INTO tenants (id,name,slug,status,created_at,updated_at) VALUES ($1,'Elite+ Sports','eliteplus-sports','active',now(),now())`, [tenantId]);
		for (const [slug, key, cid, uri] of [["eliteplus-enrollment", "ELITEPLUS_ENROLLMENT", "eliteplus-enrollment", "https://enroll.example/cb"],
			["eliteplus-sso-sandbox", "ELITEPLUS_SSO_SANDBOX", "eliteplus-sso-sandbox", "https://sandbox.example/cb"]]) {
			const appId = randomUUID();
			await db.query(`INSERT INTO applications (id,tenant_id,name,slug,status,created_at,updated_at,application_key,allowed_authentication_methods,allowed_identity_providers,face_setup_enabled)
				VALUES ($1,$2,$3,$3,'active',now(),now(),$4,'{HAPI_EMAIL}','{}',false)`, [appId, tenantId, slug, key]);
			await db.query(`INSERT INTO oidc_clients (id,application_id,client_id,client_secret,redirect_uris,scopes,grant_types,response_types,token_endpoint_auth_method,require_pkce,created_at,updated_at,status)
				VALUES (gen_random_uuid(),$1,$2,'scrypt$x',$3,'{openid,email,profile}','{authorization_code}','{code}','client_secret_basic',true,now(),now(),'suspended')`, [appId, cid, [uri]]);
		}
	}

	beforeAll(async () => {
		const url = new URL(databaseUrl!);
		dbName = decodeURIComponent(url.pathname.slice(1));
		if (!["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) || !dbName.startsWith("hapi_disposable_") || url.search || process.env.PGOPTIONS) {
			throw new Error("Tests require a loopback-only database named hapi_disposable_*");
		}
		admin = new pg.Client({ connectionString: databaseUrl });
		await admin.connect();
		await admin.query(`CREATE SCHEMA ${schema}`);
		db = new pg.Client({ connectionString: databaseUrl, options: `-c search_path=${schema}` });
		await db.connect();
		await db.query(readFileSync(new URL("../src/identity/schema.sql", import.meta.url), "utf8"));
	});
	afterEach(async () => {
		await Promise.all(children.splice(0).map(async child => {
			if (child.exitCode === null) { const done = new Promise(r => child.once("exit", r)); child.kill("SIGTERM"); await done; }
		}));
		await db.query("DROP TABLE IF EXISTS registry_provisioning_audit");
		await db.query("TRUNCATE oidc_clients, applications, tenants CASCADE");
	});
	afterAll(async () => {
		await db?.end();
		if (admin) { await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`); await admin.end(); }
	});

	it("registers one application and one SUSPENDED link-only client under the existing tenant, with an audit row", async () => {
		await seedTenantAndSiblings();
		const before = { snapshot: await snapshot(), tenants: await count("tenants"), subjects: await count("identity_subjects"), links: await count("application_account_links") };
		const result = await register();
		expect(result).toMatchObject({ action: "created", clientId: "eliteplus-web", status: "suspended" });
		expect(result.applicationId).toMatch(/^[0-9a-f-]{36}$/);
		const [app] = await rows("SELECT * FROM applications WHERE slug='eliteplus-web'");
		expect(app).toMatchObject({ id: result.applicationId, tenant_id: tenantId, application_key: "ELITEPLUS", status: "active", face_setup_enabled: false, allowed_authentication_methods: ["HAPI_EMAIL"] });
		const [client] = await rows("SELECT * FROM oidc_clients WHERE client_id='eliteplus-web'");
		expect(client).toMatchObject({ application_id: result.applicationId, redirect_uris: [], status: "suspended", require_pkce: true, grant_types: ["authorization_code"] });
		expect(client.client_secret).toMatch(/^scrypt\$16384\$8\$1\$/);
		const audit = await rows("SELECT * FROM registry_provisioning_audit");
		expect(audit).toHaveLength(1);
		expect(audit[0]).toMatchObject({ action: "link_only_client_registered", tenant_id: tenantId, application_id: result.applicationId, client_id: "eliteplus-web", client_status: "suspended" });
		expect(JSON.stringify(audit[0])).not.toContain("scrypt");
		expect({ snapshot: await snapshot(), tenants: await count("tenants"), subjects: await count("identity_subjects"), links: await count("application_account_links") }).toEqual(before);
		expect(await count("applications")).toBe(3);
		expect(await count("oidc_clients")).toBe(3);
	});

	it("is idempotent: an identical rerun changes and audits nothing, and never alters the status", async () => {
		await seedTenantAndSiblings();
		const first = await register();
		const row = (await rows("SELECT * FROM oidc_clients WHERE client_id='eliteplus-web'"))[0];
		expect(await register()).toEqual({ action: "unchanged", applicationId: first.applicationId, clientId: "eliteplus-web", status: "suspended" });
		expect((await rows("SELECT * FROM oidc_clients WHERE client_id='eliteplus-web'"))[0]).toEqual(row);
		expect(await count("registry_provisioning_audit")).toBe(1);
		expect([await count("applications"), await count("oidc_clients")]).toEqual([3, 3]);
		await activateClient(db, { clientId: "eliteplus-web", applicationId: first.applicationId }, dbName, schema);
		expect((await register()).status).toBe("active");
	});

	it("refuses when the tenant is missing, differs, or is inactive, and never creates it", async () => {
		await expect(register()).rejects.toThrow(/tenant/);
		expect(await count("tenants")).toBe(0);
		await seedTenantAndSiblings();
		await db.query("UPDATE tenants SET status='suspended'");
		await expect(register()).rejects.toThrow(/tenant/);
		expect(await count("applications")).toBe(2);
	});

	it.each([
		["an application already using the key under another slug", "INSERT INTO applications (id,tenant_id,name,slug,status,created_at,updated_at,application_key,allowed_authentication_methods,allowed_identity_providers,face_setup_enabled) VALUES (gen_random_uuid(),'" + tenantId + "','x','other','active',now(),now(),'ELITEPLUS','{HAPI_EMAIL}','{}',false)"],
		["a differing existing application", "INSERT INTO applications (id,tenant_id,name,slug,status,created_at,updated_at,application_key,allowed_authentication_methods,allowed_identity_providers,face_setup_enabled) VALUES (gen_random_uuid(),'" + tenantId + "','Different','eliteplus-web','active',now(),now(),'ELITEPLUS','{HAPI_EMAIL}','{}',false)"]
	])("rejects a conflicting registration: %s", async (_name, sql) => {
		await seedTenantAndSiblings();
		await db.query(sql);
		const before = [await count("applications"), await count("oidc_clients")];
		await expect(register()).rejects.toThrow();
		expect([await count("applications"), await count("oidc_clients")]).toEqual(before);
		expect(await count("registry_provisioning_audit").catch(() => 0)).toBe(0);
	});


	it.each([
		["wrong tenant UUID in the database", async () => {
			await db.query("TRUNCATE oidc_clients, applications, tenants CASCADE");
			await db.query(`INSERT INTO tenants (id,name,slug,status,created_at,updated_at) VALUES ('11111111-1111-4111-8111-111111111111','Elite+ Sports','eliteplus-sports','active',now(),now())`);
		}, /tenant/],
		["a missing sibling client", async () => { await db.query("DELETE FROM oidc_clients WHERE client_id='eliteplus-sso-sandbox'"); }, /sibling/],
		["an active sibling client", async () => { await db.query("UPDATE oidc_clients SET status='active' WHERE client_id='eliteplus-enrollment'"); }, /sibling/],
		["a sibling client in another tenant", async () => {
			const other = randomUUID();
			await db.query(`INSERT INTO tenants (id,name,slug,status,created_at,updated_at) VALUES ($1,'Other','other','active',now(),now())`, [other]);
			await db.query("UPDATE applications SET tenant_id=$1 WHERE slug='eliteplus-enrollment'", [other]);
		}, /sibling/]
	])("refuses before any insert: %s", async (_name, mutate, message) => {
		await seedTenantAndSiblings();
		await mutate();
		const before = [await count("applications"), await count("oidc_clients")];
		await expect(register()).rejects.toThrow(message);
		expect([await count("applications"), await count("oidc_clients")]).toEqual(before);
	});

	it("rejects a conflicting existing eliteplus-web client (wrong application) without changes", async () => {
		await seedTenantAndSiblings();
		const [enroll] = await rows("SELECT id FROM applications WHERE slug='eliteplus-enrollment'");
		await db.query(`INSERT INTO oidc_clients (id,application_id,client_id,client_secret,redirect_uris,scopes,grant_types,response_types,token_endpoint_auth_method,require_pkce,created_at,updated_at,status)
			VALUES (gen_random_uuid(),$1,'eliteplus-web','scrypt$16384$8$1$a$b','{}','{openid,email,profile}','{authorization_code}','{code}','client_secret_basic',true,now(),now(),'suspended')`, [enroll.id]);
		await expect(register()).rejects.toThrow();
		expect([await count("applications"), await count("oidc_clients")]).toEqual([2, 3]);
	});


	it("end to end through the CLI in private-tunnel mode (loopback, sslmode=disable): created, then idempotent, with the audit row", async () => {
		const url = new URL(databaseUrl!);
		const tunnelDb = `hapi_disposable_tun_${randomUUID().slice(0, 8)}`;
		await admin.query(`CREATE DATABASE ${tunnelDb}`);
		const tdb = new pg.Client({ connectionString: new URL(`/${tunnelDb}`, url).toString() });
		try {
			await tdb.connect();
			await tdb.query(readFileSync(new URL("../src/identity/schema.sql", import.meta.url), "utf8"));
			await tdb.query(`INSERT INTO tenants (id,name,slug,status,created_at,updated_at) VALUES ($1,'Elite+ Sports','eliteplus-sports','active',now(),now())`, [tenantId]);
			for (const slug of ["eliteplus-enrollment", "eliteplus-sso-sandbox"]) {
				const appId = randomUUID();
				await tdb.query(`INSERT INTO applications (id,tenant_id,name,slug,status,created_at,updated_at,application_key,allowed_authentication_methods,allowed_identity_providers,face_setup_enabled)
					VALUES ($1,$2,$3,$3,'active',now(),now(),$4,'{HAPI_EMAIL}','{}',false)`, [appId, tenantId, slug, slug.toUpperCase().replaceAll("-", "_")]);
				await tdb.query(`INSERT INTO oidc_clients (id,application_id,client_id,client_secret,redirect_uris,scopes,grant_types,response_types,token_endpoint_auth_method,require_pkce,created_at,updated_at,status)
					VALUES (gen_random_uuid(),$1,$2,'scrypt$x','{https://x.example/cb}','{openid}','{authorization_code}','{code}','client_secret_basic',true,now(),now(),'suspended')`, [appId, slug]);
			}
			const env = (over: Record<string, string> = {}) => ({ PATH: process.env.PATH, HAPI_APP_PROVISIONING_ACKNOWLEDGED: "true", HAPI_APP_PROVISIONING_TARGET: "https://id.hapiinc.com",
				OIDC_ISSUER: "https://id.hapiinc.com", HAPI_APP_PROVISIONING_TUNNEL_ACKNOWLEDGED: "railway-private-ssh", HAPI_APP_PROVISIONING_DATABASE_HOST: url.hostname,
				HAPI_APP_PROVISIONING_DATABASE_PORT: url.port, HAPI_APP_PROVISIONING_DATABASE_NAME: tunnelDb, HAPI_APP_PROVISIONING_DATABASE_SCHEMA: "public",
				DATABASE_URL: `postgres://${url.username}:${url.password}@${url.host}/${tunnelDb}?sslmode=disable`, ...over });
			const run = (over?: Record<string, string>) => spawnSync(process.execPath, ["scripts/register-eliteplus-web.mjs", "--execute"], { encoding: "utf8", env: env(over) });
			expect(run({ HAPI_APP_PROVISIONING_TUNNEL_ACKNOWLEDGED: "" }).status).not.toBe(0);
			expect(run({ HAPI_APP_PROVISIONING_DATABASE_PORT: "1" }).status).not.toBe(0);
			expect(run({ HAPI_APP_PROVISIONING_DATABASE_NAME: "hapi_disposable_other" }).status).not.toBe(0);
			expect((await tdb.query("SELECT count(*)::int AS n FROM applications")).rows[0].n).toBe(2);
			const first = run();
			expect(first.status).toBe(0);
			expect(first.stderr).toContain("private tunnel");
			const created = JSON.parse(first.stdout);
			expect(created).toMatchObject({ action: "created", clientId: "eliteplus-web", status: "suspended" });
			expect(first.stdout + first.stderr).not.toMatch(/postgres(ql)?:\/\//);
			const second = JSON.parse(run().stdout);
			expect(second).toEqual({ ...created, action: "unchanged" });
			expect((await tdb.query("SELECT count(*)::int AS n FROM registry_provisioning_audit")).rows[0].n).toBe(1);
			expect((await tdb.query("SELECT count(*)::int AS n FROM oidc_clients WHERE client_id='eliteplus-web' AND status='suspended' AND redirect_uris='{}'")).rows[0].n).toBe(1);
		} finally {
			await tdb.end().catch(() => undefined);
			await admin.query(`DROP DATABASE IF EXISTS ${tunnelDb}`);
		}
	}, 60_000);

	it("rejects an existing client whose settings (callback) differ, leaving it untouched", async () => {
		await seedTenantAndSiblings();
		const { applicationId } = await register();
		await db.query("UPDATE oidc_clients SET redirect_uris='{https://app.base44.com/x}' WHERE client_id='eliteplus-web'");
		await expect(register()).rejects.toThrow(/differs/);
		expect((await rows("SELECT redirect_uris FROM oidc_clients WHERE client_id='eliteplus-web'"))[0].redirect_uris).toEqual(["https://app.base44.com/x"]);
		expect(applicationId).toBeTruthy();
	});

	it("rolls back everything when the audit write fails", async () => {
		await seedTenantAndSiblings();
		await db.query(`CREATE TABLE registry_provisioning_audit (id UUID PRIMARY KEY, bogus INT)`);
		await expect(register()).rejects.toThrow();
		expect([await count("applications"), await count("oidc_clients")]).toEqual([2, 2]);
		await db.query("DROP TABLE registry_provisioning_audit");
	});

	it("refuses a mismatched approved database target before writing", async () => {
		await seedTenantAndSiblings();
		await expect(registerLinkOnlyClient(db, "production", schema)).rejects.toThrow(/approved target/);
		expect(await count("applications")).toBe(2);
	});

	it("satisfies the account-linking authorization join only once activated, and the plan has no callback or secret input", async () => {
		await seedTenantAndSiblings();
		const { applicationId } = await register();
		const subjectId = randomUUID();
		await db.query(`INSERT INTO identity_subjects (id, oidc_subject, primary_provider, primary_provider_subject, status, created_at, updated_at, application_id)
			VALUES ($1,$2,'SYNTHETIC',$3,'ACTIVE',now(),now(),$4)`, [subjectId, randomUUID(), randomUUID(), applicationId]);
		const links = new PostgresApplicationAccountLinks(db as unknown as ConstructorParameters<typeof PostgresApplicationAccountLinks>[0]);
		expect(await links.isAuthorized(subjectId, applicationId, "eliteplus-web")).toBe(false);
		await activateClient(db, { clientId: "eliteplus-web", applicationId }, dbName, schema); // disposable DB only
		expect(await links.isAuthorized(subjectId, applicationId, "eliteplus-web")).toBe(true);
		await db.query("UPDATE oidc_clients SET status='suspended' WHERE client_id='eliteplus-web'");
		const plan = spawnSync(process.execPath, ["scripts/register-eliteplus-web.mjs"], { encoding: "utf8", env: { PATH: process.env.PATH } });
		expect(plan.status).toBe(0);
		expect(plan.stdout).toContain("plan-only");
		expect(plan.stdout).not.toContain("base44");
		expect(spawnSync(process.execPath, ["scripts/register-eliteplus-web.mjs", "--redirect-uri", "https://x.example"], { encoding: "utf8", env: { PATH: process.env.PATH } }).status).not.toBe(0);
		expect(spawnSync(process.execPath, ["scripts/register-eliteplus-web.mjs", "--execute"], { encoding: "utf8", env: { PATH: process.env.PATH } }).status).not.toBe(0);
	});

	it("the real OIDC provider initializes with the suspended empty-redirect client and other clients are unaffected", async () => {
		const u = new URL(databaseUrl!); u.searchParams.set("options", `-c search_path=${schema}`);
		const start = () => {
			const child = spawn(process.execPath, ["--import", "tsx", "src/server.ts"], { env: {
				PATH: process.env.PATH, HOME: process.env.HOME, NODE_ENV: "production", PORT: "0",
				OIDC_ISSUER: "https://id.hapiinc.com", OIDC_ALLOWED_ISSUERS: "https://id.hapiinc.com", CORS_TRUSTED_ORIGINS: "https://id.hapiinc.com",
				DATABASE_URL: u.toString(), OIDC_USE_REDIS_MOCK: "true", JWT_PRIVATE_KEY: privateKey,
				PRIVATEID_CALLBACK_URL: "https://id.hapiinc.com/privateid/webhook", PRIVATEID_REDIRECT_URL: "https://id.hapiinc.com/privateid/callback",
				MOCK_AUTH_ENABLED: "false", PRIVATEID_MOCK_MODE: "false", HAPI_EMAIL_AUTHENTICATION_ENABLED: "false", HAPI_UNIVERSAL_LOGIN_ENABLED: "false",
				HAPI_GOOGLE_FEDERATION_ENABLED: "false", HAPI_APPLE_FEDERATION_ENABLED: "false", HAPI_PASSKEY_AUTHENTICATION_ENABLED: "false",
				HAPI_FACE_SETUP_ENABLED: "false", HAPI_FACE_ENROLLMENT_ENABLED: "false", HAPI_ACCOUNT_LINKING_API_ENABLED: "false",
				HAPI_REFRESH_GRANT_ENABLED: "false", HAPI_PERSISTENT_SESSIONS_ENABLED: "false", STAGING_TEST_CONSOLE_ENABLED: "false",
				STAGING_WEB_SECRET_ROTATION_ENABLED: "false", HAPI_PLATFORM_SERVICE_KEY: "synthetic" }, stdio: ["ignore", "pipe", "pipe"] });
			children.push(child);
			let output = "";
			child.stdout!.on("data", d => { output += d; }); child.stderr!.on("data", d => { output += d; });
			return { child, exited: new Promise<number | null>(r => child.once("exit", r)), async base() {
				const deadline = Date.now() + 20_000;
				while (Date.now() < deadline) {
					const m = output.match(/Server listening at http:\/\/127\.0\.0\.1:(\d+)/);
					if (m) return `http://127.0.0.1:${m[1]}`;
					if (child.exitCode !== null) throw new Error(`exited: ${output}`);
					await new Promise(r => setTimeout(r, 50));
				}
				throw new Error(`no listen: ${output}`);
			} };
		};
		const authorize = async (base: string, cid: string) => {
			const r = await fetch(`${base}/authorize?client_id=${cid}&response_type=code&redirect_uri=https://active.example/cb&scope=openid&code_challenge=${"a".repeat(43)}&code_challenge_method=S256&state=s`, { redirect: "manual" });
			return { status: r.status, body: await r.text() };
		};
		const bootstrap = start(); await bootstrap.base(); bootstrap.child.kill("SIGTERM"); await bootstrap.exited; // creates the real schema
		await seedTenantAndSiblings();
		const actApp = randomUUID();
		await db.query(`INSERT INTO applications (id,tenant_id,name,slug,status,created_at,updated_at,application_key,allowed_authentication_methods,allowed_identity_providers,face_setup_enabled)
			VALUES ($1,$2,'Active','active-app','active',now(),now(),'ACTIVEAPP','{HAPI_EMAIL}','{}',false)`, [actApp, tenantId]);
		await db.query(`INSERT INTO oidc_clients (id,application_id,client_id,client_secret,redirect_uris,scopes,grant_types,response_types,token_endpoint_auth_method,require_pkce,created_at,updated_at,status)
			VALUES (gen_random_uuid(),$1,'active-client','scrypt$x','{https://active.example/cb}','{openid,email,profile}','{authorization_code}','{code}','client_secret_basic',true,now(),now(),'active')`, [actApp]);
		const before = await authorize(await (async () => { const s = start(); const b = await s.base(); (globalThis as any).__s = s; return b; })(), "active-client");
		(globalThis as any).__s.child.kill("SIGTERM"); await (globalThis as any).__s.exited;
		await register();
		const siblingsBefore = await snapshot();
		const server = start();
		const base = await server.base();
		const ready = await fetch(`${base}/health/ready`);
		expect(ready.status).toBe(200);
		expect(await ready.json()).toMatchObject({ providerReady: true, databaseConnected: true });
		const after = await authorize(base, "active-client");
		expect(after).toEqual(before);
		expect(after.body).not.toContain("Unknown client");
		expect((await authorize(base, "eliteplus-web")).body).toContain("Unknown client"); // suspended, not usable for /authorize
		expect(await snapshot()).toBe(siblingsBefore);
		expect((await rows("SELECT status, redirect_uris FROM oidc_clients WHERE client_id='eliteplus-web'"))[0]).toEqual({ status: "suspended", redirect_uris: [] });
		expect((await fetch(`${base}/jwks`)).status).toBe(200);
	}, 90_000);
});
