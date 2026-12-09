import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { PostgresApplicationAccountLinks } from "../src/identity/ApplicationAccountLinks.js";
import { ApplicationAccountLinkCeremony, ApplicationAccountLinkTransactionStore } from "../src/identity/ApplicationAccountLinkCeremony.js";
import type { PostgresClient } from "../src/identity/infrastructure/PostgresInfrastructure.js";
import { ELITEPLUS_APPLICATION_ID, ELITEPLUS_CLIENT_ID, ELITEPLUS_TENANT_ID } from "../src/identity/ownershipProof/ElitePlusOwnershipProofComposition.js";
import { ensureOidcTestEnvironment } from "./oidcTestHarness.js";

const databaseUrl = process.env.HAPI_E1_TENANT_TEST_DATABASE_URL;
const schema = `e1_${randomUUID().replaceAll("-", "")}`;
const subject = randomUUID();
const otherSubject = randomUUID();
const otherTenant = randomUUID();
const scope = { tenantId: ELITEPLUS_TENANT_ID, applicationId: ELITEPLUS_APPLICATION_ID,
	clientId: ELITEPLUS_CLIENT_ID, allowedSubjectId: subject };
const evidence = { authority: "APPLICATION_OWNERSHIP_PROOF" as const, clientId: ELITEPLUS_CLIENT_ID,
	requestId: randomUUID(), authenticationMethod: "HAPI_EMAIL" as const };
const link = { identitySubjectId: subject, applicationId: ELITEPLUS_APPLICATION_ID,
	externalAccountId: "synthetic-member", evidence };

describe.skipIf(!databaseUrl)("Elite+ scoped tenant and member isolation on disposable PostgreSQL", () => {
	const admin = new pg.Pool({ connectionString: databaseUrl });
	const pool = new pg.Pool({ connectionString: databaseUrl, options: `-c search_path=${schema}` });
	const links = new PostgresApplicationAccountLinks(pool, scope);
	let schemaCreated = false;

	beforeAll(async () => {
		const url = new URL(databaseUrl!);
		if (url.hostname !== "127.0.0.1" || url.port !== "55440" || url.pathname !== "/hapi_e1_tenant_disposable" || url.search || process.env.PGOPTIONS) {
			throw new Error("Tests require the dedicated loopback disposable database");
		}
		const port = execFileSync("docker", ["inspect", "--format", '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}', "hapi-e1-t1-postgres"], { encoding: "utf8" }).trim();
		if (port !== "55440") throw new Error("Dedicated disposable PostgreSQL container is required");
		ensureOidcTestEnvironment();
		await admin.query(`CREATE SCHEMA ${schema}`);
		schemaCreated = true;
		await pool.query(readFileSync(new URL("../src/identity/schema.sql", import.meta.url), "utf8"));
	});

	beforeEach(async () => {
		await pool.query("TRUNCATE application_account_link_audit, application_account_links, oidc_clients, applications, tenants, identity_subjects CASCADE");
		await pool.query(`INSERT INTO tenants (id,name,slug,status,created_at,updated_at) VALUES
			($1,'Elite','elite','active',now(),now()), ($2,'Other','other','active',now(),now())`, [ELITEPLUS_TENANT_ID, otherTenant]);
		await pool.query(`INSERT INTO applications (id,tenant_id,name,slug,status,created_at,updated_at,application_key)
			VALUES ($1,$2,'Elite','eliteplus-web','active',now(),now(),'ELITEPLUS')`, [ELITEPLUS_APPLICATION_ID, ELITEPLUS_TENANT_ID]);
		await pool.query(`INSERT INTO oidc_clients (id,application_id,client_id,client_secret,redirect_uris,scopes,grant_types,response_types,token_endpoint_auth_method,require_pkce,created_at,updated_at,status)
			VALUES (gen_random_uuid(),$1,$2,'synthetic','{}','{openid}','{authorization_code}','{code}','client_secret_basic',true,now(),now(),'active')`, [ELITEPLUS_APPLICATION_ID, ELITEPLUS_CLIENT_ID]);
		for (const identity of [subject, otherSubject]) {
			await pool.query(`INSERT INTO identity_subjects (id,oidc_subject,primary_provider,primary_provider_subject,status,created_at,updated_at)
				VALUES ($1::uuid,gen_random_uuid(),'SYNTHETIC',$1::uuid::text,'ACTIVE',now(),now())`, [identity]);
		}
	});

	afterAll(async () => {
		await pool.end();
		if (schemaCreated) await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
		await admin.end();
	});

	it("permits only the pinned active tenant, application, client, and subject", async () => {
		expect(await links.isAuthorized(subject, ELITEPLUS_APPLICATION_ID, ELITEPLUS_CLIENT_ID)).toBe(true);
		expect(await links.isAuthorized(otherSubject, ELITEPLUS_APPLICATION_ID, ELITEPLUS_CLIENT_ID)).toBe(false);
		expect(await links.isAuthorized(subject, randomUUID(), ELITEPLUS_CLIENT_ID)).toBe(false);
		expect(await links.isAuthorized(subject, ELITEPLUS_APPLICATION_ID, "other-client")).toBe(false);
		await pool.query("UPDATE tenants SET status='suspended' WHERE id=$1", [ELITEPLUS_TENANT_ID]);
		expect(await links.isAuthorized(subject, ELITEPLUS_APPLICATION_ID, ELITEPLUS_CLIENT_ID)).toBe(false);
	});

	it("refuses transaction issuance for unauthorized members and a reassigned application", async () => {
		const ceremony = new ApplicationAccountLinkCeremony(links, new ApplicationAccountLinkTransactionStore(), {
			verify: async () => { throw new Error("must not exchange"); }
		});
		const start = (identitySubjectId: string) => ceremony.start({ identitySubjectId, sessionId: randomUUID(),
			authenticationMethod: "HAPI_EMAIL", applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, consent: true });
		await expect(start(otherSubject)).rejects.toMatchObject({ code: "APPLICATION_UNAUTHORIZED" });
		await pool.query("UPDATE applications SET tenant_id=$1 WHERE id=$2", [otherTenant, ELITEPLUS_APPLICATION_ID]);
		await expect(start(subject)).rejects.toMatchObject({ code: "APPLICATION_UNAUTHORIZED" });
	});

	it("rejects missing or non-ownership evidence and an unauthorized subject", async () => {
		await expect(links.reconcile({ ...link, evidence: undefined as never })).rejects.toThrow("evidence");
		await expect(links.reconcile({ ...link, evidence: { ...evidence, authority: "OIDC_CONTINUITY" } })).rejects.toThrow("ownership proof");
		await expect(links.reconcile({ ...link, identitySubjectId: otherSubject })).rejects.toThrow("authority");
		expect((await pool.query("SELECT count(*)::int AS count FROM application_account_links")).rows[0].count).toBe(0);
	});

	it("refuses proof exchange when the application is reassigned after issuance", async () => {
		const verifier = { verify: vi.fn(async () => { throw new Error("must not exchange"); }) };
		const ceremony = new ApplicationAccountLinkCeremony(links, new ApplicationAccountLinkTransactionStore(), verifier);
		const sessionId = randomUUID();
		const transaction = await ceremony.start({ identitySubjectId: subject, sessionId,
			authenticationMethod: "HAPI_EMAIL", applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, consent: true });
		await pool.query("UPDATE applications SET tenant_id=$1 WHERE id=$2", [otherTenant, ELITEPLUS_APPLICATION_ID]);
		await expect(ceremony.complete({ identitySubjectId: subject, sessionId, authenticationMethod: "HAPI_EMAIL",
			transactionId: transaction.id, ownershipProof: "synthetic-proof" })).rejects.toMatchObject({ code: "APPLICATION_UNAUTHORIZED" });
		expect(verifier.verify).not.toHaveBeenCalled();
		expect((await pool.query("SELECT count(*)::int AS count FROM application_account_links")).rows[0].count).toBe(0);
	});

	it("creates one link under concurrent approved reconciliations and returns the same link on retry", async () => {
		const results = await Promise.all(Array.from({ length: 8 }, () => links.reconcile(link)));
		expect(results.filter(result => result.created)).toHaveLength(1);
		expect(new Set(results.map(result => result.link.id)).size).toBe(1);
		expect((await links.reconcile(link)).link.id).toBe(results[0].link.id);
		expect((await pool.query("SELECT count(*)::int AS count FROM application_account_links")).rows[0].count).toBe(1);
	});

	it("rejects a tenant reassignment racing the atomic insert", async () => {
		const blocker = await pool.connect();
		let reachedInsert!: () => void;
		const insertStarted = new Promise<void>(resolve => { reachedInsert = resolve; });
		const observed: PostgresClient = {
			async query<T extends Record<string, unknown>>(text: string, values?: unknown[]) {
				if (text.startsWith("WITH authorized")) reachedInsert();
				return pool.query<T>(text, values);
			}
		};
		try {
			await blocker.query("BEGIN");
			await blocker.query("UPDATE applications SET tenant_id=$1 WHERE id=$2", [otherTenant, ELITEPLUS_APPLICATION_ID]);
			const operation = new PostgresApplicationAccountLinks(observed, scope).reconcile(link);
			await insertStarted;
			await blocker.query("COMMIT");
			await expect(operation).rejects.toThrow("authority");
			expect((await pool.query("SELECT count(*)::int AS count FROM application_account_links")).rows[0].count).toBe(0);
		} finally {
			await blocker.query("ROLLBACK").catch(() => undefined);
			blocker.release();
		}
	});
});