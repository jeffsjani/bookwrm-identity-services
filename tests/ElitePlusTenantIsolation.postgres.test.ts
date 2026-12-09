import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { PostgresApplicationAccountLinks } from "../src/identity/ApplicationAccountLinks.js";
import { ApplicationAccountLinkCeremony, ApplicationAccountLinkTransactionStore, APPLICATION_OWNERSHIP_PROOF_AUDIENCE } from "../src/identity/ApplicationAccountLinkCeremony.js";
import { withPostgresTransaction, type PostgresClient } from "../src/identity/infrastructure/PostgresInfrastructure.js";
import { InMemoryApplicationOwnershipProofRecovery, PostgresApplicationOwnershipProofRecovery } from "../src/identity/ApplicationOwnershipProofRecovery.js";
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

	it("preserves the original transaction expiry in durable recovery", async () => {
		const now = Date.now();
		const recovery = new PostgresApplicationOwnershipProofRecovery(pool);
		const input = { transactionId: randomUUID(), identitySubjectId: subject, sessionId: randomUUID(),
			applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, nonce: "synthetic",
			proofHash: randomUUID(), exchangeId: "synthetic", status: "intent_created" as const,
			createdAt: now - 240_000, expiresAt: now + 60_000 };
		expect(await recovery.reserve(input)).not.toBeNull();
		expect(await recovery.find(input.transactionId, input.proofHash)).toMatchObject({
			createdAt: input.createdAt, expiresAt: input.expiresAt
		});
		expect(await recovery.claimExchange(input.transactionId, input.proofHash, now)).toBe(true);
		expect(await recovery.claimExchange(input.transactionId, input.proofHash, now)).toBe(false);
		await recovery.markRemoteVerified(input.transactionId, input.proofHash, now + 5_000);
		await recovery.markRemoteVerified(input.transactionId, input.proofHash, now + 10_000);
		expect(await recovery.claimExchange(input.transactionId, input.proofHash, now + 4_999)).toBe(true);
		expect(await recovery.claimExchange(input.transactionId, input.proofHash, now + 5_000)).toBe(false);
	});

	it("refuses legacy recovery intents without original transaction timestamps", async () => {
		const now = Date.now();
		const input = { transactionId: randomUUID(), identitySubjectId: subject, sessionId: randomUUID(),
			applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, nonce: "synthetic",
			proofHash: randomUUID(), exchangeId: "synthetic", status: "intent_created" as const,
			createdAt: now, expiresAt: now + 60_000 };
		await pool.query(`INSERT INTO application_ownership_exchange_intents
			(id,transaction_id,identity_subject_id,session_id,application_id,client_id,nonce,proof_hash,exchange_id,status,created_at,expires_at,updated_at)
			VALUES (gen_random_uuid(),$1,$2,$3,$4,$5,$6,$7,$8,'intent_created',now(),now()+interval '5 minutes',now())`,
			[input.transactionId, subject, input.sessionId, ELITEPLUS_APPLICATION_ID, ELITEPLUS_CLIENT_ID, input.nonce, input.proofHash, input.exchangeId]);
		const recovery = new PostgresApplicationOwnershipProofRecovery(pool);
		expect(await recovery.find(input.transactionId, input.proofHash)).toBeNull();
		expect(await recovery.reserve(input)).toBeNull();
		expect(await recovery.claimExchange(input.transactionId, input.proofHash, now)).toBe(false);
	});

	it("refuses a known expired proof even without an attempt marker", async () => {
		const now = Date.now();
		const recovery = new PostgresApplicationOwnershipProofRecovery(pool);
		const input = { transactionId: randomUUID(), identitySubjectId: subject, sessionId: randomUUID(),
			applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, nonce: "synthetic",
			proofHash: randomUUID(), exchangeId: "synthetic", status: "intent_created" as const,
			createdAt: now, expiresAt: now + 60_000 };
		await recovery.reserve(input);
		await recovery.markRemoteVerified(input.transactionId, input.proofHash, now + 5_000);
		expect(await recovery.claimExchange(input.transactionId, input.proofHash, now + 5_000)).toBe(false);
	});

	it("allows only one concurrent retry per verified response", async () => {
		const now = Date.now();
		const recovery = new PostgresApplicationOwnershipProofRecovery(pool);
		const input = { transactionId: randomUUID(), identitySubjectId: subject, sessionId: randomUUID(),
			applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, nonce: "synthetic",
			proofHash: randomUUID(), exchangeId: "synthetic", status: "intent_created" as const,
			createdAt: now, expiresAt: now + 60_000 };
		await recovery.reserve(input);
		expect(await recovery.claimExchange(input.transactionId, input.proofHash, now)).toBe(true);
		await recovery.markRemoteVerified(input.transactionId, input.proofHash, now + 30_000);
		const claims = await Promise.all(Array.from({ length: 8 }, () =>
			recovery.claimExchange(input.transactionId, input.proofHash, now + 1_000)));
		expect(claims.filter(Boolean)).toHaveLength(1);
		expect(await recovery.claimExchange(input.transactionId, input.proofHash, now + 2_000)).toBe(false);
	});

	it("bounds connection acquisition and releases a late checkout", async () => {
		const limited = new pg.Pool({ connectionString: databaseUrl, max: 1, options: `-c search_path=${schema}` });
		const held = await limited.connect();
		try {
			await expect(withPostgresTransaction(async () => true, limited,
				{ acquisitionTimeoutMs: 100, queryTimeoutMs: 500 })).rejects.toThrow("connection acquisition timed out");
		} finally { held.release(); }
		try { expect((await limited.query("SELECT 1 AS value")).rows[0].value).toBe(1); }
		finally { await limited.end(); }
	});

	it("bounds a stalled statement and discards an unusable transaction connection", async () => {
		const blocker = await pool.connect();
		try {
			await blocker.query("SELECT pg_advisory_lock(742318)");
			await expect(withPostgresTransaction(async client => {
				await client.query("SELECT pg_advisory_xact_lock(742318)");
			}, pool, { acquisitionTimeoutMs: 1000, queryTimeoutMs: 100 })).rejects.toThrow("Query read timeout");
		} finally {
			await blocker.query("SELECT pg_advisory_unlock(742318)");
			blocker.release();
		}
		expect((await pool.query("SELECT 1 AS value")).rows[0].value).toBe(1);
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

	it("does not exchange when revocation commits during intent reservation", async () => {
		const verifier = { verify: vi.fn(async () => { throw new Error("must not exchange"); }) };
		const recovery = new InMemoryApplicationOwnershipProofRecovery();
		const reserve = recovery.reserve.bind(recovery);
		vi.spyOn(recovery, "reserve").mockImplementation(async input => {
			const reserved = await reserve(input);
			await pool.query("UPDATE applications SET tenant_id=$1 WHERE id=$2", [otherTenant, ELITEPLUS_APPLICATION_ID]);
			return reserved;
		});
		const fenced = new PostgresApplicationAccountLinks(pool, scope, fn => withPostgresTransaction(fn, pool));
		const ceremony = new ApplicationAccountLinkCeremony(fenced, new ApplicationAccountLinkTransactionStore(), verifier, Date.now, recovery);
		const sessionId = randomUUID();
		const transaction = await ceremony.start({ identitySubjectId: subject, sessionId,
			authenticationMethod: "HAPI_EMAIL", applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, consent: true });
		await expect(ceremony.complete({ identitySubjectId: subject, sessionId, authenticationMethod: "HAPI_EMAIL",
			transactionId: transaction.id, ownershipProof: "synthetic-proof" })).rejects.toMatchObject({ code: "APPLICATION_UNAUTHORIZED" });
		expect(verifier.verify).not.toHaveBeenCalled();
		expect((await pool.query("SELECT count(*)::int AS count FROM application_account_links")).rows[0].count).toBe(0);
	});

	it("fails closed if a scoped exchange has no transaction fence", async () => {
		const verifier = { verify: vi.fn(async () => { throw new Error("must not exchange"); }) };
		const ceremony = new ApplicationAccountLinkCeremony(links, new ApplicationAccountLinkTransactionStore(), verifier);
		const sessionId = randomUUID();
		const transaction = await ceremony.start({ identitySubjectId: subject, sessionId,
			authenticationMethod: "HAPI_EMAIL", applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, consent: true });
		await expect(ceremony.complete({ identitySubjectId: subject, sessionId, authenticationMethod: "HAPI_EMAIL",
			transactionId: transaction.id, ownershipProof: "synthetic-proof" })).rejects.toThrow("requires an authorization fence");
		expect(verifier.verify).not.toHaveBeenCalled();
	});

	it("completes and retries an approved fenced exchange", async () => {
		const fenced = new PostgresApplicationAccountLinks(pool, scope, fn => withPostgresTransaction(fn, pool));
		const verifier = { verify: vi.fn(async (_proof, expected) => ({
			applicationId: expected.applicationId, clientId: expected.clientId, externalAccountId: "synthetic-member",
			audience: APPLICATION_OWNERSHIP_PROOF_AUDIENCE, transactionId: expected.transactionId, nonce: expected.nonce,
			proofId: randomUUID(), issuedAt: Date.now(), expiresAt: Date.now() + 60_000
		})) };
		const ceremony = new ApplicationAccountLinkCeremony(fenced, new ApplicationAccountLinkTransactionStore(), verifier);
		const sessionId = randomUUID();
		const transaction = await ceremony.start({ identitySubjectId: subject, sessionId,
			authenticationMethod: "HAPI_EMAIL", applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, consent: true });
		const input = { identitySubjectId: subject, sessionId, authenticationMethod: "HAPI_EMAIL" as const,
			transactionId: transaction.id, ownershipProof: "synthetic-proof" };
		const first = await ceremony.complete(input);
		const retry = await ceremony.complete(input);
		expect(first.created).toBe(true);
		expect(retry.link.id).toBe(first.link.id);
		expect(verifier.verify).toHaveBeenCalledTimes(1);
		expect((await pool.query("SELECT count(*)::int AS count FROM application_account_links")).rows[0].count).toBe(1);
	});

	it("holds authorization locks until an in-flight exchange finishes", async () => {
		let entered!: () => void;
		let release!: () => void;
		const enteredExchange = new Promise<void>(resolve => { entered = resolve; });
		const releaseExchange = new Promise<void>(resolve => { release = resolve; });
		const verifier = { verify: vi.fn(async () => {
			entered();
			await releaseExchange;
			throw new Error("synthetic exchange stopped");
		}) };
		const fenced = new PostgresApplicationAccountLinks(pool, scope, fn => withPostgresTransaction(fn, pool));
		const ceremony = new ApplicationAccountLinkCeremony(fenced, new ApplicationAccountLinkTransactionStore(), verifier);
		const sessionId = randomUUID();
		const transaction = await ceremony.start({ identitySubjectId: subject, sessionId,
			authenticationMethod: "HAPI_EMAIL", applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, consent: true });
		const completion = ceremony.complete({ identitySubjectId: subject, sessionId, authenticationMethod: "HAPI_EMAIL",
			transactionId: transaction.id, ownershipProof: "synthetic-proof" });
		const rejected = expect(completion).rejects.toThrow("synthetic exchange stopped");
		const writer = await pool.connect();
		try {
			await enteredExchange;
			await writer.query("BEGIN");
			await writer.query("SET LOCAL lock_timeout = '150ms'");
			await expect(writer.query("UPDATE tenants SET status='suspended' WHERE id=$1", [ELITEPLUS_TENANT_ID]))
				.rejects.toMatchObject({ code: "55P03" });
			await writer.query("ROLLBACK");
		} finally {
			release();
			await rejected;
			writer.release();
		}
		await pool.query("UPDATE tenants SET status='suspended' WHERE id=$1", [ELITEPLUS_TENANT_ID]);
		expect(await fenced.isAuthorized(subject, ELITEPLUS_APPLICATION_ID, ELITEPLUS_CLIENT_ID)).toBe(false);
	});

	it("times out a blocked authorization fence without calling the bridge", async () => {
		const verifier = { verify: vi.fn(async () => { throw new Error("must not exchange"); }) };
		const fenced = new PostgresApplicationAccountLinks(pool, scope, fn => withPostgresTransaction(fn, pool,
			{ acquisitionTimeoutMs: 2000, queryTimeoutMs: 5000 }));
		const ceremony = new ApplicationAccountLinkCeremony(fenced, new ApplicationAccountLinkTransactionStore(), verifier);
		const sessionId = randomUUID();
		const transaction = await ceremony.start({ identitySubjectId: subject, sessionId,
			authenticationMethod: "HAPI_EMAIL", applicationId: ELITEPLUS_APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID, consent: true });
		const blocker = await pool.connect();
		try {
			await blocker.query("BEGIN");
			await blocker.query("UPDATE tenants SET status='suspended' WHERE id=$1", [ELITEPLUS_TENANT_ID]);
			await expect(ceremony.complete({ identitySubjectId: subject, sessionId, authenticationMethod: "HAPI_EMAIL",
				transactionId: transaction.id, ownershipProof: "synthetic-proof" })).rejects.toMatchObject({ code: "55P03" });
			expect(verifier.verify).not.toHaveBeenCalled();
		} finally { await blocker.query("ROLLBACK"); blocker.release(); }
		expect(await fenced.isAuthorized(subject, ELITEPLUS_APPLICATION_ID, ELITEPLUS_CLIENT_ID)).toBe(true);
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