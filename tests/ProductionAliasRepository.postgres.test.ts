import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import pg from "pg";
import Fastify from "fastify";
import formbody from "@fastify/formbody";
import { PostgresProductionAliasRepository } from "../src/identity/verifiedAlias/PostgresProductionAliasRepository.js";
import { ProductionAliasClaimResolver } from "../src/identity/verifiedAlias/ProductionAliasClaimResolver.js";
import { PostgresApplicationRepository } from "../src/identity/PostgresApplicationRepository.js";
import { PostgresOIDCClientRepository } from "../src/identity/PostgresOIDCClientRepository.js";
import { PostgresTenantRepository } from "../src/identity/PostgresTenantRepository.js";
import { identityRegistry } from "../src/identity/IdentityRegistry.js";
import { OIDCService } from "../src/oidc/OIDCService.js";
import { ensureOidcTestEnvironment, pkceChallengeFromVerifier } from "./oidcTestHarness.js";

const testDatabaseUrl = process.env.HAPI_PRODUCTION_ALIAS_TEST_DATABASE_URL;
if (testDatabaseUrl && testDatabaseUrl === process.env.DATABASE_URL) {
	throw new Error("HAPI_PRODUCTION_ALIAS_TEST_DATABASE_URL must be separate from DATABASE_URL");
}
const testDatabaseName = testDatabaseUrl ? new URL(testDatabaseUrl).pathname.replace(/^\//, "") : "";
if (testDatabaseUrl && !/(^|[-_])test($|[-_])/i.test(testDatabaseName)) {
	throw new Error("HAPI_PRODUCTION_ALIAS_TEST_DATABASE_URL must point to a database with 'test' in its name");
}
if (testDatabaseUrl) {
	const url = new URL(testDatabaseUrl);
	if (url.protocol !== "postgresql:" || url.hostname !== "127.0.0.1" ||
		!/^b52a_test_[0-9a-f]{32}$/.test(testDatabaseName) || !url.port || url.search) {
		throw new Error("Production alias tests require a disposable b52a localhost PostgreSQL database");
	}
}
const isolatedDatabaseAvailable = Boolean(testDatabaseUrl);
const postgresDescribe = isolatedDatabaseAvailable ? describe : describe.skip;
const { Pool } = pg;

type Fixture = {
	identitySubjectId: string;
	oidcSubject: string;
	accountLinkId: string;
	externalAccountId: string;
	verificationId: string;
	sessionId: string;
};

postgresDescribe("production alias PostgreSQL constraints", () => {
	let adminPool: pg.Pool;
	let isolatedPool: pg.Pool;
	let schemaName: string;
	let repository: PostgresProductionAliasRepository;
	let tenantId: string;
	let applicationId: string;
	let otherTenantId: string;
	let otherApplicationId: string;

	beforeAll(async () => {
		if (!testDatabaseUrl) throw new Error("PostgreSQL test URL is unavailable");
		adminPool = new Pool({ connectionString: testDatabaseUrl });
		schemaName = `b5a_${randomUUID().replace(/-/g, "")}`;
		await adminPool.query(`CREATE SCHEMA ${schemaName}`);
		isolatedPool = new Pool({ connectionString: testDatabaseUrl, options: `-c search_path=${schemaName}` });
		await isolatedPool.query(readFileSync(new URL("../src/identity/schema.sql", import.meta.url), "utf8"));
		await isolatedPool.query(readFileSync(new URL("../src/identity/schema-sessions.sql", import.meta.url), "utf8"));
		await isolatedPool.query(readFileSync(new URL("../src/email/schema.sql", import.meta.url), "utf8"));
		// Enrollment is deferred: enable its purpose only in this disposable synthetic schema.
		await isolatedPool.query(`ALTER TABLE verification_challenges DROP CONSTRAINT verification_challenges_purpose_check;
			ALTER TABLE verification_challenges ADD CONSTRAINT verification_challenges_purpose_check
			CHECK (purpose IN ('REGISTRATION', 'INVITATION', 'RECOVERY', 'EMAIL_CHANGE', 'AUTHENTICATION', 'SANDBOX_ALIAS', 'PRODUCTION_ALIAS'))`);
		await isolatedPool.query(readFileSync(new URL("../src/identity/verifiedAlias/schema.sql", import.meta.url), "utf8"));
		repository = new PostgresProductionAliasRepository(isolatedPool);
		tenantId = randomUUID();
		applicationId = randomUUID();
		await isolatedPool.query("INSERT INTO tenants (id, name, slug, status, created_at, updated_at) VALUES ($1, 'Synthetic', $1::uuid::text, 'active', NOW(), NOW())", [tenantId]);
		await isolatedPool.query(`INSERT INTO applications (id, tenant_id, name, slug, application_key, status, created_at, updated_at)
			VALUES ($1, $2, 'Synthetic', $1::uuid::text, $1::uuid::text, 'active', NOW(), NOW())`,
			[applicationId, tenantId]);
		await isolatedPool.query(`INSERT INTO oidc_clients (id, client_id, application_id, client_secret,
			redirect_uris, scopes, grant_types, response_types, token_endpoint_auth_method, status, created_at, updated_at)
			VALUES (gen_random_uuid(), 'eliteplus-web', $1, 'synthetic-only', ARRAY['https://synthetic.test/callback'],
			ARRAY['openid','email'], ARRAY['authorization_code'], ARRAY['code'], 'client_secret_basic', 'active', NOW(), NOW())`,
			[applicationId]);
		otherTenantId = randomUUID();
		otherApplicationId = randomUUID();
		await isolatedPool.query("INSERT INTO tenants (id, name, slug, status, created_at, updated_at) VALUES ($1, 'Other synthetic', $1::uuid::text, 'active', NOW(), NOW())", [otherTenantId]);
		await isolatedPool.query(`INSERT INTO applications (id, tenant_id, name, slug, application_key, status, created_at, updated_at)
			VALUES ($1, $2, 'Other synthetic', $1::uuid::text, $1::uuid::text, 'active', NOW(), NOW())`,
			[otherApplicationId, otherTenantId]);
	});

	afterAll(async () => {
		if (isolatedPool) await isolatedPool.end();
		if (adminPool && schemaName) {
			await adminPool.query(`DROP SCHEMA ${schemaName} CASCADE`);
			await adminPool.end();
		}
	});

	async function createFixture(): Promise<Fixture> {
		const fixture: Fixture = {
			identitySubjectId: randomUUID(), oidcSubject: randomUUID(), accountLinkId: randomUUID(),
			externalAccountId: `base44-${randomUUID()}`, verificationId: randomUUID(), sessionId: randomUUID()
		};
		await isolatedPool.query(`INSERT INTO identity_subjects
			(id, oidc_subject, primary_provider, primary_provider_subject, email, email_verified, status, created_at, updated_at)
			VALUES ($1, $2, 'HAPI_EMAIL', $3, $3, TRUE, 'ACTIVE', NOW(), NOW())`,
		[fixture.identitySubjectId, fixture.oidcSubject, `${fixture.identitySubjectId}@synthetic.test`]);
		await isolatedPool.query(`INSERT INTO application_account_links
			(id, identity_subject_id, application_id, external_account_id, status, created_at, updated_at)
			VALUES ($1, $2, $3, $4, 'active', NOW(), NOW())`,
		[fixture.accountLinkId, fixture.identitySubjectId, applicationId, fixture.externalAccountId]);
		await isolatedPool.query(`INSERT INTO hapi_sessions
			(id, identity_subject_id, client_id, authentication_method, status, authenticated_at,
			token_hash, csrf_token_hash, idle_expires_at, absolute_expires_at, last_seen_at, created_at, updated_at)
			VALUES ($1, $2, 'eliteplus-web', 'HAPI_EMAIL', 'active', NOW() - INTERVAL '20 seconds',
			$1::uuid::text, $1::uuid::text, NOW() + INTERVAL '5 minutes', NOW() + INTERVAL '10 minutes', NOW(), NOW(), NOW())`,
		[fixture.sessionId, fixture.identitySubjectId]);
		return fixture;
	}

	async function insertAlias(fixture: Fixture, email: string, expiresAt = new Date(Date.now() + 60_000),
		options: { beforeInsert?: () => Promise<void>; attestedAt?: Date; validUntil?: Date;
			attestationId?: string; client?: pg.PoolClient; proofSessionId?: string | null } = {}): Promise<string> {
		const client = options.client ?? isolatedPool;
		const bindingId = randomUUID();
		const attestedAt = options.attestedAt ?? new Date(Date.now() - 10_000);
		const attestationValidUntil = options.validUntil ?? new Date(Date.now() + 60_000);
		await client.query(`INSERT INTO verification_challenges
			(id, tenant_id, application_id, channel, purpose, status, destination_normalized, consumed_at,
			destination_hash, code_hash, expires_at, attempt_count, max_attempts, send_count,
			last_sent_at, verified_at, created_at, updated_at)
			VALUES ($1, $2, $3, 'EMAIL', 'PRODUCTION_ALIAS', 'CONSUMED', lower($4), $5,
			$1::uuid::text, $1::uuid::text, NOW() + INTERVAL '5 minutes', 0, 5, 1, $5, $5, $5, $5)`,
		[fixture.verificationId, tenantId, applicationId, email, attestedAt]);
		if (options.proofSessionId !== null) {
			await client.query(`INSERT INTO production_alias_otp_session_proofs
				(verification_id, consumed_session_id, identity_subject_id, client_id, consumed_at, created_at)
				VALUES ($1, $2, $3, 'eliteplus-web', $4, NOW())`,
			[fixture.verificationId, options.proofSessionId ?? fixture.sessionId, fixture.identitySubjectId, attestedAt]);
		}
		await options.beforeInsert?.();
		await client.query(`INSERT INTO application_verified_email_bindings (
			id, identity_subject_id, hapi_subject, tenant_id, application_id, client_id, account_link_id,
			external_account_id, base44_email, base44_email_verified, verified_email, base44_attestation_id, base44_attested_at,
			base44_attestation_valid_until, hapi_verification_id, hapi_verified_at, consented_session_id,
			consent_version, consented_at, expires_at, status, created_at, updated_at
		) VALUES (
			$1,$2,$3,$4,$5,'eliteplus-web',$6,$7,$8,TRUE,lower($8),$9,$10,$11,$12,$10,$13,
			'v1',$10,$14,'ACTIVE',$10,$10
		)`, [
			bindingId, fixture.identitySubjectId, fixture.oidcSubject, tenantId, applicationId,
			fixture.accountLinkId, fixture.externalAccountId, email, options.attestationId ?? `attestation-${randomUUID()}`,
			attestedAt, attestationValidUntil, fixture.verificationId, fixture.sessionId, expiresAt
		]);
		return bindingId;
	}

	it("resolves only a live alias anchored to the exact active B3 link and OIDC subject", async () => {
		const fixture = await createFixture();
		await insertAlias(fixture, "member@synthetic.test");
		await expect(repository.resolveActiveAlias({
			oidcSubject: fixture.oidcSubject, identitySubjectId: fixture.identitySubjectId,
			tenantId, applicationId, clientId: "eliteplus-web"
		})).resolves.toEqual({ email: "member@synthetic.test", emailVerified: true });
	});

	it("rejects expired aliases and aliases whose B3 ownership link is revoked", async () => {
		const expiredFixture = await createFixture();
		await insertAlias(expiredFixture, "expired@synthetic.test", new Date(Date.now() - 1000));
		await expect(repository.resolveActiveAlias({
			oidcSubject: expiredFixture.oidcSubject, identitySubjectId: expiredFixture.identitySubjectId,
			tenantId, applicationId, clientId: "eliteplus-web"
		})).resolves.toBeUndefined();

		const revokedFixture = await createFixture();
		await insertAlias(revokedFixture, "revoked@synthetic.test");
		await isolatedPool.query("UPDATE application_account_links SET status='suspended' WHERE id=$1",
			[revokedFixture.accountLinkId]);
		await expect(repository.resolveActiveAlias({
			oidcSubject: revokedFixture.oidcSubject, identitySubjectId: revokedFixture.identitySubjectId,
			tenantId, applicationId, clientId: "eliteplus-web"
		})).resolves.toBeUndefined();
		const audit = await isolatedPool.query<{ event_type: string }>(
			"SELECT event_type FROM application_verified_email_audit WHERE binding_id IN (SELECT id FROM application_verified_email_bindings WHERE account_link_id=$1)",
			[revokedFixture.accountLinkId]);
		expect(audit.rows.map(row => row.event_type)).toEqual(["ACTIVATED", "B3_LINK_REVOKED"]);
	});

	it("enforces case-insensitive email and account collision uniqueness", async () => {
		const first = await createFixture();
		const second = await createFixture();
		await insertAlias(first, "collision@synthetic.test");
		await expect(insertAlias(second, "COLLISION@SYNTHETIC.TEST")).rejects.toMatchObject({
			code: "23505", constraint: "application_verified_email_collision_active_idx"
		});
	});

	it("rejects mutation of a bound subject or email and refuses an alias without its exact B3 account", async () => {
		const fixture = await createFixture();
		const bindingId = await insertAlias(fixture, "immutable@synthetic.test");
		await expect(isolatedPool.query(
			"UPDATE application_verified_email_bindings SET verified_email='changed@synthetic.test' WHERE id=$1",
			[bindingId])).rejects.toThrow("identity, email and provenance are immutable");
		await expect(isolatedPool.query(
			"UPDATE application_verified_email_bindings SET hapi_subject=$2 WHERE id=$1",
			[bindingId, randomUUID()])).rejects.toThrow("identity, email and provenance are immutable");
		await expect(isolatedPool.query(`INSERT INTO application_verified_email_bindings (
			id, identity_subject_id, hapi_subject, tenant_id, application_id, client_id, account_link_id,
			external_account_id, base44_email, base44_email_verified, verified_email, base44_attestation_id, base44_attested_at,
			base44_attestation_valid_until, hapi_verification_id, hapi_verified_at, consented_session_id,
			consent_version, consented_at, expires_at, status, created_at, updated_at
		) SELECT gen_random_uuid(), identity_subject_id, hapi_subject, tenant_id, application_id, client_id,
			account_link_id, 'wrong-account', base44_email, base44_email_verified, verified_email, base44_attestation_id, base44_attested_at,
			base44_attestation_valid_until, hapi_verification_id, hapi_verified_at, consented_session_id,
			consent_version, consented_at, expires_at, 'ACTIVE', created_at, updated_at
			FROM application_verified_email_bindings WHERE id=$1`, [bindingId]))
			.rejects.toThrow("exact active B3 account link");
	});

	const invalidEvidence = [
		["revoked B3 link", "UPDATE application_account_links SET status='suspended' WHERE id=$1", "link"],
		["wrong B3 account", "UPDATE application_account_links SET external_account_id='wrong-account' WHERE id=$1", "link"],
		["wrong B3 application", "UPDATE application_account_links SET application_id=$2 WHERE id=$1", "link"],
		["wrong application tenant", "UPDATE applications SET tenant_id=$2 WHERE id=$1", "application"],
		["wrong client application", "UPDATE oidc_clients SET application_id=$2 WHERE client_id=$1", "client"],
		["suspended application", "UPDATE applications SET status='suspended' WHERE id=$1", "application"],
		["suspended tenant", "UPDATE tenants SET status='suspended' WHERE id=$1", "tenant"],
		["suspended client", "UPDATE oidc_clients SET status='suspended' WHERE client_id=$1", "client"],
		["NULL session client", "UPDATE hapi_sessions SET client_id=NULL WHERE id=$1", "session"],
		["wrong session client", "UPDATE hapi_sessions SET client_id='another-client' WHERE id=$1", "session"],
		["another subject's session", "UPDATE hapi_sessions SET identity_subject_id=$2 WHERE id=$1", "session"],
		["wrong session method", "UPDATE hapi_sessions SET authentication_method='GOOGLE' WHERE id=$1", "session"],
		["revoked session", "UPDATE hapi_sessions SET status='revoked', revoked_at=NOW() WHERE id=$1", "session"],
		["expired idle session", "UPDATE hapi_sessions SET idle_expires_at=NOW()-INTERVAL '1 second' WHERE id=$1", "session"],
		["expired absolute session", "UPDATE hapi_sessions SET idle_expires_at=NOW()-INTERVAL '2 seconds', absolute_expires_at=NOW()-INTERVAL '1 second' WHERE id=$1", "session"],
		["stale authentication", "UPDATE hapi_sessions SET authenticated_at=NOW()-INTERVAL '11 minutes' WHERE id=$1", "session"],
		["authentication after consent", "UPDATE hapi_sessions SET authenticated_at=NOW() WHERE id=$1", "session"],
		["NULL OTP application", "UPDATE verification_challenges SET application_id=NULL WHERE id=$1", "verification"],
		["wrong OTP application", "UPDATE verification_challenges SET application_id=$2 WHERE id=$1", "verification"],
		["wrong OTP tenant", "UPDATE verification_challenges SET tenant_id=$2 WHERE id=$1", "verification"],
		["wrong OTP purpose", "UPDATE verification_challenges SET purpose='RECOVERY' WHERE id=$1", "verification"],
		["wrong OTP email", "UPDATE verification_challenges SET destination_normalized='other@synthetic.test' WHERE id=$1", "verification"],
		["unconsumed OTP", "UPDATE verification_challenges SET status='VERIFIED', consumed_at=NULL WHERE id=$1", "verification"],
		["wrong OTP consumed timestamp", "UPDATE verification_challenges SET consumed_at=NOW() WHERE id=$1", "verification"],
		["OTP consumed after expiry", "UPDATE verification_challenges SET expires_at=NOW()-INTERVAL '1 minute' WHERE id=$1", "verification"]
	] as const;

	it.each(invalidEvidence)("rejects %s without a binding or activation audit", async (_name, sql, target) => {
		const fixture = await createFixture();
		const otherSubject = await createFixture();
		const client = await isolatedPool.connect();
		try {
			await client.query("BEGIN");
			const before = await client.query("SELECT count(*) FROM application_verified_email_audit");
			const targetId = {
				link: fixture.accountLinkId, application: applicationId, client: "eliteplus-web",
				tenant: tenantId, session: fixture.sessionId, verification: fixture.verificationId
			}[target];
			const value = _name === "another subject's session" ? otherSubject.identitySubjectId :
				_name.includes("tenant") ? otherTenantId : otherApplicationId;
			await client.query("SAVEPOINT rejected_activation");
			await expect(insertAlias(fixture, `${randomUUID()}@synthetic.test`, undefined, {
				client,
				beforeInsert: async () => {
					await client.query(sql, sql.includes("$2") ? [targetId, value] : [targetId]);
				}
			})).rejects.toThrow("exact active B3 account link");
			await client.query("ROLLBACK TO SAVEPOINT rejected_activation");
			const bindings = await client.query("SELECT id FROM application_verified_email_bindings WHERE account_link_id=$1",
				[fixture.accountLinkId]);
			expect(bindings.rows).toEqual([]);
			const after = await client.query("SELECT count(*) FROM application_verified_email_audit");
			expect(after.rows).toEqual(before.rows);
		} finally {
			await client.query("ROLLBACK");
			client.release();
		}
	});

	it("rejects a wrong immutable subject and identity attempting to claim the B3 account", async () => {
		const fixture = await createFixture();
		fixture.oidcSubject = randomUUID();
		await expect(insertAlias(fixture, "wrong-subject@synthetic.test")).rejects.toThrow("exact active B3 account link");
		const victim = await createFixture();
		const attacker = await createFixture();
		attacker.accountLinkId = victim.accountLinkId;
		attacker.externalAccountId = victim.externalAccountId;
		await expect(insertAlias(attacker, "wrong-identity@synthetic.test")).rejects.toThrow("exact active B3 account link");
	});

	it("rejects expired and future attestation provenance", async () => {
		for (const options of [
			{ validUntil: new Date(Date.now() - 1000), proofSessionId: null },
			{ attestedAt: new Date(Date.now() + 30_000), proofSessionId: null }
		]) {
			await expect(insertAlias(await createFixture(), `${randomUUID()}@synthetic.test`, undefined, options))
				.rejects.toThrow("exact active B3 account link");
		}
	});

	it("rejects duplicate active subject/account bindings and reused provenance", async () => {
		const fixture = await createFixture();
		const attestationId = `attestation-${randomUUID()}`;
		await insertAlias(fixture, "duplicate-first@synthetic.test", undefined, { attestationId });
		await expect(insertAlias({ ...fixture, verificationId: randomUUID() }, "duplicate-second@synthetic.test"))
			.rejects.toMatchObject({ code: "23505", constraint: "application_verified_email_subject_active_idx" });
		await expect(insertAlias(await createFixture(), "reused-attestation@synthetic.test", undefined, { attestationId }))
			.rejects.toMatchObject({ code: "23505", constraint: "application_verified_email_bindings_base44_attestation_id_key" });
		await expect(isolatedPool.query(`INSERT INTO application_verified_email_bindings
			SELECT gen_random_uuid(), identity_subject_id, hapi_subject, tenant_id, application_id, client_id,
			account_link_id, external_account_id, base44_email, base44_email_verified, verified_email,
			'new-attestation', base44_attested_at, base44_attestation_valid_until, hapi_verification_id,
			hapi_verified_at, consented_session_id, consent_version, consented_at, expires_at, status,
			revoked_at, revocation_reason, created_at, updated_at
			FROM application_verified_email_bindings WHERE account_link_id=$1`, [fixture.accountLinkId]))
			.rejects.toMatchObject({ code: "23505", constraint: "application_verified_email_bindings_hapi_verification_id_key" });
	});

	it("keeps direct and B3 revocation terminal and audits only transitions", async () => {
		const fixture = await createFixture();
		const id = await insertAlias(fixture, "terminal@synthetic.test");
		await isolatedPool.query("UPDATE application_verified_email_bindings SET status='REVOKED' WHERE id=$1", [id]);
		await expect(isolatedPool.query("UPDATE application_verified_email_bindings SET status='ACTIVE' WHERE id=$1", [id]))
			.rejects.toThrow("revocation is terminal");
		await isolatedPool.query("UPDATE application_verified_email_bindings SET status='REVOKED' WHERE id=$1", [id]);
		await isolatedPool.query("UPDATE application_account_links SET status='suspended' WHERE id=$1", [fixture.accountLinkId]);
		await isolatedPool.query("UPDATE application_account_links SET status='active' WHERE id=$1", [fixture.accountLinkId]);
		const audit = await isolatedPool.query("SELECT event_type FROM application_verified_email_audit WHERE binding_id=$1 ORDER BY occurred_at", [id]);
		expect(audit.rows.map(row => row.event_type)).toEqual(["ACTIVATED", "REVOKED"]);
		await expect(repository.resolveActiveAlias({
			oidcSubject: fixture.oidcSubject, identitySubjectId: fixture.identitySubjectId,
			tenantId, applicationId, clientId: "eliteplus-web"
		})).resolves.toBeUndefined();
	});

	it.each([
		["identity_subject_id", "reassigned owner"],
		["external_account_id", "reassigned Base44 account"]
	] as const)("revokes terminally when the active B3 link's %s is changed in place (%s)", async column => {
		const fixture = await createFixture();
		const other = await createFixture();
		const id = await insertAlias(fixture, `${randomUUID()}@synthetic.test`);
		await isolatedPool.query("DELETE FROM application_account_links WHERE id=$1", [other.accountLinkId]);
		const original = column === "identity_subject_id" ? fixture.identitySubjectId : fixture.externalAccountId;
		const replacement = column === "identity_subject_id" ? other.identitySubjectId : `base44-${randomUUID()}`;
		await isolatedPool.query(`UPDATE application_account_links SET ${column}=$2 WHERE id=$1`, [fixture.accountLinkId, replacement]);
		await isolatedPool.query(`UPDATE application_account_links SET ${column}=$2 WHERE id=$1`, [fixture.accountLinkId, original]);
		const binding = await isolatedPool.query("SELECT status, revocation_reason FROM application_verified_email_bindings WHERE id=$1", [id]);
		expect(binding.rows).toEqual([{ status: "REVOKED", revocation_reason: "b3_link_revoked" }]);
		const audit = await isolatedPool.query("SELECT event_type FROM application_verified_email_audit WHERE binding_id=$1 ORDER BY occurred_at", [id]);
		expect(audit.rows.map(row => row.event_type)).toEqual(["ACTIVATED", "B3_LINK_REVOKED"]);
		await expect(repository.resolveActiveAlias({
			oidcSubject: fixture.oidcSubject, identitySubjectId: fixture.identitySubjectId,
			tenantId, applicationId, clientId: "eliteplus-web"
		})).resolves.toBeUndefined();
	});

	it("enforces active Base44 account uniqueness independently of the guard trigger", async () => {
		const fixture = await createFixture();
		const other = await createFixture();
		const id = await insertAlias(fixture, `${randomUUID()}@synthetic.test`);
		const client = await isolatedPool.connect();
		try {
			await client.query("BEGIN");
			await client.query("SET LOCAL session_replication_role = replica");
			await expect(client.query(`INSERT INTO application_verified_email_bindings
				SELECT gen_random_uuid(), $2, $3, tenant_id, application_id, client_id, $4, external_account_id,
				'other-account@synthetic.test', base44_email_verified, 'other-account@synthetic.test', $5,
				base44_attested_at, base44_attestation_valid_until, $6, hapi_verified_at, $7, consent_version,
				consented_at, expires_at, status, revoked_at, revocation_reason, created_at, updated_at
				FROM application_verified_email_bindings WHERE id=$1`,
			[id, other.identitySubjectId, other.oidcSubject, other.accountLinkId, `attestation-${randomUUID()}`,
				other.verificationId, other.sessionId]))
				.rejects.toMatchObject({ code: "23505", constraint: "application_verified_email_account_active_idx" });
		} finally {
			await client.query("ROLLBACK");
			client.release();
		}
	});

	const postActivationDrift = [
		["suspended tenant", "UPDATE tenants SET status='suspended' WHERE id=$1", "tenant"],
		["suspended application", "UPDATE applications SET status='suspended' WHERE id=$1", "application"],
		["suspended client", "UPDATE oidc_clients SET status='suspended' WHERE client_id=$1", "client"],
		["moved client", "UPDATE oidc_clients SET application_id=$2 WHERE client_id=$1", "client"],
		["suspended subject", "UPDATE identity_subjects SET status='SUSPENDED' WHERE id=$1", "subject"],
		["unverified subject email", "UPDATE identity_subjects SET email_verified=FALSE WHERE id=$1", "subject"],
		["changed OTP purpose", "UPDATE verification_challenges SET purpose='RECOVERY' WHERE id=$1", "verification"],
		["changed OTP destination", "UPDATE verification_challenges SET destination_normalized='other@synthetic.test' WHERE id=$1", "verification"]
	] as const;

	it.each(postActivationDrift)("fails closed at live lookup after post-activation %s", async (_name, sql, target) => {
		const fixture = await createFixture();
		await insertAlias(fixture, `${randomUUID()}@synthetic.test`);
		const context = { oidcSubject: fixture.oidcSubject, identitySubjectId: fixture.identitySubjectId,
			tenantId, applicationId, clientId: "eliteplus-web" };
		const client = await isolatedPool.connect();
		try {
			await client.query("BEGIN");
			const targetId = { tenant: tenantId, application: applicationId, client: "eliteplus-web",
				subject: fixture.identitySubjectId, verification: fixture.verificationId }[target];
			await client.query(sql, sql.includes("$2") ? [targetId, otherApplicationId] : [targetId]);
			await expect(new PostgresProductionAliasRepository(client).resolveActiveAlias(context)).resolves.toBeUndefined();
		} finally {
			await client.query("ROLLBACK");
			client.release();
		}
		await expect(repository.resolveActiveAlias(context)).resolves.toEqual({
			email: expect.stringMatching(/@synthetic\.test$/), emailVerified: true
		});
	});

	async function createSession(identitySubjectId: string, clientId: string | null = "eliteplus-web",
		status = "active"): Promise<string> {
		const sessionId = randomUUID();
		await isolatedPool.query(`INSERT INTO hapi_sessions
			(id, identity_subject_id, client_id, authentication_method, status, authenticated_at,
			token_hash, csrf_token_hash, idle_expires_at, absolute_expires_at, last_seen_at, revoked_at, created_at, updated_at)
			VALUES ($1, $2, $3, 'HAPI_EMAIL', $4, NOW() - INTERVAL '20 seconds', $1::uuid::text, $1::uuid::text,
			NOW() + INTERVAL '5 minutes', NOW() + INTERVAL '10 minutes', NOW(),
			CASE WHEN $4 = 'revoked' THEN NOW() END, NOW(), NOW())`,
		[sessionId, identitySubjectId, clientId, status]);
		return sessionId;
	}

	it("binds consent to the exact authenticated session that consumed the OTP", async () => {
		const accepted = await createFixture();
		await insertAlias(accepted, "session-bound@synthetic.test");
		const proof = await isolatedPool.query("SELECT consumed_session_id FROM production_alias_otp_session_proofs WHERE verification_id=$1",
			[accepted.verificationId]);
		expect(proof.rows).toEqual([{ consumed_session_id: accepted.sessionId }]);

		const missing = await createFixture();
		await expect(insertAlias(missing, "no-session-proof@synthetic.test", undefined, { proofSessionId: null }))
			.rejects.toThrow("consent session must be the session that consumed the OTP");

		const sibling = await createFixture();
		const otherSession = await createSession(sibling.identitySubjectId);
		await expect(insertAlias(sibling, "sibling-session@synthetic.test", undefined, { proofSessionId: otherSession }))
			.rejects.toThrow("consent session must be the session that consumed the OTP");
		const bindings = await isolatedPool.query(`SELECT count(*)::int AS count FROM application_verified_email_bindings
			WHERE account_link_id = ANY($1::uuid[])`, [[missing.accountLinkId, sibling.accountLinkId]]);
		expect(bindings.rows).toEqual([{ count: 0 }]);
	});

	it("records OTP session proofs only for active same-subject, same-client sessions and keeps them immutable", async () => {
		const attacker = await createFixture();
		const wrongClient = await createFixture();
		const nullClient = await createFixture();
		const revoked = await createFixture();
		const proofSessions: Array<[Fixture, string]> = [
			[attacker, (await createFixture()).sessionId],
			[wrongClient, await createSession(wrongClient.identitySubjectId, "another-client")],
			[nullClient, await createSession(nullClient.identitySubjectId, null)],
			[revoked, await createSession(revoked.identitySubjectId, "eliteplus-web", "revoked")]
		];
		for (const [fixture, proofSessionId] of proofSessions) {
			await expect(insertAlias(fixture, `${randomUUID()}@synthetic.test`, undefined, { proofSessionId }))
				.rejects.toThrow("must be consumed by an active authenticated HAPI session");
		}

		const proofFailures: Array<[string, string]> = [
			["wrong purpose", "UPDATE verification_challenges SET purpose='RECOVERY' WHERE id=$1"],
			["unconsumed", "UPDATE verification_challenges SET status='VERIFIED', consumed_at=NULL WHERE id=$1"],
			["stale consumption", "UPDATE verification_challenges SET consumed_at=NOW()-INTERVAL '11 minutes' WHERE id=$1"]
		];
		for (const [, sql] of proofFailures) {
			const fixture = await createFixture();
			const client = await isolatedPool.connect();
			try {
				await client.query("BEGIN");
				await client.query(`INSERT INTO verification_challenges
					(id, tenant_id, application_id, channel, purpose, status, destination_normalized, consumed_at,
					destination_hash, code_hash, expires_at, attempt_count, max_attempts, send_count,
					last_sent_at, verified_at, created_at, updated_at)
					VALUES ($1, $2, $3, 'EMAIL', 'PRODUCTION_ALIAS', 'CONSUMED', 'proof@synthetic.test', NOW(),
					$1::uuid::text, $1::uuid::text, NOW() + INTERVAL '5 minutes', 0, 5, 1, NOW(), NOW(), NOW(), NOW())`,
				[fixture.verificationId, tenantId, applicationId]);
				await client.query(sql, [fixture.verificationId]);
				await expect(client.query(`INSERT INTO production_alias_otp_session_proofs
					(verification_id, consumed_session_id, identity_subject_id, client_id, consumed_at, created_at)
					SELECT id, $2, $3, 'eliteplus-web', COALESCE(consumed_at, NOW()), NOW() FROM verification_challenges WHERE id=$1`,
				[fixture.verificationId, fixture.sessionId, fixture.identitySubjectId]))
					.rejects.toThrow("must be consumed by an active authenticated HAPI session");
			} finally {
				await client.query("ROLLBACK");
				client.release();
			}
		}

		const fixture = await createFixture();
		await insertAlias(fixture, "immutable-proof@synthetic.test");
		const otherSession = await createSession(fixture.identitySubjectId);
		await expect(isolatedPool.query("UPDATE production_alias_otp_session_proofs SET consumed_session_id=$2 WHERE verification_id=$1",
			[fixture.verificationId, otherSession])).rejects.toThrow("OTP session proofs are immutable");
		await expect(isolatedPool.query("DELETE FROM production_alias_otp_session_proofs WHERE verification_id=$1",
			[fixture.verificationId])).rejects.toThrow("OTP session proofs are immutable");
	});

	it("isolates live lookup by subject, identity, tenant, application and client", async () => {
		const fixture = await createFixture();
		await insertAlias(fixture, "lookup-isolation@synthetic.test");
		const context = { oidcSubject: fixture.oidcSubject, identitySubjectId: fixture.identitySubjectId,
			tenantId, applicationId, clientId: "eliteplus-web" };
		for (const key of ["oidcSubject", "identitySubjectId", "tenantId", "applicationId", "clientId"] as const) {
			await expect(repository.resolveActiveAlias({ ...context, [key]: randomUUID() })).resolves.toBeUndefined();
		}
	});

	it("preserves the production migration's deferred OTP-purpose boundary", async () => {
		const fixture = await createFixture();
		await insertAlias(fixture, "purpose-boundary@synthetic.test");
		const client = await isolatedPool.connect();
		try {
			await client.query("BEGIN");
			await client.query("ALTER TABLE verification_challenges DROP CONSTRAINT verification_challenges_purpose_check");
			await client.query("ALTER TABLE verification_challenges ADD CONSTRAINT verification_challenges_purpose_check CHECK (purpose IN ('REGISTRATION', 'INVITATION', 'RECOVERY', 'EMAIL_CHANGE', 'AUTHENTICATION', 'SANDBOX_ALIAS')) NOT VALID");
			await expect(client.query(`INSERT INTO verification_challenges SELECT gen_random_uuid(), tenant_id,
				application_id, channel, purpose, destination_normalized, destination_hash, code_hash, status,
				expires_at, attempt_count, max_attempts, send_count, last_sent_at, verified_at, consumed_at,
				created_at, updated_at FROM verification_challenges WHERE id=$1`, [fixture.verificationId]))
				.rejects.toMatchObject({ code: "23514", constraint: "verification_challenges_purpose_check" });
		} finally {
			await client.query("ROLLBACK");
			client.release();
		}
	});

	it.each(["alias", "B3 link"] as const)("fails closed at real OIDC endpoints after database %s revocation", async kind => {
		ensureOidcTestEnvironment();
		const fixture = await createFixture();
		const bindingId = await insertAlias(fixture, `${randomUUID()}@synthetic.test`);
		const primaryEmail = `${fixture.identitySubjectId}@synthetic.test`;
		const lookup = vi.spyOn(identityRegistry, "findByOidcSubject").mockResolvedValue({
			id: fixture.identitySubjectId, oidcSubject: fixture.oidcSubject, primaryProvider: "HAPI_EMAIL",
			primaryProviderSubject: primaryEmail, email: primaryEmail, emailVerified: true, status: "ACTIVE",
			createdAt: new Date().toISOString(), updatedAt: new Date().toISOString()
		});
		const clients = new PostgresOIDCClientRepository(isolatedPool);
		const service = new OIDCService({
			authenticationProvider: {
				async authenticate() { throw new Error("Unused synthetic provider"); },
				async cancel() {}, async logout() {}, async status() { return { state: "idle" }; }
			},
			oidcClients: clients,
			clientAuthority: { clients, applications: new PostgresApplicationRepository(isolatedPool),
				tenants: new PostgresTenantRepository(isolatedPool) }
		});
		service.configureProductionAliasClaimResolver(new ProductionAliasClaimResolver(repository, {
			claimsEnabled: () => true,
			grants: () => [{ clientId: "eliteplus-web", applicationId, tenantId }],
			pilotSubjects: () => new Set([fixture.oidcSubject])
		}));
		service.configureEmailAuthentication({
			async consume() {
				return { id: fixture.identitySubjectId, sub: fixture.oidcSubject, email: primaryEmail,
					emailVerified: true, authenticationMethod: "HAPI_EMAIL", assurance: "email_otp",
					authenticatedAt: new Date().toISOString() };
			}
		});
		const app = Fastify();
		try {
			await app.register(formbody);
			await service.registerEndpoints(app);
			await app.ready();
			const verifier = "database-alias-endpoint-verifier-123456789";
			const authorize = () => app.inject({ method: "POST", url: "/authorize", payload: {
				client_id: "eliteplus-web", redirect_uri: "https://synthetic.test/callback", response_type: "code",
				scope: "openid email", nonce: randomUUID(), code_challenge: pkceChallengeFromVerifier(verifier),
				code_challenge_method: "S256", authentication_result: "a".repeat(43)
			} });
			const exchange = (code: string) => app.inject({ method: "POST", url: "/token",
				headers: { authorization: `Basic ${Buffer.from("eliteplus-web:synthetic-only").toString("base64")}`,
					"content-type": "application/x-www-form-urlencoded" },
				payload: new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: verifier,
					redirect_uri: "https://synthetic.test/callback" }).toString() });
			const authorized = await authorize();
			const pending = await authorize();
			expect(authorized.statusCode).toBe(200);
			expect(pending.statusCode).toBe(200);
			const tokens = await exchange(new URL(authorized.json().redirectUri).searchParams.get("code")!);
			expect(tokens.statusCode).toBe(200);
			const info = () => app.inject({ method: "GET", url: "/userinfo",
				headers: { authorization: `Bearer ${tokens.json().access_token}` } });
			const accepted = await info();
			expect(accepted.statusCode).toBe(200);
			expect(accepted.json().email_verified).toBe(true);
			expect(accepted.json().email).not.toBe(primaryEmail);
			if (kind === "alias") {
				await isolatedPool.query("UPDATE application_verified_email_bindings SET status='REVOKED' WHERE id=$1", [bindingId]);
			} else {
				await isolatedPool.query("UPDATE application_account_links SET status='suspended' WHERE id=$1", [fixture.accountLinkId]);
			}
			expect((await authorize()).statusCode).toBe(403);
			const rejected = await exchange(new URL(pending.json().redirectUri).searchParams.get("code")!);
			expect(rejected.statusCode).toBe(400);
			expect(rejected.json()).toEqual({ error: "invalid_grant" });
			const invalid = await info();
			expect(invalid.statusCode).toBe(401);
			expect(invalid.json()).toEqual({ error: "invalid_token" });
			expect(invalid.body).not.toContain(primaryEmail);
		} finally {
			await app.close();
			lookup.mockRestore();
		}
	});
});
