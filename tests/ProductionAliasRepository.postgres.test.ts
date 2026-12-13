import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { PostgresProductionAliasRepository } from "../src/identity/verifiedAlias/PostgresProductionAliasRepository.js";

const testDatabaseUrl = process.env.HAPI_PRODUCTION_ALIAS_TEST_DATABASE_URL;
if (testDatabaseUrl && testDatabaseUrl === process.env.DATABASE_URL) {
	throw new Error("HAPI_PRODUCTION_ALIAS_TEST_DATABASE_URL must be separate from DATABASE_URL");
}
const testDatabaseName = testDatabaseUrl ? new URL(testDatabaseUrl).pathname.replace(/^\//, "") : "";
if (testDatabaseUrl && !/(^|[-_])test($|[-_])/i.test(testDatabaseName)) {
	throw new Error("HAPI_PRODUCTION_ALIAS_TEST_DATABASE_URL must point to a database with 'test' in its name");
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

	beforeAll(async () => {
		if (!testDatabaseUrl) throw new Error("PostgreSQL test URL is unavailable");
		adminPool = new Pool({ connectionString: testDatabaseUrl });
		schemaName = `b5a_${randomUUID().replace(/-/g, "")}`;
		await adminPool.query(`CREATE SCHEMA ${schemaName}`);
		isolatedPool = new Pool({ connectionString: testDatabaseUrl, options: `-c search_path=${schemaName}` });
		await isolatedPool.query(`
			CREATE TABLE identity_subjects (
				id UUID PRIMARY KEY, oidc_subject UUID NOT NULL UNIQUE, primary_provider TEXT NOT NULL,
				email_verified BOOLEAN NOT NULL, status TEXT NOT NULL
			);
			CREATE TABLE tenants (id UUID PRIMARY KEY, status TEXT NOT NULL);
			CREATE TABLE applications (id UUID PRIMARY KEY, tenant_id UUID NOT NULL REFERENCES tenants(id), status TEXT NOT NULL);
			CREATE TABLE oidc_clients (
				client_id TEXT PRIMARY KEY, application_id UUID NOT NULL REFERENCES applications(id), status TEXT NOT NULL
			);
			CREATE TABLE application_account_links (
				id UUID PRIMARY KEY, identity_subject_id UUID NOT NULL REFERENCES identity_subjects(id),
				application_id UUID NOT NULL REFERENCES applications(id), external_account_id TEXT NOT NULL,
				status TEXT NOT NULL, UNIQUE(application_id, external_account_id), UNIQUE(identity_subject_id, application_id)
			);
			CREATE TABLE verification_challenges (
				id UUID PRIMARY KEY, tenant_id UUID NOT NULL, application_id UUID NOT NULL,
				channel TEXT NOT NULL, purpose TEXT NOT NULL, status TEXT NOT NULL,
				destination_normalized TEXT NOT NULL, consumed_at TIMESTAMPTZ NOT NULL
			);
			CREATE TABLE hapi_sessions (
				id UUID PRIMARY KEY, identity_subject_id UUID NOT NULL REFERENCES identity_subjects(id),
				client_id TEXT NOT NULL, authentication_method TEXT NOT NULL, status TEXT NOT NULL,
				authenticated_at TIMESTAMPTZ NOT NULL
			);
		`);
		await isolatedPool.query(readFileSync(new URL("../src/identity/verifiedAlias/schema.sql", import.meta.url), "utf8"));
		repository = new PostgresProductionAliasRepository(isolatedPool);
		tenantId = randomUUID();
		applicationId = randomUUID();
		await isolatedPool.query("INSERT INTO tenants (id, status) VALUES ($1, 'active')", [tenantId]);
		await isolatedPool.query("INSERT INTO applications (id, tenant_id, status) VALUES ($1, $2, 'active')",
			[applicationId, tenantId]);
		await isolatedPool.query("INSERT INTO oidc_clients (client_id, application_id, status) VALUES ('eliteplus-web', $1, 'active')",
			[applicationId]);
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
			(id, oidc_subject, primary_provider, email_verified, status)
			VALUES ($1, $2, 'HAPI_EMAIL', TRUE, 'ACTIVE')`, [fixture.identitySubjectId, fixture.oidcSubject]);
		await isolatedPool.query(`INSERT INTO application_account_links
			(id, identity_subject_id, application_id, external_account_id, status)
			VALUES ($1, $2, $3, $4, 'active')`,
		[fixture.accountLinkId, fixture.identitySubjectId, applicationId, fixture.externalAccountId]);
		await isolatedPool.query(`INSERT INTO hapi_sessions
			(id, identity_subject_id, client_id, authentication_method, status, authenticated_at)
			VALUES ($1, $2, 'eliteplus-web', 'HAPI_EMAIL', 'active', NOW() - INTERVAL '20 seconds')`,
		[fixture.sessionId, fixture.identitySubjectId]);
		return fixture;
	}

	async function insertAlias(fixture: Fixture, email: string, expiresAt = new Date(Date.now() + 60_000)): Promise<string> {
		const bindingId = randomUUID();
		const attestedAt = new Date(Date.now() - 10_000);
		const attestationValidUntil = new Date(Date.now() + 60_000);
		await isolatedPool.query(`INSERT INTO verification_challenges
			(id, tenant_id, application_id, channel, purpose, status, destination_normalized, consumed_at)
			VALUES ($1, $2, $3, 'EMAIL', 'PRODUCTION_ALIAS', 'CONSUMED', lower($4), $5)`,
		[fixture.verificationId, tenantId, applicationId, email, attestedAt]);
		await isolatedPool.query(`INSERT INTO application_verified_email_bindings (
			id, identity_subject_id, hapi_subject, tenant_id, application_id, client_id, account_link_id,
			external_account_id, base44_email, base44_email_verified, verified_email, base44_attestation_id, base44_attested_at,
			base44_attestation_valid_until, hapi_verification_id, hapi_verified_at, consented_session_id,
			consent_version, consented_at, expires_at, status, created_at, updated_at
		) VALUES (
			$1,$2,$3,$4,$5,'eliteplus-web',$6,$7,$8,TRUE,$8,$9,$10,$11,$12,$10,$13,
			'v1',$10,$14,'ACTIVE',$10,$10
		)`, [
			bindingId, fixture.identitySubjectId, fixture.oidcSubject, tenantId, applicationId,
			fixture.accountLinkId, fixture.externalAccountId, email, `attestation-${randomUUID()}`,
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
		await insertAlias(first, "member@synthetic.test");
		await expect(insertAlias(second, "MEMBER@SYNTHETIC.TEST")).rejects.toMatchObject({ code: "23505" });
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
});
