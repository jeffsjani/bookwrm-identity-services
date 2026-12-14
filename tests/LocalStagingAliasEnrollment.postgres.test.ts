import { createHash, generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import formbody from "@fastify/formbody";
import Fastify from "fastify";
import pg from "pg";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { identityRegistry } from "../src/identity/IdentityRegistry.js";
import { PostgresApplicationRepository } from "../src/identity/PostgresApplicationRepository.js";
import { PostgresIdentitySubjectRepository } from "../src/identity/PostgresIdentitySubjectRepository.js";
import { PostgresOIDCClientRepository } from "../src/identity/PostgresOIDCClientRepository.js";
import { PostgresTenantRepository } from "../src/identity/PostgresTenantRepository.js";
import { PostgresProductionAliasRepository } from "../src/identity/verifiedAlias/PostgresProductionAliasRepository.js";
import {
	LocalStagingAliasEnrollment,
	LOCAL_STAGING_ALIAS_CONSENT_VERSION
} from "../src/identity/verifiedAlias/LocalStagingAliasEnrollment.js";
import { LOCAL_STAGING_ALIAS_CLIENT_ID as clientId } from "../src/identity/verifiedAlias/VerifiedAliasGrants.js";
import { OIDCService } from "../src/oidc/OIDCService.js";
import { stagingAttestationVectors } from "./fixtures/base44StagingAttestationVectors.js";
import { ensureOidcTestEnvironment, pkceChallengeFromVerifier } from "./oidcTestHarness.js";

// Only this suite substitutes an ephemeral test signer. The pinned key is tested separately with the exact Base44 vectors.
const keys = await vi.hoisted(async () => {
	const { generateKeyPairSync } = await import("node:crypto");
	return generateKeyPairSync("ec", { namedCurve: "P-256" });
});
vi.mock("../src/identity/verifiedAlias/Base44StagingContract.js", () => ({
	stagingAttestationPublicJwk: keys.publicKey.export({ format: "jwk" })
}));

const databaseUrl = process.env.HAPI_STAGING_ALIAS_TEST_DATABASE_URL;
const foreignClientId = "local-unrelated-client";
const redirectUri = "https://synthetic.test/callback";
const tenantId = randomUUID();
const applicationId = randomUUID();

function signedToken(challenge: string, subject: string, email: string, claims: Record<string, unknown> = {},
	header: Record<string, unknown> = {}, key: KeyObject = keys.privateKey): string {
	const iat = Math.floor(Date.now() / 1000);
	const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
	const input = `${encode({ alg: "ES256", typ: "JWT", kid: "stg-es256-ae008f38", ...header })}.${encode({
		iss: "elite-plus-staging", aud: "hapi-staging", sub: subject, email, email_source: "base44_session",
		challenge, challenge_source: "hapi", jti: randomUUID(), iat, exp: iat + 120, ...claims
	})}`;
	return `${input}.${sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
}

describe.skipIf(!databaseUrl)("local staging attestation enrollment on disposable PostgreSQL", () => {
	let pool: pg.Pool;
	const services: LocalStagingAliasEnrollment[] = [];

	beforeAll(async () => {
		if (!databaseUrl || databaseUrl === process.env.DATABASE_URL) throw new Error("A dedicated test URL is required");
		const url = new URL(databaseUrl);
		if (url.protocol !== "postgresql:" || url.hostname !== "127.0.0.1" || !url.port ||
			!/^\/b52c_test_[0-9a-f]{32}$/.test(url.pathname) || url.search || url.hash) {
			throw new Error("B5.2C tests require a dedicated disposable loopback database");
		}
		pool = new pg.Pool({ connectionString: databaseUrl, ssl: false, options: "-c search_path=public" });
		for (const file of ["identity/schema.sql", "identity/schema-sessions.sql", "email/schema.sql"]) {
			await pool.query(readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8"));
		}
		await new PostgresProductionAliasRepository(pool).ensureSchema();
		await pool.query(`INSERT INTO tenants (id,name,slug,status,created_at,updated_at)
			VALUES ($1,'Synthetic staging','synthetic-staging','active',NOW(),NOW())`, [tenantId]);
		await pool.query(`INSERT INTO applications (id,tenant_id,name,slug,application_key,status,
			allowed_authentication_methods,created_at,updated_at)
			VALUES ($1,$2,'Synthetic staging','synthetic-staging','SYNTHETIC_STAGING','active','{HAPI_EMAIL}',NOW(),NOW())`,
		[applicationId, tenantId]);
		for (const id of [clientId, foreignClientId]) {
			await pool.query(`INSERT INTO oidc_clients (id,client_id,application_id,client_secret,redirect_uris,scopes,grant_types,
				response_types,token_endpoint_auth_method,require_pkce,status,created_at,updated_at)
				VALUES (gen_random_uuid(),$1,$2,'synthetic-only',ARRAY[$3],'{openid,email}','{authorization_code}','{code}',
					'client_secret_basic',true,'active',NOW(),NOW())`, [id, applicationId, redirectUri]);
		}
		const fixture = await createFixture();
		await fixture.enrollment.ensureSchema();
	});

	afterEach(async () => {
		await Promise.all(services.splice(0).map(service => service.close()));
	});

	afterAll(async () => {
		await Promise.all(services.splice(0).map(service => service.close()));
		await pool?.end();
	});

	async function createSession(identitySubjectId: string): Promise<string> {
		const sessionId = randomUUID();
		await pool.query(`INSERT INTO hapi_sessions (id,identity_subject_id,client_id,authentication_method,status,
			authenticated_at,token_hash,csrf_token_hash,idle_expires_at,absolute_expires_at,last_seen_at,created_at,updated_at)
			VALUES ($1,$2,$3,'HAPI_EMAIL','active',NOW(),$1::uuid::text,$1::uuid::text,NOW()+INTERVAL '5 minutes',
				NOW()+INTERVAL '10 minutes',NOW(),NOW(),NOW())`, [sessionId, identitySubjectId, clientId]);
		return sessionId;
	}

	async function createFixture(externalAccountId = `synthetic-${randomUUID()}`, email = `${randomUUID()}@eliteplus.test`) {
		const identitySubjectId = randomUUID();
		const oidcSubject = randomUUID();
		const linkId = randomUUID();
		const primaryEmail = `${identitySubjectId}@hapi.test`;
		await pool.query(`INSERT INTO identity_subjects (id,oidc_subject,primary_provider,primary_provider_subject,email,
			email_verified,status,created_at,updated_at)
			VALUES ($1,$2,'HAPI_EMAIL',$3,$3,TRUE,'ACTIVE',NOW(),NOW())`, [identitySubjectId, oidcSubject, primaryEmail]);
		await pool.query(`INSERT INTO application_account_links (id,identity_subject_id,application_id,external_account_id,
			status,created_at,updated_at) VALUES ($1,$2,$3,$4,'active',NOW(),NOW())`,
		[linkId, identitySubjectId, applicationId, externalAccountId]);
		const context = { clientId, tenantId, applicationId, identitySubjectId, oidcSubject,
			sessionId: await createSession(identitySubjectId) };
		const enrollment = new LocalStagingAliasEnrollment(databaseUrl!, { ...context, externalAccountId, email });
		services.push(enrollment);
		const consent = { version: LOCAL_STAGING_ALIAS_CONSENT_VERSION, accepted: true, email };
		return { context, mailbox: enrollment.mailbox, enrollment, consent, linkId, externalAccountId, email, primaryEmail };
	}

	type Fixture = Awaited<ReturnType<typeof createFixture>>;

	async function start(fixture: Fixture, claims?: Record<string, unknown>) {
		const { context, enrollment, mailbox, externalAccountId, email } = fixture;
		const challenge = await enrollment.issueChallenge(context);
		const token = signedToken(challenge, externalAccountId, email, claims);
		await expect(enrollment.beginMailboxVerification(context, token)).resolves.toEqual({ email });
		const { code, sendId } = mailbox.messages.at(-1)!;
		const verification = await pool.query<{ challenge_id: string }>(
			"SELECT challenge_id FROM verification_delivery_events WHERE send_id=$1 AND state='SEND_REQUESTED'", [sendId]);
		return { challenge, token, code, verificationId: verification.rows[0].challenge_id };
	}

	async function acceptanceState(challenge: string) {
		return (await pool.query(`SELECT c.consumed_at IS NOT NULL AS spent, v.status,
			p.verification_id IS NOT NULL AS session_proof, b.id AS binding_id
			FROM local_staging_alias_challenges c LEFT JOIN verification_challenges v ON v.id=c.verification_id
			LEFT JOIN production_alias_otp_session_proofs p ON p.verification_id=v.id
			LEFT JOIN application_verified_email_bindings b ON b.hapi_verification_id=v.id
			WHERE c.challenge_hash=$1`, [createHash("sha256").update(challenge).digest("hex")])).rows[0];
	}

	it("enrolls a verified alias and uses it only for the local client at real in-process OIDC endpoints", async () => {
		ensureOidcTestEnvironment();
		const f = await createFixture();
		const subjects = new PostgresIdentitySubjectRepository(pool);
		const lookup = vi.spyOn(identityRegistry, "findByOidcSubject").mockImplementation(subjects.findByOidcSubject.bind(subjects));
		const clients = new PostgresOIDCClientRepository(pool);
		const service = new OIDCService({
			authenticationProvider: {
				async authenticate() { throw new Error("Unused local provider"); },
				async cancel() {}, async logout() {}, async status() { return { state: "idle" }; }
			},
			oidcClients: clients,
			clientAuthority: { clients, applications: new PostgresApplicationRepository(pool),
				tenants: new PostgresTenantRepository(pool) }
		});
		service.configureEmailAuthentication({
			async consume() {
				return { id: f.context.identitySubjectId, sub: f.context.oidcSubject, email: f.primaryEmail,
					emailVerified: true, authenticationMethod: "HAPI_EMAIL", assurance: "email_otp",
					authenticatedAt: new Date().toISOString() };
			}
		});
		const app = Fastify();
		try {
			await app.register(formbody);
			await service.registerEndpoints(app);
			await app.ready();
			const verifier = "local-staging-alias-verifier-012345678901234567";
			const authorize = (id: string) => app.inject({ method: "POST", url: "/authorize", payload: {
				client_id: id, redirect_uri: redirectUri, response_type: "code", scope: "openid email", nonce: randomUUID(),
				code_challenge: pkceChallengeFromVerifier(verifier), code_challenge_method: "S256", authentication_result: "a".repeat(43)
			} });
			const exchange = (id: string, code: string) => app.inject({ method: "POST", url: "/token",
				headers: { authorization: `Basic ${Buffer.from(`${id}:synthetic-only`).toString("base64")}`,
					"content-type": "application/x-www-form-urlencoded" },
				payload: new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: verifier,
					redirect_uri: redirectUri }).toString() });
			const info = (accessToken: string) => app.inject({ method: "GET", url: "/userinfo",
				headers: { authorization: `Bearer ${accessToken}` } });
			const authorizationCode = (response: Awaited<ReturnType<typeof authorize>>) =>
				new URL(response.json().redirectUri).searchParams.get("code")!;

			const started = await start(f);
			expect(started.challenge).toMatch(/^[A-Za-z0-9._~-]{16,128}$/);
			expect(await f.enrollment.issueChallenge(f.context)).not.toBe(started.challenge);
			await f.enrollment.verifyMailbox(f.context, started.challenge, started.code, f.consent);
			const bindingId = await f.enrollment.activate(f.context, started.challenge, f.consent);
			expect(await acceptanceState(started.challenge)).toEqual({
				spent: true, status: "CONSUMED", session_proof: true, binding_id: bindingId
			});
			expect((await authorize(clientId)).statusCode).toBe(403);
			service.configureLocalStagingAliasClaimResolver(f.enrollment.claimResolver());
			const authorized = await authorize(clientId);
			expect(authorized.statusCode).toBe(200);
			const tokens = await exchange(clientId, authorizationCode(authorized));
			expect(tokens.statusCode).toBe(200);
			const claims = JSON.parse(Buffer.from(tokens.json().id_token.split(".")[1], "base64url").toString());
			expect(claims).toMatchObject({ sub: f.context.oidcSubject, email: f.email, email_verified: true });
			expect(JSON.stringify(claims)).not.toContain(f.primaryEmail);
			const userInfo = await info(tokens.json().access_token);
			expect(userInfo.json()).toMatchObject({ sub: f.context.oidcSubject, email: f.email, email_verified: true });
			expect(userInfo.body).not.toContain(f.primaryEmail);
			const unrelated = await exchange(foreignClientId, authorizationCode(await authorize(foreignClientId)));
			expect(unrelated.statusCode).toBe(200);
			expect((await info(unrelated.json().access_token)).json()).toMatchObject({ email: f.primaryEmail });
			expect(await subjects.findByOidcSubject(f.context.oidcSubject)).toMatchObject({
				oidcSubject: f.context.oidcSubject, email: f.primaryEmail
			});
			for (const scope of [{ externalAccountId: "synthetic-reassigned", email: f.email },
				{ externalAccountId: f.externalAccountId, email: "updated@eliteplus.test" }]) {
				const changed = new LocalStagingAliasEnrollment(databaseUrl!, { ...f.context, ...scope });
				services.push(changed);
				await expect(changed.claimResolver().resolve(f.context)).rejects.toThrow("production_alias_claim_denied");
			}
			await pool.query("UPDATE application_account_links SET status='suspended' WHERE id=$1", [f.linkId]);
			expect((await authorize(clientId)).statusCode).toBe(403);
			expect((await info(tokens.json().access_token)).statusCode).toBe(401);
			expect((await pool.query("SELECT status FROM application_verified_email_bindings WHERE id=$1", [bindingId])).rows)
				.toEqual([{ status: "REVOKED" }]);
		} finally {
			await app.close();
			lookup.mockRestore();
		}
	});

	it("rejects wrong keys, headers and signed claims before sending OTP", async () => {
		const f = await createFixture();
		const challenge = await f.enrollment.issueChallenge(f.context);
		const wrongKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
		const iat = Math.floor(Date.now() / 1000);
		const token = (claims?: Record<string, unknown>, header?: Record<string, unknown>, key?: KeyObject) =>
			signedToken(challenge, f.externalAccountId, f.email, claims, header, key);
		const cases = [
			[token({}, {}, wrongKey), "bad_signature"],
			[token({}, { alg: "HS256" }), "invalid_header"],
			[token({}, { kid: "not-approved" }), "invalid_header"],
			[token({ iss: "not-staging" }), "invalid_claims"],
			[token({ aud: "not-hapi" }), "invalid_claims"],
			[token({ email_source: "input" }), "invalid_claims"],
			[token({ challenge_source: "base44" }), "invalid_claims"],
			[token({ jti: "not-a-uuid" }), "invalid_claims"],
			[token({ iat, exp: iat + 121 }), "invalid_lifetime"],
			[token({ iat: iat + 90, exp: iat + 210 }), "issued_in_future"],
			[token({ iat: iat - 130, exp: iat - 10 }), "expired"],
			[token({ sub: "synthetic-other" }), "attestation_mismatch"],
			[token({ email: "synthetic-other@eliteplus.test" }), "attestation_mismatch"]
		];
		for (const [compact, error] of cases) {
			await expect(f.enrollment.beginMailboxVerification(f.context, compact)).rejects.toThrow(error);
		}
		expect(f.mailbox.messages).toHaveLength(0);
		expect(await acceptanceState(challenge)).toMatchObject({ spent: false, status: null, binding_id: null });
	});

	it("rejects expired challenges and attestations that predate issuance or expire during enrollment", async () => {
		const f = await createFixture();
		const token = (challenge: string, claims?: Record<string, unknown>) => signedToken(challenge, f.externalAccountId, f.email, claims);
		const challenge = await f.enrollment.issueChallenge(f.context);
		const now = Math.floor(Date.now() / 1000);
		await expect(f.enrollment.beginMailboxVerification(f.context, token(challenge, { iat: now - 10, exp: now + 110 })))
			.rejects.toThrow("challenge_denied");
		await pool.query(`UPDATE local_staging_alias_challenges
			SET issued_at=NOW()-INTERVAL '121 seconds', expires_at=NOW()-INTERVAL '1 second' WHERE session_id=$1`,
		[f.context.sessionId]);
		await expect(f.enrollment.beginMailboxVerification(f.context, token(challenge))).rejects.toThrow("challenge_denied");
		expect(f.mailbox.messages).toHaveLength(0);
		const started = await start(f);
		await f.enrollment.verifyMailbox(f.context, started.challenge, started.code, f.consent);
		await pool.query(`UPDATE local_staging_alias_challenges SET attestation_expires_at=NOW()-INTERVAL '1 second'
			WHERE verification_id=$1`, [started.verificationId]);
		await expect(f.enrollment.activate(f.context, started.challenge, f.consent)).rejects.toThrow("challenge_denied");
		expect(await acceptanceState(started.challenge)).toMatchObject({ spent: false, status: "VERIFIED", binding_id: null });
	});

	it("requires the exact scoped active HAPI session and rejects unauthorized account selection", async () => {
		const f = await createFixture();
		const other = await createFixture();
		const challenge = await f.enrollment.issueChallenge(f.context);
		const token = signedToken(challenge, f.externalAccountId, f.email);
		for (const context of [
			{ ...f.context, tenantId: randomUUID() }, { ...f.context, applicationId: randomUUID() },
			{ ...f.context, clientId: foreignClientId }, { ...f.context, oidcSubject: other.context.oidcSubject },
			{ ...f.context, sessionId: other.context.sessionId }, other.context
		]) {
			await expect(f.enrollment.issueChallenge(context)).rejects.toThrow("context_denied");
			await expect(f.enrollment.beginMailboxVerification(context, token)).rejects.toThrow("context_denied");
		}
		const alternate = { ...f.context, sessionId: await createSession(f.context.identitySubjectId) };
		await expect(f.enrollment.beginMailboxVerification(alternate, token)).rejects.toThrow("challenge_denied");
		const started = await start(f);
		await expect(f.enrollment.verifyMailbox(alternate, started.challenge, started.code, f.consent)).rejects.toThrow("challenge_denied");
		await f.enrollment.verifyMailbox(f.context, started.challenge, started.code, f.consent);
		await expect(f.enrollment.activate(alternate, started.challenge, f.consent)).rejects.toThrow("challenge_denied");
		await pool.query("UPDATE application_account_links SET status='suspended' WHERE id=$1", [f.linkId]);
		await expect(f.enrollment.activate(f.context, started.challenge, f.consent)).rejects.toThrow("context_denied");
		expect(await acceptanceState(started.challenge)).toMatchObject({ spent: false, status: "VERIFIED", binding_id: null });
	});

	it("requires explicit consent to the exact email and independent, unexpired OTP evidence", async () => {
		const f = await createFixture();
		const started = await start(f);
		for (const consent of [undefined, { ...f.consent, accepted: false }, { ...f.consent, version: "old" },
			{ ...f.consent, email: f.primaryEmail }]) {
			await expect(f.enrollment.verifyMailbox(f.context, started.challenge, started.code, consent)).rejects.toThrow("consent_required");
			await expect(f.enrollment.activate(f.context, started.challenge, consent)).rejects.toThrow("consent_required");
		}
		await expect(f.enrollment.activate(f.context, started.challenge, f.consent)).rejects.toThrow("mailbox_verification_required");
		const incorrectCode = started.code === "000000" ? "000001" : "000000";
		await expect(f.enrollment.verifyMailbox(f.context, started.challenge, incorrectCode, f.consent)).rejects.toThrow("INVALID_CODE");
		await f.enrollment.verifyMailbox(f.context, started.challenge, started.code, f.consent);
		await pool.query("UPDATE verification_challenges SET expires_at=NOW()-INTERVAL '1 second' WHERE id=$1",
			[started.verificationId]);
		await expect(f.enrollment.activate(f.context, started.challenge, f.consent)).rejects.toThrow("mailbox_verification_required");
		expect(await acceptanceState(started.challenge)).toEqual({
			spent: false, status: "VERIFIED", session_proof: false, binding_id: null
		});
	});

	it("allows only one OTP start and one atomic acceptance for concurrent uses of one challenge", async () => {
		const f = await createFixture();
		const challenge = await f.enrollment.issueChallenge(f.context);
		const token = signedToken(challenge, f.externalAccountId, f.email);
		const begins = await Promise.allSettled(Array.from({ length: 2 }, () =>
			f.enrollment.beginMailboxVerification(f.context, token)));
		expect(begins.map(result => result.status).sort()).toEqual(["fulfilled", "rejected"]);
		expect(f.mailbox.messages).toHaveLength(1);
		await f.enrollment.verifyMailbox(f.context, challenge, f.mailbox.messages[0].code, f.consent);
		const activations = await Promise.allSettled(Array.from({ length: 2 }, () =>
			f.enrollment.activate(f.context, challenge, f.consent)));
		expect(activations.map(result => result.status).sort()).toEqual(["fulfilled", "rejected"]);
		expect(await acceptanceState(challenge)).toMatchObject({ spent: true, status: "CONSUMED", session_proof: true });
		await expect(f.enrollment.beginMailboxVerification(f.context, token)).rejects.toThrow("challenge_denied");
	});

	it("records jti exactly once across challenges and atomically rolls back the losing acceptance", async () => {
		const fixtures = [await createFixture(), await createFixture()];
		const jti = randomUUID();
		const started = await Promise.all(fixtures.map(f => start(f, { jti })));
		await Promise.all(fixtures.map((f, i) =>
			f.enrollment.verifyMailbox(f.context, started[i].challenge, started[i].code, f.consent)));
		const results = await Promise.allSettled(fixtures.map((f, i) =>
			f.enrollment.activate(f.context, started[i].challenge, f.consent)));
		expect(results.map(result => result.status).sort()).toEqual(["fulfilled", "rejected"]);
		const won = results.findIndex(result => result.status === "fulfilled");
		const lost = 1 - won;
		expect(results[lost]).toMatchObject({ reason: { code: "attestation_replayed" } });
		expect(await acceptanceState(started[lost].challenge)).toEqual({
			spent: false, status: "VERIFIED", session_proof: false, binding_id: null
		});
		await pool.query("UPDATE application_account_links SET status='suspended' WHERE id=$1", [fixtures[won].linkId]);
		const f = fixtures[lost];
		await expect(f.enrollment.activate(f.context, started[lost].challenge, f.consent)).rejects.toThrow("attestation_replayed");
		expect((await pool.query("SELECT status FROM application_verified_email_bindings WHERE base44_attestation_id=$1", [jti])).rows)
			.toEqual([{ status: "REVOKED" }]);
	});

	it("rejects exact V1 with the pinned key and correct clock because its challenge was never issued", async () => {
		const f = await createFixture("synthetic-user-0001", "synthetic.identity@eliteplus.test");
		vi.doUnmock("../src/identity/verifiedAlias/Base44StagingContract.js");
		vi.resetModules();
		const { LocalStagingAliasEnrollment: PinnedEnrollment } = await import(
			"../src/identity/verifiedAlias/LocalStagingAliasEnrollment.js");
		const pinned = new PinnedEnrollment(databaseUrl!, { ...f.context, email: f.email, externalAccountId: f.externalAccountId });
		services.push(pinned);
		const vector = stagingAttestationVectors.V1;
		const clock = vi.spyOn(Date, "now").mockReturnValue(vector.clock * 1000);
		try {
			await expect(pinned.beginMailboxVerification(f.context, vector.compact)).rejects.toThrow("challenge_denied");
			expect(pinned.mailbox.messages).toHaveLength(0);
		} finally {
			clock.mockRestore();
		}
	});
});
