import { randomBytes, randomUUID, sign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import formbody from "@fastify/formbody";
import Fastify, { type FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { PostgresVerificationChallengeRepository } from "../src/adapters/email/PostgresVerificationChallengeRepository.js";
import { InMemoryEmailDeliveryProvider } from "../src/email/EmailDeliveryProvider.js";
import { EmailVerificationService } from "../src/email/EmailVerificationService.js";
import { defaultVerificationPolicy } from "../src/email/VerificationPolicy.js";
import { VerificationSecrets } from "../src/email/VerificationSecrets.js";
import { IdentityRegistry, identityRegistry } from "../src/identity/IdentityRegistry.js";
import { PostgresApplicationRepository } from "../src/identity/PostgresApplicationRepository.js";
import { PostgresIdentitySubjectRepository } from "../src/identity/PostgresIdentitySubjectRepository.js";
import { PostgresOIDCClientRepository } from "../src/identity/PostgresOIDCClientRepository.js";
import { PostgresTenantRepository } from "../src/identity/PostgresTenantRepository.js";
import { HAPI_CSRF_COOKIE, HAPI_SESSION_COOKIE, HapiSessionService } from "../src/identity/sessions/HapiSessionService.js";
import { PostgresHapiSessionRepository } from "../src/identity/sessions/PostgresHapiSessionRepository.js";
import { StagingAliasEnrollment } from "../src/identity/verifiedAlias/StagingAliasEnrollment.js";
import { StagingAliasEnrollmentCore } from "../src/identity/verifiedAlias/StagingAliasEnrollmentCore.js";
import {
	applyStagingAliasMigration,
	StagingAliasDatabaseRefused,
	verifyStagingAliasDatabase
} from "../src/identity/verifiedAlias/StagingAliasMigration.js";
import {
	B5_STAGING_ISSUER,
	pinnedStagingAttestationThumbprint,
	STAGING_ALIAS_CONSENT_VERSION,
	STAGING_ALIAS_ENROLLMENT_PATH as path,
	STAGING_ALIAS_ENV as key,
	stagingAliasRuntimeConfiguration,
	type StagingAliasRuntimeConfiguration
} from "../src/identity/verifiedAlias/StagingAliasRuntimeConfiguration.js";
import { OIDCService } from "../src/oidc/OIDCService.js";
import { HAPI_CSRF_HEADER } from "../src/routes/accountAuthenticationMethods.js";
import { registerStagingVerifiedAliasRoutes } from "../src/routes/stagingVerifiedAlias.js";
import {
	activateStagingSsoClient,
	seedStagingSsoClient,
	STAGING_SSO_CALLBACK
} from "../scripts/staging-sso-client-seed.mjs";
import { ensureOidcTestEnvironment, pkceChallengeFromVerifier } from "./oidcTestHarness.js";

// Ephemeral signer for this suite only; the pinned Base44 key is proven separately with the exact vectors.
const keys = await vi.hoisted(async () => {
	const { generateKeyPairSync } = await import("node:crypto");
	return generateKeyPairSync("ec", { namedCurve: "P-256" });
});
vi.mock("../src/identity/verifiedAlias/Base44StagingContract.js", () => ({
	stagingAttestationPublicJwk: keys.publicKey.export({ format: "jwk" })
}));

const databaseUrl = process.env.HAPI_B53A_STAGING_TEST_DATABASE_URL;
const origin = new URL(B5_STAGING_ISSUER).origin;
const secret = randomBytes(48).toString("base64url");
const stagingWebSecret = "synthetic-staging-web-secret";
const stagingWebRedirect = "https://staging-web.synthetic.test/callback";
const tenantId = randomUUID();
const applicationId = randomUUID();
const subjectId = randomUUID();
const oidcSubject = randomUUID();
const otherSubjectId = randomUUID();
const primaryEmail = `${subjectId}@hapi.test`;
const base44UserId = `synthetic-${randomUUID()}`;
const mailboxEmail = `${randomUUID()}@eliteplus.test`;

function signedToken(challenge: string, claims: Record<string, unknown> = {}, signer: KeyObject = keys.privateKey): string {
	const iat = Math.floor(Date.now() / 1000);
	const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
	const input = `${encode({ alg: "ES256", typ: "JWT", kid: "stg-es256-ae008f38" })}.${encode({
		iss: "elite-plus-staging", aud: "hapi-staging", sub: base44UserId, email: mailboxEmail, email_source: "base44_session",
		challenge, challenge_source: "hapi", jti: randomUUID(), iat, exp: iat + 120, ...claims
	})}`;
	return `${input}.${sign("sha256", Buffer.from(input), { key: signer, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
}

describe.skipIf(!databaseUrl)("B5.3A staging runtime on disposable PostgreSQL", () => {
	let pool: pg.Pool;
	let systemIdentifier: string;
	let databaseName: string;
	let config: StagingAliasRuntimeConfiguration;
	let app: FastifyInstance;
	let enrollment: StagingAliasEnrollment;
	let enabled = true;
	const mailbox = new InMemoryEmailDeliveryProvider();
	const sessions = () => new HapiSessionService(new PostgresHapiSessionRepository(pool));
	const seedInput = () => ({ tenantId, applicationId, identitySubjectId: subjectId, oidcSubject, base44UserId,
		databaseSystemIdentifier: systemIdentifier, databaseName, databaseSchema: "public" });

	beforeAll(async () => {
		if (!databaseUrl || databaseUrl === process.env.DATABASE_URL) throw new Error("A dedicated test URL is required");
		const url = new URL(databaseUrl);
		if (url.protocol !== "postgresql:" || url.hostname !== "127.0.0.1" || !url.port ||
			!/^\/b53a_test_[0-9a-f]{32}$/.test(url.pathname) || url.search || url.hash) {
			throw new Error("B5.3A tests require a dedicated disposable loopback database");
		}
		databaseName = url.pathname.slice(1);
		pool = new pg.Pool({ connectionString: databaseUrl, ssl: false, options: "-c search_path=public" });
		for (const file of ["identity/schema.sql", "identity/schema-sessions.sql", "email/schema.sql"]) {
			await pool.query(readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8"));
		}
		systemIdentifier = (await pool.query<{ id: string }>(
			"SELECT system_identifier::text AS id FROM pg_control_system()")).rows[0].id;
		for (const [id, email] of [[subjectId, primaryEmail], [otherSubjectId, `${otherSubjectId}@hapi.test`]]) {
			await pool.query(`INSERT INTO identity_subjects (id,oidc_subject,primary_provider,primary_provider_subject,email,
				email_verified,status,created_at,updated_at) VALUES ($1,$2,'HAPI_EMAIL',$3,$3,TRUE,'ACTIVE',NOW(),NOW())`,
			[id, id === subjectId ? oidcSubject : randomUUID(), email]);
		}
	});

	afterAll(async () => {
		await app?.close();
		await pool?.end();
	});

	async function addStagingFingerprint() {
		const stagingTenant = randomUUID();
		const stagingApplication = randomUUID();
		await pool.query(`INSERT INTO tenants (id,name,slug,status,created_at,updated_at)
			VALUES ($1,'HAPI Staging','hapi-staging','active',NOW(),NOW())`, [stagingTenant]);
		await pool.query(`INSERT INTO applications (id,tenant_id,name,slug,application_key,status,
			allowed_authentication_methods,created_at,updated_at)
			VALUES ($1,$2,'HAPI Staging','hapi-staging','HAPI_STAGING','active','{HAPI_EMAIL}',NOW(),NOW())`,
		[stagingApplication, stagingTenant]);
		for (const id of ["staging-web", "staging-native"]) {
			await pool.query(`INSERT INTO oidc_clients (id,client_id,application_id,client_secret,redirect_uris,scopes,grant_types,
				response_types,token_endpoint_auth_method,require_pkce,status,created_at,updated_at)
				VALUES (gen_random_uuid(),$1,$2,$3,ARRAY[$4],'{openid,email}','{authorization_code}','{code}',
					'client_secret_basic',true,'active',NOW(),NOW())`, [id, stagingApplication, stagingWebSecret, stagingWebRedirect]);
		}
	}

	const challengeTable = () => pool.query<{ table: string | null }>("SELECT to_regclass('staging_alias_challenges')::text AS table");
	const migrationInput = () => ({ issuer: B5_STAGING_ISSUER, databaseSystemIdentifier: systemIdentifier,
		databaseName, databaseSchema: "public" });

	it("refuses the migration for a wrong issuer, unknown database, missing fingerprint or foreign Elite+ clients", async () => {
		await expect(applyStagingAliasMigration(pool, { ...migrationInput(), issuer: "https://id.hapiinc.com" }))
			.rejects.toBeInstanceOf(StagingAliasDatabaseRefused);
		await expect(applyStagingAliasMigration(pool, { ...migrationInput(), databaseName: "postgres" }))
			.rejects.toThrow(/database or schema differs/);
		await expect(applyStagingAliasMigration(pool, { ...migrationInput(), databaseSchema: "other" }))
			.rejects.toThrow(/database or schema differs/);
		await expect(applyStagingAliasMigration(pool, migrationInput()))
			.rejects.toThrow(/fingerprint is absent/);
		await addStagingFingerprint();
		await expect(applyStagingAliasMigration(pool, { ...migrationInput(), databaseSystemIdentifier: "1" }))
			.rejects.toThrow(/system identifier differs/);
		for (const foreign of ["eliteplus-web", "eliteplus-enrollment", "eliteplus-sso-sandbox"]) {
			await pool.query(`INSERT INTO oidc_clients (id,client_id,application_id,client_secret,redirect_uris,scopes,grant_types,
				response_types,token_endpoint_auth_method,require_pkce,status,created_at,updated_at)
				SELECT gen_random_uuid(),$1,application_id,'x',redirect_uris,scopes,grant_types,response_types,
					token_endpoint_auth_method,true,'active',NOW(),NOW() FROM oidc_clients WHERE client_id='staging-web'`, [foreign]);
			await expect(applyStagingAliasMigration(pool, migrationInput()))
				.rejects.toThrow(/Elite\+ clients are present/);
			await pool.query("DELETE FROM oidc_clients WHERE client_id=$1", [foreign]);
		}
		expect((await challengeTable()).rows[0].table).toBeNull();
		expect((await pool.query("SELECT to_regclass('hapi_environment_marker') AS t")).rows[0].t).toBeNull();
	});

	it("applies additively and idempotently, and the boot schema never narrows the purpose constraint", async () => {
		for (let run = 0; run < 2; run++) {
			await applyStagingAliasMigration(pool, migrationInput());
		}
		await pool.query(readFileSync(new URL("../src/email/schema.sql", import.meta.url), "utf8"));
		const constraint = await pool.query<{ def: string }>(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint
			WHERE conname='verification_challenges_purpose_check'`);
		expect(constraint.rows[0].def).toContain("PRODUCTION_ALIAS");
		expect(constraint.rows[0].def).toContain("SANDBOX_ALIAS");
		expect((await challengeTable()).rows[0].table).toBe("staging_alias_challenges");
		expect((await pool.query("SELECT issuer, system_identifier FROM hapi_environment_marker")).rows)
			.toEqual([{ issuer: B5_STAGING_ISSUER, system_identifier: systemIdentifier }]);
		await expect(pool.query("INSERT INTO hapi_environment_marker (singleton, issuer, system_identifier) VALUES (TRUE,$1,'2')",
			[B5_STAGING_ISSUER])).rejects.toThrow();
		await expect(pool.query("UPDATE hapi_environment_marker SET issuer='https://id.hapiinc.com'")).rejects.toThrow();
	});

	it("seeds a suspended PKCE-only client and requires an existing exact account link", async () => {
		await expect(seedStagingSsoClient(pool, { ...seedInput(), databaseSystemIdentifier: "1" }, secret))
			.rejects.toThrow(/not the approved, migrated HAPI staging database/);
		await expect(seedStagingSsoClient(pool, { ...seedInput(), databaseName: "postgres" }, secret))
			.rejects.toThrow(/differs from approved target/);
		await expect(seedStagingSsoClient(pool, { ...seedInput(), oidcSubject: "bad" }, secret)).rejects.toThrow(/explicit UUIDs/);

		expect(await seedStagingSsoClient(pool, seedInput(), secret)).toMatchObject({
			action: "created", clientId: "eliteplus-staging-sso", status: "suspended" });
		expect(await seedStagingSsoClient(pool, seedInput(), secret)).toMatchObject({ action: "unchanged" });
		await expect(seedStagingSsoClient(pool, seedInput(), randomBytes(48).toString("base64url")))
			.rejects.toThrow(/credential differs/);
		await expect(activateStagingSsoClient(pool, seedInput())).rejects.toThrow(/account link is required/);
		expect((await pool.query("SELECT count(*)::int AS n FROM application_account_links")).rows[0].n).toBe(0);
		await pool.query(`INSERT INTO application_account_links (id, identity_subject_id, application_id, external_account_id,
			status, created_at, updated_at) VALUES ($1,$2,$3,$4,'active',NOW(),NOW())`,
		[randomUUID(), subjectId, applicationId, base44UserId]);
		await expect(activateStagingSsoClient(pool, seedInput())).rejects.toThrow(/account link is required/);
		await expect(activateStagingSsoClient(pool, { ...seedInput(), base44UserId: "synthetic-other" }))
			.rejects.toThrow(/account link is required/);
		const client = (await pool.query(`SELECT redirect_uris, scopes, grant_types, require_pkce, status, client_secret
			FROM oidc_clients WHERE client_id='eliteplus-staging-sso'`)).rows[0];
		expect(client).toMatchObject({ redirect_uris: [STAGING_SSO_CALLBACK], scopes: ["openid", "email"],
			grant_types: ["authorization_code"], require_pkce: true, status: "suspended" });
		expect(client.client_secret).toMatch(/^scrypt\$/);
		expect(client.client_secret).not.toContain(secret);
		expect((await pool.query("SELECT count(*)::int AS n FROM identity_subjects")).rows[0].n).toBe(2);

		await pool.query("DELETE FROM application_account_links WHERE application_id=$1", [applicationId]);
	});

	it("verifies the staging database identity and client binding at boot", async () => {
		config = stagingAliasRuntimeConfiguration({
			OIDC_ISSUER: B5_STAGING_ISSUER, [key.enrollmentEnabled]: "true", [key.claimsEnabled]: "true",
			[key.clientId]: "eliteplus-staging-sso", [key.applicationId]: applicationId, [key.tenantId]: tenantId,
			[key.identitySubjectId]: subjectId, [key.oidcSubject]: oidcSubject, [key.externalAccountId]: base44UserId,
			[key.email]: mailboxEmail, [key.attestationKid]: "stg-es256-ae008f38",
			[key.attestationThumbprint]: pinnedStagingAttestationThumbprint(), [key.databaseSystemIdentifier]: systemIdentifier,
			[key.databaseName]: databaseName, [key.databaseSchema]: "public"
		})!;
		await expect(verifyStagingAliasDatabase(pool, config)).resolves.toBeUndefined();
		await expect(verifyStagingAliasDatabase(pool, { ...config, databaseSystemIdentifier: "1" }))
			.rejects.toBeInstanceOf(StagingAliasDatabaseRefused);
		await expect(verifyStagingAliasDatabase(pool, { ...config, databaseName: "postgres" }))
			.rejects.toBeInstanceOf(StagingAliasDatabaseRefused);
		await expect(verifyStagingAliasDatabase(pool, { ...config, databaseSchema: "other" }))
			.rejects.toBeInstanceOf(StagingAliasDatabaseRefused);
		await expect(verifyStagingAliasDatabase(pool, { ...config, approval: { ...config.approval, tenantId: randomUUID() } }))
			.rejects.toBeInstanceOf(StagingAliasDatabaseRefused);

		const verification = new EmailVerificationService(new PostgresVerificationChallengeRepository(pool), mailbox,
			new VerificationSecrets(randomBytes(32).toString("hex")), defaultVerificationPolicy);
		enrollment = new StagingAliasEnrollment(pool, verification, config);
		app = Fastify();
		await registerStagingVerifiedAliasRoutes(app, {
			sessions: sessions(), enrollment, approval: config.approval, issuer: B5_STAGING_ISSUER, enabled: () => enabled,
			subjects: new IdentityRegistry(new PostgresIdentitySubjectRepository(pool)),
			authority: { clients: new PostgresOIDCClientRepository(pool), applications: new PostgresApplicationRepository(pool),
				tenants: new PostgresTenantRepository(pool) }
		});
		await app.ready();
	});

	async function session(identitySubjectId = subjectId, authenticatedAt = new Date().toISOString()) {
		const established = await sessions().establishSession({ identitySubjectId, authenticationMethod: "HAPI_EMAIL",
			clientId: "eliteplus-staging-sso", authenticatedAt });
		return { cookie: `${HAPI_SESSION_COOKIE}=${established.sessionToken}; ${HAPI_CSRF_COOKIE}=${established.csrfToken}`,
			csrf: established.csrfToken };
	}

	const post = (auth: { cookie: string; csrf: string }, route: string, payload: object,
		headers: Record<string, string | undefined> = {}) => app.inject({ method: "POST", url: `${path}${route}`, payload,
		headers: Object.fromEntries(Object.entries({ cookie: auth.cookie, origin, [HAPI_CSRF_HEADER]: auth.csrf, ...headers })
			.filter((entry): entry is [string, string] => entry[1] !== undefined)) });
	const consent = (overrides: object = {}) => ({ accepted: true, email: mailboxEmail, version: STAGING_ALIAS_CONSENT_VERSION, ...overrides });
	const lastCode = () => mailbox.messages.at(-1)!.code;
	const issue = async (auth: { cookie: string; csrf: string }) => {
		const response = await post(auth, "/challenges", {});
		expect(response.statusCode, response.body).toBe(200);
		return response.json().challenge as string;
	};

	it("refuses a disabled flag, missing session, CSRF, origin, stale authentication and unauthorized subjects", async () => {
		const auth = await session();
		enabled = false;
		expect((await post(auth, "/challenges", {})).statusCode).toBe(404);
		expect((await app.inject({ method: "GET", url: path, headers: { cookie: auth.cookie } })).statusCode).toBe(404);
		enabled = true;
		expect((await post({ cookie: "", csrf: auth.csrf }, "/challenges", {})).json()).toEqual({ error: "authentication_required" });
		expect((await post(auth, "/challenges", {}, { [HAPI_CSRF_HEADER]: undefined })).json()).toEqual({ error: "csrf_invalid" });
		expect((await post(auth, "/challenges", {}, { origin: "https://app.base44.com" })).json()).toEqual({ error: "origin_rejected" });
		const stale = await session(subjectId, new Date(Date.now() - 11 * 60_000).toISOString());
		const staleResponse = await post(stale, "/challenges", {});
		expect([staleResponse.statusCode, staleResponse.json()]).toEqual([428, { error: "step_up_required" }]);
		const other = await post(await session(otherSubjectId), "/challenges", {});
		expect([other.statusCode, other.json()]).toEqual([403, { error: "session_not_authorized" }]);
		const page = await app.inject({ method: "GET", url: path, headers: { cookie: auth.cookie } });
		expect(page.statusCode).toBe(200);
		expect(page.headers["x-frame-options"]).toBe("DENY");
		expect(page.body).toContain(mailboxEmail);
		expect((await app.inject({ method: "GET", url: path,
			headers: { cookie: auth.cookie.split(";")[0] } })).statusCode).toBe(403);
	});

	it("rejects a wrong Base44 account, a bad signature, an expired challenge, invalid OTP and absent consent", async () => {
		const auth = await session();
		const wrongAccount = await post(auth, "/attestation", { challenge: await issue(auth),
			attestation: signedToken("unused"), consent: consent() });
		expect(wrongAccount.statusCode).toBe(400);
		const challenge = await issue(auth);
		const mismatched = await post(auth, "/attestation", { challenge,
			attestation: signedToken(challenge, { sub: "synthetic-other-base44-user" }), consent: consent() });
		expect([mismatched.statusCode, mismatched.json()]).toEqual([403, { error: "attestation_mismatch" }]);
		const wrongEmail = await post(auth, "/attestation", { challenge,
			attestation: signedToken(challenge, { email: "other@eliteplus.test" }), consent: consent() });
		expect([wrongEmail.statusCode, wrongEmail.json()]).toEqual([403, { error: "attestation_mismatch" }]);
		const old = Math.floor(Date.now() / 1000) - 300;
		const expiredProof = await post(auth, "/attestation", { challenge,
			attestation: signedToken(challenge, { iat: old, exp: old + 120 }), consent: consent() });
		expect(expiredProof.json()).toEqual({ error: "attestation_rejected", reason: "expired" });
		const { privateKey: foreignKey } = await import("node:crypto").then(c => c.generateKeyPairSync("ec", { namedCurve: "P-256" }));
		const forged = await post(auth, "/attestation", { challenge, attestation: signedToken(challenge, {}, foreignKey), consent: consent() });
		expect(forged.json()).toEqual({ error: "attestation_rejected", reason: "bad_signature" });

		const expired = await issue(auth);
		await pool.query(`UPDATE staging_alias_challenges SET issued_at=NOW()-INTERVAL '10 minutes', expires_at=NOW()-INTERVAL '1 minute'
			WHERE consumed_at IS NULL AND attestation_id IS NULL`);
		const late = await post(auth, "/attestation", { challenge: expired, attestation: signedToken(expired), consent: consent() });
		expect([late.statusCode, late.json()]).toEqual([400, { error: "challenge_denied" }]);

		const pending = await issue(auth);
		const pendingAttestation = signedToken(pending);
		const messagesBeforeConsent = mailbox.messages.length;
		expect((await post(auth, "/attestation", { challenge: pending, attestation: pendingAttestation })).json())
			.toEqual({ error: "invalid_request" });
		expect((await post(auth, "/attestation", { challenge: pending, attestation: pendingAttestation,
			consent: consent({ email: "someone-else@eliteplus.test" }) })).json()).toEqual({ error: "consent_required" });
		expect(mailbox.messages).toHaveLength(messagesBeforeConsent);
		expect((await post(auth, "/attestation", { challenge: pending, attestation: pendingAttestation, consent: consent() })).json())
			.toEqual({ codeSent: true, email: mailboxEmail });
		const premature = await post(auth, "/activate", { challenge: pending, consent: consent() });
		expect(premature.json()).toEqual({ error: "mailbox_verification_required" });
		const wrongCode = lastCode() === "000000" ? "111111" : "000000";
		expect((await post(auth, "/email/verify", { challenge: pending, code: wrongCode, consent: consent() })).json())
			.toEqual({ error: "verification_rejected" });
		expect((await post(auth, "/email/verify", { challenge: pending, code: lastCode() })).json()).toEqual({ error: "invalid_request" });
		expect((await post(auth, "/email/verify", { challenge: pending, code: lastCode(),
			consent: consent({ accepted: false }) })).json()).toEqual({ error: "invalid_request" });
		expect((await post(auth, "/email/verify", { challenge: pending, code: lastCode(),
			consent: consent({ email: "someone-else@eliteplus.test" }) })).json()).toEqual({ error: "consent_required" });
		expect((await post(auth, "/email/verify", { challenge: pending, code: lastCode(),
			consent: consent({ version: "v0" }) })).json()).toEqual({ error: "consent_required" });
		await pool.query(`UPDATE verification_challenges SET expires_at=NOW()-INTERVAL '1 second'
			WHERE id=(SELECT verification_id FROM staging_alias_challenges WHERE verification_id IS NOT NULL AND consumed_at IS NULL)`);
		expect((await post(auth, "/email/verify", { challenge: pending, code: lastCode(), consent: consent() })).json())
			.toEqual({ error: "verification_rejected" });
		expect((await post(auth, "/activate", { challenge: pending, consent: consent() })).json())
			.toEqual({ error: "mailbox_verification_required" });
		expect((await pool.query("SELECT count(*)::int AS n FROM application_verified_email_bindings")).rows[0].n).toBe(0);
	});

	it("activates only after every gate, refuses replay, and resolves the alias only for the staging client", async () => {
		ensureOidcTestEnvironment();
		const clients = new PostgresOIDCClientRepository(pool);
		const subjects = new PostgresIdentitySubjectRepository(pool);
		const lookup = vi.spyOn(identityRegistry, "findByOidcSubject").mockImplementation(subjects.findByOidcSubject.bind(subjects));
		let claimsEnabled = true;
		const oidc = new OIDCService({
			authenticationProvider: { async authenticate() { throw new Error("unused"); }, async cancel() {}, async logout() {},
				async status() { return { state: "idle" as const }; } },
			oidcClients: clients,
			clientAuthority: { clients, applications: new PostgresApplicationRepository(pool), tenants: new PostgresTenantRepository(pool) }
		});
		oidc.configureEmailAuthentication({ async consume() {
			return { id: subjectId, sub: oidcSubject, email: primaryEmail, emailVerified: true, authenticationMethod: "HAPI_EMAIL",
				assurance: "email_otp", authenticatedAt: new Date().toISOString() };
		} });
		oidc.configureStagingAlias({ claimResolver: enrollment.claimResolver(() => claimsEnabled) });
		const rp = Fastify();
		await rp.register(formbody);
		await oidc.registerEndpoints(rp);
		await rp.ready();
		const verifier = "b53a-staging-runtime-verifier-0123456789012345";
		const login = (clientId: string, redirectUri: string, clientSecret: string) => async () => {
			const authorized = await rp.inject({ method: "POST", url: "/authorize", payload: {
				client_id: clientId, redirect_uri: redirectUri, response_type: "code", scope: "openid email", nonce: randomUUID(),
				code_challenge: pkceChallengeFromVerifier(verifier), code_challenge_method: "S256", authentication_result: "a".repeat(43) } });
			if (authorized.statusCode !== 200) return { status: authorized.statusCode };
			const tokens = await rp.inject({ method: "POST", url: "/token", headers: {
				authorization: `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString("base64")}`,
				"content-type": "application/x-www-form-urlencoded" }, payload: new URLSearchParams({ grant_type: "authorization_code",
				code: new URL(authorized.json().redirectUri).searchParams.get("code")!, code_verifier: verifier,
				redirect_uri: redirectUri }).toString() });
			expect(tokens.statusCode, tokens.body).toBe(200);
			const claims = JSON.parse(Buffer.from(tokens.json().id_token.split(".")[1], "base64url").toString());
			const userinfo = (await rp.inject({ method: "GET", url: "/userinfo",
				headers: { authorization: `Bearer ${tokens.json().access_token}` } })).json();
			return { status: 200, claims, userinfo };
		};
		const staging = login("eliteplus-staging-sso", STAGING_SSO_CALLBACK, secret);
		const stagingWeb = login("staging-web", stagingWebRedirect, stagingWebSecret);
		try {
			expect((await staging()).status).not.toBe(200);

			const auth = await session();
			const challenge = await issue(auth);
			const attestation = signedToken(challenge);
			expect((await post(auth, "/attestation", { challenge, attestation, consent: consent() })).statusCode).toBe(200);
			expect((await post(auth, "/email/verify", { challenge, code: lastCode(), consent: consent() })).json()).toEqual({ verified: true });
			const activated = await post(auth, "/activate", { challenge, consent: consent() });
			expect(activated.statusCode, activated.body).toBe(200);
			expect((await pool.query(`SELECT EXTRACT(EPOCH FROM expires_at - consented_at)::int AS seconds,
				expires_at > base44_attestation_valid_until AS outlives_proof
				FROM application_verified_email_bindings WHERE identity_subject_id=$1`, [subjectId])).rows)
				.toEqual([{ seconds: 900, outlives_proof: true }]);
			const ownership = await pool.query(`SELECT l.external_account_id,l.identity_subject_id,a.authority,a.result
				FROM application_account_links l JOIN application_account_link_audit a ON a.id=l.id WHERE l.application_id=$1`,
			[applicationId]);
			expect(ownership.rows).toEqual([{ external_account_id: base44UserId, identity_subject_id: subjectId,
				authority: "APPLICATION_OWNERSHIP_PROOF", result: "created" }]);
			expect((await staging()).status).not.toBe(200);
			expect(await activateStagingSsoClient(pool, seedInput())).toEqual({ action: "activated", clientId: "eliteplus-staging-sso" });
			expect((await post(auth, "/activate", { challenge, consent: consent() })).json()).toEqual({ error: "challenge_denied" });
			const replayChallenge = await issue(auth);
			const replay = await post(auth, "/attestation", { challenge: replayChallenge, attestation, consent: consent() });
			expect(replay.statusCode).toBe(400);
			const sameJti = JSON.parse(Buffer.from(attestation.split(".")[1], "base64url").toString()).jti;
			const messagesBeforeReplay = mailbox.messages.length;
			const replayed = await post(auth, "/attestation", { challenge: replayChallenge,
				attestation: signedToken(replayChallenge, { jti: sameJti }), consent: consent() });
			expect([replayed.statusCode, replayed.json()]).toEqual([409, { error: "attestation_replayed" }]);
			expect(mailbox.messages).toHaveLength(messagesBeforeReplay);
			expect((await pool.query("SELECT count(*)::int AS n FROM application_verified_email_bindings")).rows[0].n).toBe(1);

			const result = await staging();
			expect(result.status).toBe(200);
			expect(result.claims).toMatchObject({ sub: oidcSubject, email: mailboxEmail, email_verified: true });
			expect(result.userinfo).toMatchObject({ sub: oidcSubject, email: mailboxEmail, email_verified: true });
			expect(JSON.stringify([result.claims, result.userinfo])).not.toContain(primaryEmail);

			const isolated = await stagingWeb();
			expect(isolated.claims).toMatchObject({ sub: oidcSubject, email: primaryEmail });
			expect(JSON.stringify([isolated.claims, isolated.userinfo])).not.toContain(mailboxEmail);

			claimsEnabled = false;
			expect(await staging()).toEqual({ status: 403 });
			claimsEnabled = true;
			await pool.query("UPDATE application_account_links SET status='suspended' WHERE application_id=$1", [applicationId]);
			expect(await staging()).toEqual({ status: 403 });
			const revoked = await post(auth, "/challenges", {});
			expect([revoked.statusCode, revoked.json()]).toEqual([403, { error: "context_denied" }]);
			expect((await pool.query("SELECT count(*)::int AS n FROM identity_subjects")).rows[0].n).toBe(2);
		} finally {
			lookup.mockRestore();
			await rp.close();
		}
	});

	it("requires a fresh proof and consent to replace an expired binding, preserving the original evidence", async () => {
		const identitySubjectId = randomUUID();
		const sub = randomUUID();
		const email = `${identitySubjectId}@hapi.test`;
		const account = `synthetic-${identitySubjectId}`;
		await pool.query(`INSERT INTO identity_subjects (id,oidc_subject,primary_provider,primary_provider_subject,email,
			email_verified,status,created_at,updated_at) VALUES ($1,$2,'HAPI_EMAIL',$3,$3,TRUE,'ACTIVE',NOW(),NOW())`,
		[identitySubjectId, sub, email]);
		const established = await sessions().establishSession({ identitySubjectId, authenticationMethod: "HAPI_EMAIL",
			clientId: "eliteplus-staging-sso" });
		const approval = { ...config.approval, identitySubjectId, oidcSubject: sub, externalAccountId: account, email };
		const context = { ...approval, sessionId: established.session.id };
		const freshConsent = consent({ email });
		const verification = new EmailVerificationService(new PostgresVerificationChallengeRepository(pool), mailbox,
			new VerificationSecrets(randomBytes(32).toString("hex")), defaultVerificationPolicy);
		const initial = new StagingAliasEnrollmentCore(pool, verification, approval, {
			table: "staging_alias_challenges", clientId: "eliteplus-staging-sso", consentVersion: STAGING_ALIAS_CONSENT_VERSION,
			createOwnershipLink: true, requireConsentBeforeMailbox: true, verifiedAliasValiditySeconds: 1
		});
		const renewal = new StagingAliasEnrollment(pool, verification, { ...config, approval });
		async function prove(service: StagingAliasEnrollmentCore) {
			const challenge = await service.issueChallenge(context);
			await service.beginMailboxVerification(context, signedToken(challenge, { sub: account, email }), freshConsent);
			await service.verifyMailbox(context, challenge, lastCode(), freshConsent);
			return challenge;
		}

		const late = await prove(initial);
		await pool.query(`UPDATE staging_alias_challenges SET attestation_expires_at=NOW()-INTERVAL '1 second'
			WHERE identity_subject_id=$1`, [identitySubjectId]);
		await expect(initial.activate(context, late, freshConsent)).rejects.toMatchObject({ code: "challenge_denied" });
		expect((await pool.query("SELECT id FROM application_account_links WHERE identity_subject_id=$1",
			[identitySubjectId])).rowCount).toBe(0);

		const originalChallenge = await prove(initial);
		const original = await initial.activate(context, originalChallenge, freshConsent);
		await pool.query("SELECT pg_sleep(1.05)");
		await expect(renewal.claimResolver().resolve(context)).rejects.toThrow("production_alias_claim_denied");

		await pool.query("UPDATE oidc_clients SET status='suspended' WHERE client_id=$1", [context.clientId]);
		const input = { ...seedInput(), identitySubjectId, oidcSubject: sub, base44UserId: account };
		await expect(activateStagingSsoClient(pool, input)).rejects.toThrow(/account link is required/);
		await expect(renewal.activate(context, originalChallenge, freshConsent)).rejects.toMatchObject({ code: "challenge_denied" });

		const challenge = await prove(renewal);
		await expect(renewal.activate(context, challenge, consent({ email, accepted: false })))
			.rejects.toMatchObject({ code: "consent_required" });
		const secondChallenge = await prove(renewal);
		const results = await Promise.allSettled([renewal.activate(context, challenge, freshConsent),
			renewal.activate(context, secondChallenge, freshConsent)]);
		expect(results.filter(result => result.status === "fulfilled")).toHaveLength(1);
		expect(results.find(result => result.status === "rejected"))
			.toMatchObject({ reason: { code: "alias_already_active" } });
		expect((await pool.query(`SELECT id, status, revocation_reason FROM application_verified_email_bindings
			WHERE identity_subject_id=$1 ORDER BY created_at`, [identitySubjectId])).rows).toEqual([
			{ id: original, status: "REVOKED", revocation_reason: "staging_binding_expired" },
			{ id: expect.any(String), status: "ACTIVE", revocation_reason: null }
		]);
		expect((await pool.query(`SELECT event_type FROM application_verified_email_audit
			WHERE binding_id=$1 ORDER BY occurred_at`, [original])).rows)
			.toEqual([{ event_type: "ACTIVATED" }, { event_type: "REVOKED" }]);
		expect((await pool.query("SELECT id FROM application_account_links WHERE identity_subject_id=$1",
			[identitySubjectId])).rowCount).toBe(1);
		await expect(renewal.claimResolver().resolve(context)).rejects.toThrow("production_alias_claim_denied");
		await expect(activateStagingSsoClient(pool, input)).resolves.toMatchObject({ action: "activated" });
		await expect(renewal.claimResolver().resolve(context)).resolves.toEqual({ email, emailVerified: true });
	});

	it.each(["user", "admin"])("links an exactly approved synthetic %s account only after proof and OTP", async role => {
		const identitySubjectId = randomUUID();
		const approvedOidcSubject = randomUUID();
		const identityEmail = `${identitySubjectId}@hapi.test`;
		const account = Object.freeze({ id: `synthetic-${randomUUID()}`, email: `${randomUUID()}@eliteplus.test`, role });
		await pool.query(`INSERT INTO identity_subjects (id,oidc_subject,primary_provider,primary_provider_subject,email,
			email_verified,status,created_at,updated_at) VALUES ($1,$2,'HAPI_EMAIL',$3,$3,TRUE,'ACTIVE',NOW(),NOW())`,
		[identitySubjectId, approvedOidcSubject, identityEmail]);
		const established = await sessions().establishSession({ identitySubjectId, authenticationMethod: "HAPI_EMAIL",
			clientId: "eliteplus-staging-sso" });
		const approval = { ...config.approval, identitySubjectId, oidcSubject: approvedOidcSubject,
			externalAccountId: account.id, email: account.email };
		const service = new StagingAliasEnrollment(pool, new EmailVerificationService(
			new PostgresVerificationChallengeRepository(pool), mailbox, new VerificationSecrets(randomBytes(32).toString("hex")),
			defaultVerificationPolicy), { ...config, approval });
		const context = { ...approval, sessionId: established.session.id };
		for (const changed of [{ identitySubjectId: otherSubjectId }, { oidcSubject: randomUUID() },
			{ clientId: "staging-web" }, { applicationId: randomUUID() }, { tenantId: randomUUID() }, { sessionId: randomUUID() }]) {
			await expect(service.issueChallenge({ ...context, ...changed })).rejects.toMatchObject({ code: "context_denied" });
		}
		const challenge = await service.issueChallenge(context);
		const consent = { accepted: true, email: account.email, version: STAGING_ALIAS_CONSENT_VERSION };
		const attestation = signedToken(challenge, { sub: account.id, email: account.email });
		await expect(service.beginMailboxVerification(context, attestation)).rejects.toMatchObject({ code: "consent_required" });
		await service.beginMailboxVerification(context, attestation, consent);
		await expect(service.activate(context, challenge, consent)).rejects.toMatchObject({ code: "mailbox_verification_required" });
		expect((await pool.query("SELECT count(*)::int AS n FROM application_account_links WHERE identity_subject_id=$1",
			[identitySubjectId])).rows[0].n).toBe(0);
		await service.verifyMailbox(context, challenge, lastCode(), consent);
		const attempts = await Promise.allSettled([service.activate(context, challenge, consent), service.activate(context, challenge, consent)]);
		expect(attempts.filter(result => result.status === "fulfilled")).toHaveLength(1);
		expect((await pool.query("SELECT count(*)::int AS n FROM application_account_links WHERE identity_subject_id=$1",
			[identitySubjectId])).rows[0].n).toBe(1);
		expect((await pool.query("SELECT oidc_subject,email FROM identity_subjects WHERE id=$1", [identitySubjectId])).rows[0])
			.toEqual({ oidc_subject: approvedOidcSubject, email: identityEmail });
		expect(account).toEqual({ id: account.id, email: account.email, role });
	});
});
