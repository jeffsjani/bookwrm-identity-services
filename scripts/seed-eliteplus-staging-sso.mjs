#!/usr/bin/env node
import pg from "pg";
import {
	STAGING_ISSUER, stagingSsoPlan, validateStagingSeedInput, seedStagingSsoClient, activateStagingSsoClient
} from "./staging-sso-client-seed.mjs";

// HAPI ID B5.3A staging-only seed. Plan-only by default; --execute creates the SUSPENDED client;
// --activate requires an existing approved account link. Never run against production.
const USAGE = "usage: seed-eliteplus-staging-sso.mjs [--execute | --activate]  (inputs via HAPI_B5_STAGING_* env; secret via stdin with --execute)";
const mode = process.argv.slice(2);
if (mode.length > 1 || (mode.length === 1 && !["--execute", "--activate"].includes(mode[0]))) throw new Error(USAGE);
const env = process.env;
const input = {
	tenantId: env.HAPI_B5_STAGING_TENANT_ID?.trim(),
	applicationId: env.HAPI_B5_STAGING_APPLICATION_ID?.trim(),
	identitySubjectId: env.HAPI_B5_STAGING_IDENTITY_SUBJECT_ID?.trim(),
	oidcSubject: env.HAPI_B5_STAGING_OIDC_SUBJECT?.trim(),
	base44UserId: env.HAPI_B5_STAGING_BASE44_USER_ID?.trim(),
	databaseSystemIdentifier: env.HAPI_B5_STAGING_DATABASE_SYSTEM_IDENTIFIER?.trim(),
	databaseName: env.HAPI_B5_STAGING_SEED_DATABASE_NAME?.trim(),
	databaseSchema: env.HAPI_B5_STAGING_SEED_DATABASE_SCHEMA?.trim()
};

if (mode.length === 0) {
	console.log(JSON.stringify({ action: "plan-only",
		plan: stagingSsoPlan(input.tenantId ?? "<tenant uuid>", input.applicationId ?? "<application uuid>") }, null, 2));
	console.log("No database changes made. The client is created SUSPENDED; activation is a separate approval.");
	process.exit(0);
}

if (env.HAPI_B5_STAGING_SEED_ACKNOWLEDGED !== "true" || env.OIDC_ISSUER !== STAGING_ISSUER) {
	throw new Error("Execution refused: requires HAPI_B5_STAGING_SEED_ACKNOWLEDGED=true and the exact staging OIDC_ISSUER");
}
validateStagingSeedInput(input);
let secret;
if (mode[0] === "--execute") {
	if (process.stdin.isTTY) throw new Error("Execution refused: supply the staging client secret via standard input");
	let raw = "";
	for await (const chunk of process.stdin) {
		raw += chunk.toString("utf8");
		if (raw.length > 65) throw new Error("Execution refused: invalid credential input");
	}
	secret = raw.replace(/\r?\n$/, "");
	if (!/^[A-Za-z0-9_-]{64}$/.test(secret)) throw new Error("Execution refused: credential must be a 48-byte random base64url value");
}

const db = new pg.Client({ connectionString: env.DATABASE_URL });
try { await db.connect(); } catch { throw new Error("Staging database connection failed; inspect the target without exposing credentials"); }
try {
	const result = mode[0] === "--execute" ? await seedStagingSsoClient(db, input, secret) : await activateStagingSsoClient(db, input);
	console.log(JSON.stringify(result));
} finally {
	await db.end();
}
