#!/usr/bin/env node
// Separately authorized activation of the already-provisioned, suspended eliteplus-web client.
import pg from "pg";
import { activateClient } from "./application-client-provisioning.mjs";
import { assertApprovedProductionTarget } from "./production-target-guard.mjs";
import { PROFILES } from "./eliteplus-client-profiles.mjs";

const [, , profileFlag, profile, appFlag, appValue] = process.argv;
const clientId = profileFlag === "--profile" && Object.hasOwn(PROFILES, profile) ? profile : undefined;
const applicationId = appFlag === "--application-id" ? appValue?.trim() : undefined;
if (!clientId || !applicationId || process.argv.length !== 6 || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(applicationId)) {
	throw new Error("usage: activate-eliteplus-web.mjs --profile eliteplus-web|eliteplus-sso-sandbox --application-id UUID");
}
if (process.env.HAPI_APP_ACTIVATION_ACKNOWLEDGED !== `ACTIVATE_${clientId}`) {
	throw new Error("Execution refused: set HAPI_APP_ACTIVATION_ACKNOWLEDGED=ACTIVATE_<client id> only after separate written approval");
}
const { databaseName, databaseSchema } = assertApprovedProductionTarget(process.env);
const db = new pg.Client({ connectionString: process.env.DATABASE_URL });
try { await db.connect(); } catch { throw new Error("Activation database connection failed; inspect the approved target without exposing credentials"); }
try {
	console.log(JSON.stringify(await activateClient(db, { clientId, applicationId }, databaseName, databaseSchema)));
} finally {
	await db.end().catch(() => undefined);
}
