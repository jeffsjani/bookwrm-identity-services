#!/usr/bin/env node
// Guarded, idempotent, audited link-only registration of the eliteplus-web application/client (SUSPENDED).
// usage: register-eliteplus-web.mjs            -> plan only, no database access
//        register-eliteplus-web.mjs --execute  -> requires the HAPI_APP_PROVISIONING_* target guard variables
import pg from "pg";
import { LINK_ONLY_PLAN, registerLinkOnlyClient, AUDIT_TABLE_SQL } from "./link-only-client-registration.mjs";
import { assertApprovedProductionTarget } from "./production-target-guard.mjs";

const extra = process.argv.slice(2).filter(arg => arg !== "--execute");
if (extra.length) throw new Error("usage: register-eliteplus-web.mjs [--execute]  (no overrides; the plan is fixed and reviewed)");
if (!process.argv.includes("--execute")) {
	console.log(JSON.stringify({ action: "plan-only", plan: LINK_ONLY_PLAN, auditTable: AUDIT_TABLE_SQL.split("\n")[0] }, null, 2));
	console.log("No database changes made. The client is created SUSPENDED with no redirect URI and no retained secret.");
	process.exit(0);
}
const { databaseName, databaseSchema, privateTunnel, sslmode } = assertApprovedProductionTarget(process.env);
console.error(`Target guard passed (${privateTunnel ? "private tunnel, sslmode=" + sslmode : "direct, sslmode=" + sslmode}).`);
const db = new pg.Client({ connectionString: process.env.DATABASE_URL });
try { await db.connect(); } catch { throw new Error("Registration database connection failed; inspect the approved target without exposing credentials"); }
try {
	console.log(JSON.stringify(await registerLinkOnlyClient(db, databaseName, databaseSchema), null, 2));
} finally {
	await db.end().catch(() => undefined);
}
