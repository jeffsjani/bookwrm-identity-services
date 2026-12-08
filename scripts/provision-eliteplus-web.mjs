#!/usr/bin/env node
import pg from "pg";
import { provisionApplicationClient } from "./application-client-provisioning.mjs";
import { assertApprovedProductionTarget } from "./production-target-guard.mjs";
import { planFor } from "./eliteplus-client-profiles.mjs";

const USAGE = "usage: provision-eliteplus-web.mjs [--profile eliteplus-web|eliteplus-sso-sandbox] --tenant-id UUID --application-id UUID [--execute]  (secret via stdin, execute only)";
const args = new Map();
for (let i = 2; i < process.argv.length; i++) {
	const key = process.argv[i];
	if (key === "--execute") continue;
	if (!["--tenant-id", "--application-id", "--profile"].includes(key)) throw new Error(USAGE);
	const value = process.argv[++i];
	if (value === undefined) throw new Error(USAGE);
	args.set(key, value.trim());
}
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
if (!uuid.test(args.get("--tenant-id") ?? "") || !uuid.test(args.get("--application-id") ?? "")) throw new Error("--tenant-id and --application-id must be explicitly approved UUIDs");

const plan = planFor(args.get("--profile") ?? "eliteplus-web", args.get("--tenant-id"), args.get("--application-id"));

if (!process.argv.includes("--execute")) {
	console.log(JSON.stringify({ action: "plan-only", plan }, null, 2));
	console.log("No database changes made. The client is created SUSPENDED; activation is a separate script and approval.");
	process.exit(0);
}

const { databaseName, databaseSchema } = assertApprovedProductionTarget(process.env);
if (plan.client.clientId === "eliteplus-web") throw new Error("Execution refused: eliteplus-web is registered link-only with scripts/register-eliteplus-web.mjs (no Base44 SSO callback)");
if (process.stdin.isTTY) throw new Error("Execution refused: supply the approved vault credential via standard input, not a terminal");
let input = "";
for await (const chunk of process.stdin) {
	input += chunk.toString("utf8");
	if (input.length > 65) throw new Error("Execution refused: invalid credential input");
}
const secret = input.replace(/\r?\n$/, "");
if (!/^[A-Za-z0-9_-]{64}$/.test(secret)) throw new Error("Execution refused: credential must be a 48-byte random base64url value supplied via standard input");

const db = new pg.Client({ connectionString: process.env.DATABASE_URL });
try { await db.connect(); } catch { throw new Error("Provisioning database connection failed; inspect the approved target without exposing credentials"); }
try {
	console.log(JSON.stringify(await provisionApplicationClient(db, plan, secret, databaseName, databaseSchema), null, 2));
} finally {
	await db.end().catch(() => { throw new Error("Provisioning database disconnect failed; inspect the target securely"); });
}
