// Shared fail-closed checks for production-writing scripts. Never prints connection details.
export function assertApprovedProductionTarget(env) {
	const need = (cond, msg) => { if (!cond) throw new Error(`Execution refused: ${msg}`); };
	need(env.HAPI_APP_PROVISIONING_ACKNOWLEDGED === "true", "set HAPI_APP_PROVISIONING_ACKNOWLEDGED=true only for an explicitly approved database target");
	need(env.HAPI_APP_PROVISIONING_TARGET === "https://id.hapiinc.com" && env.OIDC_ISSUER === "https://id.hapiinc.com",
		"HAPI_APP_PROVISIONING_TARGET and OIDC_ISSUER must both equal https://id.hapiinc.com");
	need(Boolean(env.DATABASE_URL), "DATABASE_URL is required");
	let url;
	try { url = new URL(env.DATABASE_URL); } catch { throw new Error("Execution refused: DATABASE_URL is invalid"); }
	need(["postgres:", "postgresql:"].includes(url.protocol), "DATABASE_URL must use PostgreSQL");
	need(!url.hash && !env.PGOPTIONS, "DATABASE_URL fragments and PGOPTIONS are unsupported");
	const allowed = new Set(["sslmode", "sslrootcert", "sslcert", "sslkey", "application_name", "connect_timeout"]);
	for (const key of url.searchParams.keys()) need(allowed.has(key) && url.searchParams.getAll(key).length === 1, "unsupported or duplicate DATABASE_URL parameter");
	const host = env.HAPI_APP_PROVISIONING_DATABASE_HOST?.trim();
	need(Boolean(host) && host === url.hostname, "DATABASE_URL host differs from the approved production database host");
	const port = env.HAPI_APP_PROVISIONING_DATABASE_PORT?.trim();
	need(Boolean(port) && /^[1-9]\d{0,4}$/.test(port) && Number(port) <= 65535 && url.port === port, "DATABASE_URL port differs from the approved port");
	let name;
	try { name = decodeURI(url.pathname.slice(1)); } catch { throw new Error("Execution refused: invalid database name"); }
	const schema = env.HAPI_APP_PROVISIONING_DATABASE_SCHEMA;
	need(Boolean(name) && name === env.HAPI_APP_PROVISIONING_DATABASE_NAME && Boolean(schema), "approved database name and schema are required and must match");
	need(["require", "verify-full"].includes(url.searchParams.get("sslmode")), "DATABASE_URL must use sslmode=require or verify-full");
	need(!/^(localhost|127(?:\.\d{1,3}){3}|\[::1\])$/i.test(url.hostname) && !/(staging|test|dev)/i.test(url.hostname),
		"DATABASE_URL appears to be non-production or disposable");
	return { databaseName: name, databaseSchema: schema };
}
