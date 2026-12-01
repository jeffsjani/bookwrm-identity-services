import crypto from "node:crypto";

// Generic, fail-closed application + OIDC client provisioning.
// Design rules (see tests/ApplicationClientProvisioning.postgres.test.ts):
//  - a client is only ever INSERTed with status 'suspended'; no code path here writes 'active' on insert;
//  - activation is a separate, single-row, guarded operation (activateClient);
//  - existing records are never modified: any difference refuses the whole transaction;
//  - secrets are hashed (scrypt) in memory and never returned or logged.

export class ProvisioningError extends Error {}

export function hashSecret(secret) {
	const salt = crypto.randomBytes(16);
	const derived = crypto.scryptSync(secret, salt, 32, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
	return `scrypt$16384$8$1$${salt.toString("base64url")}$${derived.toString("base64url")}`;
}

export function matchesSecret(stored, supplied) {
	const parts = String(stored).split("$");
	if (parts.length !== 6 || parts[0] !== "scrypt" || parts[1] !== "16384" || parts[2] !== "8" || parts[3] !== "1") return false;
	const salt = Buffer.from(parts[4], "base64url");
	const expected = Buffer.from(parts[5], "base64url");
	if (salt.length !== 16 || expected.length !== 32) return false;
	const actual = crypto.scryptSync(supplied, salt, 32, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
	return crypto.timingSafeEqual(expected, actual);
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

function validatePlan(plan) {
	const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
	if (!uuid.test(plan?.tenant?.id) || !uuid.test(plan?.application?.id)) throw new ProvisioningError("tenant and application ids must be explicit UUIDs");
	const c = plan.client;
	if (!c || c.redirectUris?.length !== 1 || c.grantTypes?.length !== 1 || c.grantTypes[0] !== "authorization_code" ||
		!same(c.responseTypes, ["code"]) || c.requirePkce !== true || c.authMethod !== "client_secret_basic") {
		throw new ProvisioningError("plan must be one exact redirect URI, authorization_code only, PKCE required, client_secret_basic");
	}
	for (const uri of c.redirectUris) {
		let url;
		try { url = new URL(uri); } catch { throw new ProvisioningError("redirect URI must be an absolute URL"); }
		if (url.protocol !== "https:" || url.username || url.password || url.hash || uri.includes("*")) {
			throw new ProvisioningError("redirect URI must be an exact HTTPS callback without credentials, fragment or wildcard");
		}
	}
}

export async function provisionApplicationClient(client, plan, secret, approvedDatabaseName, approvedDatabaseSchema) {
	validatePlan(plan);
	let inTransaction = false;
	try {
		const target = await client.query("SELECT current_database() AS database_name, current_schema() AS schema_name");
		if (target.rows[0]?.database_name !== approvedDatabaseName || target.rows[0]?.schema_name !== approvedDatabaseSchema) {
			throw new ProvisioningError("connected database or schema differs from approved target; refusing mutation");
		}
		await client.query("BEGIN");
		inTransaction = true;
		const t = plan.tenant;
		const tenants = await client.query("SELECT id, name, slug, status FROM tenants WHERE slug=$1 OR id=$2", [t.slug, t.id]);
		if (tenants.rows.length > 1) throw new ProvisioningError("multiple tenant matches; refusing mutation");
		let tenantCreated = false;
		if (tenants.rows.length === 0) {
			await client.query(`INSERT INTO tenants (id, name, slug, status, created_at, updated_at) VALUES ($1,$2,$3,'active',now(),now())`, [t.id, t.name, t.slug]);
			tenantCreated = true;
		} else if (tenants.rows[0].id !== t.id || tenants.rows[0].name !== t.name || tenants.rows[0].slug !== t.slug || tenants.rows[0].status !== "active") {
			throw new ProvisioningError("existing tenant differs; refusing mutation");
		}

		const a = plan.application;
		const apps = await client.query(
			`SELECT id, tenant_id, name, slug, status, application_key, allowed_authentication_methods, allowed_identity_providers, face_setup_enabled
			 FROM applications WHERE id=$1 OR (tenant_id=$2 AND slug=$3) OR application_key=$4`, [a.id, t.id, a.slug, a.applicationKey]);
		if (apps.rows.length > 1) throw new ProvisioningError("multiple application matches; refusing mutation");
		let applicationCreated = false;
		if (apps.rows.length === 0) {
			await client.query(
				`INSERT INTO applications (id, tenant_id, name, slug, status, created_at, updated_at, application_key, allowed_authentication_methods, allowed_identity_providers, face_setup_enabled)
				 VALUES ($1,$2,$3,$4,'active',now(),now(),$5,$6,$7,false)`,
				[a.id, t.id, a.name, a.slug, a.applicationKey, a.allowedAuthenticationMethods, a.allowedIdentityProviders]);
			applicationCreated = true;
		} else {
			const r = apps.rows[0];
			if (r.id !== a.id || r.tenant_id !== t.id || r.name !== a.name || r.slug !== a.slug || r.application_key !== a.applicationKey || r.status !== "active" ||
				!same(r.allowed_authentication_methods, a.allowedAuthenticationMethods) || !same(r.allowed_identity_providers, a.allowedIdentityProviders) ||
				r.face_setup_enabled !== false) throw new ProvisioningError("existing application differs; refusing mutation");
		}

		const c = plan.client;
		const clients = await client.query(
			`SELECT application_id, client_secret, redirect_uris, scopes, grant_types, response_types, token_endpoint_auth_method, require_pkce, status
			 FROM oidc_clients WHERE client_id=$1`, [c.clientId]);
		let clientCreated = false;
		let status = "suspended";
		if (clients.rows.length === 0) {
			await client.query(
				`INSERT INTO oidc_clients (id, application_id, client_id, client_secret, redirect_uris, scopes, grant_types, response_types, token_endpoint_auth_method, require_pkce, created_at, updated_at, status)
				 VALUES (gen_random_uuid(),$1,$2,$3,$4,$5,$6,$7,$8,true,now(),now(),'suspended')`,
				[a.id, c.clientId, hashSecret(secret), c.redirectUris, c.scopes, c.grantTypes, c.responseTypes, c.authMethod]);
			clientCreated = true;
		} else {
			const r = clients.rows[0];
			status = r.status;
			if (!(r.application_id === a.id && same(r.redirect_uris, c.redirectUris) && same(r.scopes, c.scopes) && same(r.grant_types, c.grantTypes) &&
				same(r.response_types, c.responseTypes) && r.token_endpoint_auth_method === c.authMethod && r.require_pkce === true &&
				["suspended", "active"].includes(r.status) && matchesSecret(r.client_secret, secret))) {
				throw new ProvisioningError("existing client or credential differs; refusing mutation");
			}
		}
		await client.query("COMMIT");
		inTransaction = false;
		return { action: clientCreated || applicationCreated || tenantCreated ? "created" : "unchanged", clientId: c.clientId, status };
	} catch (error) {
		if (inTransaction) {
			try { await client.query("ROLLBACK"); } catch { console.error("Provisioning rollback failed; investigate the target securely"); }
		}
		if (error instanceof ProvisioningError) throw error;
		throw new Error("Provisioning failed; transaction was not confirmed. Inspect the target securely before retrying");
	}
}

// Activation is deliberately a separate operation: exactly one suspended client of the expected application becomes active.
export async function activateClient(client, { clientId, applicationId }, approvedDatabaseName, approvedDatabaseSchema) {
	let inTransaction = false;
	try {
		const target = await client.query("SELECT current_database() AS database_name, current_schema() AS schema_name");
		if (target.rows[0]?.database_name !== approvedDatabaseName || target.rows[0]?.schema_name !== approvedDatabaseSchema) {
			throw new ProvisioningError("connected database or schema differs from approved target; refusing mutation");
		}
		await client.query("BEGIN");
		inTransaction = true;
		const result = await client.query(
			"UPDATE oidc_clients SET status='active', updated_at=now() WHERE client_id=$1 AND application_id=$2 AND status='suspended'",
			[clientId, applicationId]);
		if (result.rowCount !== 1) throw new ProvisioningError("expected exactly one suspended client; refusing activation");
		await client.query("COMMIT");
		inTransaction = false;
		return { action: "activated", clientId };
	} catch (error) {
		if (inTransaction) { try { await client.query("ROLLBACK"); } catch { console.error("Activation rollback failed; investigate the target securely"); } }
		if (error instanceof ProvisioningError) throw error;
		throw new Error("Activation failed; transaction was not confirmed. Inspect the target securely before retrying");
	}
}
