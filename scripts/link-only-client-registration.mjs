import crypto from "node:crypto";
import { hashSecret, ProvisioningError } from "./application-client-provisioning.mjs";

// Link-only registration for a member application whose HAPI relationship exists solely so that the
// account-linking authorization join (applications + oidc_clients, client status 'active') can resolve.
// It is NOT an OAuth/SSO registration:
//  - redirect_uris is EMPTY (verified: the OIDC provider loads such a suspended client without affecting others);
//  - the client is only ever inserted 'suspended'; nothing here activates it;
//  - the NOT NULL client_secret column is filled with the scrypt hash of a random value generated in memory and
//    discarded. Nobody holds the plaintext, so the client cannot authenticate at the token endpoint. A real
//    secret, if ever needed, is set at a separately approved activation;
//  - the tenant must already exist and match exactly; it is never created or modified;
//  - existing rows are never modified: any difference refuses the whole transaction;
//  - one append-only audit row is written in the same transaction when (and only when) something is created.

export const LINK_ONLY_PLAN = Object.freeze({
	tenant: Object.freeze({ id: "e550fc5d-bde2-4ce5-9b0b-a085ce0b4209", slug: "eliteplus-sports" }),
	application: Object.freeze({ name: "Elite+ Sports (elitesports.ai)", slug: "eliteplus-web", applicationKey: "ELITEPLUS",
		allowedAuthenticationMethods: Object.freeze(["HAPI_EMAIL"]), allowedIdentityProviders: Object.freeze([]) }),
	siblingClients: Object.freeze(["eliteplus-enrollment", "eliteplus-sso-sandbox"]),
	client: Object.freeze({ clientId: "eliteplus-web", redirectUris: Object.freeze([]), scopes: Object.freeze(["openid", "email", "profile"]),
		grantTypes: Object.freeze(["authorization_code"]), responseTypes: Object.freeze(["code"]), authMethod: "client_secret_basic", requirePkce: true })
});

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const SCRYPT_HASH = /^scrypt\$16384\$8\$1\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$/;

export const AUDIT_TABLE_SQL = `CREATE TABLE IF NOT EXISTS registry_provisioning_audit (
	id UUID PRIMARY KEY,
	occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	action TEXT NOT NULL,
	tenant_id UUID NOT NULL,
	application_id UUID NOT NULL,
	client_id TEXT NOT NULL,
	client_status TEXT NOT NULL,
	details JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE UNIQUE INDEX IF NOT EXISTS registry_provisioning_audit_registered_key ON registry_provisioning_audit (client_id) WHERE action = 'link_only_client_registered'`;

export async function registerLinkOnlyClient(client, approvedDatabaseName, approvedDatabaseSchema, plan = LINK_ONLY_PLAN) {
	let inTransaction = false;
	try {
		const target = await client.query("SELECT current_database() AS database_name, current_schema() AS schema_name");
		if (target.rows[0]?.database_name !== approvedDatabaseName || target.rows[0]?.schema_name !== approvedDatabaseSchema) {
			throw new ProvisioningError("connected database or schema differs from approved target; refusing mutation");
		}
		await client.query("BEGIN");
		inTransaction = true;
		const t = plan.tenant, a = plan.application, c = plan.client;

		const tenants = await client.query("SELECT id, slug, status FROM tenants WHERE slug=$1 OR id=$2", [t.slug, t.id]);
		if (tenants.rows.length !== 1 || tenants.rows[0].id !== t.id || tenants.rows[0].slug !== t.slug || tenants.rows[0].status !== "active") {
			throw new ProvisioningError("approved active tenant not found exactly once; refusing mutation (the tenant is never created here)");
		}

		// Destination consistency: the expected sibling Elite+ clients must exist, be suspended and belong to this tenant.
		const siblings = await client.query(
			`SELECT c.client_id, c.status, a.tenant_id FROM oidc_clients c JOIN applications a ON a.id=c.application_id WHERE c.client_id = ANY($1)`, [plan.siblingClients]);
		if (siblings.rows.length !== plan.siblingClients.length ||
			!plan.siblingClients.every(id => siblings.rows.some(r => r.client_id === id && r.status === "suspended" && r.tenant_id === t.id))) {
			throw new ProvisioningError("expected suspended Elite+ sibling clients not found in the approved tenant; refusing mutation");
		}

		// Recheck for an equivalent registration under any other identifier.
		const clientRows = await client.query(
			`SELECT application_id, client_secret, redirect_uris, scopes, grant_types, response_types, token_endpoint_auth_method, require_pkce, status
			 FROM oidc_clients WHERE client_id=$1`, [c.clientId]);
		const apps = await client.query(
			`SELECT id, tenant_id, name, slug, status, application_key, allowed_authentication_methods, allowed_identity_providers, face_setup_enabled
			 FROM applications WHERE (tenant_id=$1 AND slug=$2) OR application_key=$3
			    OR id IN (SELECT application_id FROM oidc_clients WHERE client_id=$4)`, [t.id, a.slug, a.applicationKey, c.clientId]);
		if (apps.rows.length > 1) throw new ProvisioningError("multiple application matches; refusing mutation");
		if (apps.rows.length === 0 && clientRows.rows.length > 0) throw new ProvisioningError("client exists without its application; refusing mutation");

		let applicationId, applicationCreated = false, clientCreated = false, status = "suspended";
		if (apps.rows.length === 0) {
			applicationId = crypto.randomUUID();
			await client.query(
				`INSERT INTO applications (id, tenant_id, name, slug, status, created_at, updated_at, application_key, allowed_authentication_methods, allowed_identity_providers, face_setup_enabled)
				 VALUES ($1,$2,$3,$4,'active',now(),now(),$5,$6,$7,false)`,
				[applicationId, t.id, a.name, a.slug, a.applicationKey, a.allowedAuthenticationMethods, a.allowedIdentityProviders]);
			applicationCreated = true;
		} else {
			const r = apps.rows[0];
			applicationId = r.id;
			if (r.tenant_id !== t.id || r.name !== a.name || r.slug !== a.slug || r.application_key !== a.applicationKey || r.status !== "active" ||
				!same(r.allowed_authentication_methods, a.allowedAuthenticationMethods) || !same(r.allowed_identity_providers, a.allowedIdentityProviders) ||
				r.face_setup_enabled !== false) throw new ProvisioningError("existing application differs; refusing mutation");
		}
		const otherClients = await client.query("SELECT client_id FROM oidc_clients WHERE application_id=$1 AND client_id<>$2", [applicationId, c.clientId]);
		if (otherClients.rows.length) throw new ProvisioningError("application has other clients; refusing mutation");

		if (clientRows.rows.length === 0) {
			await client.query(
				`INSERT INTO oidc_clients (id, application_id, client_id, client_secret, redirect_uris, scopes, grant_types, response_types, token_endpoint_auth_method, require_pkce, created_at, updated_at, status)
				 VALUES (gen_random_uuid(),$1,$2,$3,$4,$5,$6,$7,$8,true,now(),now(),'suspended')`,
				[applicationId, c.clientId, hashSecret(crypto.randomBytes(48).toString("base64url")), c.redirectUris, c.scopes, c.grantTypes, c.responseTypes, c.authMethod]);
			clientCreated = true;
		} else {
			const r = clientRows.rows[0];
			status = r.status;
			if (!(r.application_id === applicationId && same(r.redirect_uris, c.redirectUris) && same(r.scopes, c.scopes) && same(r.grant_types, c.grantTypes) &&
				same(r.response_types, c.responseTypes) && r.token_endpoint_auth_method === c.authMethod && r.require_pkce === true &&
				["suspended", "active"].includes(r.status) && SCRYPT_HASH.test(r.client_secret))) {
				throw new ProvisioningError("existing client differs; refusing mutation");
			}
		}

		if (applicationCreated || clientCreated) {
			await client.query(AUDIT_TABLE_SQL);
			await client.query(
				`INSERT INTO registry_provisioning_audit (id, action, tenant_id, application_id, client_id, client_status, details) VALUES ($1,'link_only_client_registered',$2,$3,$4,'suspended',$5)`,
				[crypto.randomUUID(), t.id, applicationId, c.clientId, JSON.stringify({ applicationCreated, clientCreated, redirectUris: 0, secretCustody: "none (random, hashed, discarded)" })]);
		}
		await client.query("COMMIT");
		inTransaction = false;
		return { action: applicationCreated || clientCreated ? "created" : "unchanged", applicationId, clientId: c.clientId, status };
	} catch (error) {
		if (inTransaction) { try { await client.query("ROLLBACK"); } catch { console.error("Registration rollback failed; investigate the target securely"); } }
		if (error instanceof ProvisioningError) throw error;
		throw new Error("Registration failed; transaction was not confirmed. Inspect the target securely before retrying");
	}
}
