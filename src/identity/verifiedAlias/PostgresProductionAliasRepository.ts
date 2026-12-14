import { readFileSync } from "node:fs";
import { getPostgresPool, type PostgresClient } from "../infrastructure/PostgresInfrastructure.js";
import type { ProductionAliasLookup, ProductionAliasRepository, VerifiedProductionAlias } from "./ProductionAliasClaimResolver.js";

type AliasRow = {
	verified_email: string;
};

export class PostgresProductionAliasRepository implements ProductionAliasRepository {
	constructor(private readonly client: PostgresClient = getPostgresPool()) {}

	async ensureSchema(): Promise<void> {
		await this.client.query(readFileSync(new URL("./schema.sql", import.meta.url), "utf8"));
	}

	async resolveActiveAlias(context: ProductionAliasLookup,
		expected?: { externalAccountId: string; email: string }): Promise<VerifiedProductionAlias | undefined> {
		const result = await this.client.query<AliasRow>(`SELECT b.verified_email
			FROM application_verified_email_bindings b
			JOIN application_account_links l ON l.id = b.account_link_id
			JOIN identity_subjects s ON s.id = b.identity_subject_id
			JOIN verification_challenges v ON v.id = b.hapi_verification_id
			JOIN production_alias_otp_session_proofs p ON p.verification_id = b.hapi_verification_id
				AND p.consumed_session_id = b.consented_session_id AND p.identity_subject_id = b.identity_subject_id
				AND p.client_id = b.client_id AND p.consumed_at = b.hapi_verified_at
			JOIN oidc_clients c ON c.client_id = b.client_id AND c.application_id = b.application_id
			JOIN applications a ON a.id = b.application_id AND a.tenant_id = b.tenant_id
			JOIN tenants t ON t.id = b.tenant_id
			WHERE b.hapi_subject = $1 AND b.identity_subject_id = $2 AND b.tenant_id = $3
				AND b.application_id = $4 AND b.client_id = $5
				AND ($6::text IS NULL OR b.external_account_id = $6)
				AND ($7::text IS NULL OR b.verified_email = $7)
				AND b.status = 'ACTIVE' AND b.expires_at > NOW()
				AND b.base44_attested_at <= NOW() AND b.hapi_verified_at <= NOW() AND b.consented_at <= NOW()
				AND b.base44_attested_at IS NOT NULL AND b.hapi_verified_at IS NOT NULL
				AND b.consented_at IS NOT NULL AND b.consented_session_id IS NOT NULL
				AND b.base44_email_verified IS TRUE
				AND v.channel = 'EMAIL' AND v.purpose = 'PRODUCTION_ALIAS' AND v.status = 'CONSUMED'
				AND v.tenant_id = b.tenant_id AND v.application_id = b.application_id
				AND v.destination_normalized = lower(b.verified_email) AND v.consumed_at = b.hapi_verified_at
				AND lower(b.base44_email) = lower(b.verified_email)
				AND l.status = 'active' AND l.identity_subject_id = b.identity_subject_id
				AND l.application_id = b.application_id AND l.external_account_id = b.external_account_id
				AND s.oidc_subject = b.hapi_subject AND s.status = 'ACTIVE'
				AND s.primary_provider = 'HAPI_EMAIL' AND s.email_verified IS TRUE
				AND c.status = 'active' AND a.status = 'active' AND t.status = 'active'
			LIMIT 1`, [
			context.oidcSubject, context.identitySubjectId, context.tenantId, context.applicationId, context.clientId,
			expected?.externalAccountId ?? null, expected?.email ?? null
		]);
		const email = result.rows[0]?.verified_email;
		return email ? { email, emailVerified: true } : undefined;
	}
}
