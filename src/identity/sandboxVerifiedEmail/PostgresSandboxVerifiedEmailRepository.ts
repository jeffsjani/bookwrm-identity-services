import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import type pg from "pg";
import type {
	SandboxAliasBinding,
	SandboxAliasContext,
	SandboxProofChallenge,
	SandboxVerifiedEmailRepository
} from "./SandboxVerifiedEmailService.js";

type BindingRow = {
	id: string;
	identity_subject_id: string;
	hapi_subject: string;
	consented_session_id: string;
	tenant_id: string;
	application_id: string;
	client_id: string;
	base44_account_id: string;
	base44_email: string;
	consented_at: Date;
	status: "ACTIVE" | "REVOKED";
	alias_email: string | null;
	alias_verified_at: Date | null;
	alias_verification_id: string | null;
	pending_email_challenge_id: string | null;
	pending_email_session_id: string | null;
	updated_at: Date;
};

type ChallengeRow = {
	id: string;
	key_id: string;
	identity_subject_id: string;
	hapi_subject: string;
	hapi_session_id: string;
	tenant_id: string;
	application_id: string;
	client_id: string;
	base44_account_id: string;
	email: string;
	nonce: string;
	created_at: Date;
	expires_at: Date;
	status: "PENDING" | "CONSUMED";
};

const bindingFromRow = (row: BindingRow): SandboxAliasBinding => ({
	id: row.id,
	identitySubjectId: row.identity_subject_id,
	hapiSubject: row.hapi_subject,
	consentedSessionId: row.consented_session_id,
	tenantId: row.tenant_id,
	applicationId: row.application_id,
	clientId: row.client_id,
	base44AccountId: row.base44_account_id,
	base44Email: row.base44_email,
	consentedAt: row.consented_at.getTime(),
	status: row.status,
	...(row.alias_email ? { aliasEmail: row.alias_email } : {}),
	...(row.alias_verified_at ? { aliasVerifiedAt: row.alias_verified_at.getTime() } : {}),
	...(row.alias_verification_id ? { aliasVerificationId: row.alias_verification_id } : {}),
	...(row.pending_email_challenge_id ? { pendingEmailChallengeId: row.pending_email_challenge_id } : {}),
	...(row.pending_email_session_id ? { pendingEmailSessionId: row.pending_email_session_id } : {}),
	updatedAt: row.updated_at.getTime()
});

const challengeFromRow = (row: ChallengeRow): SandboxProofChallenge => ({
	id: row.id,
	keyId: row.key_id,
	identitySubjectId: row.identity_subject_id,
	hapiSubject: row.hapi_subject,
	hapiSessionId: row.hapi_session_id,
	tenantId: row.tenant_id,
	applicationId: row.application_id,
	clientId: row.client_id,
	base44AccountId: row.base44_account_id,
	email: row.email,
	nonce: row.nonce,
	createdAt: row.created_at.getTime(),
	expiresAt: row.expires_at.getTime(),
	status: row.status
});

export class PostgresSandboxVerifiedEmailRepository implements SandboxVerifiedEmailRepository {
	constructor(private readonly pool: pg.Pool) {}

	async ensureSchema(): Promise<void> {
		await this.pool.query(readFileSync(new URL("./schema.sql", import.meta.url), "utf8"));
	}

	async createChallenge(challenge: SandboxProofChallenge): Promise<void> {
		await this.pool.query(`INSERT INTO b4b_sandbox_proof_challenges
			(id,key_id,identity_subject_id,hapi_subject,hapi_session_id,tenant_id,application_id,client_id,base44_account_id,email,nonce,created_at,expires_at,status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'PENDING')`, [
			challenge.id, challenge.keyId, challenge.identitySubjectId, challenge.hapiSubject, challenge.hapiSessionId,
			challenge.tenantId, challenge.applicationId, challenge.clientId, challenge.base44AccountId,
			challenge.email, challenge.nonce,
			new Date(challenge.createdAt), new Date(challenge.expiresAt)
		]);
	}

	async findChallenge(id: string): Promise<SandboxProofChallenge | undefined> {
		const result = await this.pool.query<ChallengeRow>("SELECT * FROM b4b_sandbox_proof_challenges WHERE id=$1", [id]);
		return result.rows[0] ? challengeFromRow(result.rows[0]) : undefined;
	}

	async consumeChallengeAndBind(id: string, now: number, binding: SandboxAliasBinding): Promise<SandboxAliasBinding | undefined> {
		const client = await this.pool.connect();
		try {
			await client.query("BEGIN");
			const challengeResult = await client.query<ChallengeRow>(
				"SELECT * FROM b4b_sandbox_proof_challenges WHERE id=$1 FOR UPDATE", [id]);
			const challenge = challengeResult.rows[0];
			if (!challenge || challenge.status !== "PENDING" || challenge.expires_at.getTime() <= now ||
				challenge.identity_subject_id !== binding.identitySubjectId || challenge.tenant_id !== binding.tenantId ||
				challenge.hapi_session_id !== binding.consentedSessionId || challenge.application_id !== binding.applicationId ||
				challenge.client_id !== binding.clientId ||
				challenge.base44_account_id !== binding.base44AccountId || challenge.email !== binding.base44Email) {
				await client.query("ROLLBACK");
				return undefined;
			}
			await client.query("UPDATE b4b_sandbox_proof_challenges SET status='CONSUMED' WHERE id=$1", [id]);
			const inserted = await client.query<BindingRow>(`INSERT INTO b4b_sandbox_verified_email_bindings
				(id,identity_subject_id,hapi_subject,consented_session_id,tenant_id,application_id,client_id,base44_account_id,base44_email,
				 consented_at,status,updated_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'ACTIVE',$11) RETURNING *`, [
				binding.id, binding.identitySubjectId, binding.hapiSubject, binding.consentedSessionId,
				binding.tenantId, binding.applicationId,
				binding.clientId, binding.base44AccountId, binding.base44Email, new Date(binding.consentedAt), new Date(now)
			]);
			await this.audit(client, inserted.rows[0], "ACCOUNT_BOUND", now);
			await client.query("COMMIT");
			return bindingFromRow(inserted.rows[0]);
		} catch (error) {
			await client.query("ROLLBACK");
			throw error;
		} finally {
			client.release();
		}
	}

	async findActiveBinding(context: SandboxAliasContext): Promise<SandboxAliasBinding | undefined> {
		const result = await this.pool.query<BindingRow>(`SELECT * FROM b4b_sandbox_verified_email_bindings
			WHERE identity_subject_id=$1 AND tenant_id=$2 AND application_id=$3 AND client_id=$4 AND status='ACTIVE'`,
		[context.identitySubjectId, context.tenantId, context.applicationId, context.clientId]);
		return result.rows[0] ? bindingFromRow(result.rows[0]) : undefined;
	}

	async resolveAliasForOidcSubject(oidcSubject: string, clientId: string, base44AccountId: string,
		expectedEmail: string): Promise<{ email: string; emailVerified: true } | undefined> {
		const result = await this.pool.query<{ alias_email: string }>(`SELECT b.alias_email
			FROM b4b_sandbox_verified_email_bindings b
			JOIN identity_subjects s ON s.id=b.identity_subject_id
			JOIN oidc_clients c ON c.client_id=b.client_id AND c.application_id=b.application_id AND c.status='active'
			JOIN applications a ON a.id=b.application_id AND a.tenant_id=b.tenant_id AND a.status='active'
			JOIN tenants t ON t.id=b.tenant_id AND t.status='active'
			WHERE s.oidc_subject=$1 AND s.status='ACTIVE' AND b.hapi_subject=$1 AND b.client_id=$2 AND
				b.base44_account_id=$3 AND b.base44_email=$4 AND
				b.alias_email=$4 AND b.status='ACTIVE' AND b.alias_verified_at IS NOT NULL`,
		[oidcSubject, clientId, base44AccountId, expectedEmail]);
		const email = result.rows[0]?.alias_email;
		return email ? { email, emailVerified: true } : undefined;
	}

	async recordEmailChallenge(context: SandboxAliasContext, sessionId: string, challengeId: string): Promise<boolean> {
		const result = await this.pool.query(`UPDATE b4b_sandbox_verified_email_bindings b
			SET pending_email_challenge_id=$6,pending_email_session_id=$5
			WHERE b.identity_subject_id=$1 AND b.tenant_id=$2 AND b.application_id=$3 AND b.client_id=$4 AND
				b.consented_session_id=$5 AND b.status='ACTIVE' AND EXISTS (
					SELECT 1 FROM verification_challenges v WHERE v.id=$6 AND v.tenant_id=$2 AND v.application_id=$3 AND
					v.channel='EMAIL' AND v.purpose='SANDBOX_ALIAS' AND v.destination_normalized=b.base44_email AND
					v.status='PENDING' AND v.expires_at>NOW())`,
		[context.identitySubjectId, context.tenantId, context.applicationId, context.clientId, sessionId, challengeId]);
		return (result.rowCount ?? 0) === 1;
	}

	async emailChallengeMatchesSession(context: SandboxAliasContext, sessionId: string, challengeId: string): Promise<boolean> {
		const result = await this.pool.query(`SELECT 1 FROM b4b_sandbox_verified_email_bindings b
			JOIN verification_challenges v ON v.id=b.pending_email_challenge_id
			WHERE b.identity_subject_id=$1 AND b.tenant_id=$2 AND b.application_id=$3 AND b.client_id=$4 AND
				b.consented_session_id=$5 AND b.pending_email_session_id=$5 AND b.pending_email_challenge_id=$6 AND
				b.status='ACTIVE' AND v.status='PENDING' AND v.purpose='SANDBOX_ALIAS' AND v.expires_at>NOW()`,
		[context.identitySubjectId, context.tenantId, context.applicationId, context.clientId, sessionId, challengeId]);
		return result.rowCount === 1;
	}

	async setVerifiedAlias(context: SandboxAliasContext, email: string, sessionId: string, challengeId: string,
		verificationId: string, verifiedAt: number): Promise<boolean> {
		const client = await this.pool.connect();
		try {
			await client.query("BEGIN");
			const updated = await client.query<BindingRow>(`UPDATE b4b_sandbox_verified_email_bindings
				SET alias_email=$7,alias_verified_at=$8,alias_verification_id=$9,
					pending_email_challenge_id=NULL,pending_email_session_id=NULL,updated_at=$8
				WHERE identity_subject_id=$1 AND tenant_id=$2 AND application_id=$3 AND client_id=$4 AND
					consented_session_id=$5 AND pending_email_session_id=$5 AND pending_email_challenge_id=$6 AND status='ACTIVE'
				AND EXISTS (SELECT 1 FROM verification_challenges v WHERE v.id=$9 AND v.tenant_id=$2 AND
					v.application_id=$3 AND v.channel='EMAIL' AND v.purpose='SANDBOX_ALIAS' AND
					v.destination_normalized=$7 AND v.status='CONSUMED' AND v.consumed_at IS NOT NULL)
				RETURNING *`, [context.identitySubjectId, context.tenantId, context.applicationId,
				context.clientId, sessionId, challengeId, email, new Date(verifiedAt), verificationId]);
			if (!updated.rows[0]) {
				await client.query("ROLLBACK");
				return false;
			}
			await this.audit(client, updated.rows[0], "EMAIL_VERIFIED", verifiedAt, verificationId);
			await client.query("COMMIT");
			return true;
		} catch (error) {
			await client.query("ROLLBACK");
			throw error;
		} finally {
			client.release();
		}
	}

	async revoke(context: SandboxAliasContext, revokedAt: number): Promise<boolean> {
		const client = await this.pool.connect();
		try {
			await client.query("BEGIN");
			const updated = await client.query<BindingRow>(`UPDATE b4b_sandbox_verified_email_bindings
				SET status='REVOKED',alias_email=NULL,alias_verified_at=NULL,alias_verification_id=NULL,
					pending_email_challenge_id=NULL,pending_email_session_id=NULL,updated_at=$5
				WHERE identity_subject_id=$1 AND tenant_id=$2 AND application_id=$3 AND client_id=$4 AND status='ACTIVE'
				RETURNING *`, [context.identitySubjectId, context.tenantId, context.applicationId,
				context.clientId, new Date(revokedAt)]);
			if (!updated.rows[0]) {
				await client.query("ROLLBACK");
				return false;
			}
			await this.audit(client, updated.rows[0], "BINDING_REVOKED", revokedAt);
			await client.query("COMMIT");
			return true;
		} catch (error) {
			await client.query("ROLLBACK");
			throw error;
		} finally {
			client.release();
		}
	}

	private async audit(client: pg.PoolClient, binding: BindingRow,
		type: "ACCOUNT_BOUND" | "EMAIL_VERIFIED" | "BINDING_REVOKED", occurredAt: number,
		verificationId?: string): Promise<void> {
		await client.query(`INSERT INTO b4b_sandbox_verified_email_audit
			(id,binding_id,identity_subject_id,tenant_id,application_id,client_id,verification_id,event_type,occurred_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, [randomUUID(), binding.id, binding.identity_subject_id,
			binding.tenant_id, binding.application_id, binding.client_id, verificationId ?? null,
			type, new Date(occurredAt)]);
	}
}