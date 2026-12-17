import { createHash, randomBytes, randomUUID } from "node:crypto";
import type pg from "pg";
import type { EmailVerificationService } from "../../email/EmailVerificationService.js";
import { withPostgresTransaction, type PostgresClient } from "../infrastructure/PostgresInfrastructure.js";
import {
	STAGING_ATTESTATION_LIFETIME_SECONDS,
	stagingChallengeFormat,
	verifyStagingAttestation
} from "./Base44StagingAttestation.js";
import { PostgresProductionAliasRepository } from "./PostgresProductionAliasRepository.js";
import {
	ProductionAliasClaimResolver,
	type AliasResolverClientId,
	type ProductionAliasLookup
} from "./ProductionAliasClaimResolver.js";

const purpose = "PRODUCTION_ALIAS";

export type StagingApproval = ProductionAliasLookup & { externalAccountId: string; email: string };
export type AuthenticatedStagingContext = ProductionAliasLookup & { sessionId: string };
export type StagingConsent = { accepted: boolean; email: string; version: string };
type Challenge = {
	challenge_hash: string;
	attestation_id: string | null;
	verification_id: string | null;
	account_link_id: string | null;
};

// Table names are interpolated into SQL, so only these fixed identifiers are accepted.
export type StagingChallengeTable = "local_staging_alias_challenges" | "staging_alias_challenges";
const challengeTables = new Set<StagingChallengeTable>(["local_staging_alias_challenges", "staging_alias_challenges"]);

export type StagingEnrollmentDeniedCode = "context_denied" | "challenge_denied" | "attestation_mismatch" |
	"consent_required" | "mailbox_verification_required" | "attestation_replayed" | "alias_already_active";

export class StagingEnrollmentDenied extends Error {
	constructor(readonly code: StagingEnrollmentDeniedCode) {
		super(code);
	}
}

export type StagingEnrollmentOptions = {
	table: StagingChallengeTable;
	clientId: AliasResolverClientId;
	consentVersion: string;
	requireConsentBeforeMailbox?: boolean;
	createOwnershipLink?: boolean;
	verifiedAliasValiditySeconds?: number;
};

function challengeHash(challenge: string): string {
	if (typeof challenge !== "string" || !stagingChallengeFormat.test(challenge)) throw new StagingEnrollmentDenied("challenge_denied");
	return createHash("sha256").update(challenge).digest("hex");
}

export class StagingAliasEnrollmentCore {
	protected readonly approval: Readonly<StagingApproval>;
	private readonly table: StagingChallengeTable;

	constructor(
		protected readonly pool: pg.Pool,
		private readonly verification: Pick<EmailVerificationService, "start" | "verify">,
		approval: StagingApproval,
		private readonly options: StagingEnrollmentOptions
	) {
		if (!challengeTables.has(options.table) || approval.clientId !== options.clientId) {
			throw new Error("Staging enrollment requires an approved client and challenge store");
		}
		this.table = options.table;
		this.approval = Object.freeze({ ...approval });
	}

	get approvedEmail(): string {
		return this.approval.email;
	}

	get consentVersion(): string {
		return this.options.consentVersion;
	}

	claimResolver(claimsEnabled: () => boolean = () => true): ProductionAliasClaimResolver {
		const { clientId, applicationId, tenantId, oidcSubject, identitySubjectId } = this.approval;
		const repository = new PostgresProductionAliasRepository(this.pool);
		return new ProductionAliasClaimResolver({
			resolveActiveAlias: context => context.identitySubjectId === identitySubjectId ?
				repository.resolveActiveAlias(context, this.approval) : Promise.resolve(undefined)
		}, {
			claimsEnabled,
			grants: () => [{ clientId, applicationId, tenantId }],
			pilotSubjects: () => new Set([oidcSubject])
		}, this.options.clientId);
	}

	async hasActiveAlias(context: ProductionAliasLookup): Promise<boolean> {
		if (context.identitySubjectId !== this.approval.identitySubjectId) return false;
		return Boolean(await new PostgresProductionAliasRepository(this.pool).resolveActiveAlias(context, this.approval));
	}

	async getActiveStatus(context: ProductionAliasLookup): Promise<{ active: boolean; expiresAt?: string }> {
		if (context.identitySubjectId !== this.approval.identitySubjectId) return { active: false };
		const resolved = await new PostgresProductionAliasRepository(this.pool).resolveActiveAlias(context, this.approval);
		if (!resolved) return { active: false };
		const result = await this.pool.query<{ expires_at: Date }>(`SELECT expires_at
			FROM application_verified_email_bindings
			WHERE identity_subject_id=$1 AND tenant_id=$2 AND application_id=$3 AND client_id=$4
				AND external_account_id=$5 AND verified_email=$6 AND status='ACTIVE' AND expires_at > clock_timestamp()
			ORDER BY expires_at DESC LIMIT 1`,
			[context.identitySubjectId, context.tenantId, context.applicationId, context.clientId,
				this.approval.externalAccountId, this.approval.email]);
		const expiresAt = result.rows[0]?.expires_at;
		return expiresAt ? { active: true, expiresAt: expiresAt.toISOString() } : { active: false };
	}

	// Context must come from the caller's authenticated HAPI session, never from form data.
	async issueChallenge(context: AuthenticatedStagingContext): Promise<string> {
		return withPostgresTransaction(async client => {
			const linkId = await this.lockActiveContext(client, context);
			const challenge = randomBytes(32).toString("base64url");
			await client.query(`INSERT INTO ${this.table}
				(challenge_hash, session_id, identity_subject_id, oidc_subject, application_id, tenant_id,
				 client_id, account_link_id, external_account_id, email, issued_at, expires_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NOW(),NOW() + $11 * INTERVAL '1 second')`,
			[challengeHash(challenge), ...this.contextValues(context), linkId, this.approval.externalAccountId,
				this.approval.email, STAGING_ATTESTATION_LIFETIME_SECONDS]);
			return challenge;
		}, this.pool);
	}

	async beginMailboxVerification(context: AuthenticatedStagingContext, compact: string, consent?: StagingConsent): Promise<{ email: string }> {
		if (this.options.requireConsentBeforeMailbox) this.requireConsent(consent);
		const claims = verifyStagingAttestation(compact);
		if (claims.sub !== this.approval.externalAccountId || claims.email !== this.approval.email) {
			throw new StagingEnrollmentDenied("attestation_mismatch");
		}
		try {
			await withPostgresTransaction(async client => {
				const pending = await this.lockChallenge(client, context, claims.challenge);
				if (pending.attestation_id) throw new StagingEnrollmentDenied("challenge_denied");
				const reserved = await client.query(`UPDATE ${this.table} SET
					attestation_id=$2, attested_at=to_timestamp($3), attestation_expires_at=to_timestamp($4)
					WHERE challenge_hash=$1 AND expires_at > clock_timestamp() AND to_timestamp($4) > clock_timestamp()
						AND $3 >= FLOOR(EXTRACT(EPOCH FROM issued_at)) RETURNING challenge_hash`,
				[pending.challenge_hash, claims.jti, claims.iat, claims.exp]);
				if (!reserved.rows.length) throw new StagingEnrollmentDenied("challenge_denied");
			}, this.pool);
		} catch (error) {
			if (this.options.createOwnershipLink && error && typeof error === "object" &&
				"code" in error && error.code === "23505" && "constraint" in error &&
				error.constraint === "staging_alias_challenges_attestation_unique_idx") {
				throw new StagingEnrollmentDenied("attestation_replayed");
			}
			throw error;
		}

		// Reserve before handing off to the OTP service so a duplicate request cannot start a second delivery.
		const { challengeId } = await this.verification.start(context, claims.email, purpose);
		await withPostgresTransaction(async client => {
			const pending = await this.lockChallenge(client, context, claims.challenge);
			await client.query(`UPDATE ${this.table} SET verification_id=$2 WHERE challenge_hash=$1`,
				[pending.challenge_hash, challengeId]);
		}, this.pool);
		return { email: claims.email };
	}

	async verifyMailbox(context: AuthenticatedStagingContext, challenge: string, code: string, consent?: StagingConsent): Promise<void> {
		const pending = await withPostgresTransaction(client => this.lockChallenge(client, context, challenge), this.pool);
		this.requireConsent(consent);
		if (!pending.verification_id) throw new StagingEnrollmentDenied("mailbox_verification_required");
		await this.verification.verify(context, pending.verification_id, code, purpose);
	}

	async activate(context: AuthenticatedStagingContext, challenge: string, consent?: StagingConsent): Promise<string> {
		return withPostgresTransaction(async client => {
			const validity = this.options.verifiedAliasValiditySeconds;
			const pending = await this.lockChallenge(client, context, challenge, validity !== undefined);
			this.requireConsent(consent);
			if (!pending.verification_id) throw new StagingEnrollmentDenied("mailbox_verification_required");
			const consumed = await client.query(`UPDATE verification_challenges SET status='CONSUMED',
				consumed_at=NOW(), updated_at=NOW()
				WHERE id=$1 AND tenant_id=$2 AND application_id=$3 AND destination_normalized=$4
					AND channel='EMAIL' AND purpose='PRODUCTION_ALIAS' AND status='VERIFIED'
					AND verified_at IS NOT NULL AND verified_at <= NOW() AND expires_at > clock_timestamp()
				RETURNING id`, [pending.verification_id, context.tenantId, context.applicationId, this.approval.email]);
			if (!consumed.rows.length) throw new StagingEnrollmentDenied("mailbox_verification_required");
			if (!pending.account_link_id) {
				if (!this.options.createOwnershipLink) throw new StagingEnrollmentDenied("context_denied");
				const linkId = randomUUID();
				const link = await client.query(`INSERT INTO application_account_links
					(id,identity_subject_id,application_id,external_account_id,status,created_at,updated_at)
					VALUES ($1,$2,$3,$4,'active',NOW(),NOW()) ON CONFLICT DO NOTHING RETURNING id`,
				[linkId, context.identitySubjectId, context.applicationId, this.approval.externalAccountId]);
				if (!link.rows.length) throw new StagingEnrollmentDenied("context_denied");
				await client.query(`INSERT INTO application_account_link_audit
					(id,identity_subject_id,application_id,external_account_id,authority,client_id,request_id,authentication_method,result)
					VALUES ($1,$2,$3,$4,'APPLICATION_OWNERSHIP_PROOF',$5,$6,'HAPI_EMAIL','created')`,
				[linkId, context.identitySubjectId, context.applicationId, this.approval.externalAccountId,
					context.clientId, `b53b:${pending.challenge_hash}`]);
				await client.query(`UPDATE ${this.table} SET account_link_id=$2 WHERE challenge_hash=$1`,
					[pending.challenge_hash, linkId]);
			}
			await client.query(`INSERT INTO production_alias_otp_session_proofs
				(verification_id, consumed_session_id, identity_subject_id, client_id, consumed_at, created_at)
				VALUES ($1,$2,$3,$4,NOW(),NOW())`, [pending.verification_id, context.sessionId,
				context.identitySubjectId, context.clientId]);

			if (validity !== undefined && pending.account_link_id) {
				await client.query(`UPDATE application_verified_email_bindings
					SET status='REVOKED', revoked_at=statement_timestamp(), revocation_reason='staging_binding_expired',
						updated_at=statement_timestamp()
					WHERE account_link_id=$1 AND client_id=$2 AND status='ACTIVE' AND expires_at <= statement_timestamp()`,
				[pending.account_link_id, context.clientId]);
				const active = await client.query(`SELECT 1 FROM application_verified_email_bindings
					WHERE account_link_id=$1 AND client_id=$2 AND status='ACTIVE'`,
				[pending.account_link_id, context.clientId]);
				if (active.rows.length) throw new StagingEnrollmentDenied("alias_already_active");
			}

			// B5.2A's unique attestation ID is the durable jti replay record, even after revocation.
			const id = randomUUID();
			const consumedChallenge = await client.query(`UPDATE ${this.table} SET consumed_at=NOW()
				WHERE challenge_hash=$1 AND expires_at > clock_timestamp() AND attestation_expires_at > clock_timestamp()
					AND attested_at <= NOW() AND consumed_at IS NULL RETURNING challenge_hash`, [pending.challenge_hash]);
			if (!consumedChallenge.rows.length) throw new StagingEnrollmentDenied("challenge_denied");
			const binding = await client.query(`INSERT INTO application_verified_email_bindings (
				id, identity_subject_id, hapi_subject, tenant_id, application_id, client_id, account_link_id,
				external_account_id, base44_email, base44_email_verified, verified_email, base44_attestation_id,
				base44_attested_at, base44_attestation_valid_until, hapi_verification_id, hapi_verified_at,
				consented_session_id, consent_version, consented_at, expires_at, status, created_at, updated_at
			) SELECT $2, identity_subject_id, oidc_subject, tenant_id, application_id, client_id, account_link_id,
				external_account_id, email, TRUE, email, attestation_id::text, attested_at, attestation_expires_at,
				verification_id, NOW(), session_id, $3, NOW(),
				COALESCE(NOW() + $4::integer * INTERVAL '1 second', attestation_expires_at), 'ACTIVE', NOW(), NOW()
			FROM ${this.table} WHERE challenge_hash=$1
			ON CONFLICT (base44_attestation_id) DO NOTHING RETURNING id`,
			[pending.challenge_hash, id, consent.version, validity ?? null]);
			if (!binding.rows.length) throw new StagingEnrollmentDenied("attestation_replayed");
			return id;
		}, this.pool);
	}

	private requireConsent(consent: StagingConsent | undefined): asserts consent is StagingConsent {
		if (consent?.accepted !== true || consent.email !== this.approval.email ||
			consent.version !== this.options.consentVersion) {
			throw new StagingEnrollmentDenied("consent_required");
		}
	}

	private contextValues(context: AuthenticatedStagingContext) {
		return [context.sessionId, context.identitySubjectId, context.oidcSubject,
			context.applicationId, context.tenantId, context.clientId];
	}

	private async lockActiveContext(client: PostgresClient, context: AuthenticatedStagingContext,
		lockBindingWrite = false): Promise<string | null> {
		const approved = this.approval;
		if (context.identitySubjectId !== approved.identitySubjectId || context.oidcSubject !== approved.oidcSubject ||
			context.applicationId !== approved.applicationId || context.tenantId !== approved.tenantId ||
			context.clientId !== approved.clientId) throw new StagingEnrollmentDenied("context_denied");
		const result = await client.query(`SELECT h.id FROM hapi_sessions h
			JOIN identity_subjects s ON s.id=h.identity_subject_id
			JOIN oidc_clients c ON c.client_id=h.client_id
			JOIN applications a ON a.id=c.application_id
			JOIN tenants t ON t.id=a.tenant_id
			WHERE h.id=$1 AND s.id=$2 AND s.oidc_subject=$3 AND a.id=$4 AND t.id=$5 AND c.client_id=$6
				AND h.status='active' AND h.authentication_method='HAPI_EMAIL'
				AND h.idle_expires_at > clock_timestamp() AND h.absolute_expires_at > clock_timestamp()
				AND h.authenticated_at <= NOW() AND h.authenticated_at >= NOW() - INTERVAL '10 minutes'
				AND s.status='ACTIVE' AND s.primary_provider='HAPI_EMAIL'
				AND s.email_verified IS TRUE AND s.email=s.primary_provider_subject
				AND (c.status='active' OR ($7::boolean AND c.client_id='eliteplus-staging-sso' AND c.status='suspended'))
				AND a.status='active' AND t.status='active'
			FOR SHARE OF h,s,c,a,t`, [...this.contextValues(context), this.options.createOwnershipLink === true]);
		if (!result.rows[0]) throw new StagingEnrollmentDenied("context_denied");
		// Serialize replacement on the existing link before locking the challenge.
		const links = await client.query<{ id: string; identity_subject_id: string; external_account_id: string; status: string }>(
			`SELECT id, identity_subject_id, external_account_id, status FROM application_account_links
			WHERE application_id=$1 AND (identity_subject_id=$2 OR external_account_id=$3)
			${lockBindingWrite ? "FOR NO KEY UPDATE" : "FOR SHARE"}`,
		[context.applicationId, context.identitySubjectId, approved.externalAccountId]);
		if (!links.rows.length && this.options.createOwnershipLink) return null;
		if (links.rows.length !== 1 || links.rows[0].identity_subject_id !== context.identitySubjectId ||
			links.rows[0].external_account_id !== approved.externalAccountId || links.rows[0].status !== "active") {
			throw new StagingEnrollmentDenied("context_denied");
		}
		return links.rows[0].id;
	}

	private async lockChallenge(client: PostgresClient, context: AuthenticatedStagingContext, challenge: string,
		lockBindingWrite = false): Promise<Challenge> {
		const hash = challengeHash(challenge);
		const linkId = await this.lockActiveContext(client, context, lockBindingWrite);
		const result = await client.query<Challenge>(`SELECT challenge_hash, attestation_id, verification_id, account_link_id
			FROM ${this.table} WHERE challenge_hash=$1 AND session_id=$2 AND identity_subject_id=$3
				AND oidc_subject=$4 AND application_id=$5 AND tenant_id=$6 AND client_id=$7 AND account_link_id IS NOT DISTINCT FROM $8
				AND external_account_id=$9 AND email=$10 AND consumed_at IS NULL AND expires_at > clock_timestamp()
				AND (attestation_expires_at IS NULL OR attestation_expires_at > clock_timestamp())
			FOR UPDATE`, [hash, ...this.contextValues(context), linkId, this.approval.externalAccountId, this.approval.email]);
		if (!result.rows[0]) throw new StagingEnrollmentDenied("challenge_denied");
		return result.rows[0];
	}
}
