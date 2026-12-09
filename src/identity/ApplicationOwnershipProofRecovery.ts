import { createHash, randomUUID } from "node:crypto";

import type { PostgresClient } from "./infrastructure/PostgresInfrastructure.js";

export type OwnershipProofExchangeIntent = {
	transactionId: string;
	identitySubjectId: string;
	sessionId: string;
	applicationId: string;
	clientId: string;
	nonce: string;
	proofHash: string;
	exchangeId: string;
	status: "intent_created" | "remote_verified" | "canonical_persisted";
	createdAt?: number;
	expiresAt?: number;
	proofExpiresAt?: number;
	exchangeStarted?: boolean;
};

export interface ApplicationOwnershipProofRecovery {
	reserve(input: OwnershipProofExchangeIntent): Promise<OwnershipProofExchangeIntent | null>;
	find(transactionId: string, proofHash: string): Promise<OwnershipProofExchangeIntent | null>;
	claimExchange(transactionId: string, proofHash: string, now: number): Promise<boolean>;
	markRemoteVerified(transactionId: string, proofHash: string, proofExpiresAt: number): Promise<void>;
	markCanonicalPersisted(transactionId: string, proofHash: string): Promise<void>;
}

export const ownershipProofHash = (proof: string) =>
	createHash("sha256").update(proof).digest("base64url");

export const ownershipProofExchangeId = (transactionId: string, proof: string) =>
	createHash("sha256").update(`hapi-exchange-v1\n${transactionId}\n${proof}`).digest("base64url");

export class InMemoryApplicationOwnershipProofRecovery implements ApplicationOwnershipProofRecovery {
	private readonly intents = new Map<string, OwnershipProofExchangeIntent>();

	async reserve(input: OwnershipProofExchangeIntent): Promise<OwnershipProofExchangeIntent | null> {
		const key = `${input.transactionId}:${input.proofHash}`;
		const existing = this.intents.get(key);
		if (existing) {
			return existing.transactionId === input.transactionId && existing.identitySubjectId === input.identitySubjectId &&
				existing.sessionId === input.sessionId && existing.applicationId === input.applicationId &&
				existing.clientId === input.clientId && existing.nonce === input.nonce && existing.exchangeId === input.exchangeId &&
				existing.createdAt === input.createdAt && existing.expiresAt === input.expiresAt
				? existing : null;
		}
		this.intents.set(key, { ...input });
		return { ...input };
	}

	async find(transactionId: string, proofHash: string): Promise<OwnershipProofExchangeIntent | null> {
		return this.intents.get(`${transactionId}:${proofHash}`) ?? null;
	}

	async claimExchange(transactionId: string, proofHash: string, now: number): Promise<boolean> {
		const intent = this.intents.get(`${transactionId}:${proofHash}`);
		if (!intent || intent.expiresAt === undefined || intent.expiresAt <= now ||
			(intent.proofExpiresAt !== undefined && intent.proofExpiresAt <= now) ||
			(intent.exchangeStarted && intent.proofExpiresAt === undefined)) return false;
		intent.exchangeStarted = true;
		intent.proofExpiresAt = undefined;
		return true;
	}

	async markRemoteVerified(transactionId: string, proofHash: string, proofExpiresAt: number): Promise<void> {
		const intent = this.intents.get(`${transactionId}:${proofHash}`);
		if (intent) intent.proofExpiresAt = Math.min(intent.proofExpiresAt ?? proofExpiresAt, proofExpiresAt);
		this.update(transactionId, proofHash, "remote_verified");
	}

	async markCanonicalPersisted(transactionId: string, proofHash: string): Promise<void> {
		this.update(transactionId, proofHash, "canonical_persisted");
	}

	private update(transactionId: string, proofHash: string, status: OwnershipProofExchangeIntent["status"]): void {
		const key = `${transactionId}:${proofHash}`;
		const existing = this.intents.get(key);
		if (existing) this.intents.set(key, { ...existing, status });
	}
}

export class PostgresApplicationOwnershipProofRecovery implements ApplicationOwnershipProofRecovery {
	constructor(private readonly client: PostgresClient) {}

	async reserve(input: OwnershipProofExchangeIntent): Promise<OwnershipProofExchangeIntent | null> {
		const id = randomUUID();
		if (!Number.isSafeInteger(input.createdAt) || !Number.isSafeInteger(input.expiresAt) || input.expiresAt! <= input.createdAt!) return null;
		const inserted = await this.client.query<OwnershipProofExchangeIntent>(`INSERT INTO application_ownership_exchange_intents
			(id,transaction_id,identity_subject_id,session_id,application_id,client_id,nonce,proof_hash,exchange_id,status,created_at,expires_at,updated_at,transaction_created_at,transaction_expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'intent_created',NOW(),$11,NOW(),$10,$11)
			ON CONFLICT (transaction_id,proof_hash) DO NOTHING
			RETURNING transaction_id AS "transactionId",identity_subject_id AS "identitySubjectId",session_id AS "sessionId",application_id AS "applicationId",client_id AS "clientId",nonce,proof_hash AS "proofHash",exchange_id AS "exchangeId",status`,
			[id, input.transactionId, input.identitySubjectId, input.sessionId, input.applicationId, input.clientId,
				input.nonce, input.proofHash, input.exchangeId, new Date(input.createdAt!), new Date(input.expiresAt!)]);
		const row = inserted.rows[0];
		if (row) return row;
		const existing = await this.client.query<OwnershipProofExchangeIntent>(`SELECT transaction_id AS "transactionId",identity_subject_id AS "identitySubjectId",session_id AS "sessionId",application_id AS "applicationId",client_id AS "clientId",nonce,proof_hash AS "proofHash",exchange_id AS "exchangeId",status,EXTRACT(EPOCH FROM transaction_created_at)*1000 AS "createdAt",EXTRACT(EPOCH FROM transaction_expires_at)*1000 AS "expiresAt",EXTRACT(EPOCH FROM proof_expires_at)*1000 AS "proofExpiresAt"
			FROM application_ownership_exchange_intents WHERE transaction_id=$1 AND proof_hash=$2`, [input.transactionId, input.proofHash]);
		const value = existing.rows[0];
		if (!value) return null;
		return value.identitySubjectId === input.identitySubjectId && value.sessionId === input.sessionId &&
			value.applicationId === input.applicationId && value.clientId === input.clientId &&
			value.nonce === input.nonce && value.exchangeId === input.exchangeId &&
			Number(value.createdAt) === input.createdAt && Number(value.expiresAt) === input.expiresAt
			? { ...value, proofExpiresAt: value.proofExpiresAt == null ? undefined : Number(value.proofExpiresAt) } : null;
	}

	async find(transactionId: string, proofHash: string): Promise<OwnershipProofExchangeIntent | null> {
		const result = await this.client.query<OwnershipProofExchangeIntent>(`SELECT transaction_id AS "transactionId",identity_subject_id AS "identitySubjectId",session_id AS "sessionId",application_id AS "applicationId",client_id AS "clientId",nonce,proof_hash AS "proofHash",exchange_id AS "exchangeId",status,EXTRACT(EPOCH FROM transaction_created_at)*1000 AS "createdAt",EXTRACT(EPOCH FROM transaction_expires_at)*1000 AS "expiresAt"
			FROM application_ownership_exchange_intents WHERE transaction_id=$1 AND proof_hash=$2`, [transactionId, proofHash]);
		const row = result.rows[0];
		if (!row || row.createdAt == null || row.expiresAt == null) return null;
		return { ...row, createdAt: Number(row.createdAt), expiresAt: Number(row.expiresAt) };
	}

	async claimExchange(transactionId: string, proofHash: string, now: number): Promise<boolean> {
		const result = await this.client.query(`UPDATE application_ownership_exchange_intents
			SET exchange_started_at=COALESCE(exchange_started_at,$3),proof_expires_at=NULL,updated_at=NOW()
			WHERE transaction_id=$1 AND proof_hash=$2 AND transaction_expires_at > $3
				AND (proof_expires_at IS NULL OR proof_expires_at > $3)
				AND (exchange_started_at IS NULL OR proof_expires_at IS NOT NULL)
			RETURNING id`, [transactionId, proofHash, new Date(now)]);
		return result.rows.length === 1;
	}

	async markRemoteVerified(transactionId: string, proofHash: string, proofExpiresAt: number): Promise<void> {
		await this.client.query(`UPDATE application_ownership_exchange_intents SET status='remote_verified',
			proof_expires_at=LEAST(COALESCE(proof_expires_at,$3),$3),updated_at=NOW()
			WHERE transaction_id=$1 AND proof_hash=$2`, [transactionId, proofHash, new Date(proofExpiresAt)]);
	}

	async markCanonicalPersisted(transactionId: string, proofHash: string): Promise<void> {
		await this.mark(transactionId, proofHash, "canonical_persisted");
	}

	private async mark(transactionId: string, proofHash: string, status: OwnershipProofExchangeIntent["status"]): Promise<void> {
		await this.client.query(`UPDATE application_ownership_exchange_intents SET status=$3,updated_at=NOW()
			WHERE transaction_id=$1 AND proof_hash=$2`, [transactionId, proofHash, status]);
	}
}
