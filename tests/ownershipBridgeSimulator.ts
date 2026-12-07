import { createHash, randomBytes, randomUUID } from "node:crypto";

import {
	OWNERSHIP_BRIDGE_HEADERS,
	OWNERSHIP_BRIDGE_MAX_SKEW_MS,
	OWNERSHIP_BRIDGE_ISSUER,
	signExchangeRequest,
	signExchangeResponse,
	signaturesEqual,
	type BridgeTransport,
	type OwnershipExchangeRequestBody,
	type OwnershipExchangeResponseBody
} from "../src/identity/ownershipProof/Base44OwnershipProofBridge.js";
import { APPLICATION_OWNERSHIP_PROOF_AUDIENCE } from "../src/identity/ApplicationAccountLinkCeremony.js";

// Synthetic stand-in for the Elite+ Base44 backend (hapiOwnershipProofCreate / hapiOwnershipProofExchange).
// It is the executable reference for the Base44 handoff and holds only synthetic members.

export type SyntheticMember = {
	id: string;
	status: "active" | "suspended";
	role: string;
	entitlements: string[];
};

type ProofRecord = {
	proofId: string;
	codeHash: string;
	base44UserId: string;
	transactionId: string;
	nonce: string;
	hapiSubject: string;
	applicationId: string;
	clientId: string;
	issuedAt: number;
	expiresAt: number;
	status: "issued" | "consumed";
	exchangeId?: string;
	failedAttempts: number;
};

export const PROOF_TTL_MS = 120_000;
const MAX_FAILED_ATTEMPTS = 5;
const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

export class Base44BridgeSimulator {
	readonly members = new Map<string, SyntheticMember>();
	readonly proofs: ProofRecord[] = [];
	private readonly seenRequestNonces = new Set<string>();
	readonly exchangeCalls: string[] = [];

	constructor(
		readonly config: {
			applicationId: string; clientId: string; issuer: string;
			keys: Record<string, string>; clock: () => number;
		}
	) {}

	create(session: { userId: string } | undefined, input: Record<string, unknown>) {
		const now = this.config.clock();
		if (!session) return { status: 401, error: "UNAUTHENTICATED" };
		if (input.confirm !== true) return { status: 400, error: "CONFIRMATION_REQUIRED" };
		for (const field of ["transaction_id", "nonce", "hapi_subject", "application_id", "client_id"]) {
			if (typeof input[field] !== "string" || !(input[field] as string).trim()) return { status: 400, error: "INVALID_REQUEST" };
		}
		if (input.application_id !== this.config.applicationId || input.client_id !== this.config.clientId) {
			return { status: 403, error: "APPLICATION_MISMATCH" };
		}
		const member = this.members.get(session.userId);
		if (!member || member.status !== "active") return { status: 403, error: "MEMBER_INELIGIBLE" };
		const transactionExpiresAt = input.transaction_expires_at;
		if (typeof transactionExpiresAt !== "number" || transactionExpiresAt <= now ||
			transactionExpiresAt > now + 300_000 + OWNERSHIP_BRIDGE_MAX_SKEW_MS) return { status: 400, error: "INVALID_REQUEST" };
		if (this.proofs.some(p => p.transactionId === input.transaction_id && p.expiresAt > now)) {
			return { status: 409, error: "TRANSACTION_ALREADY_BOUND" };
		}
		const code = randomBytes(32).toString("base64url");
		const record: ProofRecord = {
			proofId: randomUUID(), codeHash: sha256(code), base44UserId: member.id,
			transactionId: input.transaction_id as string, nonce: input.nonce as string,
			hapiSubject: input.hapi_subject as string, applicationId: this.config.applicationId,
			clientId: this.config.clientId, issuedAt: now,
			expiresAt: Math.min(now + PROOF_TTL_MS, transactionExpiresAt),
			status: "issued", failedAttempts: 0
		};
		this.proofs.push(record);
		return { status: 200, body: { proof_code: code, proof_id: record.proofId, expires_at: record.expiresAt } };
	}

	readonly transport: BridgeTransport = async ({ headers, body }) => {
		this.exchangeCalls.push(body);
		await Promise.resolve();
		const result = await this.exchange(headers, body);
		return result;
	};

	private reject(status: number, error: string) {
		return { status, headers: {} as Record<string, string | undefined>, body: JSON.stringify({ error }) };
	}

	async exchange(headers: Record<string, string>, rawBody: string) {
		const now = this.config.clock();
		const keyId = headers[OWNERSHIP_BRIDGE_HEADERS.keyId];
		const secret = keyId ? this.config.keys[keyId] : undefined;
		const timestamp = headers[OWNERSHIP_BRIDGE_HEADERS.timestamp];
		const requestNonce = headers[OWNERSHIP_BRIDGE_HEADERS.nonce];
		const signature = headers[OWNERSHIP_BRIDGE_HEADERS.signature];
		if (!secret || !timestamp || !requestNonce || !signaturesEqual(
			signExchangeRequest(secret, { keyId: keyId!, timestamp, requestNonce, body: rawBody }), signature)) {
			return this.reject(401, "BRIDGE_AUTH_FAILED");
		}
		if (!Number.isFinite(Number(timestamp)) || Math.abs(now - Number(timestamp) * 1000) > OWNERSHIP_BRIDGE_MAX_SKEW_MS) {
			return this.reject(401, "BRIDGE_TIMESTAMP_SKEW");
		}
		const replayKey = `${keyId}:${requestNonce}`;
		if (this.seenRequestNonces.has(replayKey)) return this.reject(409, "BRIDGE_REPLAY");
		this.seenRequestNonces.add(replayKey);

		let request: OwnershipExchangeRequestBody;
		try {
			request = JSON.parse(rawBody);
		} catch {
			return this.reject(400, "INVALID_REQUEST");
		}
		if (request.version !== 1 || request.issuer !== OWNERSHIP_BRIDGE_ISSUER ||
			request.audience !== APPLICATION_OWNERSHIP_PROOF_AUDIENCE || !request.exchange_id || !request.proof_code) {
			return this.reject(400, "INVALID_REQUEST");
		}
		if (request.application_id !== this.config.applicationId || request.client_id !== this.config.clientId) {
			return this.reject(403, "BINDING_MISMATCH");
		}

		const record = this.proofs.find(p => p.codeHash === sha256(request.proof_code));
		if (!record) return this.reject(404, "PROOF_NOT_FOUND");
		const replay = record.status === "consumed" && record.exchangeId === request.exchange_id;
		if (record.status === "consumed" && !replay) return this.reject(409, "PROOF_ALREADY_CONSUMED");
		if (record.expiresAt <= now) return this.reject(410, "PROOF_EXPIRED");
		if (record.failedAttempts >= MAX_FAILED_ATTEMPTS) return this.reject(404, "PROOF_NOT_FOUND");
		if (record.transactionId !== request.transaction_id || record.nonce !== request.nonce ||
			record.hapiSubject !== request.hapi_subject || record.applicationId !== request.application_id ||
			record.clientId !== request.client_id) {
			record.failedAttempts += 1;
			return this.reject(403, "BINDING_MISMATCH");
		}
		const member = this.members.get(record.base44UserId);
		if (!member || member.status !== "active") return this.reject(403, "MEMBER_INELIGIBLE");

		// Compare-and-set issued -> consumed; on Base44 this must be one conditional write.
		if (!replay) {
			if (record.status !== "issued") return this.reject(409, "PROOF_ALREADY_CONSUMED");
			record.status = "consumed";
			record.exchangeId = request.exchange_id;
		}

		const body: OwnershipExchangeResponseBody = {
			version: 1, status: "verified", issuer: this.config.issuer,
			audience: APPLICATION_OWNERSHIP_PROOF_AUDIENCE, exchange_id: request.exchange_id,
			request_nonce: requestNonce, proof_id: record.proofId, transaction_id: record.transactionId,
			nonce: record.nonce, hapi_subject: record.hapiSubject, application_id: record.applicationId,
			client_id: record.clientId, base44_user_id: record.base44UserId,
			issued_at: record.issuedAt, expires_at: record.expiresAt
		};
		const responseBody = JSON.stringify(body);
		const responseTimestamp = String(Math.floor(now / 1000));
		return {
			status: 200,
			headers: {
				[OWNERSHIP_BRIDGE_HEADERS.responseTimestamp]: responseTimestamp,
				[OWNERSHIP_BRIDGE_HEADERS.responseSignature]: signExchangeResponse(secret, {
					status: 200, requestSignature: signature!, timestamp: responseTimestamp, body: responseBody
				})
			} as Record<string, string | undefined>,
			body: responseBody
		};
	}
}
