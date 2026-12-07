import { createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from "node:crypto";

import { HAPI_PRODUCTION_ISSUER } from "../../config/IssuerPolicy.js";
import {
	APPLICATION_OWNERSHIP_PROOF_AUDIENCE,
	ApplicationOwnershipProofRejected,
	type ApplicationOwnershipProofExpectation,
	type ApplicationOwnershipProofVerifier,
	type VerifiedApplicationOwnershipProof
} from "../ApplicationAccountLinkCeremony.js";

// Server-to-server ownership-proof exchange between HAPI ID and a Base44 application backend.
// The browser only ever carries an opaque one-time code; every trusted claim (the Base44 user ID
// included) comes from the HMAC-authenticated exchange response.

export const OWNERSHIP_BRIDGE_VERSION = 1;
export const OWNERSHIP_EXCHANGE_FUNCTION = "hapiOwnershipProofExchange";
export const OWNERSHIP_BRIDGE_ISSUER = HAPI_PRODUCTION_ISSUER;
export const OWNERSHIP_BRIDGE_MAX_SKEW_MS = 60_000;
export const OWNERSHIP_BRIDGE_REPLAY_NAMESPACE = "hapi-ownership-bridge";
export const OWNERSHIP_BRIDGE_HEADERS = {
	keyId: "x-hapi-bridge-key-id",
	timestamp: "x-hapi-bridge-timestamp",
	nonce: "x-hapi-bridge-nonce",
	signature: "x-hapi-bridge-signature",
	responseTimestamp: "x-hapi-bridge-response-timestamp",
	responseSignature: "x-hapi-bridge-response-signature"
} as const;

const REQUEST_LABEL = "HAPI-OWNERSHIP-EXCHANGE-V1";
const RESPONSE_LABEL = "HAPI-OWNERSHIP-EXCHANGE-RESPONSE-V1";
const HKDF_SALT = "hapi-ownership-bridge-v1";

export type BridgeDirection = "request" | "response";

// Separate keys per direction so a captured request signature can never validate as a response.
export function deriveBridgeKey(secret: string, direction: BridgeDirection): Buffer {
	if (!secret) throw new Error("Ownership bridge secret is required");
	return Buffer.from(hkdfSync("sha256", secret, HKDF_SALT, `hapi-ownership-bridge/${direction}/v1`, 32));
}

export const sha256Hex = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");

export function requestCanonicalString(input: {
	keyId: string; timestamp: string; requestNonce: string; body: string;
}): string {
	return [REQUEST_LABEL, "POST", OWNERSHIP_EXCHANGE_FUNCTION, input.keyId, input.timestamp,
		input.requestNonce, sha256Hex(input.body)].join("\n");
}

export function responseCanonicalString(input: {
	status: number; requestSignature: string; timestamp: string; body: string;
}): string {
	return [RESPONSE_LABEL, String(input.status), input.requestSignature, input.timestamp,
		sha256Hex(input.body)].join("\n");
}

const hmacHex = (key: Buffer, canonical: string) => `v1=${createHmac("sha256", key).update(canonical).digest("hex")}`;

export function signExchangeRequest(secret: string, input: Parameters<typeof requestCanonicalString>[0]): string {
	return hmacHex(deriveBridgeKey(secret, "request"), requestCanonicalString(input));
}

export function signExchangeResponse(secret: string, input: Parameters<typeof responseCanonicalString>[0]): string {
	return hmacHex(deriveBridgeKey(secret, "response"), responseCanonicalString(input));
}

export function signaturesEqual(expected: string, actual: string | undefined): boolean {
	if (typeof actual !== "string") return false;
	const a = Buffer.from(expected);
	const b = Buffer.from(actual);
	return a.length === b.length && timingSafeEqual(a, b);
}

// Retries of the same HAPI transaction/code reuse one exchange ID so Base44 can replay its stored result.
export function deterministicExchangeId(transactionId: string, proofCode: string): string {
	return createHash("sha256").update(`hapi-exchange-v1\n${transactionId}\n${proofCode}`).digest("base64url");
}

export type BridgeKeyring = {
	keyId: string;
	secret: string;
};

export type OwnershipExchangeRegistration = {
	applicationId: string;
	clientId: string;
	// Identifies the Base44 application in responses (for example "base44:<app id>").
	responseIssuer: string;
	// keys[0] signs; the Base44 side accepts the current and next key during rotation.
	keys: BridgeKeyring[];
};

export type OwnershipExchangeRequestBody = {
	version: 1;
	exchange_id: string;
	issuer: string;
	audience: string;
	transaction_id: string;
	nonce: string;
	hapi_subject: string;
	application_id: string;
	client_id: string;
	proof_code: string;
};

export type OwnershipExchangeResponseBody = {
	version: 1;
	status: "verified";
	issuer: string;
	audience: string;
	exchange_id: string;
	request_nonce: string;
	proof_id: string;
	transaction_id: string;
	nonce: string;
	hapi_subject: string;
	application_id: string;
	client_id: string;
	base44_user_id: string;
	issued_at: number;
	expires_at: number;
};

export type BridgeTransport = (request: {
	headers: Record<string, string>;
	body: string;
}) => Promise<{ status: number; headers: Record<string, string | undefined>; body: string }>;

export class OwnershipBridgeUnavailable extends Error {
	constructor() {
		super("Ownership proof exchange is temporarily unavailable");
		this.name = "OwnershipBridgeUnavailable";
	}
}

const REQUIRED_RESPONSE_STRINGS = [
	"issuer", "audience", "exchange_id", "request_nonce", "proof_id", "transaction_id", "nonce",
	"hapi_subject", "application_id", "client_id", "base44_user_id"
] as const;

// HAPI-side trusted verifier. A request HMAC alone proves nothing about the answer, so the response must
// carry its own HMAC (derived response key) over the request signature, status, timestamp and body.
export class Base44OwnershipProofVerifier implements ApplicationOwnershipProofVerifier {
	constructor(
		private readonly registrations: OwnershipExchangeRegistration[],
		private readonly transport: BridgeTransport,
		private readonly clock: () => number = () => Date.now()
	) {}

	async verify(proof: string, expected: ApplicationOwnershipProofExpectation): Promise<VerifiedApplicationOwnershipProof> {
		const registration = this.registrations.find(item =>
			item.applicationId === expected.applicationId && item.clientId === expected.clientId);
		const signingKey = registration?.keys[0];
		if (!registration || !signingKey || !proof || proof.length > 512) throw new ApplicationOwnershipProofRejected();

		const exchangeId = deterministicExchangeId(expected.transactionId, proof);
		const requestBody: OwnershipExchangeRequestBody = {
			version: OWNERSHIP_BRIDGE_VERSION,
			exchange_id: exchangeId,
			issuer: OWNERSHIP_BRIDGE_ISSUER,
			audience: APPLICATION_OWNERSHIP_PROOF_AUDIENCE,
			transaction_id: expected.transactionId,
			nonce: expected.nonce,
			hapi_subject: expected.identitySubjectId,
			application_id: expected.applicationId,
			client_id: expected.clientId,
			proof_code: proof
		};
		const body = JSON.stringify(requestBody);
		const timestamp = String(Math.floor(this.clock() / 1000));
		const requestNonce = randomBytes(16).toString("base64url");
		const signature = signExchangeRequest(signingKey.secret, { keyId: signingKey.keyId, timestamp, requestNonce, body });

		let response: Awaited<ReturnType<BridgeTransport>>;
		try {
			response = await this.transport({
				headers: {
					"content-type": "application/json",
					[OWNERSHIP_BRIDGE_HEADERS.keyId]: signingKey.keyId,
					[OWNERSHIP_BRIDGE_HEADERS.timestamp]: timestamp,
					[OWNERSHIP_BRIDGE_HEADERS.nonce]: requestNonce,
					[OWNERSHIP_BRIDGE_HEADERS.signature]: signature
				},
				body
			});
		} catch {
			throw new OwnershipBridgeUnavailable();
		}
		if (response.status >= 500 || response.status === 429) throw new OwnershipBridgeUnavailable();
		if (response.status !== 200) throw new ApplicationOwnershipProofRejected();

		const responseTimestamp = response.headers[OWNERSHIP_BRIDGE_HEADERS.responseTimestamp];
		const expectedSignature = signExchangeResponse(signingKey.secret, {
			status: response.status, requestSignature: signature,
			timestamp: responseTimestamp ?? "", body: response.body
		});
		const skew = Math.abs(this.clock() - Number(responseTimestamp) * 1000);
		if (!responseTimestamp || !Number.isFinite(skew) || skew > OWNERSHIP_BRIDGE_MAX_SKEW_MS ||
			!signaturesEqual(expectedSignature, response.headers[OWNERSHIP_BRIDGE_HEADERS.responseSignature])) {
			throw new ApplicationOwnershipProofRejected();
		}

		const claims = parseResponse(response.body);
		if (!claims || claims.issuer !== registration.responseIssuer ||
			claims.audience !== APPLICATION_OWNERSHIP_PROOF_AUDIENCE || claims.exchange_id !== exchangeId ||
			claims.request_nonce !== requestNonce || claims.transaction_id !== expected.transactionId ||
			claims.nonce !== expected.nonce || claims.hapi_subject !== expected.identitySubjectId ||
			claims.application_id !== expected.applicationId || claims.client_id !== expected.clientId) {
			throw new ApplicationOwnershipProofRejected();
		}

		return {
			applicationId: claims.application_id,
			clientId: claims.client_id,
			externalAccountId: claims.base44_user_id,
			audience: claims.audience,
			transactionId: claims.transaction_id,
			nonce: claims.nonce,
			proofId: claims.proof_id,
			issuedAt: claims.issued_at,
			expiresAt: claims.expires_at
		};
	}
}

function parseResponse(raw: string): OwnershipExchangeResponseBody | null {
	let value: unknown;
	try {
		value = JSON.parse(raw);
	} catch {
		return null;
	}
	if (!value || typeof value !== "object") return null;
	const item = value as Record<string, unknown>;
	if (item.version !== OWNERSHIP_BRIDGE_VERSION || item.status !== "verified" ||
		!Number.isSafeInteger(item.issued_at) || !Number.isSafeInteger(item.expires_at)) return null;
	for (const field of REQUIRED_RESPONSE_STRINGS) {
		if (typeof item[field] !== "string" || !(item[field] as string).trim()) return null;
	}
	return item as unknown as OwnershipExchangeResponseBody;
}
