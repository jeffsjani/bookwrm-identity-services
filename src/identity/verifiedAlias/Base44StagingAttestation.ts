import { createPublicKey, verify } from "node:crypto";
import { z } from "zod";
import { stagingAttestationPublicJwk } from "./Base44StagingContract.js";

export const stagingChallengeFormat = /^[A-Za-z0-9._~-]{16,128}$/;
export const STAGING_ATTESTATION_LIFETIME_SECONDS = 120;
const key = createPublicKey({ key: stagingAttestationPublicJwk, format: "jwk" });
const utf8 = new TextDecoder("utf-8", { fatal: true });

const expectedHeader = Buffer.from('{"alg":"ES256","typ":"JWT","kid":"stg-es256-ae008f38"}').toString("base64url");
const payload = z.strictObject({
	iss: z.literal("elite-plus-staging"),
	aud: z.literal("hapi-staging"),
	sub: z.string().min(1),
	email: z.email().max(254),
	email_source: z.literal("base44_session"),
	challenge: z.string().regex(stagingChallengeFormat),
	challenge_source: z.literal("hapi"),
	jti: z.uuidv4(),
	iat: z.int().nonnegative(),
	exp: z.int().positive()
});

export type VerifiedStagingAttestation = z.infer<typeof payload>;
export class StagingAttestationDenied extends Error {
	constructor(readonly code: "malformed_jws" | "invalid_header" | "bad_signature" |
		"invalid_claims" | "invalid_lifetime" | "expired" | "issued_in_future") {
		super(code);
	}
}

function decode(segment: string): Buffer {
	const bytes = Buffer.from(segment, "base64url");
	if (!bytes.length || bytes.toString("base64url") !== segment) {
		throw new StagingAttestationDenied("malformed_jws");
	}
	return bytes;
}

function json(bytes: Buffer): unknown {
	try {
		return JSON.parse(utf8.decode(bytes));
	} catch (error) {
		if (!(error instanceof SyntaxError || error instanceof TypeError)) throw error;
		throw new StagingAttestationDenied("malformed_jws");
	}
}

export function verifyStagingAttestation(compact: string, nowSeconds = Math.floor(Date.now() / 1000)): VerifiedStagingAttestation {
	if (typeof compact !== "string" || compact.length > 4096) throw new StagingAttestationDenied("malformed_jws");
	const segments = compact.split(".");
	if (segments.length !== 3) throw new StagingAttestationDenied("malformed_jws");
	const [protectedHeader, signedPayload, signature] = segments;
	if (protectedHeader !== expectedHeader) throw new StagingAttestationDenied("invalid_header");
	const payloadBytes = decode(signedPayload);
	const signatureBytes = decode(signature);
	if (signatureBytes.length !== 64 || !verify("sha256", Buffer.from(`${protectedHeader}.${signedPayload}`, "ascii"),
		{ key, dsaEncoding: "ieee-p1363" }, signatureBytes)) {
		throw new StagingAttestationDenied("bad_signature");
	}
	const parsed = payload.safeParse(json(payloadBytes));
	if (!parsed.success) throw new StagingAttestationDenied("invalid_claims");
	const claims = parsed.data;
	if (claims.exp - claims.iat !== STAGING_ATTESTATION_LIFETIME_SECONDS) throw new StagingAttestationDenied("invalid_lifetime");
	if (claims.exp <= nowSeconds) throw new StagingAttestationDenied("expired");
	if (claims.iat > nowSeconds + 60) throw new StagingAttestationDenied("issued_in_future");
	return claims;
}
