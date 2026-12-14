import { describe, expect, it } from "vitest";
import { verifyStagingAttestation } from "../src/identity/verifiedAlias/Base44StagingAttestation.js";
import { stagingAttestationVectors as vectors } from "./fixtures/base44StagingAttestationVectors.js";

describe("pinned Base44 staging ES256 contract", () => {
	it("V1 validates at its fixed clock", () => {
		expect(verifyStagingAttestation(vectors.V1.compact, vectors.V1.clock)).toMatchObject({
			iss: "elite-plus-staging", aud: "hapi-staging", sub: "synthetic-user-0001",
			email: "synthetic.identity@eliteplus.test", challenge: "hapi-test-vector-0001"
		});
	});

	it("V2 verifies cryptographically but is expired at the corrected clock", () => {
		expect(() => verifyStagingAttestation(vectors.V2.compact, vectors.V2.clock)).toThrow("expired");
	});

	it("V3 fails signature verification over the tampered payload", () => {
		expect(() => verifyStagingAttestation(vectors.V3.compact, vectors.V3.clock)).toThrow("bad_signature");
	});

	it("enforces the inclusive future-skew and exclusive expiration boundaries", () => {
		expect(verifyStagingAttestation(vectors.V1.compact, 1893455940).iat).toBe(1893456000);
		expect(() => verifyStagingAttestation(vectors.V1.compact, 1893455939)).toThrow("issued_in_future");
		expect(() => verifyStagingAttestation(vectors.V1.compact, 1893456120)).toThrow("expired");
	});

	it("rejects padded and oversized compact JWS values", () => {
		expect(() => verifyStagingAttestation(`${vectors.V1.compact}=`, vectors.V1.clock)).toThrow("malformed_jws");
		expect(() => verifyStagingAttestation("a".repeat(4097), vectors.V1.clock)).toThrow("malformed_jws");
	});
});
