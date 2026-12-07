import { randomUUID } from "node:crypto";
import { beforeAll, describe, expect, it } from "vitest";

import {
	ApplicationAccountLinkCeremony,
	ApplicationAccountLinkError,
	ApplicationAccountLinkTransactionStore,
	APPLICATION_OWNERSHIP_PROOF_AUDIENCE
} from "../src/identity/ApplicationAccountLinkCeremony.js";
import { InMemoryApplicationAccountLinks } from "../src/identity/ApplicationAccountLinks.js";
import {
	Base44OwnershipProofVerifier,
	OwnershipBridgeUnavailable,
	OWNERSHIP_BRIDGE_HEADERS,
	deterministicExchangeId,
	signExchangeRequest,
	signExchangeResponse,
	type BridgeTransport
} from "../src/identity/ownershipProof/Base44OwnershipProofBridge.js";
import { ensureOidcTestEnvironment } from "./oidcTestHarness.js";
import { Base44BridgeSimulator, PROOF_TTL_MS } from "./ownershipBridgeSimulator.js";

// Synthetic Base44 identities, secrets and transport only; no network, production data or entitlements.
const APPLICATION_ID = "synthetic-eliteplus-application";
const CLIENT_ID = "eliteplus-web";
const ISSUER = "base44:synthetic-eliteplus-app";
const SECRET = "synthetic-bridge-secret-not-for-production";
const KEY_ID = "synthetic-k1";

beforeAll(() => ensureOidcTestEnvironment());

function fixture() {
	let now = Date.now();
	const clock = () => now;
	const base44 = new Base44BridgeSimulator({
		applicationId: APPLICATION_ID, clientId: CLIENT_ID, issuer: ISSUER, keys: { [KEY_ID]: SECRET }, clock
	});
	for (const id of ["b44-alice", "b44-bob"]) {
		base44.members.set(id, { id, status: "active", role: "member", entitlements: ["tier:plus"] });
	}
	const memberSnapshot = () => JSON.stringify([...base44.members.values()]);
	const members = memberSnapshot();
	const authorized = new Set<string>();
	const links = new InMemoryApplicationAccountLinks(async (subject, app, client) =>
		authorized.has(`${subject}:${app}:${client}`));
	const store = new ApplicationAccountLinkTransactionStore(undefined, clock);
	const verifier = new Base44OwnershipProofVerifier(
		[{ applicationId: APPLICATION_ID, clientId: CLIENT_ID, responseIssuer: ISSUER, keys: [{ keyId: KEY_ID, secret: SECRET }] }],
		base44.transport, clock);
	const ceremony = new ApplicationAccountLinkCeremony(links, store, verifier, clock);

	const hapiMember = (subject: string) => {
		authorized.add(`${subject}:${APPLICATION_ID}:${CLIENT_ID}`);
		return { identitySubjectId: subject, sessionId: `session-${subject}`, authenticationMethod: "HAPI_EMAIL" as const };
	};
	const start = async (subject: string) => ({
		initiator: hapiMember(subject),
		transaction: await ceremony.start({
			...hapiMember(subject), applicationId: APPLICATION_ID, clientId: CLIENT_ID, consent: true })
	});
	// What the Elite+ browser does after HAPI start: call create under its own member session.
	const create = (userId: string | undefined, transaction: Awaited<ReturnType<typeof start>>["transaction"], overrides = {}) =>
		base44.create(userId ? { userId } : undefined, {
			transaction_id: transaction.id, nonce: transaction.nonce, hapi_subject: transaction.identitySubjectId,
			application_id: APPLICATION_ID, client_id: CLIENT_ID, transaction_expires_at: transaction.expiresAt,
			confirm: true, ...overrides });
	const code = (result: ReturnType<typeof create>) => {
		if (result.status !== 200 || !("body" in result) || !result.body) throw new Error(`create failed: ${JSON.stringify(result)}`);
		return result.body.proof_code;
	};
	const complete = (initiator: Awaited<ReturnType<typeof start>>["initiator"], transactionId: string, ownershipProof: string) =>
		ceremony.complete({ ...initiator, transactionId, ownershipProof });
	return { base44, links, ceremony, start, create, code, complete, advance: (ms: number) => { now += ms; },
		memberUnchanged: () => memberSnapshot() === members };
}

const rejects = (promise: Promise<unknown>, code: string) =>
	expect(promise).rejects.toMatchObject({ name: ApplicationAccountLinkError.name, code });

describe("Elite+ ownership-proof bridge (synthetic)", () => {
	it("links the server-derived Base44 user ID and stores only a code hash", async () => {
		const f = fixture();
		const { initiator, transaction } = await f.start("hapi-1");
		const created = f.create("b44-alice", transaction);
		const code = f.code(created);

		expect(created).toMatchObject({ status: 200, body: { expires_at: expect.any(Number) } });
		expect(created.status === 200 && created.body!.expires_at - Date.now()).toBeLessThanOrEqual(PROOF_TTL_MS);
		expect(JSON.stringify(f.base44.proofs)).not.toContain(code);

		const result = await f.complete(initiator, transaction.id, code);
		expect(result).toMatchObject({ created: true, link: { identitySubjectId: "hapi-1", externalAccountId: "b44-alice", status: "active" } });
		expect(f.base44.exchangeCalls[0]).not.toContain("b44-alice");
		expect(f.memberUnchanged()).toBe(true);
	});

	it("is idempotent when HAPI retries after the proof was already consumed", async () => {
		const f = fixture();
		const { initiator, transaction } = await f.start("hapi-1");
		const code = f.code(f.create("b44-alice", transaction));
		const first = await f.complete(initiator, transaction.id, code);
		const second = await f.start("hapi-1");
		await rejects(f.complete(second.initiator, second.transaction.id, code), "PROOF_REJECTED");
		expect(first.link.externalAccountId).toBe("b44-alice");

		const replay = await f.base44.exchange(...(await signedRequest(f, transaction, code)));
		expect(replay.status).toBe(200);
	});

	it("rejects missing sessions, missing confirmation and a different application", async () => {
		const f = fixture();
		const { transaction } = await f.start("hapi-1");
		expect(f.create(undefined, transaction).status).toBe(401);
		expect(f.create("b44-alice", transaction, { confirm: false }).status).toBe(400);
		expect(f.create("b44-alice", transaction, { confirm: undefined }).status).toBe(400);
		expect(f.create("b44-alice", transaction, { application_id: "other-app" })).toMatchObject({ status: 403, error: "APPLICATION_MISMATCH" });
		expect(f.create("b44-alice", transaction, { client_id: "other-client" })).toMatchObject({ status: 403 });
		expect(f.create("b44-unknown", transaction)).toMatchObject({ status: 403, error: "MEMBER_INELIGIBLE" });
		expect(f.base44.proofs).toHaveLength(0);
	});

	it("rejects a code redeemed by another HAPI subject or transaction (wrong account)", async () => {
		const f = fixture();
		const victim = await f.start("hapi-victim");
		const attacker = await f.start("hapi-attacker");
		const code = f.code(f.create("b44-alice", victim.transaction));

		await rejects(f.complete(attacker.initiator, attacker.transaction.id, code), "PROOF_REJECTED");
		expect(await f.links.find(APPLICATION_ID, "b44-alice")).toBeUndefined();
		// A failed binding does not burn the legitimate member's proof.
		expect(await f.complete(victim.initiator, victim.transaction.id, code)).toMatchObject({ created: true });
	});

	it("rejects expired codes and codes for a transaction HAPI no longer holds", async () => {
		const f = fixture();
		const { initiator, transaction } = await f.start("hapi-1");
		const code = f.code(f.create("b44-alice", transaction));
		f.advance(PROOF_TTL_MS + 1_000);
		await rejects(f.complete(initiator, transaction.id, code), "PROOF_REJECTED");

		await rejects(f.complete(initiator, randomUUID(), code), "INVALID_TRANSACTION");
		expect(f.base44.exchangeCalls).toHaveLength(1);
	});

	it("allows exactly one winner for concurrent redemption", async () => {
		const f = fixture();
		const { transaction } = await f.start("hapi-1");
		const code = f.code(f.create("b44-alice", transaction));
		const attempt = (exchangeId: string) => signedRequest(f, transaction, code, exchangeId)
			.then(args => f.base44.exchange(...args));
		const results = await Promise.all([attempt("exchange-a"), attempt("exchange-b"), attempt("exchange-c")]);
		expect(results.filter(r => r.status === 200)).toHaveLength(1);
		expect(results.filter(r => r.status === 409)).toHaveLength(2);
	});

	it("fails closed on identity conflicts in both directions and never reassigns", async () => {
		const f = fixture();
		const one = await f.start("hapi-1");
		await f.complete(one.initiator, one.transaction.id, f.code(f.create("b44-alice", one.transaction)));

		const sameSubjectOtherAccount = await f.start("hapi-1");
		await rejects(f.complete(sameSubjectOtherAccount.initiator, sameSubjectOtherAccount.transaction.id,
			f.code(f.create("b44-bob", sameSubjectOtherAccount.transaction))), "LINK_CONFLICT");

		const otherSubjectSameAccount = await f.start("hapi-2");
		await rejects(f.complete(otherSubjectSameAccount.initiator, otherSubjectSameAccount.transaction.id,
			f.code(f.create("b44-alice", otherSubjectSameAccount.transaction))), "LINK_CONFLICT");

		expect(await f.links.find(APPLICATION_ID, "b44-alice")).toMatchObject({ identitySubjectId: "hapi-1" });
		expect(await f.links.find(APPLICATION_ID, "b44-bob")).toBeUndefined();
		expect(f.memberUnchanged()).toBe(true);
	});

	it("rejects suspended Base44 members and revoked HAPI client authorization without changing records", async () => {
		const f = fixture();
		const { initiator, transaction } = await f.start("hapi-1");
		const code = f.code(f.create("b44-alice", transaction));
		f.base44.members.get("b44-alice")!.status = "suspended";
		await rejects(f.complete(initiator, transaction.id, code), "PROOF_REJECTED");
		expect(f.create("b44-alice", transaction).status).toBe(403);
		expect(await f.links.find(APPLICATION_ID, "b44-alice")).toBeUndefined();

		const revoked = new InMemoryApplicationAccountLinks(async () => false);
		const denied = new ApplicationAccountLinkCeremony(revoked, new ApplicationAccountLinkTransactionStore(undefined, () => Date.now()),
			{ verify: async () => { throw new Error("must not be called"); } });
		await expect(denied.start({ ...initiator, applicationId: APPLICATION_ID, clientId: CLIENT_ID, consent: true }))
			.rejects.toMatchObject({ code: "APPLICATION_UNAUTHORIZED" });
	});

	it("authenticates the response, not just the request", async () => {
		const f = fixture();
		const run = async (transport: BridgeTransport) => {
			const { transaction } = await f.start(`hapi-${randomUUID()}`);
			const code = f.code(f.create("b44-alice", transaction));
			const verifier = new Base44OwnershipProofVerifier(
				[{ applicationId: APPLICATION_ID, clientId: CLIENT_ID, responseIssuer: ISSUER, keys: [{ keyId: KEY_ID, secret: SECRET }] }], transport);
			return verifier.verify(code, { applicationId: APPLICATION_ID, clientId: CLIENT_ID, transactionId: transaction.id,
				nonce: transaction.nonce, identitySubjectId: transaction.identitySubjectId });
		};
		const real = f.base44.transport;
		const tamper = (mutate: (r: Awaited<ReturnType<BridgeTransport>>) => void): BridgeTransport => async request => {
			const response = await real(request);
			mutate(response);
			return response;
		};
		await expect(run(tamper(r => { r.body = r.body.replace("b44-alice", "b44-bob"); }))).rejects.toThrow("rejected");
		await expect(run(tamper(r => { delete r.headers[OWNERSHIP_BRIDGE_HEADERS.responseSignature]; }))).rejects.toThrow("rejected");
		await expect(run(tamper(r => { r.headers[OWNERSHIP_BRIDGE_HEADERS.responseSignature] =
			signExchangeResponse("wrong-secret", { status: 200, requestSignature: "x", timestamp: "1", body: r.body }); }))).rejects.toThrow("rejected");
		// A signature produced with the request key is not a valid response signature.
		await expect(run(async request => {
			const response = await real(request);
			response.headers[OWNERSHIP_BRIDGE_HEADERS.responseSignature] = signExchangeRequest(SECRET, {
				keyId: KEY_ID, timestamp: response.headers[OWNERSHIP_BRIDGE_HEADERS.responseTimestamp]!, requestNonce: "n", body: response.body });
			return response;
		})).rejects.toThrow("rejected");
		await expect(run(async () => { throw new Error("network"); })).rejects.toBeInstanceOf(OwnershipBridgeUnavailable);
		await expect(run(async () => ({ status: 503, headers: {}, body: "" }))).rejects.toBeInstanceOf(OwnershipBridgeUnavailable);
	});

	it("rejects replayed request nonces, stale timestamps and unknown keys at the Base44 boundary", async () => {
		const f = fixture();
		const { transaction } = await f.start("hapi-1");
		const code = f.code(f.create("b44-alice", transaction));
		const [headers, body] = await signedRequest(f, transaction, code);
		expect((await f.base44.exchange(headers, body)).status).toBe(200);
		expect(await f.base44.exchange(headers, body)).toMatchObject({ status: 409 });

		const [stale, staleBody] = await signedRequest(f, transaction, code, undefined, -120);
		expect(await f.base44.exchange(stale, staleBody)).toMatchObject({ status: 401 });
		const [unknown, unknownBody] = await signedRequest(f, transaction, code);
		expect(await f.base44.exchange({ ...unknown, [OWNERSHIP_BRIDGE_HEADERS.keyId]: "nope" }, unknownBody)).toMatchObject({ status: 401 });
	});

	it("matches the published signature test vectors", () => {
		const body = '{"version":1,"proof_code":"synthetic-code"}';
		const request = signExchangeRequest("synthetic-vector-secret", {
			keyId: "vec-k1", timestamp: "1780000000", requestNonce: "vec-nonce", body });
		const response = signExchangeResponse("synthetic-vector-secret", {
			status: 200, requestSignature: request, timestamp: "1780000001", body: '{"status":"verified"}' });
		expect(request).toBe(VECTORS.request);
		expect(response).toBe(VECTORS.response);
		expect(deterministicExchangeId("txn-1", "code-1")).toBe(VECTORS.exchangeId);
		expect(APPLICATION_OWNERSHIP_PROOF_AUDIENCE).toBe("urn:hapi:application-account-link:complete");
	});
});

const VECTORS = {
	request: "v1=88cb847dab5c6cbc42551151cb68c92a09872632a0d46aba383374050fa1091b",
	response: "v1=010921f56b61f19c197606247fb69923208161d6c9ba7fd390f8db733f8e2686",
	exchangeId: "xfh7MZofhPK8c9-Pp1UBUfZirMwnkCaVMzU_mlpz8jo"
};

async function signedRequest(
	f: ReturnType<typeof fixture>,
	transaction: { id: string; nonce: string; identitySubjectId: string },
	code: string,
	exchangeId = deterministicExchangeId(transaction.id, code),
	timestampOffsetSeconds = 0
): Promise<[Record<string, string>, string]> {
	const body = JSON.stringify({
		version: 1, exchange_id: exchangeId, issuer: "https://id.hapiinc.com",
		audience: APPLICATION_OWNERSHIP_PROOF_AUDIENCE, transaction_id: transaction.id, nonce: transaction.nonce,
		hapi_subject: transaction.identitySubjectId, application_id: APPLICATION_ID, client_id: CLIENT_ID, proof_code: code });
	const timestamp = String(Math.floor(Date.now() / 1000) + timestampOffsetSeconds);
	const requestNonce = randomUUID();
	return [{
		[OWNERSHIP_BRIDGE_HEADERS.keyId]: KEY_ID, [OWNERSHIP_BRIDGE_HEADERS.timestamp]: timestamp,
		[OWNERSHIP_BRIDGE_HEADERS.nonce]: requestNonce,
		[OWNERSHIP_BRIDGE_HEADERS.signature]: signExchangeRequest(SECRET, { keyId: KEY_ID, timestamp, requestNonce, body })
	}, body];
}
