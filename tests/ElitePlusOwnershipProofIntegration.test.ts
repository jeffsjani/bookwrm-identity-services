import { randomBytes, randomUUID } from "node:crypto";
import Fastify, { type FastifyInstance } from "fastify";
import { chromium, type Browser } from "playwright";
import { afterEach, describe, expect, it, vi } from "vitest";

import { configuration } from "../src/config/ConfigurationService.js";
import {
		ApplicationAccountLinkCeremony,
		ApplicationAccountLinkTransactionStore
} from "../src/identity/ApplicationAccountLinkCeremony.js";
import { InMemoryApplicationOwnershipProofRecovery } from "../src/identity/ApplicationOwnershipProofRecovery.js";
import {
		InMemoryApplicationAccountLinks,
		type ApplicationAccountLinks
} from "../src/identity/ApplicationAccountLinks.js";
import {
		Base44OwnershipProofVerifier,
		OWNERSHIP_BRIDGE_HEADERS,
		OWNERSHIP_BRIDGE_ISSUER,
		deterministicExchangeId,
		signExchangeRequest,
		signExchangeResponse,
		signaturesEqual,
		type BridgeTransport,
		type OwnershipExchangeRequestBody,
		type OwnershipExchangeResponseBody
} from "../src/identity/ownershipProof/Base44OwnershipProofBridge.js";
import {
		ELITEPLUS_CLIENT_ID,
		ELITEPLUS_APPLICATION_ID,
		ELITEPLUS_RESPONSE_ISSUER,
		ELITEPLUS_TENANT_ID,
		configureElitePlusOwnershipProof,
} from "../src/identity/ownershipProof/ElitePlusOwnershipProofComposition.js";
import { HAPI_CSRF_COOKIE, HAPI_SESSION_COOKIE, HapiSessionService } from "../src/identity/sessions/HapiSessionService.js";
import { InMemoryHapiSessionRepository } from "../src/identity/sessions/InMemoryHapiSessionRepository.js";
import { closePostgresPool } from "../src/identity/infrastructure/PostgresInfrastructure.js";
import { elitePlusOwnershipPilotPage } from "../src/oidc/ElitePlusOwnershipPilotPage.js";
import { HAPI_CSRF_HEADER, registerAccountAuthenticationMethodRoutes } from "../src/routes/accountAuthenticationMethods.js";
import { ensureOidcTestEnvironment } from "./oidcTestHarness.js";

const APPLICATION_ID = "00000000-0000-4000-8000-000000000044";
const RESPONSE_ISSUER = "base44:6a89a92c780c9ffa5ba886bc";
const KEY_ID = "synthetic-primary";
const SECRET = "synthetic-primary-secret-000000000000000000000000";
const OWNER_ID = "synthetic-base44-user";
const VECTOR = {
	request: "v1=88cb847dab5c6cbc42551151cb68c92a09872632a0d46aba383374050fa1091b",
	response: "v1=010921f56b61f19c197606247fb69923208161d6c9ba7fd390f8db733f8e2686",
	exchangeId: "xfh7MZofhPK8c9-Pp1UBUfZirMwnkCaVMzU_mlpz8jo"
};

type SyntheticProof = {
	code: string;
	proofId: string;
	base44UserId: string;
	transactionId: string;
	nonce: string;
	hapiSubject: string;
	applicationId: string;
	clientId: string;
	issuedAt: number;
	expiresAt: number;
	active: boolean;
};

class SyntheticBase44Bridge {
	readonly calls: Array<{ request: OwnershipExchangeRequestBody; exchangeId: string }> = [];
	readonly signedRequests: Array<{ headers: Record<string, string>; body: string }> = [];
	readonly members = new Map([[OWNER_ID, {
		status: "active",
		roles: ["synthetic-member"],
		commerceEntitlements: ["synthetic-commerce"],
		wellnessRecords: ["synthetic-wellness"]
	}]]);
	private readonly proofs = new Map<string, SyntheticProof>();
	private readonly seenNonces = new Set<string>();
	private readonly consumed = new Map<string, string>();
	failTransport = false;
	failAfterConsume = false;
	badResponseSignature = false;
	responseSubjectOverride?: string;
	responseIssuerOverride?: string;

	constructor(private readonly clock: () => number) {}

	issue(session: { userId: string } | undefined, transaction: {
		id: string; nonce: string; identitySubjectId: string; applicationId: string; clientId: string;
	}, overrides: Partial<SyntheticProof> = {}): string {
		const member = session && this.members.get(session.userId);
		if (!member || member.status !== "active") throw new Error("Synthetic Base44 session is not an approved member");
		const code = randomBytes(32).toString("base64url");
		const issuedAt = this.clock();
		this.proofs.set(code, {
			code,
			proofId: randomUUID(),
			base44UserId: session.userId,
			transactionId: transaction.id,
			nonce: transaction.nonce,
			hapiSubject: transaction.identitySubjectId,
			applicationId: transaction.applicationId,
			clientId: transaction.clientId,
			issuedAt,
			expiresAt: issuedAt + 120_000,
			active: true,
			...overrides,
			expiresAt: overrides.expiresAt ?? issuedAt + 120_000
		});
		return code;
	}

	readonly transport: BridgeTransport = async ({ headers, body }) => {
		if (this.failTransport) throw new Error("synthetic transport unavailable");
		const keyId = headers[OWNERSHIP_BRIDGE_HEADERS.keyId];
		const timestamp = headers[OWNERSHIP_BRIDGE_HEADERS.timestamp];
		const nonce = headers[OWNERSHIP_BRIDGE_HEADERS.nonce];
		const signature = headers[OWNERSHIP_BRIDGE_HEADERS.signature];
		if (keyId !== KEY_ID || !timestamp || !nonce || !signaturesEqual(
			signExchangeRequest(SECRET, { keyId, timestamp, requestNonce: nonce, body }), signature)) {
			return this.reject(401);
		}
		const replayKey = `${keyId}:${nonce}`;
		if (this.seenNonces.has(replayKey)) return this.reject(409);
		this.seenNonces.add(replayKey);
		this.signedRequests.push({ headers: { ...headers }, body });

		const request = JSON.parse(body) as OwnershipExchangeRequestBody;
		const exchangeId = deterministicExchangeId(request.transaction_id, request.proof_code);
		this.calls.push({ request, exchangeId });
		if (request.issuer !== OWNERSHIP_BRIDGE_ISSUER || request.audience !== "urn:hapi:application-account-link:complete" ||
			request.application_id !== APPLICATION_ID || request.client_id !== ELITEPLUS_CLIENT_ID) {
			return this.reject(403);
		}
		const proof = this.proofs.get(request.proof_code);
		if (!proof || proof.expiresAt <= this.clock()) return this.reject(410);
		if (proof.transactionId !== request.transaction_id || proof.nonce !== request.nonce ||
			proof.hapiSubject !== request.hapi_subject || proof.applicationId !== request.application_id ||
			proof.clientId !== request.client_id) return this.reject(403);
		if (!proof.active || this.members.get(proof.base44UserId)?.status !== "active") return this.reject(403);
		const consumedBy = this.consumed.get(request.proof_code);
		if (consumedBy && consumedBy !== exchangeId) return this.reject(409);
		this.consumed.set(request.proof_code, exchangeId);
		if (this.failAfterConsume) throw new Error("synthetic response lost after consumption");

		const claims: OwnershipExchangeResponseBody = {
			version: 1,
			status: "verified",
			issuer: this.responseIssuerOverride ?? RESPONSE_ISSUER,
			audience: "urn:hapi:application-account-link:complete",
			exchange_id: exchangeId,
			request_nonce: nonce,
			proof_id: proof.proofId,
			transaction_id: proof.transactionId,
			nonce: proof.nonce,
			hapi_subject: this.responseSubjectOverride ?? proof.hapiSubject,
			application_id: proof.applicationId,
			client_id: proof.clientId,
			base44_user_id: proof.base44UserId,
			issued_at: proof.issuedAt,
			expires_at: proof.expiresAt
		};
		const responseBody = JSON.stringify(claims);
		const responseTimestamp = String(Math.floor(this.clock() / 1000));
		const responseSignature = signExchangeResponse(SECRET, {
			status: 200, requestSignature: signature!, timestamp: responseTimestamp, body: responseBody
		});
		return {
			status: 200,
			headers: {
				[OWNERSHIP_BRIDGE_HEADERS.responseTimestamp]: responseTimestamp,
				[OWNERSHIP_BRIDGE_HEADERS.responseSignature]: this.badResponseSignature ? "v1=bad" : responseSignature
			},
			body: responseBody
		};
	};

	private reject(status: number) {
		return { status, headers: {}, body: JSON.stringify({ error: "synthetic_rejection" }) };
	}
}

async function fixture(options: { authorized?: boolean; links?: ApplicationAccountLinks; pilot?: boolean } = {}) {
	ensureOidcTestEnvironment();
	vi.stubEnv("NODE_ENV", "test");
	vi.stubEnv("HAPI_ACCOUNT_LINKING_API_ENABLED", String(!options.pilot));
	configuration.reload();

	let now = Date.now();
	const clock = () => now;
	const subjectId = randomUUID();
	const sessions = new HapiSessionService(new InMemoryHapiSessionRepository(), undefined, () => new Date(now));
	const established = await sessions.establishSession({
		identitySubjectId: subjectId, authenticationMethod: "HAPI_EMAIL", clientId: ELITEPLUS_CLIENT_ID
	});
	const headers = {
		cookie: `${HAPI_SESSION_COOKIE}=${established.sessionToken}`,
		[HAPI_CSRF_HEADER]: established.csrfToken
	};
	const registryLinks = options.links ?? new InMemoryApplicationAccountLinks(async (identitySubjectId, applicationId, clientId) =>
		options.authorized !== false && identitySubjectId === subjectId &&
		applicationId === APPLICATION_ID && clientId === ELITEPLUS_CLIENT_ID);
	const bridge = new SyntheticBase44Bridge(clock);
	const verifier = new Base44OwnershipProofVerifier([{
		applicationId: APPLICATION_ID,
		clientId: ELITEPLUS_CLIENT_ID,
		responseIssuer: RESPONSE_ISSUER,
		keys: [{ keyId: KEY_ID, secret: SECRET }]
	}], bridge.transport, clock);
	const transactions = new ApplicationAccountLinkTransactionStore(undefined, clock);
	const recovery = new InMemoryApplicationOwnershipProofRecovery();
	const ceremony = new ApplicationAccountLinkCeremony(registryLinks, transactions, verifier, clock, recovery,
		options.pilot ? OWNER_ID : undefined);
	const app: FastifyInstance = Fastify();
	const callback = await registerAccountAuthenticationMethodRoutes(app, {
		sessions,
		applicationAccountLinkCeremony: ceremony,
		...(options.pilot ? { elitePlusOwnershipPilot: {
			identitySubjectId: subjectId, clientId: ELITEPLUS_CLIENT_ID, applicationId: APPLICATION_ID, tenantId: ELITEPLUS_TENANT_ID
		} } : {})
	});
	if (options.pilot) {
		headers.cookie += `; ${HAPI_CSRF_COOKIE}=${established.csrfToken}`;
		Object.assign(headers, { origin: OWNERSHIP_BRIDGE_ISSUER });
	}
	app.get("/synthetic-link-callback", (request, reply) => {
		const subject = { provider: "GOOGLE" as const, providerIssuer: "synthetic", providerSubject: "synthetic",
			audience: "synthetic", evidenceReference: "synthetic", isPrivateRelayEmail: false, expiresAt: now };
		return callback(request, reply, { version: 1, provider: "GOOGLE", purpose: "link", identitySubjectId: subjectId,
			sessionId: established.session.id, id: randomUUID(), state: "synthetic", nonce: "synthetic",
			createdAt: now, expiresAt: now + 1000 }, subject);
	});
	await app.ready();

	return {
		app, subjectId, headers, bridge, transactions, registryLinks, recovery, sessions,
		now: () => now, advance: (ms: number) => { now += ms; }
	};
}

async function start(f: Awaited<ReturnType<typeof fixture>>, applicationId = APPLICATION_ID, clientId = ELITEPLUS_CLIENT_ID) {
	return f.app.inject({
		method: "POST",
		url: "/account/application-links/start",
		headers: f.headers,
		payload: { consent: true, applicationId, clientId }
	});
}

async function complete(f: Awaited<ReturnType<typeof fixture>>, transactionId: string, ownershipProof: string) {
	return f.app.inject({
		method: "POST",
		url: "/account/application-links/complete",
		headers: f.headers,
		payload: { transactionId, ownershipProof }
	});
}

afterEach(() => {
	vi.unstubAllEnvs();
	configuration.reload();
});

describe("Elite+ ownership-proof HAPI integration (synthetic only)", () => {
	it("matches the published HMAC and deterministic exchange reference vectors", () => {
		const body = '{"version":1,"proof_code":"synthetic-code"}';
		const request = signExchangeRequest("synthetic-vector-secret", {
			keyId: "vec-k1", timestamp: "1780000000", requestNonce: "vec-nonce", body
		});
		expect(request).toBe(VECTOR.request);
		expect(signExchangeResponse("synthetic-vector-secret", {
			status: 200,
			requestSignature: request,
			timestamp: "1780000001",
			body: '{"status":"verified"}'
		})).toBe(VECTOR.response);
		expect(deterministicExchangeId("txn-1", "code-1")).toBe(VECTOR.exchangeId);
		expect(OWNERSHIP_BRIDGE_ISSUER).toBe("https://id.hapiinc.com");
		expect(ELITEPLUS_RESPONSE_ISSUER).toBe(RESPONSE_ISSUER);
	});

	it("wires one primary key only and rejects unmapped NEXT-key configuration", async () => {
		ensureOidcTestEnvironment();
		vi.stubEnv("NODE_ENV", "test");
		vi.stubEnv("HAPI_ELITEPLUS_APPLICATION_ID", ELITEPLUS_APPLICATION_ID);
		vi.stubEnv("HAPI_ELITEPLUS_ALLOWED_SUBJECT_ID", randomUUID());
		vi.stubEnv("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID", KEY_ID);
		vi.stubEnv("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET", SECRET);
		vi.stubEnv("HAPI_ELITEPLUS_RESPONSE_ISSUER", RESPONSE_ISSUER);
		vi.stubEnv("DATABASE_URL", "postgres://synthetic:synthetic@127.0.0.1:1/synthetic");
		configuration.reload();
		try {
			expect(configureElitePlusOwnershipProof("https://id.hapiinc.com")?.ceremony).toBeInstanceOf(ApplicationAccountLinkCeremony);
			vi.stubEnv("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID_NEXT", "unmapped-key");
			configuration.reload();
			expect(() => configureElitePlusOwnershipProof("https://id.hapiinc.com"))
				.toThrow("NEXT keys are not supported");
			vi.stubEnv("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID_NEXT", "");
			vi.stubEnv("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET_NEXT", "unmapped-next-secret");
			configuration.reload();
			expect(() => configureElitePlusOwnershipProof("https://id.hapiinc.com"))
				.toThrow("NEXT keys are not supported");
		} finally {
			await closePostgresPool();
		}
	});

	it("requires exactly the approved application and one valid allowed subject", async () => {
		ensureOidcTestEnvironment();
		vi.stubEnv("NODE_ENV", "test");
		vi.stubEnv("HAPI_ELITEPLUS_APPLICATION_ID", ELITEPLUS_APPLICATION_ID);
		vi.stubEnv("HAPI_ELITEPLUS_ALLOWED_SUBJECT_ID", "");
		vi.stubEnv("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID", KEY_ID);
		vi.stubEnv("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET", SECRET);
		vi.stubEnv("HAPI_ELITEPLUS_RESPONSE_ISSUER", RESPONSE_ISSUER);
		configuration.reload();
		expect(() => configureElitePlusOwnershipProof("https://id.hapiinc.com")).toThrow("HAPI_ELITEPLUS_ALLOWED_SUBJECT_ID");
		vi.stubEnv("HAPI_ELITEPLUS_ALLOWED_SUBJECT_ID", `${randomUUID()},${randomUUID()}`);
		configuration.reload();
		expect(() => configureElitePlusOwnershipProof("https://id.hapiinc.com")).toThrow("one HAPI identity subject UUID");
		vi.stubEnv("HAPI_ELITEPLUS_ALLOWED_SUBJECT_ID", randomUUID());
		vi.stubEnv("HAPI_ELITEPLUS_APPLICATION_ID", APPLICATION_ID);
		configuration.reload();
		expect(() => configureElitePlusOwnershipProof("https://id.hapiinc.com")).toThrow("approved Elite+ application UUID");
	});

	it("requires a designated member and rejects combining the pilot with broad account linking", () => {
		vi.stubEnv("HAPI_ELITEPLUS_OWNERSHIP_PILOT_ENABLED", "true");
		vi.stubEnv("HAPI_ACCOUNT_LINKING_API_ENABLED", "true");
		configuration.reload();
		expect(() => configureElitePlusOwnershipProof(OWNERSHIP_BRIDGE_ISSUER)).toThrow("global account linking");
		expect(() => configureElitePlusOwnershipProof("https://id-staging.hapiinc.com")).toThrow("production issuer");
		vi.stubEnv("HAPI_ACCOUNT_LINKING_API_ENABLED", "false");
		vi.stubEnv("HAPI_ELITEPLUS_APPLICATION_ID", ELITEPLUS_APPLICATION_ID);
		vi.stubEnv("HAPI_ELITEPLUS_ALLOWED_SUBJECT_ID", randomUUID());
		vi.stubEnv("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID", KEY_ID);
		vi.stubEnv("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET", SECRET);
		vi.stubEnv("HAPI_ELITEPLUS_RESPONSE_ISSUER", RESPONSE_ISSUER);
		vi.stubEnv("HAPI_ELITEPLUS_ALLOWED_BASE44_MEMBER_ID", "");
		configuration.reload();
		expect(() => configureElitePlusOwnershipProof(OWNERSHIP_BRIDGE_ISSUER)).toThrow("HAPI_ELITEPLUS_ALLOWED_BASE44_MEMBER_ID");
	});

	it("keeps global routes closed at the origin while admitting only the scoped, CSRF-protected pilot session", async () => {
		const f = await fixture({ pilot: true });
		try {
			for (const [method, url] of [
				["GET", "/account/authentication-methods"],
				["POST", "/account/authentication-methods/link"],
				["POST", "/account/authentication-methods/link/complete"],
				["DELETE", "/account/authentication-methods/synthetic"],
				["GET", "/account/sign-in-methods"],
				["GET", "/account/sign-in-methods/reauthenticate"],
				["POST", "/account/sign-in-methods/reauthenticate"],
				["POST", "/account/sign-in-methods/reauthenticate/code"],
				["POST", "/account/sign-in-methods/google"],
				["POST", "/account/sign-in-methods/apple"],
				["GET", "/synthetic-link-callback"]
			] as const) {
				expect((await f.app.inject({ method, url, headers: f.headers })).statusCode).toBe(404);
			}
			const request = (headers: Record<string, string>) => start({ ...f, headers });
			expect((await request({ ...f.headers, origin: "https://direct-origin.example" })).statusCode).toBe(403);
			expect((await request({ origin: OWNERSHIP_BRIDGE_ISSUER })).statusCode).toBe(401);
			expect((await request({ ...f.headers, cookie: f.headers.cookie.split(";")[0] })).statusCode).toBe(403);
			for (const [identitySubjectId, clientId] of [[randomUUID(), ELITEPLUS_CLIENT_ID], [f.subjectId, "other-client"]]) {
				const foreign = await f.sessions.establishSession({ identitySubjectId, clientId, authenticationMethod: "HAPI_EMAIL" });
				expect((await request({
					origin: OWNERSHIP_BRIDGE_ISSUER,
					cookie: `${HAPI_SESSION_COOKIE}=${foreign.sessionToken}; ${HAPI_CSRF_COOKIE}=${foreign.csrfToken}`
				})).statusCode).toBe(403);
			}
			expect((await start(f, randomUUID())).statusCode).toBe(403);
			expect((await f.app.inject({
				method: "POST", url: "/account/application-links/start", headers: f.headers,
				payload: { consent: false, applicationId: APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID }
			})).statusCode).toBe(400);
			expect((await start(f)).statusCode).toBe(200);
		} finally { await f.app.close(); }
	});

	const base44 = "https://waves-elite-sync.base44.app";

	async function openPilotPage(f: Awaited<ReturnType<typeof fixture>>, browser: Browser) {
		const context = await browser.newContext();
		await context.addCookies(f.headers.cookie.split("; ").map(cookie => {
			const [name, value] = cookie.split("=");
			return { name, value, url: OWNERSHIP_BRIDGE_ISSUER, httpOnly: true, secure: true };
		}));
		const entry = `${OWNERSHIP_BRIDGE_ISSUER}/login/email/code`;
		const rendered = elitePlusOwnershipPilotPage({ applicationId: APPLICATION_ID, clientId: ELITEPLUS_CLIENT_ID });
		const requests: string[] = [];
		await context.route("**/*", async route => {
			const request = route.request();
			const url = request.url();
			if (url === entry) {
				return route.fulfill({ contentType: "text/html", body: rendered.html, headers: {
					"content-security-policy": rendered.contentSecurityPolicy,
					"cross-origin-opener-policy": "same-origin-allow-popups",
					"referrer-policy": "no-referrer"
				} });
			}
			if (url === `${base44}/hapi-ownership-pilot`) return route.fulfill({ contentType: "text/html", body: "<title>Elite+ consent</title>" });
			if (url === `${OWNERSHIP_BRIDGE_ISSUER}/account/application-links/start` ||
					url === `${OWNERSHIP_BRIDGE_ISSUER}/account/application-links/complete`) {
				const path = new URL(url).pathname;
				requests.push(path);
				const result = await f.app.inject({
					method: "POST", url: path, headers: await request.allHeaders(), payload: request.postData() ?? undefined
				});
				return route.fulfill({ status: result.statusCode, contentType: "application/json", body: result.payload });
			}
			return route.abort();
		});
		const page = await context.newPage();
		await page.goto(entry);
		return { page, requests };
	}

	it("links once from the consenting browser through the pinned Elite+ popup", async () => {
		const f = await fixture({ pilot: true });
		const browser = await chromium.launch();
		try {
			const { page, requests } = await openPilotPage(f, browser);
			expect(requests).toEqual([]);
			const opened = page.waitForEvent("popup");
			await page.getByRole("button", { name: /I agree/ }).click();
			const popup = await opened;
			await popup.waitForLoadState();
			expect(requests).toEqual([]);
			await page.evaluate(origin => {
				const data = { type: "hapi.eliteplus.ownership.ready.v1" };
				window.postMessage(data, window.location.origin);
				window.dispatchEvent(new MessageEvent("message", { origin, source: window, data }));
			}, base44);
			const handoff = await popup.evaluate(origin => new Promise<{ transactionId: string; hapiSubject: string }>(resolve => {
				window.addEventListener("message", event => {
					if (event.origin === origin && event.data.type === "hapi.eliteplus.ownership.transaction.v1") resolve(event.data.transaction);
				});
				window.opener.postMessage({ type: "hapi.eliteplus.ownership.ready.v1" }, origin);
			}), OWNERSHIP_BRIDGE_ISSUER);
			expect(handoff.hapiSubject).toBe(f.subjectId);
			expect(requests).toEqual(["/account/application-links/start"]);
			const transaction = (await f.transactions.findById(handoff.transactionId))!;
			expect(transaction.consentGiven).toBe(true);
			const proofCode = f.bridge.issue({ userId: OWNER_ID }, transaction);
			const reconcile = vi.spyOn(f.registryLinks, "reconcile");
			const receipt = await popup.evaluate(({ origin, transactionId, proofCode }) => new Promise<string>(resolve => {
				window.addEventListener("message", event => {
					if (event.origin === origin && event.data.type === "hapi.eliteplus.ownership.result.v1" &&
							event.data.transactionId === transactionId) resolve(event.data.result);
				});
				const proof = { type: "hapi.eliteplus.ownership.proof.v1", transactionId, proofCode };
				window.opener.postMessage({ ...proof, transactionId: "unrelated-transaction" }, origin);
				window.opener.postMessage({ ...proof, proofCode: proofCode + "\n" }, origin);
				window.opener.postMessage(proof, origin);
				window.opener.postMessage(proof, origin);
			}), { origin: OWNERSHIP_BRIDGE_ISSUER, transactionId: handoff.transactionId, proofCode });
			expect(receipt).toBe("linked");
			expect(await page.getByRole("status").textContent()).toContain("accounts are linked");
			expect(requests).toEqual(["/account/application-links/start", "/account/application-links/complete"]);
			expect(f.bridge.calls).toHaveLength(1);
			expect(reconcile).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
				evidence: { authority: "APPLICATION_OWNERSHIP_PROOF", clientId: ELITEPLUS_CLIENT_ID,
					requestId: handoff.transactionId, authenticationMethod: "HAPI_EMAIL" }
			}));
			expect(await f.registryLinks.find(APPLICATION_ID, OWNER_ID)).toMatchObject({
				identitySubjectId: f.subjectId, status: "active"
			});
		} finally { await browser.close(); await f.app.close(); }
	}, 15000);

	it("starts nothing before consent and submits no proof after Elite+ cancellation", async () => {
		const f = await fixture({ pilot: true });
		const browser = await chromium.launch();
		try {
			const { page, requests } = await openPilotPage(f, browser);
			await page.evaluate(origin => {
				window.dispatchEvent(new MessageEvent("message", { origin, source: window,
					data: { type: "hapi.eliteplus.ownership.ready.v1" } }));
			}, base44);
			const opened = page.waitForEvent("popup");
			await page.getByRole("button", { name: /I agree/ }).click();
			const popup = await opened;
			await popup.waitForLoadState();
			expect(requests).toEqual([]);
			const outcome = await popup.evaluate(origin => new Promise<{ transactionId: string; result: string }>(resolve => {
				let transactionId = "";
				window.addEventListener("message", event => {
					if (event.origin !== origin) return;
					if (event.data.type === "hapi.eliteplus.ownership.transaction.v1") {
						transactionId = event.data.transaction.transactionId;
						window.opener.postMessage({ type: "hapi.eliteplus.ownership.cancel.v1", transactionId: "unrelated-transaction" }, origin);
						window.opener.postMessage({ type: "hapi.eliteplus.ownership.cancel.v1", transactionId }, origin);
						window.opener.postMessage({ type: "hapi.eliteplus.ownership.proof.v1", transactionId, proofCode: "A".repeat(43) }, origin);
					}
					if (event.data.type === "hapi.eliteplus.ownership.result.v1") resolve({ transactionId, result: event.data.result });
				});
				window.opener.postMessage({ type: "hapi.eliteplus.ownership.ready.v1" }, origin);
			}), OWNERSHIP_BRIDGE_ISSUER);
			expect(outcome.result).toBe("cancelled");
			await page.waitForTimeout(200);
			expect(await page.getByRole("status").textContent()).toContain("No proof was submitted");
			expect(requests).toEqual(["/account/application-links/start"]);
			expect(f.bridge.calls).toHaveLength(0);
			expect(await f.registryLinks.find(APPLICATION_ID, OWNER_ID)).toBeUndefined();
		} finally { await browser.close(); await f.app.close(); }
	}, 15000);

	it("treats a closed Elite+ window as cancellation without contacting HAPI", async () => {
		const f = await fixture({ pilot: true });
		const browser = await chromium.launch();
		try {
			const { page, requests } = await openPilotPage(f, browser);
			const opened = page.waitForEvent("popup");
			await page.getByRole("button", { name: /I agree/ }).click();
			await (await opened).close();
			await expect.poll(() => page.getByRole("status").textContent()).toContain("Elite+ window closed");
			expect(await page.getByRole("button", { name: /I agree/ }).isDisabled()).toBe(true);
			expect(requests).toEqual([]);
			expect(f.bridge.calls).toHaveLength(0);
		} finally { await browser.close(); await f.app.close(); }
	}, 15000);

	it("will not reconcile a different Base44 member even with a valid signed proof", async () => {
		const f = await fixture({ pilot: true });
		try {
			const transaction = (await start(f)).json();
			const stored = (await f.transactions.findById(transaction.transactionId))!;
			const otherMember = "different-approved-member";
			f.bridge.members.set(otherMember, structuredClone(f.bridge.members.get(OWNER_ID)!));
			const wrongProof = f.bridge.issue({ userId: otherMember }, stored);
			expect((await complete(f, transaction.transactionId, wrongProof)).json()).toMatchObject({ error: "ownership_proof_rejected" });
			expect(await f.registryLinks.find(APPLICATION_ID, otherMember)).toBeUndefined();
			const fresh = (await start(f)).json();
			const rightProof = f.bridge.issue({ userId: OWNER_ID }, (await f.transactions.findById(fresh.transactionId))!);
			expect((await complete(f, fresh.transactionId, rightProof)).json()).toMatchObject({
				created: true, link: { identitySubjectId: f.subjectId, externalAccountId: OWNER_ID }
			});
		} finally { await f.app.close(); }
	});

	it("rechecks authorization before exchange and before returning a retry", async () => {
		const options = { authorized: true };
		const f = await fixture(options);
		try {
			const started = (await start(f)).json();
			const transaction = await f.transactions.findById(started.transactionId);
			const proof = f.bridge.issue({ userId: OWNER_ID }, transaction!);
			options.authorized = false;
			expect((await complete(f, started.transactionId, proof)).statusCode).toBe(403);
			expect(f.bridge.calls).toHaveLength(0);
			options.authorized = true;
			expect((await complete(f, started.transactionId, proof)).statusCode).toBe(200);
			options.authorized = false;
			expect((await complete(f, started.transactionId, proof)).statusCode).toBe(403);
			expect(f.bridge.calls).toHaveLength(1);
		} finally { await f.app.close(); }
	});

	it("creates a session-bound transaction and one canonical link without changing member records", async () => {
		const f = await fixture();
		const memberBefore = structuredClone(f.bridge.members.get(OWNER_ID));
		const started = await start(f);
		expect(started.statusCode).toBe(200);
		const transaction = started.json();
		expect(transaction).toMatchObject({
			hapiSubject: f.subjectId,
			applicationId: APPLICATION_ID,
			clientId: ELITEPLUS_CLIENT_ID,
			audience: "urn:hapi:application-account-link:complete"
		});
		const stored = await f.transactions.findById(transaction.transactionId);
		expect(stored).toMatchObject({
			identitySubjectId: f.subjectId,
			sessionId: expect.any(String),
			applicationId: APPLICATION_ID,
			clientId: ELITEPLUS_CLIENT_ID,
			nonce: transaction.nonce
		});
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		const response = await complete(f, transaction.transactionId, proof);
		expect(response.statusCode).toBe(200);
		expect(response.json()).toMatchObject({ created: true, link: {
			identitySubjectId: f.subjectId, applicationId: APPLICATION_ID, externalAccountId: OWNER_ID, status: "active"
		} });
		expect(f.bridge.calls[0].request).toMatchObject({
			issuer: OWNERSHIP_BRIDGE_ISSUER,
			audience: "urn:hapi:application-account-link:complete",
			transaction_id: transaction.transactionId,
			nonce: transaction.nonce,
			hapi_subject: f.subjectId,
			application_id: APPLICATION_ID,
			client_id: ELITEPLUS_CLIENT_ID,
			proof_code: proof
		});
		expect(f.bridge.calls[0].request.proof_code).toBe(proof);
		expect(f.bridge.members.get(OWNER_ID)).toEqual(memberBefore);
	});

	it("rejects a response with a valid signature but a mismatched HAPI identity", async () => {
		const f = await fixture();
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		f.bridge.responseSubjectOverride = randomUUID();
		const response = await complete(f, transaction.transactionId, proof);
		expect(response.statusCode).toBe(400);
		expect(response.json().error).toBe("ownership_proof_rejected");
		expect(f.bridge.calls).toHaveLength(1);
	});

	it("rejects a signed response from the wrong Base44 issuer", async () => {
		const f = await fixture();
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		f.bridge.responseIssuerOverride = "base44:unregistered-app";
		const response = await complete(f, transaction.transactionId, proof);
		expect(response.statusCode).toBe(400);
		expect(response.json().error).toBe("ownership_proof_rejected");
		expect(await f.registryLinks.find(APPLICATION_ID, OWNER_ID)).toBeUndefined();
	});

	it("rejects invalid response signatures without persisting a canonical link", async () => {
		const f = await fixture();
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		f.bridge.badResponseSignature = true;
		const response = await complete(f, transaction.transactionId, proof);
		expect(response.statusCode).toBe(400);
		expect(await f.registryLinks.find(APPLICATION_ID, OWNER_ID)).toBeUndefined();
	});

	it("keeps a suspended application/client relationship fail closed", async () => {
		const f = await fixture({ authorized: false });
		const response = await start(f);
		expect(response.statusCode).toBe(403);
		expect(response.json().error).toBe("application_not_authorized");
		expect(f.bridge.calls).toHaveLength(0);
	});

	it("rejects incorrect application and client bindings before proof exchange", async () => {
		const f = await fixture();
		expect((await start(f, randomUUID())).statusCode).toBe(403);
		expect((await start(f, APPLICATION_ID, "wrong-client")).statusCode).toBe(403);
		expect(f.bridge.calls).toHaveLength(0);
	});

	it("rejects expired transactions without contacting Base44", async () => {
		const f = await fixture();
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		f.advance(300_001);
		const response = await complete(f, transaction.transactionId, proof);
		expect(response.statusCode).toBe(400);
		expect(response.json().error).toBe("invalid_transaction");
		expect(f.bridge.calls).toHaveLength(0);
	});

	it("returns the same successful completion on replay and concurrent requests", async () => {
		const f = await fixture();
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		const concurrent = await Promise.all([
			complete(f, transaction.transactionId, proof),
			complete(f, transaction.transactionId, proof)
		]);
		expect(concurrent.map(response => response.statusCode)).toEqual([200, 200]);
		expect(concurrent[0].json()).toEqual(concurrent[1].json());
		const retry = await complete(f, transaction.transactionId, proof);
		expect(retry.statusCode).toBe(200);
		expect(retry.json()).toEqual(concurrent[0].json());
		expect(f.bridge.calls).toHaveLength(1);
		expect(new Set(f.bridge.calls.map(call => call.exchangeId))).toEqual(new Set([
			deterministicExchangeId(transaction.transactionId, proof)
		]));
	});

	it("records a durable recovery intent and resumes the same exchange after restart-like persistence failure", async () => {
		const baseLinks = new InMemoryApplicationAccountLinks(async (identitySubjectId, applicationId, clientId) =>
			identitySubjectId.length > 0 && applicationId === APPLICATION_ID && clientId === ELITEPLUS_CLIENT_ID);
		let failOnce = true;
		const links: ApplicationAccountLinks = {
			isAuthorized: (...args) => baseLinks.isAuthorized(...args),
			find: (...args) => baseLinks.find(...args),
			reconcile: async input => {
				if (failOnce) {
					failOnce = false;
					throw new Error("simulated crash after remote proof consumption");
				}
				return baseLinks.reconcile(input);
			}
		};
		const f = await fixture({ links });
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		const first = await complete(f, transaction.transactionId, proof);
		expect(first.statusCode).toBe(500);
		const retry = await complete(f, transaction.transactionId, proof);
		expect(retry.statusCode).toBe(200);
		expect(f.bridge.calls).toHaveLength(2);
		expect(f.bridge.calls[0].exchangeId).toBe(f.bridge.calls[1].exchangeId);
		expect(await f.registryLinks.find(APPLICATION_ID, OWNER_ID)).toMatchObject({
			identitySubjectId: f.subjectId,
			status: "active"
		});
	});

	it("rejects proof replay in another linking transaction", async () => {
		const f = await fixture();
		const first = (await start(f)).json();
		const firstTransaction = await f.transactions.findById(first.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, firstTransaction!);
		expect((await complete(f, first.transactionId, proof)).statusCode).toBe(200);
		const second = (await start(f)).json();
		const replay = await complete(f, second.transactionId, proof);
		expect(replay.statusCode).toBe(400);
		expect(replay.json().error).toBe("ownership_proof_rejected");
		expect(f.bridge.calls).toHaveLength(2);
	});

	it("preserves canonical one-to-one conflicts without reassigning an existing Base44 account", async () => {
		const f = await fixture();
		await f.registryLinks.reconcile({
			identitySubjectId: randomUUID(),
			applicationId: APPLICATION_ID,
			externalAccountId: OWNER_ID,
			evidence: {
				authority: "APPLICATION_OWNERSHIP_PROOF",
				clientId: ELITEPLUS_CLIENT_ID,
				requestId: randomUUID(),
				authenticationMethod: "HAPI_EMAIL"
			}
		});
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		const response = await complete(f, transaction.transactionId, proof);
		expect(response.statusCode).toBe(409);
		expect(response.json().error).toBe("account_link_conflict");
		expect((await f.registryLinks.find(APPLICATION_ID, OWNER_ID))?.identitySubjectId).not.toBe(f.subjectId);
	});

	it("does not return an active success receipt after the canonical link is suspended", async () => {
		const baseLinks = new InMemoryApplicationAccountLinks(async (identitySubjectId, applicationId, clientId) =>
			identitySubjectId.length > 0 && applicationId === APPLICATION_ID && clientId === ELITEPLUS_CLIENT_ID);
		let suspended = false;
		const links: ApplicationAccountLinks = {
			isAuthorized: (...args) => baseLinks.isAuthorized(...args),
			find: async (...args) => {
				const link = await baseLinks.find(...args);
				return link && suspended ? { ...link, status: "suspended" } : link;
			},
			reconcile: input => baseLinks.reconcile(input)
		};
		const f = await fixture({ links });
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		expect((await complete(f, transaction.transactionId, proof)).statusCode).toBe(200);
		suspended = true;
		const retry = await complete(f, transaction.transactionId, proof);
		expect(retry.statusCode).toBe(409);
		expect(retry.json().error).toBe("account_link_conflict");
	});

	it("maps an unavailable Base44 exchange to a retryable service response", async () => {
		const f = await fixture();
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		f.bridge.failTransport = true;
		const response = await complete(f, transaction.transactionId, proof);
		expect(response.statusCode).toBe(503);
		expect(response.json().error).toBe("ownership_proof_service_unavailable");
	});

	it("refuses an unknown-expiry retry after a transport failure", async () => {
		const f = await fixture();
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		f.bridge.failTransport = true;
		expect((await complete(f, transaction.transactionId, proof)).statusCode).toBe(503);
		f.bridge.failTransport = false;
		const retry = await complete(f, transaction.transactionId, proof);
		expect(retry.statusCode).toBe(400);
		expect(f.bridge.calls).toHaveLength(0);
	});

	it("requires a fresh transaction and proof after an unsigned eligibility rejection", async () => {
		const f = await fixture();
		try {
			const transaction = (await start(f)).json();
			const stored = await f.transactions.findById(transaction.transactionId);
			const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
			f.bridge.members.get(OWNER_ID)!.status = "suspended";
			expect((await complete(f, transaction.transactionId, proof)).statusCode).toBe(400);
			f.bridge.members.get(OWNER_ID)!.status = "active";
			expect((await complete(f, transaction.transactionId, proof)).statusCode).toBe(400);
			expect(f.bridge.calls).toHaveLength(1);
			expect(await f.registryLinks.find(APPLICATION_ID, OWNER_ID)).toBeUndefined();

			const replacement = (await start(f)).json();
			const replacementStored = await f.transactions.findById(replacement.transactionId);
			const replacementProof = f.bridge.issue({ userId: OWNER_ID }, replacementStored!);
			expect((await complete(f, replacement.transactionId, replacementProof)).statusCode).toBe(200);
			expect(f.bridge.calls).toHaveLength(2);
		} finally { await f.app.close(); }
	});

	it("refuses an ambiguous retry after the remote proof was consumed but the response was lost", async () => {
		const f = await fixture();
		try {
			const transaction = (await start(f)).json();
			const stored = await f.transactions.findById(transaction.transactionId);
			const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
			f.bridge.failAfterConsume = true;
			expect((await complete(f, transaction.transactionId, proof)).statusCode).toBe(503);
			f.bridge.failAfterConsume = false;
			expect((await complete(f, transaction.transactionId, proof)).statusCode).toBe(400);
			expect(f.bridge.calls).toHaveLength(1);
			expect(await f.registryLinks.find(APPLICATION_ID, OWNER_ID)).toBeUndefined();
		} finally { await f.app.close(); }

		const baseLinks = new InMemoryApplicationAccountLinks(async () => true);
		let failPersistence = true;
		const links: ApplicationAccountLinks = {
			isAuthorized: (...args) => baseLinks.isAuthorized(...args),
			find: (...args) => baseLinks.find(...args),
			reconcile: async input => {
				if (failPersistence) { failPersistence = false; throw new Error("synthetic persistence failure"); }
				return baseLinks.reconcile(input);
			}
		};
		const previouslyVerified = await fixture({ links });
		try {
			const transaction = (await start(previouslyVerified)).json();
			const stored = await previouslyVerified.transactions.findById(transaction.transactionId);
			const proof = previouslyVerified.bridge.issue({ userId: OWNER_ID }, stored!);
			expect((await complete(previouslyVerified, transaction.transactionId, proof)).statusCode).toBe(500);
			previouslyVerified.bridge.failAfterConsume = true;
			expect((await complete(previouslyVerified, transaction.transactionId, proof)).statusCode).toBe(503);
			previouslyVerified.bridge.failAfterConsume = false;
			expect((await complete(previouslyVerified, transaction.transactionId, proof)).statusCode).toBe(400);
			expect(previouslyVerified.bridge.calls).toHaveLength(2);
			expect(await baseLinks.find(APPLICATION_ID, OWNER_ID)).toBeUndefined();
		} finally { await previouslyVerified.app.close(); }
	});

	it("refuses a retry after the verified proof expiration without another exchange", async () => {
		const baseLinks = new InMemoryApplicationAccountLinks(async () => true);
		const links: ApplicationAccountLinks = {
			isAuthorized: (...args) => baseLinks.isAuthorized(...args),
			find: (...args) => baseLinks.find(...args),
			reconcile: async () => { throw new Error("synthetic persistence interruption"); }
		};
		const f = await fixture({ links });
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		expect((await complete(f, transaction.transactionId, proof)).statusCode).toBe(500);
		expect(f.bridge.calls).toHaveLength(1);
		f.advance(120_001);
		expect((await complete(f, transaction.transactionId, proof)).statusCode).toBe(400);
		expect(f.bridge.calls).toHaveLength(1);
	});

	it("retries safely after exchange when canonical persistence initially fails", async () => {
		const baseLinks = new InMemoryApplicationAccountLinks(async (identitySubjectId, applicationId, clientId) =>
			identitySubjectId.length > 0 && applicationId === APPLICATION_ID && clientId === ELITEPLUS_CLIENT_ID);
		let failOnce = true;
		const links: ApplicationAccountLinks = {
			isAuthorized: (...args) => baseLinks.isAuthorized(...args),
			find: (...args) => baseLinks.find(...args),
			reconcile: async input => {
				if (failOnce) {
					failOnce = false;
					throw new Error("synthetic persistence interruption");
				}
				return baseLinks.reconcile(input);
			}
		};
		const f = await fixture({ links });
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		const first = await complete(f, transaction.transactionId, proof);
		expect(first.statusCode).toBe(500);
		expect(await baseLinks.find(APPLICATION_ID, OWNER_ID)).toBeUndefined();
		const retry = await complete(f, transaction.transactionId, proof);
		expect(retry.statusCode).toBe(200);
		expect(retry.json().created).toBe(true);
		expect(f.bridge.calls).toHaveLength(2);
		expect(f.bridge.calls[0].exchangeId).toBe(f.bridge.calls[1].exchangeId);
		expect(await baseLinks.find(APPLICATION_ID, OWNER_ID)).toMatchObject({
			identitySubjectId: f.subjectId, status: "active"
		});
	});

	it("rejects an expired Base44 proof and preserves the approved member state", async () => {
		const f = await fixture();
		const memberBefore = structuredClone(f.bridge.members.get(OWNER_ID));
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		f.advance(120_001);
		const response = await complete(f, transaction.transactionId, proof);
		expect(response.statusCode).toBe(400);
		expect(await f.registryLinks.find(APPLICATION_ID, OWNER_ID)).toBeUndefined();
		expect(f.bridge.members.get(OWNER_ID)).toEqual(memberBefore);
	});

	it("rejects signed requests with a reused request nonce at the synthetic Base44 boundary", async () => {
		const f = await fixture();
		const transaction = (await start(f)).json();
		const stored = await f.transactions.findById(transaction.transactionId);
		const proof = f.bridge.issue({ userId: OWNER_ID }, stored!);
		const first = await complete(f, transaction.transactionId, proof);
		expect(first.statusCode).toBe(200);
		const signedRequest = f.bridge.signedRequests[0];
		const request = JSON.parse(signedRequest.body) as OwnershipExchangeRequestBody;
		expect(request.proof_code).toBe(proof);
		expect(f.bridge.calls[0].exchangeId).toBe(deterministicExchangeId(transaction.transactionId, proof));
		expect((await f.bridge.transport(signedRequest)).status).toBe(409);
	});
});
