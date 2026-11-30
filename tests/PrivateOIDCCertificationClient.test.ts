import { describe, expect, it, vi } from "vitest";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { readFileSync } from "node:fs";
import { chromium } from "playwright";
import { createPrivateOIDCCertificationApp, verifyCertificationIdToken } from "../src/certification/PrivateOIDCCertificationClient.js";

const redirectUri = "https://certification.hapiinc.com/oidc-certification/callback";
const clientSecret = "independent-pilot-client-secret-at-least-32-characters";
const operatorPassword = "independent-operator-password-at-least-32-characters";

function env() {
	return {
		HAPI_CERTIFICATION_CLIENT_ID: "hapi-pilot-certification",
		HAPI_CERTIFICATION_CLIENT_SECRET: clientSecret,
		HAPI_CERTIFICATION_REDIRECT_URI: redirectUri,
		HAPI_CERTIFICATION_OPERATOR_USERNAME: "operator",
		HAPI_CERTIFICATION_OPERATOR_PASSWORD: operatorPassword
	};
}

function basic() {
	return `Basic ${Buffer.from(`operator:${operatorPassword}`).toString("base64")}`;
}

describe("private OIDC certification client", () => {
	it("certification module imports no main backend configuration", () => {
		const source = readFileSync(new URL("../src/certification/PrivateOIDCCertificationClient.ts", import.meta.url), "utf8");
		expect(source).not.toContain("ConfigurationService");
		expect(source).not.toContain("DATABASE_URL");
		expect(source).not.toContain("REDIS_URL");
		expect(source).not.toContain("JWT_PRIVATE_KEY");
		expect(source).not.toContain("PRIVATEID");
	});

	it("serves a secret-free liveness response without operator authentication", async () => {
		const app = await createPrivateOIDCCertificationApp({ env: env() });
		const response = await app.inject({ method: "GET", url: "/health/live" });
		expect(response.statusCode).toBe(200);
		expect(response.json()).toEqual({ status: "ok" });
		expect(response.payload).not.toContain(clientSecret);
		expect(response.payload).not.toContain("token");
		await app.close();
	});

	it("requires operator authentication before starting", async () => {
		const app = await createPrivateOIDCCertificationApp({ env: env() });
		const response = await app.inject({ method: "GET", url: "/oidc-certification" });
		expect(response.statusCode).toBe(401);
		expect(response.headers["referrer-policy"]).toBe("no-referrer");
		await app.close();
	});

	it("returns four PASS results without exposing tokens or secrets", async () => {
		const { privateKey, publicKey } = await generateKeyPair("RS256");
		const jwk = await exportJWK(publicKey);
		jwk.kid = "cert-test-key";
		jwk.alg = "RS256";
		jwk.use = "sig";

		let nonce = "";
		let issuedIdToken = "";
		const app = await createPrivateOIDCCertificationApp({
			env: env(),
			fetch: vi.fn(async (input, init) => {
				const url = String(input);
				if (url.endsWith("/jwks")) {
					return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { "content-type": "application/json" } });
				}
				if (url.endsWith("/userinfo")) {
					return new Response(JSON.stringify({ sub: "cert-subject" }), { status: 200, headers: { "content-type": "application/json" } });
				}
				if (url.endsWith("/token")) {
					const body = String(init?.body ?? "");
					const params = new URLSearchParams(body);
					const verify = nonce;
					const idToken = await new SignJWT({ nonce: verify, sub: "cert-subject", amr: ["email"] })
						.setProtectedHeader({ alg: "RS256", kid: "cert-test-key" })
						.setIssuer("https://id.hapiinc.com")
						.setAudience("hapi-pilot-certification")
						.setSubject("cert-subject")
						.setIssuedAt()
						.setExpirationTime("5m")
						.sign(privateKey);
					issuedIdToken = idToken;
					expect(params.get("grant_type")).toBe("authorization_code");
					expect(params.get("code_verifier")).toBeTruthy();
					expect(params.has("refresh_token")).toBe(false);
					return new Response(JSON.stringify({ access_token: "never-rendered", id_token: idToken }),
						{ status: 200, headers: { "content-type": "application/json" } });
				}
				return new Response("{}", { status: 404 });
			}) as typeof fetch
		});

		const root = await app.inject({ method: "GET", url: "/oidc-certification", headers: { authorization: basic() } });
		expect(root.headers["referrer-policy"]).toBe("strict-origin");
		const cookie = root.headers["set-cookie"] as string;
		expect(cookie).toMatch(/; Path=\/; Max-Age=600; HttpOnly; Secure; SameSite=Lax$/);
		const handleCookie = cookie.split(";")[0];
		const csrf = root.payload.match(/name="csrf" value="([^"]+)"/)?.[1] as string;
		const start = await app.inject({ method: "POST", url: "/oidc-certification/start",
			headers: { authorization: basic(), cookie: handleCookie, origin: "https://certification.hapiinc.com", "content-type": "application/x-www-form-urlencoded" },
			payload: new URLSearchParams({ csrf }).toString() });
		expect(start.statusCode).toBe(303);
		const location = new URL(start.headers.location as string);
		const state = location.searchParams.get("state") as string;
		nonce = location.searchParams.get("nonce") as string;
		expect(location.searchParams.get("code_challenge_method")).toBe("S256");

		const callback = await app.inject({
			method: "GET",
			url: `/oidc-certification/callback?state=${encodeURIComponent(state)}&code=one-time-code`,
			headers: { authorization: basic(), cookie: handleCookie }
		});
		const text = callback.payload;
		expect(callback.statusCode).toBe(200);
		expect(callback.headers["referrer-policy"]).toBe("strict-origin");
		expect(text.match(/<strong>PASS<\/strong>/g)?.length).toBe(4);
		expect(issuedIdToken).toBeTruthy();
		expect(text).not.toContain(issuedIdToken);
		expect(text).not.toContain("never-rendered");
		expect(text).not.toContain(clientSecret);
		expect(text).not.toContain(operatorPassword);
		expect(text).not.toContain(handleCookie);
		expect(text).not.toContain(state);
		expect(text).not.toContain(nonce);
		expect(text).not.toContain("one-time-code");
		await app.close();
	});

	it("rejects null, missing or foreign origins and missing or invalid CSRF", async () => {
		const app = await createPrivateOIDCCertificationApp({ env: env() });
		const root = await app.inject({ method: "GET", url: "/oidc-certification", headers: { authorization: basic() } });
		const handleCookie = (root.headers["set-cookie"] as string).split(";")[0];
		const csrf = root.payload.match(/name="csrf" value="([^"]+)"/)?.[1] as string;
		for (const origin of ["null", undefined, "https://evil.example"]) {
			const response = await app.inject({ method: "POST", url: "/oidc-certification/start",
				headers: { authorization: basic(), cookie: handleCookie, ...(origin === undefined ? {} : { origin }),
					"content-type": "application/x-www-form-urlencoded" },
				payload: new URLSearchParams({ csrf }).toString() });
			expect(response.statusCode).toBe(403);
			expect(response.headers["referrer-policy"]).toBe("no-referrer");
			expect(response.payload).not.toContain(csrf);
			expect(response.payload).not.toContain(handleCookie);
			expect(response.payload).not.toContain(clientSecret);
		}
		for (const payload of ["", new URLSearchParams({ csrf: "invalid" }).toString()]) {
			const response = await app.inject({ method: "POST", url: "/oidc-certification/start",
				headers: { authorization: basic(), cookie: handleCookie, origin: "https://certification.hapiinc.com",
					"content-type": "application/x-www-form-urlencoded" }, payload });
			expect(response.statusCode).toBe(400);
			expect(response.headers["referrer-policy"]).toBe("no-referrer");
			expect(response.payload).not.toContain(csrf);
			expect(response.payload).not.toContain(handleCookie);
			expect(response.payload).not.toContain(clientSecret);
		}
		const noSessionCallback = await app.inject({ method: "GET", url: "/oidc-certification/callback?code=synthetic-code&state=synthetic-state",
			headers: { authorization: basic() } });
		expect(noSessionCallback.headers["referrer-policy"]).toBe("no-referrer");
		await app.close();
	});

	it("submits a browser-generated same-origin form without contacting production", async () => {
		const app = await createPrivateOIDCCertificationApp({ env: env() });
		const browser = await chromium.launch();
		try {
			const context = await browser.newContext();
			try {
				const starts: Array<{ origin: string | undefined; referer: string | undefined; status: number; location: string | undefined }> = [];
				let externalVisited = false;
				let externalReferrer: string | undefined;
				let externalAuthorization: string | undefined;
				await context.route("**/*", async route => {
					const request = route.request();
					const url = new URL(request.url());
					const headers = await request.allHeaders();
					if (url.origin === "https://certification.hapiinc.com") {
						const method = request.method();
						if (method !== "GET" && method !== "POST") {
							await route.abort();
							return;
						}
						const response = await app.inject({ method,
							url: `${url.pathname}${url.search}`, headers: { ...headers, authorization: basic() },
							payload: request.postData() ?? undefined });
						if (url.pathname === "/oidc-certification/start") {
							starts.push({ origin: headers.origin, referer: headers.referer,
								status: response.statusCode, location: response.headers.location });
							// Stop the redirect before the browser can contact the production issuer.
							await route.fulfill({ status: 200, contentType: "text/html", body: "Redirect intercepted" });
							return;
						}
						await route.fulfill({ status: response.statusCode,
							headers: Object.fromEntries(Object.entries(response.headers)
								.filter((entry): entry is [string, string | string[] | number] => entry[1] !== undefined)
								.map(([name, value]) => [name, Array.isArray(value) ? value.join(", ") : String(value)])),
							body: response.payload });
					} else if (url.origin === "https://external.invalid") {
						externalVisited = true;
						externalReferrer = headers.referer;
						externalAuthorization = headers.authorization;
						await route.fulfill({ status: 200, contentType: "text/html", body: "External destination" });
					} else {
						await route.abort();
					}
				});
				const browserPage = await context.newPage();
				browserPage.setDefaultTimeout(5000);
				browserPage.setDefaultNavigationTimeout(5000);
				await browserPage.goto("https://certification.hapiinc.com/oidc-certification");
				await browserPage.evaluate(() => {
					const link = document.createElement("a");
					link.href = "https://external.invalid/";
					link.textContent = "External destination";
					document.body.appendChild(link);
				});
				await browserPage.getByRole("link", { name: "External destination" }).click();
				await browserPage.getByText("External destination").waitFor();
				expect(externalVisited).toBe(true);
				expect(externalReferrer).toBe("https://certification.hapiinc.com/");
				expect(externalAuthorization).toBeUndefined();
				await browserPage.goto("https://certification.hapiinc.com/oidc-certification");
				await browserPage.getByRole("button", { name: "Start test" }).click();
				await browserPage.getByText("Redirect intercepted").waitFor();

				const callbackUrl = "https://certification.hapiinc.com/oidc-certification/callback?" +
					"code=synthetic-code&state=synthetic-state&nonce=synthetic-nonce&secret=synthetic-secret";
				await browserPage.goto(callbackUrl);
				await browserPage.getByText("FAIL", { exact: true }).first().waitFor();
				await browserPage.evaluate(() => {
					const link = document.createElement("a");
					link.href = "https://external.invalid/";
					link.textContent = "External destination";
					document.body.appendChild(link);
				});
				externalVisited = false;
				await browserPage.getByRole("link", { name: "External destination" }).click();
				await browserPage.getByText("External destination").waitFor();
				expect(externalVisited).toBe(true);
				expect(externalReferrer).toBe("https://certification.hapiinc.com/");
				expect(externalAuthorization).toBeUndefined();

				await browserPage.goto(callbackUrl);
				await browserPage.getByRole("button", { name: "Start another test" }).click();
				await browserPage.getByText("Redirect intercepted").waitFor();
				expect(starts).toHaveLength(2);
				for (const start of starts) {
					expect(start.origin).toBe("https://certification.hapiinc.com");
					expect(start.referer).toBe("https://certification.hapiinc.com/");
					expect(start.status).toBe(303);
					expect(new URL(start.location!).origin).toBe("https://id.hapiinc.com");
					expect(new URL(start.location!).pathname).toBe("/authorize");
					expect(start.location).not.toContain(clientSecret);
					expect(start.location).not.toContain(operatorPassword);
				}
			} finally {
				await context.close();
			}
		} finally {
			await browser.close();
			await app.close();
		}
	}, 30_000);

	it("rejects an ID token with a mismatched nonce", async () => {
		const { privateKey, publicKey } = await generateKeyPair("RS256");
		const jwk = await exportJWK(publicKey);
		jwk.kid = "nonce-test-key";
		jwk.alg = "RS256";
		jwk.use = "sig";
		const idToken = await new SignJWT({ nonce: "wrong-nonce", sub: "cert-subject" })
			.setProtectedHeader({ alg: "RS256", kid: "nonce-test-key" })
			.setIssuer("https://id.hapiinc.com")
			.setAudience("hapi-pilot-certification")
			.setSubject("cert-subject")
			.setIssuedAt()
			.setExpirationTime("5m")
			.sign(privateKey);
		await expect(verifyCertificationIdToken(idToken, "expected-nonce", "hapi-pilot-certification",
			"https://id.hapiinc.com", { keys: [jwk] })).rejects.toThrow();
	});

	it("fails a mismatched callback state", async () => {
		const app = await createPrivateOIDCCertificationApp({ env: env() });
		const root = await app.inject({ method: "GET", url: "/oidc-certification", headers: { authorization: basic() } });
		const handleCookie = (root.headers["set-cookie"] as string).split(";")[0];
		const csrf = root.payload.match(/name="csrf" value="([^"]+)"/)?.[1] as string;
		await app.inject({ method: "POST", url: "/oidc-certification/start",
			headers: { authorization: basic(), cookie: handleCookie, origin: "https://certification.hapiinc.com", "content-type": "application/x-www-form-urlencoded" },
			payload: new URLSearchParams({ csrf }).toString() });
		const callback = await app.inject({
			method: "GET",
			url: "/oidc-certification/callback?state=wrong&code=code",
			headers: { authorization: basic(), cookie: handleCookie }
		});
		expect(callback.payload).toContain("FAIL");
		await app.close();
	});
});
