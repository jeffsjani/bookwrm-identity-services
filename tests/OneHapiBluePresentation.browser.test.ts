import AxeBuilder from "@axe-core/playwright";
import Fastify from "fastify";
import formbody from "@fastify/formbody";
import { chromium } from "playwright";
import { afterEach, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import { renderOneHapiBlueAuthPage } from "../src/presentation/OneHapiBluePresentation.js";
import { HapiSessionService, HAPI_CSRF_COOKIE, HAPI_SESSION_COOKIE } from "../src/identity/sessions/HapiSessionService.js";
import { InMemoryHapiSessionRepository } from "../src/identity/sessions/InMemoryHapiSessionRepository.js";
import { registerMemberPortal } from "../src/routes/memberPortal.js";

const flag = "HAPI_ONE_HAPI_BLUE_UI_ENABLED";
const previous = process.env[flag];

afterEach(() => {
	if (previous === undefined) delete process.env[flag];
	else process.env[flag] = previous;
	configuration.reload();
});

it("renders light and dark One HAPI blue pages accessibly without horizontal overflow", async () => {
	process.env[flag] = "true";
	configuration.reload();
	const app = Fastify();
	app.get("/test", async (_request, reply) => {
		const rendered = renderOneHapiBlueAuthPage({
			title: "Synthetic HAPI sign-in",
			heading: "Welcome to HAPI ID",
			context: "Sign in to Elite+",
			body: `<p>One identity. A world of possibilities.</p>
<form><label for="email">Email address</label><input id="email" type="email" autocomplete="email" required>
<button type="submit">Continue with Email</button></form>`,
			appearance: "system",
		});
		return reply.header("Content-Security-Policy", rendered.contentSecurityPolicy)
			.type("text/html; charset=utf-8").send(rendered.html);
	});
	const address = await app.listen({ host: "127.0.0.1", port: 0 });
	const browser = await chromium.launch({ headless: true });
	try {
		for (const width of [320, 375, 390, 430, 768, 1440]) {
			for (const colorScheme of ["light", "dark"] as const) {
				const context = await browser.newContext({
					viewport: { width, height: width === 1440 ? 900 : 844 },
					colorScheme,
					reducedMotion: "reduce",
				});
				const page = await context.newPage();
				const response = await page.goto(`${address}/test`);
				expect(response?.status()).toBe(200);
				expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
				expect(await page.locator("h1").innerText()).toBe("Welcome to HAPI ID");
				expect(await page.locator("#email").count()).toBe(1);
				expect(await page.evaluate(() => getComputedStyle(document.documentElement).scrollBehavior)).toBe("auto");
				const results = await new AxeBuilder({ page })
					.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
					.analyze();
				expect(results.violations).toEqual([]);
				await page.keyboard.press("Tab");
				expect(await page.evaluate(() => document.activeElement?.tagName)).toBe("INPUT");
				expect(await page.evaluate(() => getComputedStyle(document.activeElement!).outlineStyle)).not.toBe("none");
				if (width === 390) {
					const cdp = await context.newCDPSession(page);
					await cdp.send("Emulation.setPageScaleFactor", { pageScaleFactor: 2 });
					expect(await page.locator(".one-hapi-card").count()).toBe(1);
					await cdp.detach();
				}
				await context.close();
			}
		}
	} finally {
		await browser.close();
		await app.close();
	}
}, 60000);

it("renders the initial My HAPI account center and signs out through existing session services", async () => {
	process.env[flag] = "true";
	process.env.HAPI_MEMBER_PORTAL_ENABLED = "true";
	process.env.HAPI_PERSISTENT_SESSIONS_ENABLED = "true";
	process.env.HAPI_SECURITY_CENTER_ENABLED = "true";
	process.env.HAPI_CONNECTED_APPLICATIONS_ENABLED = "false";
	process.env.HAPI_PASSKEY_AUTHENTICATION_ENABLED = "true";
	configuration.reload();
	const now = new Date().toISOString();
	const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
	const established = await sessions.establishSession({
		identitySubjectId: "blue-member",
		authenticationMethod: "HAPI_EMAIL",
	});
	const app = Fastify();
	await app.register(formbody);
	await registerMemberPortal(app, {
		sessions: () => sessions,
		subject: async () => ({
			id: "blue-member",
			oidcSubject: "blue-synthetic",
			primaryProvider: "HAPI_EMAIL",
			primaryProviderSubject: "maya@example.test",
			email: "maya@example.test",
			emailVerified: true,
			displayName: "Maya Chen",
			status: "ACTIVE",
			createdAt: now,
			updatedAt: now,
		}),
		methods: async id => [{
			id: "email",
			identitySubjectId: id,
			methodType: "HAPI_EMAIL",
			status: "verified",
			createdAt: now,
			updatedAt: now,
		}],
		passkeys: async () => 1,
	});
	const address = await app.listen({ host: "127.0.0.1", port: 0 });
	const browser = await chromium.launch({ headless: true });
	try {
		for (const width of [390, 1440]) {
			const context = await browser.newContext({ viewport: { width, height: width === 1440 ? 900 : 844 } });
			const page = await context.newPage();
			await page.setExtraHTTPHeaders({
				cookie: `${HAPI_SESSION_COOKIE}=${established.sessionToken}; ${HAPI_CSRF_COOKIE}=${established.csrfToken}`,
			});
			const response = await page.goto(`${address}/account?appearance=dark`);
			expect(response?.status()).toBe(200);
			expect(await page.locator("h1").innerText()).toBe("Maya Chen");
			expect(await page.locator("text=Sign out of HAPI ID").count()).toBe(1);
			expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
			const results = await new AxeBuilder({ page })
				.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
				.analyze();
			expect(results.violations).toEqual([]);
			await context.close();
		}
		const logout = await app.inject({
			method: "POST",
			url: "/account/logout",
			headers: {
				cookie: `${HAPI_SESSION_COOKIE}=${established.sessionToken}; ${HAPI_CSRF_COOKIE}=${established.csrfToken}`,
				"content-type": "application/x-www-form-urlencoded",
			},
			payload: `csrf=${encodeURIComponent(established.csrfToken)}`,
		});
		expect([302, 303]).toContain(logout.statusCode);
		expect(logout.headers["set-cookie"]).toBeDefined();
	} finally {
		await browser.close();
		await app.close();
		delete process.env.HAPI_MEMBER_PORTAL_ENABLED;
		delete process.env.HAPI_PERSISTENT_SESSIONS_ENABLED;
		delete process.env.HAPI_SECURITY_CENTER_ENABLED;
		delete process.env.HAPI_CONNECTED_APPLICATIONS_ENABLED;
		delete process.env.HAPI_PASSKEY_AUTHENTICATION_ENABLED;
		configuration.reload();
	}
}, 60000);
