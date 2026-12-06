import { mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Fastify from "fastify";
import { chromium } from "playwright";
import { afterEach, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import { HapiSessionService, HAPI_SESSION_COOKIE } from "../src/identity/sessions/HapiSessionService.js";
import { InMemoryHapiSessionRepository } from "../src/identity/sessions/InMemoryHapiSessionRepository.js";
import { registerMemberPortal } from "../src/routes/memberPortal.js";

const flags = ["HAPI_MEMBER_PORTAL_ENABLED", "HAPI_PERSISTENT_SESSIONS_ENABLED", "HAPI_ACCOUNT_LINKING_API_ENABLED"];
const original = Object.fromEntries(flags.map(flag => [flag, process.env[flag]]));
afterEach(() => {
		for (const flag of flags) {
				if (original[flag] === undefined) delete process.env[flag];
				else process.env[flag] = original[flag];
		}
		configuration.reload();
});

it("renders and supports keyboard navigation on mobile and desktop", async () => {
		for (const flag of flags) process.env[flag] = "true";
		configuration.reload();
		const now = new Date().toISOString();
		const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
		const session = await sessions.establishSession({ identitySubjectId: "preview-member", authenticationMethod: "HAPI_EMAIL" });
		const app = Fastify();
		await registerMemberPortal(app, {
				sessions: () => sessions,
				subject: async () => ({ id: "preview-member", oidcSubject: "preview", primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "alex@example.test", email: "alex@example.test", emailVerified: true, displayName: "Alex Morgan", status: "ACTIVE", createdAt: now, updatedAt: now }),
				methods: async id => [{ id: "email", identitySubjectId: id, methodType: "HAPI_EMAIL", status: "verified", createdAt: now, updatedAt: now }],
				passkeys: async () => 0
		});
		const response = await app.inject({ url: "/account", headers: { cookie: `${HAPI_SESSION_COOKIE}=${session.sessionToken}` } });
		expect(response.statusCode).toBe(200);
		const browser = await chromium.launch({ headless: true });
		try {
				const directory = join(tmpdir(), "my-hapi-id-preview");
				mkdirSync(directory, { recursive: true });
				writeFileSync(join(directory, "index.html"), response.body);
				for (const viewport of [{ name: "mobile", width: 375, height: 812 }, { name: "desktop", width: 1440, height: 900 }]) {
						const page = await browser.newPage({ viewport: { width: viewport.width, height: viewport.height } });
						await page.setContent(response.body);
						expect(await page.title()).toBe("My HAPI ID");
						expect(await page.locator("h1").innerText()).toBe("Welcome, Alex Morgan");
						expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
						await page.screenshot({ path: join(directory, `${viewport.name}.png`), fullPage: true });
						await page.keyboard.press("Tab");
						expect(await page.evaluate(() => document.activeElement?.tagName)).toBe("A");
						await page.locator("h1").evaluate(element => { element.textContent = "A".repeat(400); });
						expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
						await page.close();
				}
		} finally {
				await browser.close();
				await app.close();
		}
}, 30000);