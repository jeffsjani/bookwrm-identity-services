import { mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import Fastify from "fastify";
import { chromium } from "playwright";
import { afterEach, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import { HapiSessionService, HAPI_SESSION_COOKIE } from "../src/identity/sessions/HapiSessionService.js";
import { InMemoryHapiSessionRepository } from "../src/identity/sessions/InMemoryHapiSessionRepository.js";
import { registerMemberPortal } from "../src/routes/memberPortal.js";

const flags = ["HAPI_MEMBER_PORTAL_ENABLED", "HAPI_PERSISTENT_SESSIONS_ENABLED", "HAPI_ACCOUNT_LINKING_API_ENABLED", "HAPI_GOOGLE_FEDERATION_ENABLED", "HAPI_APPLE_FEDERATION_ENABLED", "HAPI_PASSKEY_AUTHENTICATION_ENABLED"];
const original = Object.fromEntries(flags.map(flag => [flag, process.env[flag]]));
afterEach(() => {
		for (const flag of flags) {
				if (original[flag] === undefined) delete process.env[flag];
				else process.env[flag] = original[flag];
		}
		configuration.reload();
});

it("renders accessible member states on mobile, tablet and desktop", async () => {
		for (const flag of flags) delete process.env[flag];
		for (const flag of flags.slice(0, 3)) process.env[flag] = "true";
		configuration.reload();
		const now = new Date().toISOString();
		const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
		const session = await sessions.establishSession({ identitySubjectId: "preview-member", authenticationMethod: "HAPI_EMAIL" });
		const app = Fastify();
		await registerMemberPortal(app, {
				sessions: () => sessions,
				subject: async () => ({ id: "preview-member", oidcSubject: "preview", primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "alex@example.test", email: "alex@example.test", emailVerified: true, displayName: "Alex Morgan", status: "ACTIVE", createdAt: now, updatedAt: now }),
				methods: async id => [
						{ id: "email", identitySubjectId: id, methodType: "HAPI_EMAIL", status: "verified", createdAt: now, updatedAt: now },
						{ id: "google", identitySubjectId: id, methodType: "GOOGLE", status: "linked", createdAt: now, updatedAt: now }
				],
				passkeys: async () => 1
		});
		const address = await app.listen({ host: "127.0.0.1", port: 0 });
		const browser = await chromium.launch({ headless: true });
		try {
				const directory = join(tmpdir(), "my-hapi-id-preview");
				mkdirSync(directory, { recursive: true });
				for (const width of [320, 375, 390, 430, 768, 1440]) {
						const context = await browser.newContext({ viewport: { width, height: width === 1440 ? 900 : 844 }, reducedMotion: "reduce" });
						const page = await context.newPage();
						await page.setExtraHTTPHeaders({ cookie: `${HAPI_SESSION_COOKIE}=${session.sessionToken}` });
						const response = await page.goto(`${address}/account`);
						expect(response?.status()).toBe(200);
						expect(response?.headers()["content-security-policy"]).toContain("default-src 'none'");
						expect(await page.title()).toBe("My HAPI ID");
						expect(await page.locator("h1").innerText()).toBe("My HAPI ID");
						expect(await page.locator(".greeting").innerText()).toBe("Welcome, Alex Morgan");
						expect(await page.locator(".verified").innerText()).toContain("alex@example.test");
						expect(await page.locator(".method").filter({ hasText: "Google" }).innerText()).toContain("Connected · Currently unavailable");
						expect(await page.locator(".method").filter({ hasText: "Apple" }).innerText()).toContain("Not connected · Currently unavailable");
						expect(await page.locator(".method").filter({ hasText: "Passkeys" }).innerText()).toContain("Connected · Currently unavailable");
						expect(await page.locator(".method-icon svg").count()).toBe(4);
						expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
						expect(await page.locator(".state, .greeting, .verified, .primary").evaluateAll(elements => elements.every(element =>
								element.scrollWidth <= element.clientWidth + 1 && element.scrollHeight <= element.clientHeight + 1))).toBe(true);
						expect(await page.locator(".primary").evaluate(element => element.getBoundingClientRect().height)).toBeGreaterThanOrEqual(44);
						expect(await page.evaluate(() => getComputedStyle(document.documentElement).scrollBehavior)).toBe("auto");
						const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
						expect(results.violations).toEqual([]);
						if (width === 320 || width === 390 || width === 1440) {
								await page.screenshot({ path: join(directory, `overview-${width}.png`), fullPage: true });
						}
						if (width === 390) {
								await page.locator(".methods").screenshot({ path: join(directory, "method-states.png") });
								const html = await page.content();
								const preview = html.replace("</style>", ".preview-banner{background:#fff3d4;color:#593c08;padding:12px 20px;text-align:center;font-size:14px;font-weight:700}</style>")
										.replace('<body>', '<body><div class="preview-banner">Synthetic, read-only design preview</div>')
										.replace('href="/account"', 'href="#top"').replace('href="/account/sign-in-methods"', 'href="#security"');
								writeFileSync(join(directory, "preview.html"), preview);
						}
						await page.keyboard.press("Tab");
						expect(await page.evaluate(() => document.activeElement?.className)).toBe("brand");
						expect(await page.evaluate(() => getComputedStyle(document.activeElement!).outlineStyle)).not.toBe("none");
						await page.keyboard.press("Tab");
						expect(await page.evaluate(() => document.activeElement?.className)).toBe("primary");
						expect(await page.evaluate(() => getComputedStyle(document.activeElement!).outlineStyle)).not.toBe("none");
						if (width === 390) await page.screenshot({ path: join(directory, "keyboard-focus.png") });
						await page.locator(".greeting").evaluate(element => { element.textContent = "A".repeat(400); });
						await page.locator(".verified").evaluate(element => { element.textContent = `${"a".repeat(200)}@example.test`; });
						expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
						expect(await page.locator(".greeting, .verified").evaluateAll(elements => elements.every(element =>
								element.scrollWidth <= element.clientWidth + 1 && element.scrollHeight <= element.clientHeight + 1))).toBe(true);
						await context.close();
				}
		} finally {
				await browser.close();
				await app.close();
		}
}, 60000);