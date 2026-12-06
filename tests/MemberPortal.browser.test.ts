import { mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import Fastify from "fastify";
import { chromium, type Page } from "playwright";
import { afterEach, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import type { ConnectedApplicationsPage } from "../src/identity/ConnectedApplicationsRepository.js";
import { HapiSessionService, HAPI_CSRF_COOKIE, HAPI_SESSION_COOKIE } from "../src/identity/sessions/HapiSessionService.js";
import { InMemoryHapiSessionRepository } from "../src/identity/sessions/InMemoryHapiSessionRepository.js";
import { registerMemberPortal } from "../src/routes/memberPortal.js";

const flags = ["HAPI_MEMBER_PORTAL_ENABLED", "HAPI_PERSISTENT_SESSIONS_ENABLED", "HAPI_ACCOUNT_LINKING_API_ENABLED", "HAPI_CONNECTED_APPLICATIONS_ENABLED", "HAPI_GOOGLE_FEDERATION_ENABLED", "HAPI_APPLE_FEDERATION_ENABLED", "HAPI_PASSKEY_AUTHENTICATION_ENABLED", "HAPI_SECURITY_CENTER_ENABLED"];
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
		process.env.HAPI_CONNECTED_APPLICATIONS_ENABLED = "true";
		configuration.reload();
		const now = new Date().toISOString();
		const directory = join(tmpdir(), "my-hapi-id-preview");
		mkdirSync(directory, { recursive: true });
		const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
		const session = await sessions.establishSession({ identitySubjectId: "preview-member", authenticationMethod: "HAPI_EMAIL" });
		const app = Fastify();
		let applicationState: ConnectedApplicationsPage = {
				applications: [
						{ name: "Elite+", status: "verified", connectedAt: now },
						{ name: "HAPI Companion", status: "suspended", connectedAt: now }
				],
				hasMore: false
		};
		await registerMemberPortal(app, {
				sessions: () => sessions,
				subject: async () => ({ id: "preview-member", oidcSubject: "preview", primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "alex@example.test", email: "alex@example.test", emailVerified: true, displayName: "Alex Morgan", status: "ACTIVE", createdAt: now, updatedAt: now }),
				methods: async id => [
						{ id: "email", identitySubjectId: id, methodType: "HAPI_EMAIL", status: "verified", createdAt: now, updatedAt: now },
						{ id: "google", identitySubjectId: id, methodType: "GOOGLE", status: "linked", createdAt: now, updatedAt: now }
				],
				passkeys: async () => 1,
				applications: {
						listByIdentitySubject: async () => applicationState
				}
		});
		const address = await app.listen({ host: "127.0.0.1", port: 0 });
		const browser = await chromium.launch({ headless: true });
		try {
				for (const width of [320, 375, 390, 430, 768, 1440]) {
						const context = await browser.newContext({ viewport: { width, height: width === 1440 ? 900 : 844 }, reducedMotion: "reduce" });
						const page = await context.newPage();
						await page.setExtraHTTPHeaders({ cookie: `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=${session.csrfToken}` });
						const response = await page.goto(`${address}/account`);
						expect(response?.status()).toBe(200);
						expect(response?.headers()["content-security-policy"]).toContain("default-src 'none'");
						expect(await page.title()).toBe("My HAPI ID");
						expect(await page.locator("h1").innerText()).toBe("My HAPI ID");
						expect(await page.locator(".greeting").innerText()).toBe("Welcome, Alex Morgan");
						expect(await page.locator(".verified").innerText()).toContain("alex@example.test");
						expect(await page.locator('a[href="/account/connected-apps"]').count()).toBe(1);
						expect(await page.locator(".method").filter({ hasText: "Google" }).innerText()).toContain("Connected · Currently unavailable");
						expect(await page.locator(".method").filter({ hasText: "Apple" }).innerText()).toContain("Not connected · Currently unavailable");
						expect(await page.locator(".method").filter({ hasText: "Passkeys" }).innerText()).toContain("Connected · Currently unavailable");
						expect(await page.locator(".method-icon svg").count()).toBe(4);
						expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
						expect(await page.locator(".state, .greeting, .verified, .primary").evaluateAll(elements => elements.every(element =>
								element.scrollWidth <= element.clientWidth + 1 && element.scrollHeight <= element.clientHeight + 1))).toBe(true);
						expect(await page.locator(".primary").first().evaluate(element => element.getBoundingClientRect().height)).toBeGreaterThanOrEqual(44);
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
				for (const width of [320, 390, 1440]) {
						const context = await browser.newContext({ viewport: { width, height: width === 1440 ? 900 : 844 }, reducedMotion: "reduce" });
						const page = await context.newPage();
						await page.setExtraHTTPHeaders({ cookie: `${HAPI_SESSION_COOKIE}=${session.sessionToken}` });
						const response = await page.goto(`${address}/account/connected-apps`);
						expect(response?.status()).toBe(200);
						expect(await page.title()).toBe("Connected applications | My HAPI ID");
						expect(await page.locator("h1").innerText()).toBe("Connected applications");
						expect(await page.locator(".application-card").count()).toBe(2);
						expect(await page.locator(".application-status").allInnerTexts()).toEqual(["Verified", "Suspended"]);
						expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
						const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
						expect(results.violations).toEqual([]);
						await addSyntheticBanner(page);
						const screenshotName = width === 1440 ? "connected-apps-desktop.png" : `connected-apps-mobile-${width}.png`;
						await page.screenshot({ path: join(directory, screenshotName), fullPage: true });
						await context.close();
				}
				const stateContext = await browser.newContext({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });
				const statePage = await stateContext.newPage();
				await statePage.setExtraHTTPHeaders({ cookie: `${HAPI_SESSION_COOKIE}=${session.sessionToken}` });
				for (const state of [
						{ file: "connected-apps-verified.png", applications: [{ name: "Elite+", status: "verified" as const, connectedAt: now }] },
						{ file: "connected-apps-suspended.png", applications: [{ name: "HAPI Companion", status: "suspended" as const, connectedAt: now }] },
						{ file: "connected-apps-empty.png", applications: [] }
				]) {
						applicationState = { applications: state.applications, hasMore: false };
						const response = await statePage.goto(`${address}/account/connected-apps`);
						expect(response?.status()).toBe(200);
						if (state.applications.length) {
								expect(await statePage.locator(".application-card").count()).toBe(1);
								expect(await statePage.locator(".application-status").innerText())
										.toBe(state.applications[0].status === "verified" ? "Verified" : "Suspended");
						} else {
								expect(await statePage.locator(".application-card").count()).toBe(0);
								expect(await statePage.locator("main").innerText()).toContain("No completed connections recorded");
						}
						expect((await new AxeBuilder({ page: statePage }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze()).violations).toEqual([]);
						await addSyntheticBanner(statePage);
						await statePage.screenshot({ path: join(directory, state.file), fullPage: true });
				}
				await stateContext.close();
		} finally {
				await browser.close();
				await app.close();
		}
}, 60000);

async function addSyntheticBanner(page: Page): Promise<void> {
	await page.evaluate(() => {
		const pageNonce = document.querySelector<HTMLStyleElement>("style[nonce]")?.nonce;
		if (!pageNonce) throw new Error("Missing page style nonce for screenshot banner");
		const style = document.createElement("style");
		style.nonce = pageNonce;
		style.textContent = ".synthetic-preview-banner{position:relative;z-index:10;background:#fff3d4;color:#593c08;padding:8px 12px;text-align:center;font:700 12px system-ui;border-bottom:1px solid #d5bd79}";
		document.head.append(style);
		const banner = document.createElement("div");
		banner.textContent = "SYNTHETIC DATA - UI PREVIEW";
		banner.className = "synthetic-preview-banner";
		document.body.prepend(banner);
	});
}

it("renders the Security Center with accessible subject-scoped data at all target widths", async () => {
		for (const flag of flags) delete process.env[flag];
		for (const flag of ["HAPI_MEMBER_PORTAL_ENABLED", "HAPI_PERSISTENT_SESSIONS_ENABLED", "HAPI_SECURITY_CENTER_ENABLED", "HAPI_ACCOUNT_LINKING_API_ENABLED"]) process.env[flag] = "true";
		configuration.reload();
		const now = new Date().toISOString();
		const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
		const session = await sessions.establishSession({ identitySubjectId: "preview-member", authenticationMethod: "HAPI_EMAIL" });
		await sessions.establishSession({ identitySubjectId: "preview-member", authenticationMethod: "HAPI_EMAIL", deviceLabel: "Personal phone" });
		const app = Fastify();
		await registerMemberPortal(app, {
				sessions: () => sessions,
				subject: async () => ({ id: "preview-member", oidcSubject: "preview", primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "alex@example.test", email: "alex@example.test", emailVerified: true, displayName: "Alex Morgan", status: "ACTIVE", createdAt: now, updatedAt: now }),
				methods: async id => [
						{ id: "email", identitySubjectId: id, methodType: "HAPI_EMAIL", status: "verified", createdAt: now, updatedAt: now },
						{ id: "google", identitySubjectId: id, methodType: "GOOGLE", status: "linked", createdAt: now, updatedAt: now }
				],
				passkeys: async () => 1,
				audit: async id => [{ id: "synthetic-audit", identitySubjectId: id, provider: "GOOGLE", providerIssuer: "synthetic-issuer", providerSubjectRef: "synthetic-reference", action: "LINK", outcome: "SUCCEEDED", occurredAt: now }]
		});
		const address = await app.listen({ host: "127.0.0.1", port: 0 });
		const browser = await chromium.launch({ headless: true });
		try {
				const directory = join(tmpdir(), "hapi-security-center-preview");
				mkdirSync(directory, { recursive: true });
				for (const width of [320, 375, 390, 430, 768, 1440]) {
						const context = await browser.newContext({ viewport: { width, height: width === 1440 ? 900 : 844 }, reducedMotion: "reduce" });
						const page = await context.newPage();
						await page.setExtraHTTPHeaders({ cookie: `${HAPI_SESSION_COOKIE}=${session.sessionToken}; ${HAPI_CSRF_COOKIE}=${session.csrfToken}` });
						const response = await page.goto(`${address}/account/security`);
						expect(response?.status()).toBe(200);
						expect(await page.locator("h1").innerText()).toBe("Security Center");
						expect(await page.locator(".session").count()).toBe(2);
						expect(await page.locator(".activity").innerText()).toContain("Google connected");
						expect(await page.locator('a[href="/account/sign-in-methods"]').count()).toBe(1);
						expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
						expect(await page.locator("h1, h2, .method, .session, .activity, .panel p").evaluateAll(elements => elements.every(element =>
								element.scrollWidth <= element.clientWidth + 1 && element.scrollHeight <= element.clientHeight + 1))).toBe(true);
						expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze()).violations).toEqual([]);
						for (const link of await page.locator("a").all()) expect((await link.boundingBox())!.height).toBeGreaterThanOrEqual(44);
						if ([320, 390, 1440].includes(width)) await page.screenshot({ path: join(directory, `security-${width}.png`), fullPage: true });
						if (width === 390) {
								const preview = (await page.content()).replace("</style>", ".preview-banner{background:#fff3d4;color:#593c08;padding:12px 20px;text-align:center;font-size:14px;font-weight:700}</style>")
										.replace('<body>', '<body><div class="preview-banner">Synthetic, read-only design preview</div>')
										.replaceAll('href="/account"', 'href="#top"').replace('href="/account/sign-in-methods"', 'href="#methods-heading"');
								writeFileSync(join(directory, "preview.html"), preview);
						}
						await page.keyboard.press("Tab");
						expect(await page.evaluate(() => document.activeElement?.className)).toBe("brand");
						expect(await page.evaluate(() => getComputedStyle(document.activeElement!).outlineStyle)).not.toBe("none");
						await page.locator(".session strong").last().evaluate(element => { element.textContent = "A".repeat(400); });
						expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
						await page.setExtraHTTPHeaders({ cookie: `${HAPI_SESSION_COOKIE}=${session.sessionToken}` });
						await page.goto(`${address}/account/security`);
						expect(await page.locator('a[href="/account/sign-in-methods"]').count()).toBe(0);
						expect(await page.locator(".access-hint").innerText()).toContain("return to your application and sign in again");
						expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
						expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze()).violations).toEqual([]);
						if (width === 390) await page.screenshot({ path: join(directory, "management-guidance-390.png"), fullPage: true });
						await page.setExtraHTTPHeaders({ cookie: "" });
						const anonymous = await page.goto(`${address}/account/security`);
						expect(anonymous?.status()).toBe(401);
						expect(await page.locator("h1").innerText()).toBe("Sign in to continue");
						expect(await page.locator("main").innerText()).toContain("Return to the application you were using and sign in again");
						expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
						expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze()).violations).toEqual([]);
						if (width === 390) await page.screenshot({ path: join(directory, "sign-in-guidance-390.png"), fullPage: true });
						await context.close();
				}
		} finally { await browser.close(); await app.close(); }
}, 60000);