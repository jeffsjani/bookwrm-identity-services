import { mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import Fastify from "fastify";
import formbody from "@fastify/formbody";
import { chromium } from "playwright";
import { afterEach, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import { chooserPage, codePage, emailPage, messagePage, type RenderedLoginPage } from "../src/oidc/UniversalLoginPages.js";

const previous = process.env.HAPI_MAGICAL_LOGIN_UI_ENABLED;
afterEach(() => {
	if (previous === undefined) delete process.env.HAPI_MAGICAL_LOGIN_UI_ENABLED;
	else process.env.HAPI_MAGICAL_LOGIN_UI_ENABLED = previous;
	configuration.reload();
});

it("renders accessible synthetic login journeys across mobile and desktop", async () => {
	delete process.env.HAPI_MAGICAL_LOGIN_UI_ENABLED;
	configuration.reload();
	const input = { csrf: "synthetic-csrf", emailAvailable: true, appleAvailable: true, googleAvailable: true,
		passkeyAvailable: true, faceAvailable: false };
	const legacy = chooserPage(input);
	process.env.HAPI_MAGICAL_LOGIN_UI_ENABLED = "true";
	configuration.reload();
	const pages: Record<string, RenderedLoginPage> = {
		"/first": chooserPage(input),
		"/returning": chooserPage({ ...input, continueAs: "verified@example.test" }),
		"/email": emailPage({ csrf: "synthetic-csrf", error: "Please try again." }),
		"/code": codePage({ csrf: "synthetic-csrf", error: "The code could not be verified." }),
		"/expired": messagePage({ title: "This sign-in request has expired", message: "Return to the application and start again." }),
		"/before": legacy
	};
	const app = Fastify();
	await app.register(formbody);
	for (const [path, page] of Object.entries(pages)) app.get(path, async (_request, reply) =>
		reply.header("Content-Security-Policy", page.contentSecurityPolicy).type("text/html").send(page.html));
	app.post<{ Params: { provider: string } }>("/login/federated/:provider", async (request, reply) =>
		reply.redirect(request.params.provider === "apple" ? "https://appleid.apple.com/auth/authorize" : "https://accounts.google.com/o/oauth2/v2/auth", 303));
	const address = await app.listen({ host: "127.0.0.1", port: 0 });
	const browser = await chromium.launch({ headless: true });
	try {
		const directory = join(tmpdir(), "hapi-magical-login-preview");
		mkdirSync(directory, { recursive: true });
		for (const width of [320, 375, 390, 430, 768, 1440]) {
			const context = await browser.newContext({ viewport: { width, height: width === 1440 ? 900 : 844 }, reducedMotion: "reduce" });
			const page = await context.newPage();
			for (const path of ["/first", "/returning", "/email", "/code", "/expired"]) {
				const response = await page.goto(`${address}${path}`);
				expect(response?.status()).toBe(200);
				expect(response?.headers()["content-security-policy"]).toContain("default-src 'none'");
				expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
				expect(await page.locator("h1, button, .returning, .universal-card p").evaluateAll(elements => elements.every(element =>
					element.scrollWidth <= element.clientWidth + 1 && element.scrollHeight <= element.clientHeight + 1))).toBe(true);
				expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze()).violations).toEqual([]);
				if ([320, 390, 1440].includes(width)) await page.screenshot({ path: join(directory, `${path.slice(1)}-${width}.png`), fullPage: true });
			}
			await page.goto(`${address}/returning`);
			expect(await page.locator("summary").innerText()).toBe("Use another account");
			await page.locator("summary").click();
			expect(await page.locator('form[action="/login/federated/apple"]').isVisible()).toBe(true);
			await page.goto(`${address}/first`);
			let managementPurpose: string | undefined;
			await page.route(`${address}/login/passkey/auth/options`, async route => {
				managementPurpose = route.request().postDataJSON().purpose;
				await route.fulfill({ status: 503, contentType: "application/json", body: '{"error":"synthetic_unavailable"}' });
			});
			const manage = page.getByRole("button", { name: "Manage your passkeys" });
			expect(await manage.isVisible()).toBe(true);
			expect((await manage.boundingBox())!.height).toBeGreaterThanOrEqual(44);
			await manage.click();
			await page.locator("#passkey-login-status").waitFor({ state: "visible" });
			expect(managementPurpose).toBe("manage");
			expect(await manage.isEnabled()).toBe(true);
			await page.goto(`${address}/first`);
			await page.keyboard.press("Tab");
			expect(await page.evaluate(() => getComputedStyle(document.activeElement!).outlineStyle)).not.toBe("none");
			expect(await page.evaluate(() => getComputedStyle(document.activeElement!).transitionDuration)).toBe("0s");
			if (width === 390) {
				await page.screenshot({ path: join(directory, "focus-390.png") });
				await page.evaluate(() => {
					const banner = document.createElement("div");
					banner.textContent = "Synthetic, read-only design preview";
					banner.setAttribute("style", "padding:12px;text-align:center;background:#fff3d4;color:#593c08;font:700 14px sans-serif");
					document.body.prepend(banner);
					document.querySelectorAll("form button").forEach(button => button.setAttribute("type", "button"));
					document.querySelectorAll("script").forEach(script => script.remove());
				});
				writeFileSync(join(directory, "preview.html"), await page.content());
			}
			await context.close();
		}
		for (const width of [390, 1440]) {
			const page = await browser.newPage({ viewport: { width, height: width === 1440 ? 900 : 844 } });
			await page.goto(`${address}/before`);
			await page.screenshot({ path: join(directory, `before-${width}.png`), fullPage: true });
			await page.close();
		}
		for (const provider of ["apple", "google"]) {
			const page = await browser.newPage();
			const destination = provider === "apple" ? "https://appleid.apple.com/auth/authorize" : "https://accounts.google.com/o/oauth2/v2/auth";
			let intercepted = false;
			await page.route("**/*", route => {
				if (route.request().url() === destination) {
					intercepted = true;
					return route.fulfill({ status: 200, contentType: "text/html", body: "Synthetic provider" });
				}
				return route.request().url().startsWith(address) ? route.continue() : route.abort();
			});
			await page.goto(`${address}/first`);
			const form = page.locator(`form[action="/login/federated/${provider}"]`);
			await form.evaluate((element, url) => element.setAttribute("action", url), destination);
			await Promise.all([page.waitForURL(destination), page.getByRole("button", { name: `Continue with ${provider === "apple" ? "Apple" : "Google"}` }).click()]);
			expect(intercepted).toBe(true);
			expect(await page.locator("body").innerText()).toBe("Synthetic provider");
			await page.close();
		}
	} finally {
		await browser.close();
		await app.close();
	}
}, 120000);