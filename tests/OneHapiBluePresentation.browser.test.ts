import AxeBuilder from "@axe-core/playwright";
import Fastify from "fastify";
import { chromium } from "playwright";
import { afterEach, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import { renderOneHapiBlueAuthPage } from "../src/presentation/OneHapiBluePresentation.js";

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
				await context.close();
			}
		}
	} finally {
		await browser.close();
		await app.close();
	}
}, 60000);
