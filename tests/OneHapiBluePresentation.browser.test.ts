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
	app.get("/test", async (request, reply) => {
		const query = request.query as { appearance?: "light" | "dark" | "system" };
		const appearance = query.appearance ?? "system";
		const rendered = renderOneHapiBlueAuthPage({
			title: "Synthetic HAPI sign-in",
			heading: "Welcome to HAPI ID",
			context: "Sign in to Elite+",
			body: `<p>One identity. A world of possibilities.</p>
<form><label for="email">Email address</label><input id="email" type="email" autocomplete="email" required>
<button type="submit">Continue with Email</button></form>
<button type="button" class="secondary">Use email instead</button>
<button type="button" class="method-button"><span aria-hidden="true">G</span>Continue with Google</button>
<button type="button" class="method-button">Continue with Apple</button>`,
			appearance,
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

it("reports WCAG contrast ratios for Blue primary and secondary controls in light, dark and system themes", async () => {
	process.env[flag] = "true";
	configuration.reload();
	const app = Fastify();
	app.get("/contrast", async (request, reply) => {
		const query = request.query as { appearance?: "light" | "dark" | "system" };
		const appearance = query.appearance ?? "system";
		const rendered = renderOneHapiBlueAuthPage({
			title: "Contrast test",
			heading: "Welcome to HAPI ID",
			context: "Sign in to Elite+",
			appearance,
			body: `<label for="email">Email address</label><input id="email" type="email" value="maya@example.test">
<button class="primary" type="button">Continue with Email</button>
<button class="secondary" type="button">Use email instead</button>
<button class="method-button" type="button">Continue with Google</button>
<button class="method-button" type="button">Continue with Apple</button>
<button class="method-button" type="button">Continue with Passkey</button>
<a href="/login">Choose another way</a>`,
		});
		return reply.header("Content-Security-Policy", rendered.contentSecurityPolicy)
			.type("text/html; charset=utf-8").send(rendered.html);
	});
	const address = await app.listen({ host: "127.0.0.1", port: 0 });
	const browser = await chromium.launch({ headless: true });
	const results: Array<{ theme: string; control: string; foreground: string; background: string; ratio: number }> = [];
	try {
		for (const theme of ["light", "dark", "system"] as const) {
			const context = await browser.newContext({
				viewport: { width: 390, height: 844 },
				colorScheme: theme === "system" ? "dark" : theme,
				reducedMotion: "reduce",
			});
			const page = await context.newPage();
			await page.goto(`${address}/contrast?appearance=${theme}`);
			const ratios = await page.evaluate(() => {
				const parse = (value: string) => {
					const rgb = value.match(/rgba?\(([^)]+)\)/)?.[1].split(",").map(part => Number(part.trim()));
					return rgb && rgb.length >= 3 ? [rgb[0], rgb[1], rgb[2]] as number[] : [0, 0, 0] as number[];
				};
				const luminance = (rgb: number[]) => {
					const values = rgb.map(channel => {
						const scaled = channel / 255;
						return scaled <= 0.03928 ? scaled / 12.92 : Math.pow((scaled + 0.055) / 1.055, 2.4);
					});
					return 0.2126 * values[0] + 0.7152 * values[1] + 0.0722 * values[2];
				};
				const contrast = (foreground: string, background: string) => {
					const fg = luminance(parse(foreground));
					const bg = luminance(parse(background));
					const lighter = Math.max(fg, bg);
					const darker = Math.min(fg, bg);
					return (lighter + 0.05) / (darker + 0.05);
				};
				const effectiveBackground = (control: HTMLElement) => {
					let current: HTMLElement | null = control;
					while (current) {
						const background = getComputedStyle(current).backgroundColor;
						if (!/rgba?\([^)]*,\s*0(?:\.0*)?\)/.test(background)) return background;
						current = current.parentElement;
					}
					return "rgb(255, 255, 255)";
				};
				const controls = [...document.querySelectorAll<HTMLElement>("button,input,a")];
				return controls.map(control => {
					const style = getComputedStyle(control);
					const label = control instanceof HTMLInputElement
						? "Email input"
						: (control.textContent || "").trim();
					return {
						control: label,
						foreground: style.color,
						background: effectiveBackground(control),
						ratio: contrast(style.color, effectiveBackground(control)),
					};
				});
			});
			for (const ratio of ratios) results.push({ theme, control: ratio.control, foreground: ratio.foreground, background: ratio.background, ratio: ratio.ratio });
			for (const ratio of ratios) {
				const minimum = ratio.control.toLowerCase().includes("continue") ? 4.5 : 4.5;
				expect(ratio.ratio, `${theme} ${ratio.control}`).toBeGreaterThanOrEqual(minimum);
			}
			await context.close();
		}
		console.log("HAPI_BLUE_CONTROL_CONTRAST="+JSON.stringify(results));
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
