import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";
import { renderOneHapiBlueAccountPage, renderOneHapiBlueAuthPage } from "../dist/presentation/OneHapiBluePresentation.js";
import { HAPI_ICONS } from "../dist/presentation/HapiDesignSystem.js";

const outDir = path.resolve("docs/design/B8.2C/review");
fs.mkdirSync(outDir, { recursive: true });

const browser = await chromium.launch({ headless: true });

async function capture(name, appearance, viewport, pageInput) {
	const rendered = renderOneHapiBlueAuthPage({
		...pageInput,
		appearance,
	});
	const context = await browser.newContext({ viewport, colorScheme: appearance === "dark" ? "dark" : "light", reducedMotion: "reduce" });
	const page = await context.newPage();
	await page.setContent(rendered.html, { waitUntil: "load" });
	await page.screenshot({ path: path.join(outDir, name), fullPage: true });
	const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
	if (overflow) throw new Error(`${name} has horizontal overflow`);
	await context.close();
}

async function captureAccount(name, appearance, viewport) {
	const rendered = renderOneHapiBlueAccountPage({
		name: "Maya Chen",
		email: "maya.chen@example.test",
		methods: [
			{ name: "Email", status: "Verified" },
			{ name: "Passkey", status: "Active" },
			{ name: "Apple", status: "Not connected" },
			{ name: "Google", status: "Not connected" },
		],
		connectedApplicationsEnabled: true,
		securityCenterEnabled: true,
		activeSessionCount: 2,
		csrf: "synthetic-csrf",
		appearance,
	});
	const context = await browser.newContext({ viewport, colorScheme: appearance === "dark" ? "dark" : "light", reducedMotion: "reduce" });
	const page = await context.newPage();
	await page.setContent(rendered.html, { waitUntil: "load" });
	await page.screenshot({ path: path.join(outDir, name), fullPage: true });
	const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
	if (overflow) throw new Error(`${name} has horizontal overflow`);
	await context.close();
}

const signInBody = (appearance) => {
	const passkeyColor = appearance === "dark" ? "var(--hapi-navy)" : "var(--hapi-navy)";
	void passkeyColor;
	return `<p>One identity. A world of possibilities.</p>
<form method="get" action="/login/email"><button type="button">${HAPI_ICONS.Email} Continue with Email</button></form>
<form method="post" action="/login/federated/apple"><button type="button" class="method-button">${HAPI_ICONS.Apple} Continue with Apple</button></form>
<form method="post" action="/login/federated/google"><button type="button" class="method-button google">${HAPI_ICONS.Google} Continue with Google</button></form>
<form id="passkey-login"><button id="passkey-login-button" type="button" class="method-button">${HAPI_ICONS.Passkeys} Continue with Passkey</button></form>`;
};

await capture("01-Mobile-Light-Signin.png", "light", { width: 390, height: 844 }, {
	title: "Sign in | HAPI ID",
	heading: "Welcome to HAPI ID",
	context: "Sign in to Elite+",
	body: signInBody("light"),
});
await capture("02-Mobile-Midnight-Signin.png", "dark", { width: 390, height: 844 }, {
	title: "Sign in | HAPI ID",
	heading: "Welcome to HAPI ID",
	context: "Sign in to Elite+",
	body: signInBody("dark"),
});
await capture("03-Desktop-Light-Signin.png", "light", { width: 1440, height: 900 }, {
	title: "Sign in | HAPI ID",
	heading: "Welcome to HAPI ID",
	context: "Sign in to Elite+",
	body: signInBody("light"),
});
await capture("04-Desktop-Midnight-Signin.png", "dark", { width: 1440, height: 900 }, {
	title: "Sign in | HAPI ID",
	heading: "Welcome to HAPI ID",
	context: "Sign in to Elite+",
	body: signInBody("dark"),
});
await capture("05-Mobile-Returning-Member.png", "light", { width: 390, height: 844 }, {
	title: "Welcome back | HAPI ID",
	heading: "Welcome back, Maya",
	context: "Returning member",
	body: `<p>Continue securely with your passkey.</p>
<form id="passkey-login"><button id="passkey-login-button" type="button">${HAPI_ICONS.Passkeys} Continue with Passkey</button></form>
<details><summary>Use another account</summary>
<form method="get" action="/login/email"><button type="button" class="secondary">${HAPI_ICONS.Email} Continue with Email</button></form>
</details>`,
});
await capture("06-Mobile-Email-Verification.png", "light", { width: 390, height: 844 }, {
	title: "Check your inbox | HAPI ID",
	heading: "Check your inbox",
	context: "Email verification",
	body: `<p>Enter the 6-digit code sent to maya.***@example.test.</p>
<form><label for="code">Verification code</label><input id="code" class="otp-code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" value="483261">
<button type="button">Verify and continue</button></form>
<form><button type="button" class="secondary">Resend code</button></form>`,
});
await capture("07-Mobile-Consent.png", "light", { width: 390, height: 844 }, {
	title: "Consent | HAPI ID",
	heading: "Connect to Elite+",
	context: "Review access",
	body: `<p>Elite+ will receive limited HAPI account information.</p>
<div class="one-hapi-consent-copy"><strong>Name</strong><span>Maya Chen</span><strong>Email</strong><span>maya.chen@example.test</span><strong>Unique account identifier</strong><span>Stable HAPI subject</span></div>
<form><button type="button">Connect and continue</button></form>
<form><button type="button" class="secondary">Cancel</button></form>`,
});
await capture("08-Mobile-Success.png", "light", { width: 390, height: 844 }, {
	title: "Success | HAPI ID",
	heading: "You're connected",
	context: "Elite+",
	body: `<p>HAPI ID verified Maya Chen and returned to Elite+ securely.</p>
<form><button type="button">Continue to Elite+</button></form>`,
});
await captureAccount("09-Mobile-My-HAPI.png", "light", { width: 390, height: 844 });
await captureAccount("10-Mobile-Midnight-My-HAPI.png", "dark", { width: 390, height: 844 });

await browser.close();
