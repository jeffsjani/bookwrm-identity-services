import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";
import { configuration } from "../dist/config/ConfigurationService.js";
import { codePage, messagePage } from "../dist/oidc/UniversalLoginPages.js";
import { renderHapiPage } from "../dist/presentation/HapiPagePresentation.js";

process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = "true";
configuration.reload();

const outDir = path.resolve("docs/design/B8.3B/recovery");
fs.mkdirSync(outDir, { recursive: true });
const browser = await chromium.launch({ headless: true });

async function capture(name, appearance, body, options = {}) {
	const context = await browser.newContext({
		viewport: options.viewport ?? { width: 390, height: 844 },
		colorScheme: appearance === "midnight" ? "dark" : "light",
		reducedMotion: "reduce",
	});
	const page = await context.newPage();
	await page.setContent(body.html, { waitUntil: "load" });
	await page.screenshot({ path: path.join(outDir, name), fullPage: true });
	const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
	if (overflow) throw new Error(`${name} has horizontal overflow`);
	await context.close();
}

const otpLight = codePage({ csrf: "synthetic-csrf", resendAfterSeconds: 60 });
await capture("01-OTP-Verification-Light.png", "light", otpLight);

const otpMidnight = codePage({ csrf: "synthetic-csrf", resendAfterSeconds: 60 });
await capture("02-OTP-Verification-Midnight.png", "midnight", otpMidnight);

const incorrect = codePage({ csrf: "synthetic-csrf", error: "That code didn't work. Check the code and try again.", resendAfterSeconds: 60 });
await capture("03-Incorrect-Code-Recovery.png", "midnight", incorrect);

const expiredCode = codePage({ csrf: "synthetic-csrf", error: "Your code has expired. Request a new code to continue.", resendAfterSeconds: 60 });
await capture("04-Expired-Code-Recovery.png", "midnight", expiredCode);

const countdown = codePage({ csrf: "synthetic-csrf", resendAfterSeconds: 30, notice: "A new code was sent." });
await capture("05-Resend-Countdown.png", "light", countdown);

const resendAvailable = codePage({ csrf: "synthetic-csrf", resendAfterSeconds: 0, notice: "A new code was sent." });
await capture("06-Resend-Available.png", "light", resendAvailable);

const sessionExpired = messagePage({
	title: "Sign-in session expired",
	message: "Your sign-in session has expired. Let's start again.",
});
await capture("07-Session-Expired.png", "light", sessionExpired);

const success = renderHapiPage({
	title: "Authentication complete",
	heading: "Authentication complete",
	oneHapiBlue: true,
	body: `<p>You verified your HAPI ID successfully.</p><div class="one-hapi-consent-copy"><strong>Status</strong><span>Verified</span></div><form><button type="button">Continue to Elite+</button></form>`,
});
await capture("08-Successful-Verification.png", "midnight", success);

await browser.close();
