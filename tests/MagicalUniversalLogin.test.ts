import { JSDOM } from "jsdom";
import { afterEach, describe, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import { chooserPage, codePage, emailPage, messagePage } from "../src/oidc/UniversalLoginPages.js";

const previous = process.env.HAPI_MAGICAL_LOGIN_UI_ENABLED;
afterEach(() => {
	if (previous === undefined) delete process.env.HAPI_MAGICAL_LOGIN_UI_ENABLED;
	else process.env.HAPI_MAGICAL_LOGIN_UI_ENABLED = previous;
	configuration.reload();
});

function enable() {
	process.env.HAPI_MAGICAL_LOGIN_UI_ENABLED = "true";
	configuration.reload();
}

describe("Magical Universal Login presentation", () => {
	it("is default off and retains the certified presentation", () => {
		delete process.env.HAPI_MAGICAL_LOGIN_UI_ENABLED;
		configuration.reload();
		const legacy = chooserPage({ clientId: "bookwrm-base44-production", csrf: "synthetic", emailAvailable: true });
		expect(legacy.html).toContain("Welcome to Bookwrm");
		expect(legacy.html).not.toContain("universal-card");
	});

	it("renders only permitted methods and keeps native actions and CSRF", () => {
		enable();
		const result = chooserPage({ clientId: "bookwrm-base44-production", tenantName: "Untrusted application", csrf: "synthetic-csrf",
			emailAvailable: true, appleAvailable: true, googleAvailable: true, passkeyAvailable: true, faceAvailable: false,
			continueAs: "verified@example.test" });
		const dom = new JSDOM(result.html);
		try {
			const document = dom.window.document;
			expect(document.querySelector("h1")?.textContent).toBe("Welcome to HAPI ID");
			expect(document.body.textContent).toContain("Continue to Bookwrm");
			expect(document.body.textContent).toContain("Use another account");
			expect(document.body.textContent).not.toContain("Untrusted application");
			expect(document.querySelector('form[action="/login/continue"] input[name="csrf"]')?.getAttribute("value")).toBe("synthetic-csrf");
			for (const provider of ["apple", "google"]) {
				expect(document.querySelector(`form[action="/login/federated/${provider}"] input[name="csrf"]`)?.getAttribute("value")).toBe("synthetic-csrf");
			}
			expect(document.querySelector('form[action="/login/email"]')?.getAttribute("method")).toBe("get");
			expect(document.querySelector("#passkey-login-button")).not.toBeNull();
			expect(document.querySelector('form[action="/login/face"]')).toBeNull();
			expect(result.contentSecurityPolicy).toContain("connect-src 'self'");
			expect(result.contentSecurityPolicy).toContain("frame-ancestors 'none'");
		} finally { dom.window.close(); }
	});

	it("does not offer disabled methods or trust an unknown client name", () => {
		enable();
		const page = chooserPage({ tenantName: "<script>untrusted</script>", clientId: "unknown", csrf: "synthetic",
			emailAvailable: false, faceAvailable: false });
		expect(page.html).not.toContain("<script>untrusted</script>");
		expect(page.html).not.toContain("Continue to");
		expect(page.html).not.toContain("/login/federated/");
		expect(page.html).not.toContain("/login/email");
		expect(page.html).toContain("Sign-in is currently unavailable");
	});

	it("keeps email and OTP forms accessible, native and non-enumerating", () => {
		enable();
		const email = new JSDOM(emailPage({ csrf: "synthetic", error: "Please try again." }).html);
		const code = new JSDOM(codePage({ csrf: "synthetic", error: "The code could not be verified.", connectApple: true }).html);
		try {
			expect(email.window.document.querySelector('label[for="email"]')).not.toBeNull();
			expect(email.window.document.querySelector('form[action="/login/email"] input[name="csrf"]')?.getAttribute("value")).toBe("synthetic");
			expect(code.window.document.querySelector('input[name="code"]')?.getAttribute("autocomplete")).toBe("one-time-code");
			expect(code.window.document.querySelector('input[name="connect_apple"]')).not.toBeNull();
			expect(code.window.document.querySelector('form[action="/login/email/resend"] input[name="csrf"]')).not.toBeNull();
			expect(code.window.document.querySelector('[role="alert"]')?.textContent).toContain("could not be verified");
			expect(messagePage({ title: "Request expired", message: "Start again." }).html).toContain("universal-card");
		} finally { email.window.close(); code.window.close(); }
	});
});