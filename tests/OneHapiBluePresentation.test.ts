import { describe, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import { featureFlags } from "../src/config/FeatureFlagService.js";
import { renderOneHapiBlueAccountPage, renderOneHapiBlueAuthPage } from "../src/presentation/OneHapiBluePresentation.js";
import { chooserPage, codePage, consentPage } from "../src/oidc/UniversalLoginPages.js";

describe("One HAPI Blue Wellness presentation", () => {
	it("is default-off", () => {
		const previous = process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		delete process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		configuration.reload();
		expect(featureFlags.isOneHapiBlueUiEnabled()).toBe(false);
		if (previous === undefined) delete process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		else process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = previous;
		configuration.reload();
	});

	it("renders the blue semantic shell and nonce-bound CSP", () => {
		const rendered = renderOneHapiBlueAuthPage({
			title: "Welcome to HAPI ID",
			heading: "Welcome to HAPI ID",
			context: "Sign in to Elite+",
			body: "<p>One identity. A world of possibilities.</p>",
			brandName: "Elite+",
		});
		expect(rendered.html).toContain("--hapi-primary:#006FC4");
		expect(rendered.html).toContain("--hapi-navy:#071E49");
		expect(rendered.html).toContain("--hapi-dark-primary:#54CBFF");
		expect(rendered.html).toContain("Sign in to Elite+");
		expect(rendered.html).not.toContain("#176b4d");
		expect(rendered.contentSecurityPolicy).toContain("default-src 'none'");
		expect(rendered.contentSecurityPolicy).toContain("frame-ancestors 'none'");
	});

	it("escapes trusted application context and has no prototype synthetic auth markup", () => {
		const rendered = renderOneHapiBlueAuthPage({
			title: "Synthetic",
			heading: "Welcome",
			context: "<script>Elite+</script>",
			body: "<p>Synthetic content</p>",
			brandName: "<script>Elite+</script>",
		});
		expect(rendered.html).toContain("&lt;script&gt;Elite+&lt;/script&gt;");
		expect(rendered.html).not.toContain("<script>Elite+</script>");
		expect(rendered.html).not.toContain("284167");
	});

	it("can render through the existing chooser only when the flag is enabled", () => {
		const previous = process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = "true";
		configuration.reload();
		const page = chooserPage({
			clientId: "unknown-client",
			csrf: "synthetic-csrf",
			emailAvailable: true,
			appleAvailable: true,
			googleAvailable: true,
			passkeyAvailable: true,
		});
		expect(page.html).toContain("Welcome to HAPI ID");
		expect(page.html).toContain("--hapi-primary:#006FC4");
		expect(page.html).toContain("Continue with Email");
		expect(page.html).toContain("Continue with Apple");
		expect(page.html).toContain("Continue with Google");
		expect(page.html).toContain("Continue with Passkey");
		expect(page.html).toContain('fill="#4285F4"');
		expect(page.html).toContain('fill="#34A853"');
		expect(page.html).toContain('fill="#FBBC05"');
		expect(page.html).toContain('fill="#EA4335"');
		expect(page.html).not.toContain("Manage passkeys");
		expect(page.html.indexOf("Continue with Email")).toBeLessThan(page.html.indexOf("Continue with Passkey"));
		if (previous === undefined) delete process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		else process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = previous;
		configuration.reload();
	});

	it("keeps email, Apple, Google and passkey in the established Blue returning-member order", () => {
		const previous = process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = "true";
		configuration.reload();
		const returning = chooserPage({
			csrf: "synthetic-csrf",
			emailAvailable: true,
			appleAvailable: true,
			googleAvailable: true,
			passkeyAvailable: true,
			continueAs: "maya@example.test",
		});
		expect(returning.html).toContain("Welcome back, Maya.");
		expect(returning.html).toContain("Use email instead");
		expect(returning.html).toContain("Use another account");
		expect(returning.html.indexOf("Continue with Passkey")).toBeLessThan(returning.html.indexOf("Use email instead"));
		expect(returning.html).not.toContain("Manage passkeys");
		if (previous === undefined) delete process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		else process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = previous;
		configuration.reload();
	});

	it("renders an expired OTP as unavailable with a primary request action", () => {
		const previous = process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = "true";
		configuration.reload();
		const page = codePage({
			csrf: "synthetic-csrf",
			error: "This code has expired. Request a new code to continue.",
			resendAfterSeconds: 0,
			codeExpired: true,
		});
		expect(page.html).toContain("This code has expired.");
		expect(page.html).toContain('id="code"');
		expect(page.html).toContain("disabled");
		expect(page.html).toContain('id="resend-submit"');
		expect(page.html).not.toContain("Verified email evidence expired");
		if (previous === undefined) delete process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		else process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = previous;
		configuration.reload();
	});

	it("renders the initial My HAPI account center only with existing capabilities", () => {
		const rendered = renderOneHapiBlueAccountPage({
			name: "Maya Chen",
			email: "maya.chen@example.invalid",
			methods: [{ name: "Email", status: "Verified" }, { name: "Passkey", status: "Active" }],
			connectedApplicationsEnabled: true,
			securityCenterEnabled: true,
			activeSessionCount: 2,
			csrf: "synthetic-csrf",
			appearance: "dark",
		});
		expect(rendered.html).toContain("Maya Chen");
		expect(rendered.html).toContain("maya.chen@example.invalid");
		expect(rendered.html).toContain("Sign out of HAPI ID");
		expect(rendered.html).toContain("My HAPI ID");
		expect(rendered.html).toContain("Connected applications");
		expect(rendered.html).toContain("Sign-in and security");
		expect(rendered.html).toContain("Devices and sessions");
		expect(rendered.html).toContain("Privacy and permissions");
		expect(rendered.html).toContain("Account recovery");
		expect(rendered.html).toContain('href="/account/security"');
		expect(rendered.html).toContain('data-hapi-appearance="dark"');
		expect(rendered.html).not.toContain("HAPI Commerce memberships");
		expect(rendered.contentSecurityPolicy).toContain("form-action 'self'");
	});

	it("renders consent only for trusted application context and disclosed fields", () => {
		const previous = process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = "true";
		configuration.reload();
		const page = consentPage({
			clientId: "eliteplus-sso-sandbox",
			brandName: "Elite+",
			csrf: "synthetic-csrf",
			primaryEmail: "maya.hapi@example.invalid",
			primaryEmailVerified: true,
			sharedEmail: "maya.chen@example.invalid",
			sharedEmailVerified: true,
			accountIdentifier: "synthetic-hapi-subject-maya",
		});
		expect(page.html).toContain("Connect to Elite+");
		expect(page.html).toContain("Your HAPI ID");
		expect(page.html).toContain("Information shared with Elite+");
		expect(page.html).toContain("maya.hapi@example.invalid");
		expect(page.html).toContain("maya.chen@example.invalid");
		expect(page.html).toContain("Unique account identifier");
		expect(page.html).toContain("synthetic-hapi-subject-maya");
		expect(page.html).not.toContain("OIDC");
		expect(page.html).not.toContain("284167");
		expect(page.html).not.toContain("Display name");
		expect(page.html).not.toContain("Maya Chen");
		if (previous === undefined) delete process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		else process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = previous;
		configuration.reload();
	});
});
