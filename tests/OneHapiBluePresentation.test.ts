import { describe, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import { featureFlags } from "../src/config/FeatureFlagService.js";
import { renderOneHapiBlueAuthPage } from "../src/presentation/OneHapiBluePresentation.js";
import { chooserPage } from "../src/oidc/UniversalLoginPages.js";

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
		expect(rendered.html).toContain("Continue to Elite+");
		expect(rendered.html).not.toContain("#176b4d");
		expect(rendered.contentSecurityPolicy).toContain("default-src 'none'");
		expect(rendered.contentSecurityPolicy).toContain("frame-ancestors 'none'");
	});

	it("escapes trusted application context and has no prototype synthetic auth markup", () => {
		const rendered = renderOneHapiBlueAuthPage({
			title: "Synthetic",
			heading: "Welcome",
			context: "Elite+",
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
			passkeyAvailable: false,
		});
		expect(page.html).toContain("Welcome to HAPI ID");
		expect(page.html).toContain("--hapi-primary:#006FC4");
		if (previous === undefined) delete process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED;
		else process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = previous;
		configuration.reload();
	});
});
