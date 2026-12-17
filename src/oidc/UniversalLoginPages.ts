import {
	alert, brandForClient, csrfField, escapeHtml, otpSubmitScript, renderHapiPage, type ClientBrand, type RenderedHapiPage
} from "../presentation/HapiPagePresentation.js";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { featureFlags } from "../config/FeatureFlagService.js";
import { HAPI_ICONS } from "../presentation/HapiDesignSystem.js";

export type RenderedLoginPage = RenderedHapiPage;

const OTP_SUBMIT_SCRIPT = otpSubmitScript();

function webauthnBrowserBundle(): string {
	const browserPath = createRequire(import.meta.url).resolve("@simplewebauthn/browser");
	return readFileSync(join(dirname(browserPath), "../dist/bundle/index.umd.min.js"), "utf8");
}

function render(title: string, heading: string, body: string, script?: string, brand?: ClientBrand): RenderedLoginPage {
	if (featureFlags.isOneHapiBlueUiEnabled()) {
		return renderHapiPage({ title: `${heading} | HAPI ID`, heading, body, script, brand, oneHapiBlue: true });
	}
	if (featureFlags.isMagicalLoginUiEnabled()) {
		const safeHeading = heading.startsWith("Sign in to ") ? "Sign in" : heading;
		return renderHapiPage({ title: `${safeHeading} | HAPI ID`, heading: safeHeading, body, script, brand, universal: true });
	}
	return renderHapiPage({ title, heading, body, script, brand });
}

const heading = (tenantName?: string) => tenantName ? `Sign in to ${tenantName}` : "Sign in";

export function chooserPage(input: { tenantName?: string; clientId?: string; csrf: string; emailAvailable: boolean; faceAvailable?: boolean; appleAvailable?: boolean; googleAvailable?: boolean; passkeyAvailable?: boolean; continueAs?: string; manageSignIn?: boolean; error?: string }): RenderedLoginPage {
	const brand = brandForClient(input.clientId);
	const premium = featureFlags.isMagicalLoginUiEnabled();
	const oneHapiBlue = featureFlags.isOneHapiBlueUiEnabled();
	const applicationName = brand?.brandName || input.tenantName || "HAPI ID";
	const blueContext = `SIGN IN TO ${applicationName.toUpperCase()}`;
	const recognizedName = (value: string) => {
		const trimmed = value.trim();
		if (!trimmed) return "your account";
		if (trimmed.includes("@")) {
			const local = trimmed.split("@")[0].replace(/[._-]+/g, " ").trim();
			const first = local.split(/\s+/)[0];
			return first ? first.charAt(0).toUpperCase() + first.slice(1).toLowerCase() : "your account";
		}
		const first = trimmed.split(/\s+/)[0];
		return first || "your account";
	};
	// Bookwrm Face is not certified for this release. A future caller must establish
	// client/release capability and returning-user enrollment before opting in.
	const faceAvailable = input.faceAvailable ?? !brand;
	// V2-D: an existing valid HAPI session lets the returning user continue without re-authenticating.
	const continueAs = input.continueAs
		? `${premium ? `<div class="returning"><p>Continue as ${escapeHtml(input.continueAs)}</p></div>` : ""}<form method="post" action="/login/continue">${csrfField(input.csrf)}<button type="submit">${premium ? "Continue" : `Continue as ${escapeHtml(input.continueAs)}`}</button></form>` : "";
	const manage = input.manageSignIn ? `<p><a href="/account/sign-in-methods">Manage Sign-In Methods</a></p>` : "";
	const email = input.emailAvailable
		? `<form method="get" action="/login/email"><button type="submit"${premium ? ' class="method-button"' : continueAs ? ' class="secondary"' : ""}>${premium ? `${HAPI_ICONS.Email} Continue with Email` : brand && !faceAvailable && !input.appleAvailable && !input.googleAvailable && !input.passkeyAvailable && !continueAs ? "Continue" : "Continue with Email"}</button></form>` : "";
	// V2-D federated sign-in launches: server-side POSTs that mint the provider transaction; the
	// browser never sees or chooses state/nonce values.
	const apple = input.appleAvailable
		? `<form method="post" action="/login/federated/apple">${csrfField(input.csrf)}<button type="submit" class="${premium ? "method-button" : "secondary"}">${premium ? HAPI_ICONS.Apple : ""}Continue with Apple</button></form>` : "";
	const google = input.googleAvailable
		? `<form method="post" action="/login/federated/google">${csrfField(input.csrf)}<button type="submit" class="${premium ? "method-button google" : "secondary"}">${premium ? HAPI_ICONS.Google : ""}Continue with Google</button></form>` : "";
	const face = faceAvailable
		? `<form method="post" action="/login/face">${csrfField(input.csrf)}<button type="submit" class="secondary">Continue with Face</button></form>` : "";
	const blueEmail = input.emailAvailable
		? `<form method="get" action="/login/email"><button type="submit">${HAPI_ICONS.Email}Continue with Email</button></form>` : "";
	const blueEmailReturning = input.emailAvailable
		? `<form method="get" action="/login/email"><button type="submit" class="secondary">${HAPI_ICONS.Email}Use email instead</button></form>` : "";
	const blueApple = input.appleAvailable
		? `<form method="post" action="/login/federated/apple">${csrfField(input.csrf)}<button type="submit" class="secondary">${HAPI_ICONS.Apple}Continue with Apple</button></form>` : "";
	const blueGoogle = input.googleAvailable
		? `<form method="post" action="/login/federated/google">${csrfField(input.csrf)}<button type="submit" class="secondary google">${HAPI_ICONS.Google}Continue with Google</button></form>` : "";
	const blueFace = faceAvailable
		? `<form method="post" action="/login/face">${csrfField(input.csrf)}<button type="submit" class="secondary">Continue with Face</button></form>` : "";
	if (input.passkeyAvailable) {
		const script = `${webauthnBrowserBundle()}
(() => {
	const button = document.getElementById("passkey-login-button");
	const manage = document.getElementById("passkey-manage-button");
	const status = document.getElementById("passkey-login-status");
	const csrf = document.querySelector('#passkey-login input[name="csrf"]').value;
	const authenticate = async (purpose) => {
		button.disabled = true;
		if (manage) manage.disabled = true;
		try {
			const headers = { "Content-Type": "application/json" };
			const options = await fetch("/login/passkey/auth/options", { method: "POST", headers, body: JSON.stringify({ csrf, ...(purpose ? { purpose } : {}) }) });
			if (!options.ok) throw new Error("options failed");
			const credential = await SimpleWebAuthnBrowser.startAuthentication({ optionsJSON: await options.json() });
			const verification = await fetch("/login/passkey/auth/verify", { method: "POST", headers, body: JSON.stringify({ csrf, credential }) });
			if (!verification.ok) throw new Error("verification failed");
			window.location.assign((await verification.json()).redirect);
		} catch {
			status.textContent = "Passkey sign-in could not be completed. Choose another method or try again.";
			button.disabled = false;
			if (manage) manage.disabled = false;
		}
	};
	button.addEventListener("click", () => authenticate());
	if (manage) manage.addEventListener("click", () => authenticate("manage"));
})();`;
		const passkey = `<form id="passkey-login">${csrfField(input.csrf)}<button id="passkey-login-button" type="button" class="${premium ? "method-button" : "secondary"}">${premium ? HAPI_ICONS.Passkeys : ""}Continue with Passkey</button>
${premium ? "" : '<button id="passkey-manage-button" type="button" class="secondary">Manage passkeys</button>'}</form><p id="passkey-login-status" role="status" aria-live="polite"></p>`;
		if (oneHapiBlue) {
			const bluePasskey = `<form id="passkey-login">${csrfField(input.csrf)}<button id="passkey-login-button" type="button" class="${input.continueAs ? "" : "secondary"}">${HAPI_ICONS.Passkeys}Continue with Passkey</button></form>`;
			const blueReturning = input.continueAs
				? `<div class="returning"><p>Welcome back, ${escapeHtml(recognizedName(input.continueAs))}.</p></div><p>Continue securely with your available sign-in method.</p>`
				: "";
			const choices = input.continueAs
				? `${blueReturning}${bluePasskey}${blueEmailReturning}<details><summary>Use another account</summary>${blueApple}${blueGoogle}${blueFace}</details>`
				: `${blueEmail}${blueApple}${blueGoogle}${bluePasskey}${blueFace}`;
			return renderHapiPage({
				title: "Welcome to HAPI ID", heading: "Welcome to HAPI ID",
				body: `${alert(input.error)}<p>One identity. A world of possibilities.</p>${choices}${manage}`,
				script, brand, context: blueContext, oneHapiBlue: true, connectSelf: true,
			});
		}
		if (premium) {
			const choices = `${email}${apple}${google}${passkey}${face}<button id="passkey-manage-button" type="button" class="passkey-manage">Manage your passkeys</button>`;
			return renderHapiPage({ title: "Sign in | HAPI ID", heading: "Welcome to HAPI ID", universal: true, brand,
				body: `${alert(input.error)}<p>One identity. Every HAPI experience.</p>${continueAs}${continueAs ? `<details><summary>Use another account</summary>${choices}</details>` : choices}${manage}`,
				script, connectSelf: true });
		}
		return renderHapiPage({ title: heading(input.tenantName), heading: brand ? `Welcome to ${brand.brandName}` : heading(input.tenantName),
			body: `${alert(input.error)}<p>${brand ? "Let's get you securely into your account." : "Choose how you want to sign in."}</p>
${continueAs}${email}${passkey}${apple}${google}${face}${manage}`, script, brand, connectSelf: true });
	}
	if (oneHapiBlue) {
		const blueReturning = input.continueAs
			? `<div class="returning"><p>Welcome back, ${escapeHtml(recognizedName(input.continueAs))}.</p></div><p>Continue securely with your available sign-in method.</p>`
			: "";
		const choices = input.continueAs
			? `${blueReturning}${input.emailAvailable ? `<form method="get" action="/login/email"><button type="submit">${HAPI_ICONS.Email}Use email instead</button></form>` : ""}<details><summary>Use another account</summary>${blueApple}${blueGoogle}${blueFace}</details>`
			: `${blueEmail}${blueApple}${blueGoogle}${blueFace}`;
		return renderHapiPage({
			title: "Welcome to HAPI ID", heading: "Welcome to HAPI ID",
			body: `${alert(input.error)}<p>One identity. A world of possibilities.</p>${choices}${manage}`,
			brand, context: blueContext, oneHapiBlue: true,
		});
	}
	if (premium) {
		const choices = `${email}${apple}${google}${face}`;
		return renderHapiPage({ title: "Sign in | HAPI ID", heading: "Welcome to HAPI ID", universal: true, brand,
			body: `${alert(input.error)}<p>One identity. Every HAPI experience.</p>${continueAs}${continueAs && choices ? `<details><summary>Use another account</summary>${choices}</details>` : choices || (continueAs ? "" : "<p>Sign-in is currently unavailable. Please try again later.</p>")}${manage}` });
	}
	return render(heading(input.tenantName), brand ? `Welcome to ${brand.brandName}` : heading(input.tenantName), `${alert(input.error)}
<p>${brand ? "Let's get you securely into your account." : "Choose how you want to sign in."}</p>${continueAs}${email}${apple}${google}${face}${manage}`,
		undefined, brand);
}

// V2-D: explicit account resolution after a server-verified Apple/Google authentication whose
// provider identity is not linked to any HAPI account. Creating a new account and signing in with
// email are both explicit user choices -- there is no automatic email-based resolution.
export function federatedAccountChoicePage(input: { tenantName?: string; clientId?: string; csrf: string; provider: "APPLE" | "GOOGLE"; email?: string; linkOnly?: boolean; error?: string }): RenderedLoginPage {
	const brand = brandForClient(input.clientId);
	const providerName = input.provider === "APPLE" ? "Apple" : "Google";
	const contact = input.email ? ` (${escapeHtml(input.email)})` : "";
	return render(heading(input.tenantName), "Finish setting up your account", `${alert(input.error)}
<p>Your ${providerName} sign-in${contact} isn't connected to an account here yet.</p>
${input.linkOnly ? "" : `<form method="post" action="/login/federated/complete">${csrfField(input.csrf)}<input type="hidden" name="choice" value="create">
<button type="submit">Create a new account</button></form>`}
<form method="post" action="/login/federated/complete">${csrfField(input.csrf)}<input type="hidden" name="choice" value="email">
<button type="submit" class="secondary">I already have an account — sign in with email</button></form>
<p>${input.provider === "APPLE" ? "Verify your existing account by email, then confirm that you want to connect Apple." : "After signing in with email you can connect Google from your account's sign-in settings."}</p>`,
		undefined, brand);
}

export function emailPage(input: { tenantName?: string; clientId?: string; csrf: string; error?: string }): RenderedLoginPage {
	const brand = brandForClient(input.clientId);
	if (featureFlags.isOneHapiBlueUiEnabled()) return renderHapiPage({
		title: "Email sign-in | HAPI ID", heading: "Welcome to HAPI ID", brand, context: `SIGN IN TO ${brand?.brandName || input.tenantName || "HAPI ID"}`.toUpperCase(), oneHapiBlue: true,
		body: `${alert(input.error)}<p class="one-hapi-eyebrow">Continue to ${brand ? escapeHtml(brand.brandName) : "HAPI ID"}</p><h2>Your email address</h2><p>We'll send you a secure code to continue.</p><form method="post" action="/login/email">${csrfField(input.csrf)}
<label for="email">Email address</label><input id="email" name="email" type="email" autocomplete="email" maxlength="320" required autofocus>
<button type="submit">${HAPI_ICONS.Email} Send secure code</button></form><p><a href="/login">Choose another way to sign in</a></p>`,
	});
	if (featureFlags.isMagicalLoginUiEnabled()) return renderHapiPage({ title: "Email sign-in | HAPI ID", heading: "Your email address", brand, universal: true,
		body: `${alert(input.error)}<p>We'll send you a one-time code to continue.</p><form method="post" action="/login/email">${csrfField(input.csrf)}
<label for="email">Email address</label><input id="email" name="email" type="email" autocomplete="email" maxlength="320" required autofocus>
<button type="submit">Send my code</button></form><p><a href="/login">Choose another way to sign in</a></p>` });
	const content = brand
		? `${alert(input.error)}
<p class="progress">STEP 1 OF 2</p><div class="step-heading">Confirm your email</div>
<p>We'll send you a one-time verification code.</p>
<form method="post" action="/login/email">${csrfField(input.csrf)}
<label for="email">Email</label>
<input id="email" name="email" type="email" autocomplete="email" maxlength="320" required autofocus>
<button type="submit">Send My Code</button></form>`
		: `${alert(input.error)}
<form method="post" action="/login/email">${csrfField(input.csrf)}
<label for="email">Email address</label>
<input id="email" name="email" type="email" autocomplete="email" maxlength="320" required autofocus>
<button type="submit">Send code</button></form>
<p><a href="/login">Choose another way to sign in</a></p>`;
	return render(heading(input.tenantName), brand ? `Welcome to ${brand.brandName}` : heading(input.tenantName), content, undefined, brand);
}

export function codePage(input: { tenantName?: string; clientId?: string; csrf: string; error?: string; notice?: string; connectApple?: boolean; resendAfterSeconds?: number; codeExpired?: boolean }): RenderedLoginPage {
	const brand = brandForClient(input.clientId);
	const resendAfterSeconds = input.resendAfterSeconds ?? 0;
	const codeExpired = input.codeExpired ?? /expired/i.test(input.error ?? "");
	const consent = input.connectApple
		? `<label><input type="checkbox" name="connect_apple" value="yes" required> I authorize connecting this Apple sign-in to my existing HAPI account.</label>`
		: "";
	if (featureFlags.isOneHapiBlueUiEnabled()) return renderHapiPage({
		title: "Check your inbox | HAPI ID", heading: "Check your inbox", brand, context: `SIGN IN TO ${brand?.brandName || input.tenantName || "HAPI ID"}`.toUpperCase(), oneHapiBlue: true,
		body: `${codeExpired ? '<p class="neutral" role="status">This code has expired. Request a new code to continue.</p>' : alert(input.error)}${alert(input.notice, "notice")}<p>We sent a secure code to your email.</p>
<form id="otp-form" method="post" action="/login/email/code" aria-busy="false">${csrfField(input.csrf)}
<label for="code">Six-digit verification code</label><input class="otp-code" id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6,9}" maxlength="9" ${codeExpired ? "disabled" : "required autofocus"}>${consent}
<button id="otp-submit" type="submit"${codeExpired ? " disabled" : ""}>Verify and continue</button></form><form id="resend-form" method="post" action="/login/email/resend" aria-busy="false">${csrfField(input.csrf)}<button id="resend-submit" type="submit" class="${codeExpired ? "" : "secondary"}">Resend code</button></form>
<p id="resend-status" role="status" aria-live="polite"></p><p id="otp-status" role="status" aria-live="polite"></p><p><a href="/login/email">Change email</a></p>`,
		script: otpSubmitScript("Signing in", input.resendAfterSeconds ?? 60),
	});
	if (featureFlags.isMagicalLoginUiEnabled()) return renderHapiPage({ title: "Check your inbox | HAPI ID", heading: "Check your inbox", brand, universal: true,
		body: `${alert(input.error)}${alert(input.notice, "notice")}<p>Enter the code we sent to your email address.</p>
<form id="otp-form" method="post" action="/login/email/code" aria-busy="false">${csrfField(input.csrf)}
<label for="code">Verification code</label><input class="otp-code" id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6,9}" maxlength="9" required autofocus>${consent}
<button id="otp-submit" type="submit">Verify and continue</button></form><form id="resend-form" method="post" action="/login/email/resend" aria-busy="false">${csrfField(input.csrf)}<button id="resend-submit" type="submit" class="secondary">Resend code</button></form>
<p id="resend-status" role="status" aria-live="polite"></p><p id="otp-status" role="status" aria-live="polite"></p><p><a href="/login/email">Use a different email</a></p>`, script: otpSubmitScript("Signing in", input.resendAfterSeconds ?? 60) });
	const content = brand
		? `${alert(input.error)}${alert(input.notice, "notice")}
<p class="progress">STEP 2 OF 2</p><p>We sent a verification code to the email address you entered.</p>
<form id="otp-form" method="post" action="/login/email/code" aria-busy="false">${csrfField(input.csrf)}
<label class="visually-hidden" for="code">Six-digit verification code</label>
<input class="otp-code" id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6,9}" maxlength="9" aria-label="Six-digit verification code" required autofocus>
${consent}
<button id="otp-submit" type="submit">Verify &amp; Continue</button></form>
<p>Didn't receive it?</p>
<form id="resend-form" method="post" action="/login/email/resend" aria-busy="false">${csrfField(input.csrf)}<button id="resend-submit" type="submit" class="secondary">Resend code</button></form>
<p id="resend-status" role="status" aria-live="polite"></p><p id="otp-status" role="status" aria-live="polite"></p><p><a href="/login/email">Use a different email</a></p>`
		: `${alert(input.error)}${alert(input.notice, "notice")}
<p>We sent a verification code to the email address you entered. Enter it below.</p>
<form id="otp-form" method="post" action="/login/email/code" aria-busy="false">${csrfField(input.csrf)}
<label for="code">Verification code</label>
<input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6,9}" maxlength="9" required autofocus>
${consent}
<button id="otp-submit" type="submit">Continue</button></form>
<form id="resend-form" method="post" action="/login/email/resend" aria-busy="false">${csrfField(input.csrf)}<button id="resend-submit" type="submit" class="secondary">Send a new code</button></form>
<p id="resend-status" role="status" aria-live="polite"></p><p id="otp-status" role="status" aria-live="polite"></p>
<p><a href="/login/email">Use a different email</a></p>`;
	return render(brand ? "Check your inbox" : heading(input.tenantName), brand ? "Check your inbox" : heading(input.tenantName),
		content, otpSubmitScript("Signing in", resendAfterSeconds), brand);
}

export function consentPage(input: {
	tenantName?: string;
	clientId?: string;
	brandName?: string;
	csrf: string;
	primaryEmail?: string;
	primaryEmailVerified?: boolean;
	sharedEmail?: string;
	sharedEmailVerified?: boolean;
	name?: string;
	accountIdentifier?: string;
	error?: string;
}): RenderedLoginPage {
	const brandName = input.brandName || "HAPI";
	const hapiIdentity = input.primaryEmail
		? `<p class="one-hapi-consent-label">Verified email address</p><p class="one-hapi-consent-value">${escapeHtml(input.primaryEmail)}${input.primaryEmailVerified ? '<span class="verified">Verified</span>' : ""}</p>`
		: '<p class="one-hapi-consent-value">Verified HAPI identity</p>';
	const accountIdentifier = input.accountIdentifier
		? `<p class="one-hapi-consent-label">Unique account identifier</p><p class="one-hapi-consent-value">${escapeHtml(input.accountIdentifier)}</p>`
		: "";
	const sharedEmail = input.sharedEmail
		? `<p class="one-hapi-consent-label">Verified email address</p><p class="one-hapi-consent-value">${escapeHtml(input.sharedEmail)}${input.sharedEmailVerified ? '<span class="verified">Verified</span>' : ""}</p>`
		: "";
	const name = input.name?.trim()
		? `<p class="one-hapi-consent-label">Display name</p><p class="one-hapi-consent-value">${escapeHtml(input.name)}</p>`
		: "";
	return renderHapiPage({
		title: `Connect to ${brandName} | HAPI ID`,
		heading: `Connect to ${brandName}`,
		brand: brandForClient(input.clientId),
		context: `SIGN IN TO ${brandName}`.toUpperCase(),
		oneHapiBlue: featureFlags.isOneHapiBlueUiEnabled(),
		body: `${alert(input.error)}<div class="one-hapi-consent-section one-hapi-application" role="region" aria-label="Application receiving this information"><p class="one-hapi-consent-label">Application receiving this information</p><h2>${escapeHtml(brandName)}</h2></div>
<section class="one-hapi-consent-section" aria-labelledby="hapi-id-heading"><h2 id="hapi-id-heading">Your HAPI ID</h2>${hapiIdentity}</section>
<section class="one-hapi-consent-section" aria-labelledby="shared-heading"><h2 id="shared-heading">Information shared with ${escapeHtml(brandName)}</h2>${sharedEmail}${accountIdentifier}${name}${sharedEmail || accountIdentifier || name ? "" : '<p class="one-hapi-consent-value">No additional information is listed.</p>'}</section>
<form method="post" action="/login/consent">${csrfField(input.csrf)}<button type="submit">Connect and continue</button></form>
<form method="post" action="/login/consent/cancel">${csrfField(input.csrf)}<button type="submit" class="secondary">Cancel</button></form>
<p><a href="/login">Use another account</a></p><p>Only information listed above is shared.</p>`,
	});
}

export function messagePage(input: { tenantName?: string; title: string; message: string }): RenderedLoginPage {
	return render(input.title, input.title, `<p>${escapeHtml(input.message)}</p>`);
}

export function passkeyOfferPage(input: { tenantName?: string; clientId?: string; csrf: string; available?: boolean; managementAvailable?: boolean }): RenderedLoginPage {
	const brand = brandForClient(input.clientId);
	if (input.available === false) {
		return render(heading(input.tenantName), "Add a passkey", `
<p>Passkey setup is currently unavailable.</p>
<form id="passkey-skip" method="post" action="/login/passkey/skip">${csrfField(input.csrf)}
<button type="submit" class="secondary">Not Now</button></form>`, undefined, brand);
	}
	const script = `${webauthnBrowserBundle()}
(() => {
	const button = document.getElementById("passkey-add");
	const status = document.getElementById("passkey-status");
	const name = document.getElementById("passkey-name");
	const csrf = document.querySelector('#passkey-skip input[name="csrf"]').value;
	button.addEventListener("click", async () => {
		if (!name.reportValidity()) return;
		const displayName = name.value.trim();
		if (!displayName || /[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]/u.test(displayName)) {
			status.textContent = "Enter a recognizable passkey name without control characters.";
			return;
		}
		button.disabled = true;
		status.textContent = "Creating your passkey...";
		try {
			const headers = { "Content-Type": "application/json" };
			const optionsResponse = await fetch("/login/passkey/options", {
				method: "POST", headers, body: JSON.stringify({ csrf, displayName })
			});
			if (optionsResponse.status === 409) {
				status.textContent = "That passkey name is already in use. Choose a different name.";
				button.disabled = false;
				return;
			}
			if (!optionsResponse.ok) throw new Error("options failed");
			const optionsJSON = await optionsResponse.json();
			const credential = await SimpleWebAuthnBrowser.startRegistration({ optionsJSON });
			const verification = await fetch("/login/passkey/verify", {
				method: "POST", headers, body: JSON.stringify({ csrf, credential, displayName })
			});
			if (!verification.ok) throw new Error("verification failed");
			const result = await verification.json();
			window.location.assign(result.redirect);
		} catch {
			status.textContent = "Passkey setup could not be completed. Start sign-in again, or choose Not Now if available.";
		}
	});
})();`;
	return renderHapiPage({ title: featureFlags.isMagicalLoginUiEnabled() || featureFlags.isOneHapiBlueUiEnabled() ? "Add a passkey | HAPI ID" : heading(input.tenantName), heading: "Add a passkey",
		universal: featureFlags.isMagicalLoginUiEnabled(), oneHapiBlue: featureFlags.isOneHapiBlueUiEnabled(), body: `
<p>Add a passkey for future sign-in.</p>
<label for="passkey-name">Passkey name</label>
<input id="passkey-name" type="text" maxlength="80" required placeholder="For example, personal phone">
<button id="passkey-add" type="button">Add Passkey</button>
<p id="passkey-status" role="status" aria-live="polite"></p>
${input.managementAvailable ? '<p><a href="/login/passkey/manage">Manage passkeys</a></p>' :
	'<p>To manage existing passkeys or add another, sign in with email or an existing passkey.</p>'}
<form id="passkey-skip" method="post" action="/login/passkey/skip">${csrfField(input.csrf)}
<button type="submit" class="secondary">Not Now</button></form>`, script, brand, connectSelf: true });
}

export function passkeyManagePage(input: { tenantName?: string; clientId?: string; csrf: string;
	nonce: string; credentials: { ref: string; displayName: string | null; createdAt: Date; usedToAuthenticate: boolean; canRename: boolean }[] }): RenderedLoginPage {
	const items = input.credentials.map((credential, index) => {
		const name = credential.displayName ?? `Passkey ${index + 1}`;
		const fields = `${csrfField(input.csrf)}<input type="hidden" name="nonce" value="${escapeHtml(input.nonce)}">
<input type="hidden" name="ref" value="${escapeHtml(credential.ref)}">`;
		return `<li><p><strong>${escapeHtml(name)}</strong>${credential.displayName ? "" : " (unnamed)"} - added ${escapeHtml(credential.createdAt.toISOString().slice(0, 10))}${credential.usedToAuthenticate ? " (used to verify this session)" : ""}</p>
${credential.canRename ? `<form method="post" action="/login/passkey/rename">${fields}
<label for="passkey-name-${index}">Name for ${escapeHtml(name)}</label>
<input id="passkey-name-${index}" type="text" name="displayName" maxlength="80" required value="${escapeHtml(credential.displayName ?? "")}">
<button type="submit" class="secondary">Save name</button></form>` :
	"<p>To identify this unnamed passkey, start again with Manage passkeys and use this passkey to verify.</p>"}
${credential.displayName ? `<form method="post" action="/login/passkey/confirm">${fields}
<button type="submit" class="secondary">Revoke ${escapeHtml(name)}</button></form>` :
	"<p>Name this passkey before revoking it.</p>"}</li>`;
	}).join("");
	return render(heading(input.tenantName), "Manage passkeys",
		`${items ? `<ul>${items}</ul>` : "<p>No passkeys registered.</p>"}<p><a href="/login/passkey">Back</a></p>`,
		undefined, brandForClient(input.clientId));
}

export function passkeyRevokeConfirmationPage(input: { tenantName?: string; clientId?: string; csrf: string;
	nonce: string; name: string }): RenderedLoginPage {
	return render(heading(input.tenantName), "Confirm passkey revocation",
		`<p>Revoke <strong>${escapeHtml(input.name)}</strong>? This passkey will no longer work for sign-in.</p>
<form method="post" action="/login/passkey/revoke">${csrfField(input.csrf)}
<input type="hidden" name="nonce" value="${escapeHtml(input.nonce)}">
<button type="submit">Confirm revocation</button></form><p><a href="/login/passkey/manage">Cancel</a></p>`,
		undefined, brandForClient(input.clientId));
}

export function passkeyNameInUsePage(): RenderedLoginPage {
	return render("Passkey name in use", "Passkey name in use",
		'<p>Choose a different name for this passkey.</p><p><a href="/login/passkey/manage">Return to passkeys</a></p>');
}
