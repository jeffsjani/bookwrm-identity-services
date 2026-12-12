import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import type { EmailVerificationService } from "../email/EmailVerificationService.js";
import { VerificationError } from "../email/VerificationChallenge.js";
import { resolveH1ClientAuthority, type H1ClientAuthority } from "../identity/H1ClientAuthority.js";
import { HAPI_CSRF_HEADER, RECENT_AUTHENTICATION_MAX_AGE_MS } from "./accountAuthenticationMethods.js";
import { HAPI_CSRF_COOKIE, HAPI_SESSION_COOKIE, HapiSessionError, HapiSessionService } from "../identity/sessions/HapiSessionService.js";
import type { IdentityRegistry } from "../identity/IdentityRegistry.js";
import { escapeHtml, renderHapiPage } from "../presentation/HapiPagePresentation.js";
import {
	SandboxVerifiedEmailError,
	SandboxVerifiedEmailService,
	type SandboxAliasContext
} from "../identity/sandboxVerifiedEmail/SandboxVerifiedEmailService.js";
import {
	SANDBOX_EMAIL_ALIAS_CLIENT_ID,
	SANDBOX_EMAIL_ALIAS_PROOF_MESSAGE
} from "../identity/sandboxVerifiedEmail/SandboxProofContract.js";

const proofClaimsSchema = z.object({
	v: z.literal(1), kid: z.string().min(1).max(100), iss: z.string().url(), aud: z.string().min(1),
	hapi_subject: z.string().min(1), tenant_id: z.string().uuid(), application_id: z.string().uuid(),
	client_id: z.string().min(1), base44_account_id: z.string().min(1), email: z.string().email(),
	challenge_id: z.string().uuid(), nonce: z.string().min(32).max(100), iat: z.number().int(), exp: z.number().int()
}).strict();
const proofBodySchema = z.object({ claims: proofClaimsSchema, signature: z.string().regex(/^[0-9a-f]{64}$/) }).strict();
const challengeBodySchema = z.object({ consent: z.literal(true) }).strict();
const verifyBodySchema = z.object({ challengeId: z.string().uuid(), code: z.string().regex(/^\d{6,9}$/) }).strict();
const emptyBodySchema = z.object({}).strict();

export type SandboxVerifiedEmailRouteDependencies = {
	sessions?: Pick<HapiSessionService, "resolveSession" | "verifyCsrfToken" | "isRecentlyAuthenticated">;
	authority: H1ClientAuthority;
	service: SandboxVerifiedEmailService;
	verification: Pick<EmailVerificationService, "start" | "verify" | "consume">;
	subjects: Pick<IdentityRegistry, "findById">;
	base44Origin: string;
	enabled: () => boolean;
};

type AuthorizedRequest = { context: SandboxAliasContext; hapiSubject: string; sessionId: string };

function sessionCookie(request: FastifyRequest): string | undefined {
	return request.headers.cookie?.split(";").map(value => value.trim())
		.find(value => value.startsWith(`${HAPI_SESSION_COOKIE}=`))?.slice(HAPI_SESSION_COOKIE.length + 1);
}

function csrfCookie(request: FastifyRequest): string {
	return request.headers.cookie?.split(";").map(value => value.trim())
		.find(value => value.startsWith(`${HAPI_CSRF_COOKIE}=`))?.slice(HAPI_CSRF_COOKIE.length + 1) ?? "";
}

function sendFailure(reply: FastifyReply, error: unknown) {
	if (error instanceof HapiSessionError) return reply.code(401).send({ error: "authentication_required" });
	if (error instanceof VerificationError) return reply.code(error.statusCode).send({ error: "request_rejected" });
	if (error instanceof SandboxVerifiedEmailError) {
		const status = error.code === "CONSENT_REQUIRED" ? 400 : error.code === "ALREADY_BOUND" ? 409 : 400;
		return reply.code(status).send({ error: error.code.toLowerCase() });
	}
	throw error;
}

function sendBrowserFailure(reply: FastifyReply, statusCode: number, heading: string, message: string) {
	const rendered = renderHapiPage({
		title: `${heading} | HAPI ID`, heading,
		body: `<p role="status">${escapeHtml(message)}</p>`, universal: true
	});
	return reply.code(statusCode).header("Cache-Control", "no-store")
		.header("Referrer-Policy", "no-referrer").header("X-Frame-Options", "DENY")
		.header("Content-Security-Policy", rendered.contentSecurityPolicy)
		.type("text/html; charset=utf-8").send(rendered.html);
}

function sandboxAliasPageScript(base44Origin: string): string {
	const originLiteral = JSON.stringify(base44Origin).replace(/</g, "\\u003c");
	const messageTypeLiteral = JSON.stringify(SANDBOX_EMAIL_ALIAS_PROOF_MESSAGE);
	return `(() => {
	const base44Origin = ${originLiteral};
	const proofMessageType = ${messageTypeLiteral};
	const prefix = "/account/sandbox-verified-email";
	const status = document.getElementById("flow-status");
	const consentStage = document.getElementById("consent-stage");
	const boundStage = document.getElementById("bound-stage");
	const consent = document.getElementById("alias-consent");
	const linkButton = document.getElementById("link-base44");
	const copiedProof = document.getElementById("copied-proof");
	const verifyCopiedProof = document.getElementById("verify-copied-proof");
	const importStatus = document.getElementById("proof-import-status");
	const sendCodeButton = document.getElementById("send-alias-code");
	const codeForm = document.getElementById("alias-code-form");
	const codeInput = document.getElementById("alias-code");
	const revokeButton = document.getElementById("revoke-alias");
	let popup = null;
	let challengeId = null;
	let verificationChallengeId = null;
	let popupMonitor = null;
	let proofPending = false;

	function message(text, isError = false, target = status) {
		target.textContent = text;
		target.classList.toggle("error", isError);
		target.classList.toggle("notice", !isError);
	}

	async function request(path, body) {
		const response = await fetch(prefix + path, {
			method: body === undefined ? "GET" : "POST",
			credentials: "same-origin",
			...(body === undefined ? {} : { headers: { "content-type": "application/json" }, body: JSON.stringify(body) })
		});
		let result = {};
		try { result = await response.json(); } catch { /* Keep server errors generic in the browser. */ }
		if (!response.ok) throw new Error(typeof result.error === "string" ? result.error : "request_failed");
		return result;
	}

	function showBoundState(emailVerified, codeSent = false) {
		copiedProof.value = "";
		importStatus.textContent = "";
		importStatus.classList.remove("notice", "error");
		consentStage.hidden = true;
		boundStage.hidden = false;
		sendCodeButton.hidden = emailVerified || codeSent;
		codeForm.hidden = emailVerified || !codeSent;
		revokeButton.hidden = false;
		message(emailVerified ? "The verified email is active for HAPI ID SSO Test." : "The Base44 account is linked. Verify its email address to use it for sign-in.");
	}

	async function refreshStatus() {
		try {
			const current = await request("/status");
			if (current.bound) showBoundState(current.emailVerified);
			else {
				consentStage.hidden = false;
				boundStage.hidden = true;
				message("No Base44 sandbox account is linked.");
			}
		} catch {
			message("Your HAPI ID session could not be verified. Return to HAPI ID SSO Test and sign in again.", true);
			linkButton.disabled = true;
		}
	}

	function clearProofPopup() {
		if (popup && !popup.closed) popup.close();
		if (popupMonitor) window.clearInterval(popupMonitor);
		popupMonitor = null;
		popup = null;
		challengeId = null;
	}

	async function verifyProof(proof, fromPopup) {
		const target = fromPopup ? status : importStatus;
		proofPending = true;
		verifyCopiedProof.disabled = true;
		message("Checking Base44 account ownership with HAPI…", false, target);
		try {
			const result = await request("/proof", proof);
			if (result.bound !== true) throw new Error("proof_not_accepted");
		} catch (error) {
			if (fromPopup) {
				clearProofPopup();
				linkButton.disabled = false;
				message("HAPI could not verify the Base44 proof. No account was linked.", true);
			} else if (["authentication_required", "csrf_invalid", "step_up_required", "application_not_authorized"].includes(error.message)) {
				message("Your HAPI ID session could not be verified. Sign in again through HAPI ID SSO Test and start a new Base44 verification.", true, target);
			} else {
				message("HAPI did not accept this proof. It may be expired or invalid. Close the Base44 window and choose Continue to Base44 verification for a fresh challenge.", true, target);
			}
			return;
		} finally {
			proofPending = false;
			verifyCopiedProof.disabled = false;
		}
		clearProofPopup();
		showBoundState(false);
		message("Base44 account ownership verified. Next, verify its email with HAPI.");
	}

	consent.addEventListener("change", () => { linkButton.disabled = !consent.checked; });
	linkButton.addEventListener("click", async () => {
		if (!consent.checked || linkButton.disabled || proofPending) return;
		popup = window.open("about:blank", "hapi-b4b-base44-proof", "popup,width=520,height=720");
		if (!popup) {
			message("Allow the Base44 verification window, then try again.", true);
			return;
		}
		linkButton.disabled = true;
		verifyCopiedProof.disabled = true;
		message("Preparing the secure Base44 verification…");
		popupMonitor = window.setInterval(() => {
			if (popup && popup.closed && !proofPending) {
				window.clearInterval(popupMonitor);
				popupMonitor = null;
				message("Base44 verification was closed before completion.", true);
				linkButton.disabled = false;
			}
		}, 400);
		try {
			const challenge = await request("/proof-challenges", { consent: true });
			challengeId = challenge.challenge_id;
			const bytes = new TextEncoder().encode(JSON.stringify(challenge));
			const encoded = btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join("") )
				.replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
			const destination = new URL("/sandbox-verified-email", base44Origin);
			destination.searchParams.set("challenge", encoded);
			popup.location.replace(destination.href);
			message("Confirm the signed-in Base44 account in the new window.");
		} catch {
			clearProofPopup();
			linkButton.disabled = false;
			message("HAPI could not start Base44 verification. Sign in again and retry.", true);
		} finally {
			verifyCopiedProof.disabled = false;
		}
	});

	window.addEventListener("message", async event => {
		if (!popup || event.origin !== base44Origin || event.source !== popup || proofPending) return;
		const data = event.data;
		if (!data || data.type !== proofMessageType || !data.claims ||
			data.claims.challenge_id !== challengeId || typeof data.signature !== "string") return;
		await verifyProof({ claims: data.claims, signature: data.signature }, true);
	});

	verifyCopiedProof.addEventListener("click", async () => {
		if (proofPending) return;
		const copied = copiedProof.value;
		copiedProof.value = "";
		if (!consent.checked) {
			message("Confirm your consent on this HAPI page before verifying a copied proof.", true, importStatus);
			return;
		}
		if (copied.length > 8192) {
			message("The pasted proof is too large. Copy only the signed JSON using Copy proof JSON in Base44.", true, importStatus);
			return;
		}
		const invalidCopy = "Paste the complete signed JSON from Copy proof JSON in Base44.";
		let envelope;
		try {
			envelope = JSON.parse(copied);
		} catch {
			message(invalidCopy, true, importStatus);
			return;
		}
		if (!envelope || envelope.type !== proofMessageType || Object.keys(envelope).length !== 3 ||
			!envelope.claims || typeof envelope.claims !== "object" || Array.isArray(envelope.claims) ||
			typeof envelope.signature !== "string" || !/^[0-9a-f]{64}$/.test(envelope.signature)) {
			message(invalidCopy, true, importStatus);
			return;
		}
		await verifyProof({ claims: envelope.claims, signature: envelope.signature }, false);
	});
	window.addEventListener("pagehide", () => { copiedProof.value = ""; });

	sendCodeButton.addEventListener("click", async () => {
		sendCodeButton.disabled = true;
		try {
			const started = await request("/email", {});
			verificationChallengeId = started.challengeId;
			showBoundState(false, true);
			codeInput.focus();
			message("Enter the code HAPI sent to the Base44 account email.");
		} catch {
			sendCodeButton.disabled = false;
			message("HAPI could not send the verification code. Try again later.", true);
		}
	});

	codeForm.addEventListener("submit", async event => {
		event.preventDefault();
		const code = codeInput.value;
		if (!/^\\d{6,9}$/.test(code)) { message("Enter the verification code from your inbox.", true); return; }
		const verifyButton = document.getElementById("verify-alias-code");
		verifyButton.disabled = true;
		try {
			if (!verificationChallengeId) throw new Error("missing_verification_challenge");
			await request("/email/verify", { challengeId: verificationChallengeId, code });
			verificationChallengeId = null;
			codeInput.value = "";
			showBoundState(true);
		} catch {
			verifyButton.disabled = false;
			message("HAPI could not verify that code. Check it and try again.", true);
		}
	});

	revokeButton.addEventListener("click", async () => {
		revokeButton.disabled = true;
		try {
			await request("/revoke", {});
			boundStage.hidden = true;
			consentStage.hidden = false;
			consent.checked = false;
			linkButton.disabled = true;
			message("The sandbox account binding and verified email have been revoked.");
		} catch {
			revokeButton.disabled = false;
			message("HAPI could not revoke the sandbox binding. Retry from this page.", true);
		}
	});

	refreshStatus();
})();`;
}

function renderSandboxAliasPage(input: { primaryEmail: string; base44Email: string; base44Origin: string }) {
	const rendered = renderHapiPage({
		title: "Verify Base44 email | HAPI ID",
		heading: "Connect your Base44 account",
		universal: true,
		connectSelf: true,
		script: sandboxAliasPageScript(input.base44Origin),
		body: `<p>HAPI ID account: <strong>${escapeHtml(input.primaryEmail)}</strong></p>
<p>Base44 sandbox account: <strong>${escapeHtml(input.base44Email)}</strong></p>
<div id="consent-stage" hidden><label><input id="alias-consent" type="checkbox"> I consent to link the authenticated Base44 sandbox account to this HAPI ID and share its independently verified email with HAPI ID SSO Test. My primary HAPI email will not change.</label>
<button id="link-base44" type="button" disabled>Continue to Base44 verification</button>
<details><summary>Paste signed Base44 proof</summary>
<p id="proof-import-instructions">If the link does not complete automatically, click <strong>Copy proof JSON</strong> in Base44, paste it directly into this HAPI page, and verify it immediately. The proof usually lasts about a minute. Do not share it.</p>
<label for="copied-proof">Signed Base44 proof JSON</label>
<textarea id="copied-proof" rows="5" cols="28" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" translate="no" aria-describedby="proof-import-instructions"></textarea>
<button id="verify-copied-proof" class="secondary" type="button">Verify copied proof</button>
<div id="proof-import-status" role="status" aria-live="polite"></div></details></div>
<div id="bound-stage" hidden><button id="send-alias-code" type="button">Send HAPI email code</button>
<form id="alias-code-form" hidden><label for="alias-code">HAPI verification code</label><input id="alias-code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6,9}" maxlength="9" required><button id="verify-alias-code" type="submit">Verify email</button></form>
<button id="revoke-alias" class="secondary" type="button" hidden>Revoke sandbox connection</button></div>
<p id="flow-status" class="notice" role="status" aria-live="polite">Checking your HAPI ID session…</p>`
	});
	return rendered;
}

export async function registerSandboxVerifiedEmailRoutes(
	app: FastifyInstance,
	dependencies: SandboxVerifiedEmailRouteDependencies
): Promise<void> {
	const sessions = dependencies.sessions ?? new HapiSessionService();
	const base44Url = new URL(dependencies.base44Origin);
	if (base44Url.protocol !== "https:" || base44Url.origin !== dependencies.base44Origin) {
		throw new Error("HAPI_B4B_BASE44_ORIGIN must be an HTTPS origin without a path");
	}
	const authenticate = async (request: FastifyRequest, reply: FastifyReply, browserPage = false): Promise<AuthorizedRequest | undefined> => {
		const deny = (statusCode: number, error: string, heading = "HAPI ID sign-in required", messageText = "Return to HAPI ID SSO Test, sign in with your HAPI ID, then open this page again.") => {
			if (browserPage) {
				const rendered = renderHapiPage({ title: `${heading} | HAPI ID`, heading,
					body: `<p>${escapeHtml(messageText)}</p><a href="${escapeHtml(dependencies.base44Origin)}">Return to HAPI ID SSO Test</a>`, universal: true });
				return reply.code(statusCode).header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer")
					.header("Content-Security-Policy", rendered.contentSecurityPolicy).type("text/html; charset=utf-8").send(rendered.html);
			}
			return reply.code(statusCode).send({ error });
		};
		if (!dependencies.enabled()) {
			deny(404, "not_found", "Sandbox linking is unavailable", "This HAPI ID sandbox linking flow is not enabled.");
			return undefined;
		}
		const token = sessionCookie(request);
		if (!token) {
			deny(401, "authentication_required");
			return undefined;
		}
		try {
			const session = await sessions.resolveSession(token);
			if (session.clientId !== SANDBOX_EMAIL_ALIAS_CLIENT_ID || session.authenticationMethod !== "HAPI_EMAIL") {
			deny(403, "application_not_authorized", "Use your sandbox HAPI ID session", "Open HAPI ID SSO Test and sign in with the HAPI ID you want to connect.");
				return undefined;
			}
			const csrfHeader = request.headers[HAPI_CSRF_HEADER];
			sessions.verifyCsrfToken(session, typeof csrfHeader === "string" ? csrfHeader : csrfCookie(request));
			if (!sessions.isRecentlyAuthenticated(session, RECENT_AUTHENTICATION_MAX_AGE_MS)) {
				if (browserPage) {
					deny(428, "step_up_required", "Sign in again to continue",
						"Return to HAPI ID SSO Test, complete HAPI email sign-in again, then reopen this page.");
				} else {
					reply.code(428).send({ error: "step_up_required" });
				}
				return undefined;
			}
			const subject = await dependencies.subjects.findById(session.identitySubjectId);
			if (!subject || subject.status !== "ACTIVE" || subject.primaryProvider !== "HAPI_EMAIL" ||
				subject.emailVerified !== true || !subject.email || subject.email !== subject.primaryProviderSubject) {
				deny(403, "subject_not_eligible", "This HAPI ID cannot link", "Use an active HAPI ID with a verified primary email.");
				return undefined;
			}
			const authorized = await resolveH1ClientAuthority(session.clientId, dependencies.authority);
			const applicationId = authorized.context.applicationId;
			if (!applicationId) {
				deny(403, "application_not_authorized", "Sandbox application unavailable", "HAPI could not verify the sandbox application registration.");
				return undefined;
			}
			return { context: {
				identitySubjectId: subject.id,
				tenantId: authorized.context.tenantId,
				applicationId,
				clientId: authorized.clientId
			}, hapiSubject: subject.oidcSubject, sessionId: session.id };
		} catch (error) {
			if (error instanceof HapiSessionError || error instanceof VerificationError) {
				if (error instanceof HapiSessionError && error.code === "csrf_token_invalid") {
					deny(403, "csrf_invalid", "Refresh your HAPI ID session", "Return to HAPI ID SSO Test and sign in again before continuing.");
					return undefined;
				}
			if (browserPage) {
				deny(401, "authentication_required");
				return undefined;
			}
			return sendFailure(reply, error);
			}
			throw error;
		}
	};
	const readBody = <T>(schema: z.ZodType<T>, request: FastifyRequest, reply: FastifyReply): T | undefined => {
		const parsed = schema.safeParse(request.body ?? {});
		if (!parsed.success) {
			reply.code(400).send({ error: "invalid_request" });
			return undefined;
		}
		return parsed.data;
	};
	const context = async (request: FastifyRequest, reply: FastifyReply) => {
		reply.header("Cache-Control", "no-store");
		return authenticate(request, reply);
	};
	const prefix = "/account/sandbox-verified-email";

	app.get(prefix, async (request, reply) => {
		const authorized = await authenticate(request, reply, true);
		if (!authorized) return reply;
		const subject = await dependencies.subjects.findById(authorized.context.identitySubjectId);
		if (!subject?.email) return sendBrowserFailure(reply, 403, "This HAPI ID cannot link", "A verified primary email is required.");
		const rendered = renderSandboxAliasPage({ primaryEmail: subject.email,
			base44Email: dependencies.service.getAliasEmail(), base44Origin: dependencies.base44Origin });
		return reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer")
			.header("X-Frame-Options", "DENY").header("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
			.header("Content-Security-Policy", rendered.contentSecurityPolicy)
			.type("text/html; charset=utf-8").send(rendered.html);
	});

	app.get(`${prefix}/status`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		return dependencies.service.getStatus(authorized.context);
	});

	app.post(`${prefix}/proof-challenges`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		const body = readBody(challengeBodySchema, request, reply);
		if (!body) return reply;
		try {
			return await dependencies.service.startProofChallenge({ ...authorized.context,
				hapiSubject: authorized.hapiSubject, sessionId: authorized.sessionId, consent: body.consent });
		} catch (error) { return sendFailure(reply, error); }
	});

	app.post(`${prefix}/proof`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		const body = readBody(proofBodySchema, request, reply);
		if (!body) return reply;
		try {
			await dependencies.service.completeProofChallenge(body.claims, body.signature,
				{ ...authorized.context, sessionId: authorized.sessionId });
			return { bound: true };
		} catch (error) { return sendFailure(reply, error); }
	});

	app.post(`${prefix}/email`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		if (!readBody(emptyBodySchema, request, reply)) return reply;
		try {
			if (!await dependencies.service.isBound(authorized.context)) return reply.code(403).send({ error: "account_not_bound" });
			const started = await dependencies.verification.start(
				{ tenantId: authorized.context.tenantId, applicationId: authorized.context.applicationId },
				dependencies.service.getAliasEmail(), "SANDBOX_ALIAS");
			await dependencies.service.recordEmailChallenge(authorized.context, authorized.sessionId, started.challengeId);
			return started;
		} catch (error) { return sendFailure(reply, error); }
	});

	app.post(`${prefix}/email/verify`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		const body = readBody(verifyBodySchema, request, reply);
		if (!body) return reply;
		try {
			if (!await dependencies.service.emailChallengeMatchesSession(authorized.context, authorized.sessionId, body.challengeId)) {
				return reply.code(400).send({ error: "invalid_challenge" });
			}
			const emailContext = { tenantId: authorized.context.tenantId, applicationId: authorized.context.applicationId };
			const verified = await dependencies.verification.verify(emailContext, body.challengeId, body.code, "SANDBOX_ALIAS");
			await dependencies.verification.consume(emailContext, verified.verificationId,
				dependencies.service.getAliasEmail(), "SANDBOX_ALIAS");
			await dependencies.service.setVerifiedAlias(authorized.context, authorized.sessionId,
				body.challengeId, verified.verificationId);
			return { verified: true };
		} catch (error) { return sendFailure(reply, error); }
	});

	app.post(`${prefix}/revoke`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		if (!readBody(emptyBodySchema, request, reply)) return reply;
		try {
			await dependencies.service.revoke(authorized.context);
			return { revoked: true };
		} catch (error) { return sendFailure(reply, error); }
	});
}