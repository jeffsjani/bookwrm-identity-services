import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import { VerificationError } from "../email/VerificationChallenge.js";
import type { H1ClientAuthority } from "../identity/H1ClientAuthority.js";
import type { IdentityRegistry } from "../identity/IdentityRegistry.js";
import {
	HAPI_CSRF_COOKIE,
	HAPI_SESSION_COOKIE,
	HapiSessionError,
	type HapiSessionService
} from "../identity/sessions/HapiSessionService.js";
import type { HapiSession } from "../models/HapiSession.js";
import { stagingChallengeFormat, StagingAttestationDenied } from "../identity/verifiedAlias/Base44StagingAttestation.js";
import {
	StagingEnrollmentDenied,
	type AuthenticatedStagingContext,
	type StagingAliasEnrollmentCore,
	type StagingApproval
} from "../identity/verifiedAlias/StagingAliasEnrollmentCore.js";
import { STAGING_ALIAS_ENROLLMENT_PATH } from "../identity/verifiedAlias/StagingAliasRuntimeConfiguration.js";
import { escapeHtml, renderHapiPage } from "../presentation/HapiPagePresentation.js";
import { HAPI_CSRF_HEADER, RECENT_AUTHENTICATION_MAX_AGE_MS } from "./accountAuthenticationMethods.js";

const challenge = z.string().regex(stagingChallengeFormat);
const consent = z.object({ accepted: z.literal(true), email: z.string().max(254), version: z.string().max(64) }).strict();
const emptyBody = z.object({}).strict();
const attestationBody = z.object({ challenge, attestation: z.string().min(1).max(4096), consent }).strict();
const verifyBody = z.object({ challenge, code: z.string().regex(/^\d{6,9}$/), consent }).strict();
const activateBody = z.object({ challenge, consent }).strict();

export type StagingVerifiedAliasRouteDependencies = {
	sessions: Pick<HapiSessionService, "resolveSession" | "verifyCsrfToken" | "isRecentlyAuthenticated">;
	authority: H1ClientAuthority;
	enrollment: Pick<StagingAliasEnrollmentCore, "issueChallenge" | "beginMailboxVerification" | "verifyMailbox" |
		"activate" | "hasActiveAlias" | "getActiveStatus" | "approvedEmail" | "consentVersion">;
	approval: Readonly<StagingApproval>;
	subjects: Pick<IdentityRegistry, "findById">;
	issuer: string;
	enabled: () => boolean;
};

function cookie(request: FastifyRequest, name: string): string | undefined {
	return request.headers.cookie?.split(";").map(value => value.trim())
		.find(value => value.startsWith(`${name}=`))?.slice(name.length + 1) || undefined;
}

const deniedStatus: Record<StagingEnrollmentDenied["code"], number> = {
	context_denied: 403, attestation_mismatch: 403, attestation_replayed: 409,
	challenge_denied: 400, 	consent_required: 400, mailbox_verification_required: 400, alias_already_active: 409
};

function sendFailure(reply: FastifyReply, error: unknown) {
	if (error instanceof StagingEnrollmentDenied) return reply.code(deniedStatus[error.code]).send({ error: error.code });
	if (error instanceof StagingAttestationDenied) return reply.code(400).send({ error: "attestation_rejected", reason: error.code });
	if (error instanceof VerificationError) {
		return reply.code(error.statusCode >= 500 ? 503 : error.statusCode).send({ error: "verification_rejected" });
	}
	throw error;
}

function pageScript(csrf: string, consentVersion: string, email: string): string {
	const literal = (value: string) => JSON.stringify(value).replace(/</g, "\\u003c");
	return `(() => {
	const prefix = ${literal(STAGING_ALIAS_ENROLLMENT_PATH)};
	const csrf = ${literal(csrf)};
	const consentVersion = ${literal(consentVersion)};
	const email = ${literal(email)};
	const $ = id => document.getElementById(id);
	let challenge = null;
	function show(text, isError = false) {
		$("flow-status").textContent = text;
		$("flow-status").classList.toggle("error", isError);
		$("flow-status").classList.toggle("notice", !isError);
	}
	async function post(path, body) {
		const response = await fetch(prefix + path, { method: "POST", credentials: "same-origin",
			headers: { "content-type": "application/json", ${literal(HAPI_CSRF_HEADER)}: csrf }, body: JSON.stringify(body) });
		let result = {};
		try { result = await response.json(); } catch { /* keep browser errors generic */ }
		if (!response.ok) throw new Error(typeof result.error === "string" ? result.error : "request_failed");
		return result;
	}
	const consentBody = () => ({ accepted: $("alias-consent").checked === true, email, version: consentVersion });
	if ($("issue-challenge")) $("issue-challenge").addEventListener("click", async () => {
		const button = $("issue-challenge");
		button.disabled = true;
		try {
			const issued = await post("/challenges", {});
			challenge = issued.challenge;
			$("challenge-value").value = challenge;
			$("attestation-stage").hidden = false;
			show("Sign this challenge in the verified application within two minutes, then paste the signed attestation.");
		} catch (error) { show("Could not issue a challenge: " + error.message, true); button.disabled = false; }
	});
	$("submit-attestation").addEventListener("click", async () => {
		const button = $("submit-attestation");
		button.disabled = true;
		try {
			await post("/attestation", { challenge, attestation: $("attestation-value").value.trim(), consent: consentBody() });
			$("attestation-value").value = "";
			$("verify-stage").hidden = false;
			show("A verification code was sent to the registered application email.");
		} catch (error) { show("Attestation rejected: " + error.message, true); button.disabled = false; }
	});
	$("verify-form").addEventListener("submit", async event => {
		event.preventDefault();
		const submit = event.submitter;
		if (submit) submit.disabled = true;
		try {
			await post("/email/verify", { challenge, code: $("alias-code").value.trim(), consent: consentBody() });
			await post("/activate", { challenge, consent: consentBody() });
			$("verify-stage").hidden = true;
			$("attestation-stage").hidden = true;
			if ($("issue-challenge")) $("issue-challenge").hidden = true;
			if ($("alias-success")) $("alias-success").hidden = false;
			$("alias-state").textContent = "Email verified.";
			show("Email verified. The active state has been refreshed.");
			window.setTimeout(() => window.location.reload(), 250);
		} catch (error) { show("Verification failed: " + error.message, true); if (submit) submit.disabled = false; }
	});
})();`;
}

function renderPage(input: {
	primaryEmail: string;
	aliasEmail: string;
	accountId: string;
	active: boolean;
	expiresAt?: string;
	applicationName: string;
	returnUrl?: string;
	csrf: string;
	consentVersion: string;
}) {
	const activeText = input.active
		? `Email verified${input.expiresAt ? ` — staging expires ${escapeHtml(new Date(input.expiresAt).toUTCString())}` : ""}.`
		: "No verified email is active yet.";
	const returnAction = input.returnUrl
		? `<form><a class="primary" href="${escapeHtml(input.returnUrl)}">Continue to ${escapeHtml(input.applicationName)}</a></form>`
		: `<form><a class="primary" href="/login">Continue to HAPI ID sign-in</a></form>`;
	const success = input.active
		? `<div id="alias-success" class="success-indicator" role="status" aria-live="polite"><strong>Email verified</strong><p>Your HAPI ID is connected to your existing ${escapeHtml(input.applicationName)} account.</p></div><p id="alias-state">${activeText}</p>`
		: `<div id="alias-success" class="success-indicator" role="status" aria-live="polite" hidden><strong>Email verified</strong><p>Your HAPI ID is connected to your existing ${escapeHtml(input.applicationName)} account.</p></div><p id="alias-state" role="status" aria-live="polite">${activeText}</p>`;
	return renderHapiPage({
		title: `Verify ${input.applicationName} email | HAPI ID`,
		heading: input.active ? `Your ${escapeHtml(input.applicationName)} email is verified` : `Verify your ${escapeHtml(input.applicationName)} email`,
		context: `SIGN IN TO ${input.applicationName}`.toUpperCase(),
		oneHapiBlue: true,
		connectSelf: true,
		script: pageScript(input.csrf, input.consentVersion, input.aliasEmail),
		body: `<p>Your HAPI ID: <strong>${escapeHtml(input.primaryEmail)}</strong> <span>Verified</span></p>
<p>Verified application: <strong>${escapeHtml(input.applicationName)}</strong></p>
<p>Verified email: <strong>${escapeHtml(input.aliasEmail)}</strong></p>
${success}
${input.active ? "" : '<button id="issue-challenge" type="button">Start verification</button>'}
<div id="attestation-stage" hidden><label for="challenge-value">HAPI challenge (single use, two minutes)</label>
<input id="challenge-value" type="text" readonly autocomplete="off" spellcheck="false">
<label for="attestation-value">Signed ${escapeHtml(input.applicationName)} staging attestation</label>
<textarea id="attestation-value" rows="4" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false"></textarea>
<label><input id="alias-consent" type="checkbox"> I consent to using the verified email ${escapeHtml(input.aliasEmail)} with ${escapeHtml(input.applicationName)}. My HAPI ID and primary email do not change.</label>
<button id="submit-attestation" type="button">Verify attestation and send code</button></div>
<div id="verify-stage" hidden><form id="verify-form">
<label for="alias-code">HAPI verification code</label><input id="alias-code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6,9}" maxlength="9" required>
<button type="submit">Verify and activate</button></form></div>
${returnAction}
<p id="flow-status" class="notice" role="status" aria-live="polite"></p>`
	});
}

export async function registerStagingVerifiedAliasRoutes(app: FastifyInstance,
	dependencies: StagingVerifiedAliasRouteDependencies): Promise<void> {
	const { sessions, approval } = dependencies;
	const issuerOrigin = new URL(dependencies.issuer).origin;

	type Authorized = {
		context: AuthenticatedStagingContext;
		session: HapiSession;
		primaryEmail: string;
		applicationName: string;
		returnUrl?: string;
	};
	const authenticate = async (request: FastifyRequest, reply: FastifyReply, page: boolean): Promise<Authorized | undefined> => {
		reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer");
		const deny = (status: number, error: string) => {
			if (!page) return reply.code(status).send({ error });
			const expired = status === 401 || status === 428;
			const rendered = renderHapiPage({ title: "HAPI ID | Elite+ staging", heading: "Sign in again to continue",
				body: `<p role="status" aria-live="polite">${escapeHtml(expired
					? "Your HAPI sign-in expired or needs renewal. Return to the application and sign in with HAPI ID again."
					: "This sign-in is not authorized for Elite+ HAPI SSO Staging.")}</p>
<p><a href="${escapeHtml(issuerOrigin)}/login">Sign in again</a></p>`, universal: true });
			return reply.code(status).header("X-Frame-Options", "DENY").header("Content-Security-Policy", rendered.contentSecurityPolicy)
				.type("text/html; charset=utf-8").send(rendered.html);
		};
		if (!dependencies.enabled()) {
			deny(404, "not_found");
			return undefined;
		}
		if (!page && request.headers.origin !== issuerOrigin) {
			deny(403, "origin_rejected");
			return undefined;
		}
		const token = cookie(request, HAPI_SESSION_COOKIE);
		if (!token) {
			deny(401, "authentication_required");
			return undefined;
		}
		try {
			const session = await sessions.resolveSession(token);
			if (session.clientId !== approval.clientId || session.authenticationMethod !== "HAPI_EMAIL" ||
				session.identitySubjectId !== approval.identitySubjectId) {
				deny(403, "session_not_authorized");
				return undefined;
			}
			const csrfHeader = request.headers[HAPI_CSRF_HEADER];
			// State-changing calls accept only the header; the page reads the HttpOnly cookie server-side once.
			sessions.verifyCsrfToken(session, page ? cookie(request, HAPI_CSRF_COOKIE) ?? "" :
				typeof csrfHeader === "string" ? csrfHeader : "");
			if (!sessions.isRecentlyAuthenticated(session, RECENT_AUTHENTICATION_MAX_AGE_MS)) {
				deny(428, "step_up_required");
				return undefined;
			}
			const subject = await dependencies.subjects.findById(session.identitySubjectId);
			if (!subject || subject.id !== approval.identitySubjectId || subject.oidcSubject !== approval.oidcSubject ||
				subject.status !== "ACTIVE" || subject.primaryProvider !== "HAPI_EMAIL" || subject.emailVerified !== true ||
				!subject.email || subject.email !== subject.primaryProviderSubject) {
				deny(403, "subject_not_eligible");
				return undefined;
			}
			const target = await dependencies.authority.clients.findByClientId(approval.clientId);
			const application = target && await dependencies.authority.applications.findById(target.applicationId);
			const tenant = application && await dependencies.authority.tenants.findById(application.tenantId);
			if (!target || !target.clientSecret || target.tokenEndpointAuthMethod === "none" ||
				!["active", "suspended"].includes(target.status) || !application || application.status !== "active" ||
				!application.allowedAuthenticationMethods.includes("HAPI_EMAIL") || !tenant || tenant.status !== "active" ||
				application.id !== approval.applicationId || tenant.id !== approval.tenantId) {
				deny(403, "application_not_authorized");
				return undefined;
			}
			return {
				session, primaryEmail: subject.email,
				context: { clientId: approval.clientId, applicationId: approval.applicationId, tenantId: approval.tenantId,
					identitySubjectId: subject.id, oidcSubject: subject.oidcSubject, sessionId: session.id },
				applicationName: application.name,
				...(target.redirectUris.find(uri => /^https:\/\//i.test(uri.trim()))
					? { returnUrl: target.redirectUris.find(uri => /^https:\/\//i.test(uri.trim())) } : {})
			};
		} catch (error) {
			if (error instanceof HapiSessionError) {
				deny(error.code === "csrf_token_invalid" ? 403 : 401,
					error.code === "csrf_token_invalid" ? "csrf_invalid" : "authentication_required");
				return undefined;
			}
			if (error instanceof VerificationError) {
				deny(403, "application_not_authorized");
				return undefined;
			}
			throw error;
		}
	};
	const body = <T>(schema: z.ZodType<T>, request: FastifyRequest, reply: FastifyReply): T | undefined => {
		const parsed = schema.safeParse(request.body ?? {});
		if (!parsed.success) {
			reply.code(400).send({ error: "invalid_request" });
			return undefined;
		}
		return parsed.data;
	};
	const prefix = STAGING_ALIAS_ENROLLMENT_PATH;
	const routeOptions = { bodyLimit: 8192 };

	app.get(prefix, async (request, reply) => {
		const authorized = await authenticate(request, reply, true);
		if (!authorized) return reply;
		const status = await dependencies.enrollment.getActiveStatus(authorized.context);
		const rendered = renderPage({
			primaryEmail: authorized.primaryEmail,
			aliasEmail: dependencies.enrollment.approvedEmail,
			accountId: approval.externalAccountId,
			active: status.active,
			expiresAt: status.expiresAt,
			applicationName: authorized.applicationName,
			returnUrl: authorized.returnUrl,
			csrf: cookie(request, HAPI_CSRF_COOKIE)!,
			consentVersion: dependencies.enrollment.consentVersion
		});
		return reply.header("X-Frame-Options", "DENY").header("Content-Security-Policy", rendered.contentSecurityPolicy)
			.type("text/html; charset=utf-8").send(rendered.html);
	});

	app.post(`${prefix}/challenges`, routeOptions, async (request, reply) => {
		const authorized = await authenticate(request, reply, false);
		if (!authorized || !body(emptyBody, request, reply)) return reply;
		try {
			const result = await dependencies.enrollment.issueChallenge(authorized.context);
			app.log.info({ event: "VERIFIED_ALIAS_CHALLENGE_ISSUED", clientId: approval.clientId, correlationId: request.id }, "Verified alias challenge issued");
			return { challenge: result, expiresInSeconds: 120 };
		} catch (error) {
			app.log.warn({ event: "VERIFIED_ALIAS_CHALLENGE_FAILED", clientId: approval.clientId, correlationId: request.id }, "Verified alias challenge failed");
			return sendFailure(reply, error);
		}
	});

	app.post(`${prefix}/attestation`, routeOptions, async (request, reply) => {
		const authorized = await authenticate(request, reply, false);
		if (!authorized) return reply;
		const input = body(attestationBody, request, reply);
		if (!input) return reply;
		try {
			const started = await dependencies.enrollment.beginMailboxVerification(authorized.context, input.attestation, input.consent);
			return { codeSent: true, email: started.email };
		} catch (error) { return sendFailure(reply, error); }
	});

	app.post(`${prefix}/email/verify`, routeOptions, async (request, reply) => {
		const authorized = await authenticate(request, reply, false);
		if (!authorized) return reply;
		const input = body(verifyBody, request, reply);
		if (!input) return reply;
		try {
			await dependencies.enrollment.verifyMailbox(authorized.context, input.challenge, input.code, input.consent);
			return { verified: true };
		} catch (error) { return sendFailure(reply, error); }
	});

	app.post(`${prefix}/activate`, routeOptions, async (request, reply) => {
		const authorized = await authenticate(request, reply, false);
		if (!authorized) return reply;
		const input = body(activateBody, request, reply);
		if (!input) return reply;
		try {
			await dependencies.enrollment.activate(authorized.context, input.challenge, input.consent);
			app.log.info({ event: "VERIFIED_ALIAS_ACTIVATED", clientId: approval.clientId, correlationId: request.id }, "Verified alias activated");
			return { active: true };
		} catch (error) {
			app.log.warn({ event: "VERIFIED_ALIAS_ACTIVATION_FAILED", clientId: approval.clientId, correlationId: request.id }, "Verified alias activation failed");
			return sendFailure(reply, error);
		}
	});
}
