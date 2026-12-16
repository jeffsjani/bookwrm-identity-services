import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { createHmac, randomUUID } from "node:crypto";
import { z } from "zod";

import { featureFlags } from "../config/FeatureFlagService.js";
import { HAPI_PRODUCTION_ISSUER } from "../config/IssuerPolicy.js";
import type { InteractiveEmailAuthentication } from "../authentication/InteractiveEmailAuthentication.js";
import { EmailAuthenticationError } from "../authentication/email/EmailAuthenticationTypes.js";
import { VerificationError } from "../email/VerificationChallenge.js";
import {
		identityFederationService,
		type IdentityFederationService
} from "../identity/IdentityFederationService.js";
import {
		ApplicationAccountLinkCeremony,
		ApplicationAccountLinkError,
		APPLICATION_OWNERSHIP_PROOF_AUDIENCE
} from "../identity/ApplicationAccountLinkCeremony.js";
import type { FederatedAuthorizationService } from "../identity/federation/FederatedAuthorizationService.js";
import type { FederatedIdentityTokenVerifier, VerifiedFederatedIdentity } from "../identity/federation/FederatedIdentityTypes.js";
import { FederationTransactionStore, type FederationTransaction } from "../identity/federation/FederationTransactionStore.js";
import {
		HAPI_CSRF_COOKIE,
		HAPI_SESSION_COOKIE,
		HapiSessionError,
		HapiSessionService
} from "../identity/sessions/HapiSessionService.js";
import type { HapiSession } from "../models/HapiSession.js";
import type { ExternalIdentityProvider, IdentityAuthenticationMethod } from "../models/ExternalIdentity.js";
import { OwnershipBridgeUnavailable } from "../identity/ownershipProof/Base44OwnershipProofBridge.js";
import type { ElitePlusOwnershipPilotScope } from "../identity/ownershipProof/ElitePlusOwnershipProofComposition.js";
import { OIDCRateLimiter } from "../oidc/infrastructure/OIDCRateLimiter.js";
import { RefreshTokenRotationService } from "../oidc/refresh/RefreshTokenRotationService.js";
import { alert, csrfField, escapeHtml, renderHapiPage } from "../presentation/HapiPagePresentation.js";
import { constantTimeStringEqual } from "../security/ServiceAuthentication.js";

// V2-C design §2.6: sensitive account-linking changes require authentication within this window.
export const RECENT_AUTHENTICATION_MAX_AGE_MS = 600_000;
export const HAPI_CSRF_HEADER = "x-hapi-csrf";

export type AccountAuthenticationMethodsDependencies = {
		sessions?: HapiSessionService;
		sessionsProvider?: () => HapiSessionService;
		federation?: IdentityFederationService;
		transactions?: FederationTransactionStore;
		transactionsProvider?: () => FederationTransactionStore;
		// Server-side provider verifiers; a provider without a verifier cannot be linked.
		verifiers?: Partial<Record<ExternalIdentityProvider, FederatedIdentityTokenVerifier>>;
		// Optional provider authorization integrations used to describe the authorization request a
		// client must launch (client id, redirect URI, scope). Verification never depends on these.
		authorization?: Partial<Record<ExternalIdentityProvider, FederatedAuthorizationService>>;
		googleAuthorization?: () => FederatedAuthorizationService | null;
		appleAuthorization?: () => FederatedAuthorizationService | null;
		googleVerifier?: () => FederatedIdentityTokenVerifier | null;
		appleVerifier?: () => FederatedIdentityTokenVerifier | null;
		appleVerifiedAccountIdentity?: (identitySubjectId: string) =>
				Promise<{ email?: string; emailVerified?: boolean; oidcSubject?: string } | undefined>;
		interactiveEmail?: () => InteractiveEmailAuthentication | undefined;
		rateLimiter?: OIDCRateLimiter;
		refreshRotation?: RefreshTokenRotationService;
		applicationAccountLinkCeremony?: ApplicationAccountLinkCeremony;
		elitePlusOwnershipPilot?: ElitePlusOwnershipPilotScope;
};

type ResolvedDependencies = Required<Pick<AccountAuthenticationMethodsDependencies,
		"sessions" | "federation" | "transactions" | "rateLimiter" | "refreshRotation">> & {
		verifiers: Partial<Record<ExternalIdentityProvider, FederatedIdentityTokenVerifier>>;
		authorization: Partial<Record<ExternalIdentityProvider, FederatedAuthorizationService>>;
		applicationAccountLinkCeremony?: ApplicationAccountLinkCeremony;
};

function readSessionCookie(request: FastifyRequest): string | undefined {
		return request.headers.cookie?.split(";").map(value => value.trim())
				.find(value => value.startsWith(`${HAPI_SESSION_COOKIE}=`))?.slice(HAPI_SESSION_COOKIE.length + 1) || undefined;
}

function readCsrfCookie(request: FastifyRequest): string {
		return request.headers.cookie?.split(";").map(value => value.trim())
				.find(value => value.startsWith(`${HAPI_CSRF_COOKIE}=`))?.slice(HAPI_CSRF_COOKIE.length + 1) ?? "";
}

function methodsView(methods: IdentityAuthenticationMethod[]) {
		const active = methods.filter((method) => method.status !== "revoked");
		const canUnlink: Record<string, boolean> = {};
		for (const method of active) {
				// Advisory only -- the repository re-enforces last-method protection transactionally.
				canUnlink[method.id] = !method.derived && active.length > 1;
		}
		return {
				methods: active.map((method) => ({
						id: method.id,
						type: method.methodType,
						status: method.status,
						...(method.derived ? { derived: true } : {}),
						...(method.externalIdentityId !== undefined ? { externalIdentityId: method.externalIdentityId } : {}),
						...(method.createdAt !== undefined ? { linkedAt: method.createdAt } : {}),
						...(method.lastUsedAt !== undefined ? { lastAuthenticatedAt: method.lastUsedAt } : {})
				})),
				canUnlink
		};
}

// HAPI ID V2-D: the authenticated account-linking API specified and certified in the V2-C Phase 4
// design document. Same-origin browser/native API -- NOT an OAuth surface. Non-negotiable
// invariants enforced here:
//   1. every endpoint requires a valid, non-stale HAPI session (__Host-hapi_sid);
//   2. every state-changing request verifies a session-bound CSRF token;
//   3. start/complete/unlink require RECENT authentication (step-up window);
//   4. the browser NEVER supplies trusted provider or application account identifiers -- provider
//      tokens and application ownership proofs are verified against server-side transactions;
//   5. linking/unlinking and audit are atomic in the V2-B repository; matching emails never link.
// Only the two application-link endpoints can opt into the separate Elite+ pilot scope.
export async function registerAccountAuthenticationMethodRoutes(
		app: FastifyInstance,
		dependencies: AccountAuthenticationMethodsDependencies = {}
): Promise<(request: FastifyRequest, reply: FastifyReply, transaction: FederationTransaction,
		verified: VerifiedFederatedIdentity) => Promise<FastifyReply>> {
		let resolved: ResolvedDependencies | undefined;
		const deps = (): ResolvedDependencies => {
				if (!resolved) {
						resolved = {
								sessions: dependencies.sessions ?? dependencies.sessionsProvider?.() ?? new HapiSessionService(),
								federation: dependencies.federation ?? identityFederationService,
								transactions: dependencies.transactions ?? dependencies.transactionsProvider?.() ?? new FederationTransactionStore(),
								verifiers: dependencies.verifiers ?? {},
								authorization: dependencies.authorization ?? {},
								rateLimiter: dependencies.rateLimiter ?? new OIDCRateLimiter(),
								refreshRotation: dependencies.refreshRotation ?? new RefreshTokenRotationService(),
								...(dependencies.applicationAccountLinkCeremony
										? { applicationAccountLinkCeremony: dependencies.applicationAccountLinkCeremony } : {})
						};
				}
				return resolved;
		};

		const enabled = () => featureFlags.isAccountLinkingApiEnabled();
		const verifierFor = (provider: ExternalIdentityProvider) =>
				(provider === "GOOGLE" ? dependencies.googleVerifier?.() : provider === "APPLE"
						? dependencies.appleVerifier?.() : undefined) ?? deps().verifiers[provider];
		const authorizationFor = (provider: ExternalIdentityProvider) =>
				(provider === "GOOGLE" ? dependencies.googleAuthorization?.() : provider === "APPLE"
						? dependencies.appleAuthorization?.() : undefined) ?? deps().authorization[provider];
		const appleAccountAllowed = async (session: Pick<HapiSession, "identitySubjectId" | "clientId">) => {
				if (!featureFlags.isAppleLinkOnlyClient(session.clientId ?? "")) return true;
				const account = await dependencies.appleVerifiedAccountIdentity?.(session.identitySubjectId);
				return account?.emailVerified === true
						&& featureFlags.isAppleLinkAllowedEmail(account.email)
						&& featureFlags.isAppleLinkAllowedSubject(account.oidcSubject);
		};

		type AuthenticatedContext = { session: HapiSession };

		// Shared guard: flag, session, rate limits, CSRF (mutations), recent authentication.
		const authenticate = async (request: FastifyRequest, reply: FastifyReply,
				options: { mutation: boolean; stepUp: boolean; csrf?: string; applicationLink?: boolean }): Promise<AuthenticatedContext | null> => {
				const pilot = options.applicationLink ? dependencies.elitePlusOwnershipPilot : undefined;
				if (!pilot && !enabled()) {
						reply.code(404).send({ error: "not_found" });
						return null;
				}
				if (pilot && request.headers.origin !== HAPI_PRODUCTION_ISSUER) {
						reply.code(403).send({ error: "invalid_origin" });
						return null;
				}
				const token = readSessionCookie(request);
				if (!token) {
						reply.code(401).send({ error: "authentication_required" });
						return null;
				}
				let session: HapiSession;
				try {
						session = await deps().sessions.resolveSession(token);
				} catch (error) {
						if (error instanceof HapiSessionError) {
								// Stale or foreign sessions fail closed before any state can change.
								reply.code(401).send({ error: error.code === "session_not_found"
										? "authentication_required" : "stale_session" });
								return null;
						}
						throw error;
				}
				if (pilot && (session.identitySubjectId !== pilot.identitySubjectId ||
						session.clientId !== pilot.clientId || session.authenticationMethod !== "HAPI_EMAIL")) {
						reply.code(403).send({ error: "application_not_authorized" });
						return null;
				}
				try {
						await deps().rateLimiter.assertWithinLimits({
								ip: request.ip, clientId: "hapi-account-linking", userId: session.identitySubjectId });
				} catch (error) {
						if (typeof (error as { statusCode?: unknown })?.statusCode === "number"
								&& (error as { statusCode: number }).statusCode === 429) {
								reply.code(429).send({ error: "rate_limited" });
								return null;
						}
						throw error;
				}
				if (options.mutation) {
						const presented = pilot ? readCsrfCookie(request) : options.csrf ?? request.headers[HAPI_CSRF_HEADER];
						try {
								deps().sessions.verifyCsrfToken(session, typeof presented === "string" ? presented : "");
						} catch {
								reply.code(403).send({ error: "csrf_invalid" });
								return null;
						}
				}
				if (options.stepUp && !deps().sessions.isRecentlyAuthenticated(session, RECENT_AUTHENTICATION_MAX_AGE_MS)) {
						reply.code(428).send({ error: "step_up_required", maxAgeSeconds: RECENT_AUTHENTICATION_MAX_AGE_MS / 1000 });
						return null;
				}
				return { session };
		};

		const listResponse = async (session: HapiSession) => {
				const methods = await deps().federation.listAuthenticationMethods(session.identitySubjectId);
				return {
						...methodsView(methods),
						recentAuthentication: {
								satisfied: deps().sessions.isRecentlyAuthenticated(session, RECENT_AUTHENTICATION_MAX_AGE_MS),
								authTime: session.authenticatedAt,
								maxAgeSeconds: RECENT_AUTHENTICATION_MAX_AGE_MS / 1000
						}
				};
		};

		const linkVerified = async (session: Pick<HapiSession, "identitySubjectId" | "clientId">,
				verified: VerifiedFederatedIdentity, reply: FastifyReply,
				rejectDuplicate = false) => {
				if (verified.provider === "APPLE"
						&& !await appleAccountAllowed(session)) {
						reply.code(403).send({ error: "apple_link_not_allowed" });
						return false;
				}
				const result = await deps().federation.linkExternalIdentity({
						identitySubjectId: session.identitySubjectId,
						provider: verified.provider,
						providerIssuer: verified.providerIssuer,
						providerSubject: verified.providerSubject,
						providerClientContext: verified.audience,
						evidenceReference: verified.evidenceReference,
						correlationId: randomUUID()
				});
				switch (result.status) {
						case "linked":
								return true;
						case "already_linked":
								if (!rejectDuplicate) return true;
								reply.code(409).send({ error: "provider_already_linked" });
								return false;
						case "conflict":
								reply.code(409).send({ error: result.reason === "subject_provider_already_linked"
										? "provider_already_linked" : "provider_identity_in_use" });
								return false;
						default:
								reply.code(403).send({ error: "subject_not_eligible" });
								return false;
				}
		};

		const startLink = async (session: HapiSession, provider: ExternalIdentityProvider, reply: FastifyReply) => {
				if (!verifierFor(provider)) {
						reply.code(404).send({ error: "linking_disabled" });
						return null;
				}
				const methods = await deps().federation.listAuthenticationMethods(session.identitySubjectId);
				if (methods.some((method) => method.methodType === provider && method.status !== "revoked")) {
						reply.code(409).send({ error: "provider_already_linked" });
						return null;
				}
				return deps().transactions.create({
						purpose: "link", provider, identitySubjectId: session.identitySubjectId, sessionId: session.id
				});
		};

		app.get("/account/sign-in-methods", async (request, reply) => {
				if (!featureFlags.isPersistentSessionsEnabled()) return reply.code(404).send({ error: "not_found" });
				const context = await authenticate(request, reply, { mutation: true, stepUp: false, csrf: readCsrfCookie(request) });
				if (!context) return reply;
				const csrf = readCsrfCookie(request);
				const { methods, canUnlink, recentAuthentication } = await listResponse(context.session);
				const available = featureFlags.isGoogleFederationEnabled()
						&& Boolean(authorizationFor("GOOGLE") && verifierFor("GOOGLE"));
				const appleAvailable = await appleAccountAllowed(context.session) && featureFlags.isAppleFederationEnabled()
						&& Boolean(authorizationFor("APPLE") && verifierFor("APPLE"));
				const google = methods.find(method => method.type === "GOOGLE");
				const apple = methods.find(method => method.type === "APPLE");
				const methodMarkup = (provider: "APPLE" | "GOOGLE", method: typeof google, isAvailable: boolean) => {
						const name = provider === "APPLE" ? "Apple" : "Google";
						const statusId = provider === "GOOGLE" ? "disconnect-status" : "disconnect-apple-status";
						if (method) {
								return `<p>${name} is connected to this HAPI ID.</p>` +
										(method.externalIdentityId && canUnlink[method.id]
												? `<form id="disconnect-${provider.toLowerCase()}" data-id="${escapeHtml(method.externalIdentityId)}">${csrfField(csrf)}<button type="submit" class="secondary">Disconnect ${name}</button></form><p id="${statusId}" role="status" aria-live="polite"></p>`
												: `<p>${name} cannot be disconnected because it is your last sign-in method.</p>`);
						}
						return isAvailable
								? `<form method="post" action="/account/sign-in-methods/${provider.toLowerCase()}">${csrfField(csrf)}<button type="submit">Connect ${name}</button></form>`
								: `<p>${name} connection is unavailable.</p>`;
				};
				const body = `<p>Your sign-in methods:</p><ul>${methods.map(method =>
						`<li>${escapeHtml(method.type === "HAPI_EMAIL" ? "Email OTP" : method.type)}</li>`).join("")}</ul>` +
						(!recentAuthentication.satisfied ? '<p>Sign in again before changing your sign-in methods.</p><p><a href="/account/sign-in-methods/reauthenticate">Reauthenticate</a></p>' :
						methodMarkup("GOOGLE", google, available) + methodMarkup("APPLE", apple, appleAvailable));
				const disconnectable = [
						...(google && canUnlink[google.id] && google.externalIdentityId ? [{ provider: "GOOGLE" as const, name: "Google" }] : []),
						...(apple && canUnlink[apple.id] && apple.externalIdentityId ? [{ provider: "APPLE" as const, name: "Apple" }] : [])
				];
				const script = disconnectable.length ? `
(() => {
		${disconnectable.map(({ provider, name }) => `
		const form${provider} = document.getElementById("disconnect-${provider.toLowerCase()}");
		const status${provider} = document.getElementById("${provider === "GOOGLE" ? "disconnect-status" : "disconnect-apple-status"}");
		form${provider}.addEventListener("submit", async (event) => {
				event.preventDefault();
				if (!window.confirm("Disconnect ${name}? You will no longer be able to sign in with ${name}.")) return;
				const button = form${provider}.querySelector("button");
				button.disabled = true;
				try {
						const response = await fetch("/account/authentication-methods/" + encodeURIComponent(form${provider}.dataset.id), {
								method: "DELETE", headers: { "x-hapi-csrf": form${provider}.querySelector('input[name="csrf"]').value }
						});
						if (response.status === 428) { window.location.assign("/account/sign-in-methods/reauthenticate"); return; }
						if (!response.ok) {
								status${provider}.textContent = response.status === 409 ? "${name} cannot be disconnected because it is your last sign-in method." : "${name} could not be disconnected. Please try again.";
								button.disabled = false;
								return;
						}
						window.location.assign("/account/sign-in-methods");
				} catch {
						status${provider}.textContent = "${name} could not be disconnected. Please try again.";
						button.disabled = false;
				}
		});
		`).join("")}
})();` : undefined;
				const page = renderHapiPage({ title: "Manage Sign-In Methods", heading: "Manage Sign-In Methods", body,
						script, connectSelf: Boolean(script) });
				return reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer")
						.header("X-Frame-Options", "DENY").header("Content-Security-Policy",
								`${page.contentSecurityPolicy}; form-action 'self' https://accounts.google.com https://appleid.apple.com`)
						.type("text/html; charset=utf-8").send(page.html);
		});

		const reauthenticationPage = (reply: FastifyReply, csrf: string, options: {
				challengeId?: string; proof?: string; error?: string; status?: number
		} = {}) => {
				const body = options.challengeId && options.proof
						? `<p>Enter the code sent to your email address.</p><form method="post" action="/account/sign-in-methods/reauthenticate/code">${csrfField(csrf)}<input type="hidden" name="challenge" value="${escapeHtml(options.challengeId)}"><input type="hidden" name="proof" value="${escapeHtml(options.proof)}"><label for="code">Verification code</label><input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="9" required><button type="submit">Verify</button></form><p><a href="/account/sign-in-methods/reauthenticate">Start again</a></p>`
						: `<p>Verify the email address you use to sign in to this HAPI ID.</p><form method="post" action="/account/sign-in-methods/reauthenticate">${csrfField(csrf)}<label for="email">Email address</label><input id="email" name="email" type="email" maxlength="320" autocomplete="email" required><button type="submit">Send code</button></form>`;
				const page = renderHapiPage({ title: "Reauthenticate", heading: "Reauthenticate",
						oneHapiBlue: featureFlags.isOneHapiBlueUiEnabled(),
						universal: featureFlags.isMagicalLoginUiEnabled(), body:
						`${alert(options.error)}${body}<p><a href="/account/sign-in-methods">Back to sign-in methods</a></p>`, formActionSelf: true });
				return reply.code(options.status ?? 200).header("Cache-Control", "no-store")
						.header("Referrer-Policy", "no-referrer").header("X-Frame-Options", "DENY")
						.header("Content-Security-Policy", page.contentSecurityPolicy)
						.type("text/html; charset=utf-8").send(page.html);
		};
		const challengeProof = (sessionToken: string, challengeId: string) =>
				createHmac("sha256", sessionToken).update(challengeId).digest("base64url");
		const reauthenticationContext = async (request: FastifyRequest, reply: FastifyReply, csrf: string) => {
				if (!featureFlags.isPersistentSessionsEnabled()) {
						reply.code(404).send({ error: "not_found" });
						return null;
				}
				const context = await authenticate(request, reply, { mutation: true, stepUp: false, csrf });
				if (!context) return null;
				const interactive = dependencies.interactiveEmail?.();
				const clientId = context.session.clientId;
				if (!interactive || !clientId) {
						reply.code(503).send({ error: "reauthentication_unavailable" });
						return null;
				}
				try {
						const authority = await interactive.authority(clientId);
						return { ...context, interactive, authority, clientId, sessionToken: readSessionCookie(request)! };
				} catch (error) {
						if (!(error instanceof VerificationError)) throw error;
						reply.code(403).send({ error: "reauthentication_unavailable" });
						return null;
				}
		};
		app.get("/account/sign-in-methods/reauthenticate", async (request, reply) => {
				const csrf = readCsrfCookie(request);
				const context = await reauthenticationContext(request, reply, csrf);
				if (!context) return reply;
				return reauthenticationPage(reply, csrf);
		});
		app.post("/account/sign-in-methods/reauthenticate", { bodyLimit: 4096 }, async (request, reply) => {
				const body = (request.body ?? {}) as Record<string, unknown>;
				const csrf = typeof body.csrf === "string" ? body.csrf : "";
				const context = await reauthenticationContext(request, reply, csrf);
				if (!context) return reply;
				const email = z.string().email().max(320).safeParse(body.email);
				if (!email.success) return reauthenticationPage(reply, csrf, { status: 400, error: "Enter a valid email address." });
				try {
						const started = await context.interactive.start(context.authority, email.data, { authenticationOnly: true });
						if (started.mode !== "AUTHENTICATION") throw new EmailAuthenticationError();
						return reauthenticationPage(reply, csrf, { challengeId: started.challengeId,
								proof: challengeProof(context.sessionToken, started.challengeId) });
				} catch (error) {
						if (!(error instanceof VerificationError) && !(error instanceof EmailAuthenticationError)) throw error;
						return reauthenticationPage(reply, csrf, { status: error.statusCode === 429 ? 429 : 400,
								error: "Unable to send a code. Check your email address and try again." });
				}
		});
		app.post("/account/sign-in-methods/reauthenticate/code", { bodyLimit: 4096 }, async (request, reply) => {
				const body = (request.body ?? {}) as Record<string, unknown>;
				const csrf = typeof body.csrf === "string" ? body.csrf : "";
				const context = await reauthenticationContext(request, reply, csrf);
				if (!context) return reply;
				const challengeId = typeof body.challenge === "string" ? body.challenge : "";
				const proof = typeof body.proof === "string" ? body.proof : "";
				if (!challengeId || !constantTimeStringEqual(proof, challengeProof(context.sessionToken, challengeId))) {
						return reply.code(400).send({ error: "invalid_challenge" });
				}
				const code = typeof body.code === "string" && body.code.length <= 128 ? body.code.trim() : "";
				try {
						const result = await context.interactive.verify(context.authority, challengeId, code, "AUTHENTICATION");
						if (result.mode !== "AUTHENTICATION") throw new EmailAuthenticationError();
						const principal = await context.interactive.consumeResult(context.authority, result.authenticationResult);
						if (principal.id !== context.session.identitySubjectId) throw new EmailAuthenticationError();
						const session = await deps().sessions.resolveSession(context.sessionToken, { touch: false });
						if (session.id !== context.session.id) throw new EmailAuthenticationError();
						const established = await deps().sessions.establishSession({
								identitySubjectId: principal.id, authenticationMethod: "HAPI_EMAIL",
								clientId: context.clientId, authenticatedAt: principal.authenticatedAt,
								supersedesSessionToken: context.sessionToken
						});
						return reply.header("Set-Cookie", [established.setCookie, established.csrfCookie])
								.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer")
								.redirect("/account/sign-in-methods", 303);
				} catch (error) {
						if (!(error instanceof VerificationError) && !(error instanceof EmailAuthenticationError)
								&& !(error instanceof HapiSessionError)) throw error;
						return reauthenticationPage(reply, csrf, { challengeId, proof,
								status: !(error instanceof HapiSessionError) && error.statusCode === 429 ? 429 : 400,
								error: "Verification failed. Use the email address for this HAPI ID and try again." });
				}
		});

		app.post("/account/sign-in-methods/google", { bodyLimit: 4096 }, async (request, reply) => {
				if (!featureFlags.isPersistentSessionsEnabled() || !featureFlags.isGoogleFederationEnabled()) {
						return reply.code(404).send({ error: "not_found" });
				}
				const body = (request.body ?? {}) as Record<string, unknown>;
				const context = await authenticate(request, reply, { mutation: true, stepUp: true,
						csrf: typeof body.csrf === "string" ? body.csrf : "" });
				if (!context) return reply;
				const authorization = authorizationFor("GOOGLE");
				if (!authorization) return reply.code(404).send({ error: "linking_disabled" });
				const transaction = await startLink(context.session, "GOOGLE", reply);
				if (!transaction) return reply;
				return reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer")
						.redirect(authorization.buildAuthorizationUrl(transaction), 303);
		});

		app.post("/account/sign-in-methods/apple", { bodyLimit: 4096 }, async (request, reply) => {
				if (!enabled() || !featureFlags.isPersistentSessionsEnabled() || !featureFlags.isAppleFederationEnabled()) {
						return reply.code(404).send({ error: "not_found" });
				}
				const body = (request.body ?? {}) as Record<string, unknown>;
				const context = await authenticate(request, reply, { mutation: true, stepUp: true,
						csrf: typeof body.csrf === "string" ? body.csrf : "" });
				if (!context) return reply;
				if (!await appleAccountAllowed(context.session)) return reply.code(403).send({ error: "apple_link_not_allowed" });
				const authorization = authorizationFor("APPLE");
				if (!authorization || !verifierFor("APPLE")) return reply.code(404).send({ error: "linking_disabled" });
				const transaction = await startLink(context.session, "APPLE", reply);
				if (!transaction) return reply;
				return reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer")
						.redirect(authorization.buildAuthorizationUrl(transaction), 303);
		});

		app.get("/account/authentication-methods", async (request, reply) => {
				const context = await authenticate(request, reply, { mutation: false, stepUp: false });
				if (!context) return reply;
				return listResponse(context.session);
		});

		app.post("/account/authentication-methods/link", { bodyLimit: 4096 }, async (request, reply) => {
				const context = await authenticate(request, reply, { mutation: true, stepUp: true });
				if (!context) return reply;
				const body = (request.body ?? {}) as Record<string, unknown>;
				const provider = body.provider;
				if (provider !== "APPLE" && provider !== "GOOGLE") {
						return reply.code(400).send({ error: "invalid_provider" });
				}
				// Linking a provider requires its server-side verifier to exist; a provider that is not
				// configured for verification is indistinguishable from a disabled surface.
				// Single-use, short-TTL linking transaction bound to this exact subject AND session;
				// state and nonce are server-generated and never influenced by the client.
				const transaction = await startLink(context.session, provider, reply);
				if (!transaction) return reply;
				const authorization = authorizationFor(provider);
				return {
						transactionId: transaction.id,
						nonce: transaction.nonce,
						expiresAt: new Date(transaction.expiresAt).toISOString(),
						authorizationParameters: {
								provider,
								...(authorization ? {
										clientId: authorization.clientId,
										redirectUri: authorization.redirectUri,
										scope: authorization.scope
								} : {})
						}
				};
		});

		app.post("/account/authentication-methods/link/complete", { bodyLimit: 65536 }, async (request, reply) => {
				const context = await authenticate(request, reply, { mutation: true, stepUp: true });
				if (!context) return reply;
				const body = (request.body ?? {}) as Record<string, unknown>;
				const transactionId = typeof body.transactionId === "string" ? body.transactionId : "";
				const identityToken = typeof body.identityToken === "string" ? body.identityToken : "";
				if (!transactionId || !identityToken) {
						return reply.code(400).send({ error: "invalid_request" });
				}
				// One-time consumption; the transaction must belong to THIS subject and THIS session.
				// A transaction minted under a different (possibly hijacked or stale) session is
				// unusable here even with a valid provider token.
				const transaction = await deps().transactions.consumeById(transactionId);
				if (!transaction || transaction.purpose !== "link"
						|| transaction.identitySubjectId !== context.session.identitySubjectId
						|| transaction.sessionId !== context.session.id) {
						return reply.code(400).send({ error: "invalid_transaction" });
				}
				const verifier = verifierFor(transaction.provider);
				if (!verifier) {
						return reply.code(404).send({ error: "linking_disabled" });
				}
				let verified;
				try {
						// Full server-side verification: JWKS signature, exact issuer, registered audience,
						// expiry, and the TRANSACTION's nonce. The response never echoes claim details.
						verified = await verifier.verify(identityToken, { nonce: transaction.nonce });
				} catch {
						return reply.code(400).send({ error: "provider_verification_failed" });
				}
				if (verified.provider !== transaction.provider) {
						return reply.code(400).send({ error: "provider_verification_failed" });
				}
				if (!await linkVerified(context.session, verified, reply)) return reply;
				return listResponse(context.session);
		});

		app.delete("/account/authentication-methods/:externalIdentityId", async (request, reply) => {
				const context = await authenticate(request, reply, { mutation: true, stepUp: true });
				if (!context) return reply;
				const externalIdentityId = (request.params as { externalIdentityId?: string }).externalIdentityId ?? "";
				const identities = await deps().federation.listExternalIdentities(context.session.identitySubjectId);
				const target = identities.find((identity) => identity.id === externalIdentityId && identity.status === "linked");
				const result = await deps().federation.unlinkExternalIdentity({
						identitySubjectId: context.session.identitySubjectId,
						externalIdentityId,
						correlationId: randomUUID()
				});
				if (result.status === "rejected") {
						// not_found also covers another subject's identity id: no existence oracle.
						return result.reason === "last_method"
								? reply.code(409).send({ error: "last_method" })
								: reply.code(404).send({ error: "not_found" });
				}
				// Revoke the sessions (and their cascading refresh-token families) that were
				// established through the just-unlinked provider, except the current session's method
				// cannot be the unlinked provider anyway if it remains usable.
				if (target) {
						const sessions = await deps().sessions.listSessions(context.session.identitySubjectId);
						for (const session of sessions) {
								if (session.status === "active" && session.authenticationMethod === target.provider
										&& session.id !== context.session.id) {
										await deps().sessions.revokeSession(context.session.identitySubjectId, session.id, "method_unlinked");
										await deps().refreshRotation.revokeBySession(session.id, "session_revoked");
								}
						}
				}
				return listResponse(context.session);
		});

		app.post("/account/application-links/start", { bodyLimit: 4096 }, async (request, reply) => {
				reply.header("Cache-Control", "no-store");
				const context = await authenticate(request, reply, { mutation: true, stepUp: true, applicationLink: true });
				if (!context) return reply;
				const ceremony = deps().applicationAccountLinkCeremony;
				if (!ceremony) {
						return reply.code(404).send({ error: "application_linking_unavailable" });
				}
				const body = (request.body ?? {}) as Record<string, unknown>;
				if (body.consent !== true || typeof body.applicationId !== "string" ||
						!body.applicationId.trim() || typeof body.clientId !== "string" || !body.clientId.trim()) {
						return reply.code(400).send({ error: "invalid_request" });
				}
				try {
						const transaction = await ceremony.start({
								identitySubjectId: context.session.identitySubjectId,
								sessionId: context.session.id,
								authenticationMethod: context.session.authenticationMethod,
								applicationId: body.applicationId,
								clientId: body.clientId,
								consent: true
						});
						return {
								transactionId: transaction.id,
								nonce: transaction.nonce,
								hapiSubject: transaction.identitySubjectId,
								applicationId: transaction.applicationId,
								clientId: transaction.clientId,
								audience: APPLICATION_OWNERSHIP_PROOF_AUDIENCE,
								expiresAt: new Date(transaction.expiresAt).toISOString()
						};
				} catch (error) {
						if (error instanceof ApplicationAccountLinkError &&
								error.code === "APPLICATION_UNAUTHORIZED") {
								return reply.code(403).send({ error: "application_not_authorized" });
						}
						throw error;
				}
		});

		app.post("/account/application-links/complete", { bodyLimit: 12288 }, async (request, reply) => {
				reply.header("Cache-Control", "no-store");
				const context = await authenticate(request, reply, { mutation: true, stepUp: true, applicationLink: true });
				if (!context) return reply;
				const ceremony = deps().applicationAccountLinkCeremony;
				if (!ceremony) {
						return reply.code(404).send({ error: "application_linking_unavailable" });
				}
				const body = (request.body ?? {}) as Record<string, unknown>;
				if (typeof body.transactionId !== "string" || typeof body.ownershipProof !== "string" ||
						!body.transactionId || body.ownershipProof.length < 1 || body.ownershipProof.length > 8192) {
						return reply.code(400).send({ error: "invalid_request" });
				}
				try {
						const result = await ceremony.complete({
								identitySubjectId: context.session.identitySubjectId,
								sessionId: context.session.id,
								authenticationMethod: context.session.authenticationMethod,
								transactionId: body.transactionId,
								ownershipProof: body.ownershipProof
						});
						return { link: result.link, created: result.created };
				} catch (error) {
						if (error instanceof OwnershipBridgeUnavailable) {
								return reply.code(503).send({ error: "ownership_proof_service_unavailable" });
						}
						if (error instanceof ApplicationAccountLinkError) {
								switch (error.code) {
										case "INVALID_TRANSACTION":
												return reply.code(400).send({ error: "invalid_transaction" });
										case "PROOF_REJECTED":
												return reply.code(400).send({ error: "ownership_proof_rejected" });
										case "APPLICATION_UNAUTHORIZED":
												return reply.code(403).send({ error: "application_not_authorized" });
										case "LINK_CONFLICT":
												return reply.code(409).send({ error: "account_link_conflict" });
								}
						}
						throw error;
				}
		});
		return async (request, reply, transaction, verified) => {
				const provider = transaction.provider;
				if (!enabled() || !featureFlags.isPersistentSessionsEnabled()
						|| (provider === "GOOGLE" ? !featureFlags.isGoogleFederationEnabled()
								: provider === "APPLE" ? !featureFlags.isAppleFederationEnabled() : true)) {
						return reply.code(404).send({ error: "not_found" });
				}
				if (transaction.purpose !== "link" || verified.provider !== provider
						|| !transaction.sessionId || !transaction.identitySubjectId) {
						return reply.code(400).send({ error: "invalid_transaction" });
				}
				if (provider === "GOOGLE") {
						const context = await authenticate(request, reply, {
								mutation: true, stepUp: true, csrf: readCsrfCookie(request) });
						if (!context) return reply;
						if (transaction.sessionId !== context.session.id
								|| transaction.identitySubjectId !== context.session.identitySubjectId) {
								return reply.code(400).send({ error: "invalid_transaction" });
						}
						if (!await linkVerified(context.session, verified, reply, true)) return reply;
				} else {
						// Apple form_post is cross-site, so SameSite=Lax session/CSRF cookies are
						// intentionally absent. The single-use state consumes a session-bound link
						// transaction; revalidate that exact session and its recent-auth window here.
						const session = (await deps().sessions.listActiveSessions(transaction.identitySubjectId))
								.find((candidate) => candidate.id === transaction.sessionId);
						const authenticatedAt = Date.parse(session?.authenticatedAt ?? "");
						const age = Date.now() - authenticatedAt;
						if (!session || age < 0 || age > RECENT_AUTHENTICATION_MAX_AGE_MS) {
								return reply.code(428).send({ error: "step_up_required" });
						}
						if (!await linkVerified(session, verified, reply, true)) return reply;
				}
				return reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer")
						.redirect("/account/sign-in-methods", 303);
		};
}
