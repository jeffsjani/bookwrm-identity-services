import { randomBytes } from "node:crypto";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { configuration } from "../config/ConfigurationService.js";
import { featureFlags } from "../config/FeatureFlagService.js";
import {
	CONNECTED_APPLICATIONS_PAGE_SIZE,
	type ConnectedApplicationsPage,
	type ConnectedApplicationsRepository
} from "../identity/ConnectedApplicationsRepository.js";
import { PostgresConnectedApplicationsRepository } from "../identity/ConnectedApplicationsRepository.js";
import { identityFederationService } from "../identity/IdentityFederationService.js";
import { identityRegistry } from "../identity/IdentityRegistry.js";
import { PostgresPasskeyCredentialRepository } from "../identity/PostgresPasskeyCredentialRepository.js";
import { HAPI_CSRF_COOKIE, HAPI_SESSION_COOKIE, HapiSessionError, HapiSessionService } from "../identity/sessions/HapiSessionService.js";
import type { IdentitySubject } from "../models/IdentitySubject.js";
import type { IdentityAuthenticationMethod, IdentityLinkAuditEntry } from "../models/ExternalIdentity.js";
import { escapeHtml } from "../presentation/HapiPagePresentation.js";
import {
	renderOneHapiBlueAccountPage,
	renderOneHapiBlueConnectedApplicationsPage,
	renderOneHapiBlueSecurityPage
} from "../presentation/OneHapiBluePresentation.js";
import { HAPI_DESIGN_TOKENS, HAPI_ICONS as icons } from "../presentation/HapiDesignSystem.js";

type PortalDependencies = {
		sessions: () => HapiSessionService;
		subject?: (id: string) => Promise<IdentitySubject | undefined>;
		methods?: (id: string) => Promise<IdentityAuthenticationMethod[]>;
		passkeys?: (id: string) => Promise<number | undefined>;
		audit?: (id: string) => Promise<IdentityLinkAuditEntry[]>;
		applications?: ConnectedApplicationsRepository;
};

const style = `
:root{${HAPI_DESIGN_TOKENS}}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;color:var(--ink);background:var(--background);font-family:"Avenir Next","Trebuchet MS","Segoe UI",sans-serif;font-size:16px}
a{color:var(--green-dark)}a:focus-visible{outline:3px solid var(--focus);outline-offset:4px}header{background:#071E49;color:#fff}
.top{max-width:1160px;margin:auto;padding:20px 28px;display:flex;align-items:center;justify-content:space-between;gap:16px;min-height:76px}
.brand{display:inline-flex;align-items:center;min-height:44px;font-size:1.4rem;font-weight:800;color:#fff;text-decoration:none}.tag{font-size:.75rem;font-weight:700;color:#C5D9EC;text-transform:uppercase}
main{max-width:1160px;margin:auto;padding:0 28px 72px}h1,h2,h3,p{margin:0}h1,h2,h3{overflow-wrap:anywhere}h1{font-size:3.25rem;line-height:1.08}h2{font-size:1.45rem;line-height:1.25}h3{font-size:1rem;line-height:1.35}p{line-height:1.55}.eyebrow{display:inline-flex;align-items:center;gap:8px;font-size:.75rem;font-weight:800;text-transform:uppercase;color:var(--green)}.eyebrow:before{content:"";width:16px;height:2px;background:var(--accent)}
.intro{padding:58px 0 48px;display:grid;grid-template-columns:minmax(0,1fr) minmax(260px,360px);align-items:end;gap:32px;border-bottom:1px solid var(--line)}.intro h1{margin-top:12px}.tagline{font-size:1.2rem;color:var(--muted);margin-top:12px}.greeting{font-size:1.15rem;font-weight:700;margin-bottom:12px;overflow-wrap:anywhere}.member{border-left:3px solid #54CBFF;padding:4px 0 4px 20px}.verified{color:var(--green-dark);font-weight:700;font-size:1rem;overflow-wrap:anywhere}.verified-label{display:flex;align-items:center;gap:6px;color:var(--muted);font-size:.8rem;font-weight:700;margin-bottom:5px}.verified-label svg{width:16px;height:16px;color:var(--green)}.primary{display:inline-flex;align-items:center;justify-content:center;gap:12px;min-height:48px;padding:12px 20px;margin-top:26px;border-radius:6px;background:var(--green);color:white;text-decoration:none;font-size:.95rem;font-weight:800}.primary svg{width:18px;height:18px;flex:none}.primary:hover{background:var(--green-dark)}
.layout{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,.8fr);gap:52px;padding-top:42px}.section-head{display:flex;align-items:start;justify-content:space-between;gap:16px;margin-bottom:22px}.section-head h2{margin-top:7px}.section-head p{color:var(--muted);margin-top:8px;font-size:.95rem}
.methods{border-top:1px solid var(--line)}.method{display:flex;align-items:center;gap:14px;min-height:76px;padding:16px 0;border-bottom:1px solid var(--line)}.method strong{font-size:.95rem;flex:1;min-width:0}.method-icon{width:42px;height:42px;display:flex;align-items:center;justify-content:center;flex:none;border:1px solid var(--line);border-radius:8px;background:var(--surface);color:var(--ink)}.method-icon svg{width:21px;height:21px}.method-icon.google{color:#1a5db4}.state{font-size:.82rem;line-height:1.4;font-weight:700;color:var(--muted);text-align:right}.state.connected{color:var(--green-dark)}
.side section{margin-bottom:36px}.detail{padding:20px 0;border-top:1px solid var(--line)}.detail p{font-size:.95rem;color:var(--muted);margin-top:7px}.detail span{display:inline-block;margin-top:10px;font-size:.8rem;font-weight:700;color:var(--muted)}.ecosystem{background:#EDF8FF;border-left:3px solid #54CBFF;padding:20px}.ecosystem p{margin-top:8px;color:var(--muted);font-size:.95rem}
.application-list{display:grid;gap:14px;margin:28px 0}.application-card{display:flex;align-items:center;justify-content:space-between;gap:20px;padding:22px 24px;background:var(--surface);border:1px solid var(--line);border-radius:12px}.application-card h2{font-size:1.1rem}.application-card p{margin-top:7px;color:var(--muted);font-size:.9rem}.application-status{flex:none;padding:7px 11px;border-radius:999px;background:#EFFAF6;color:#13795B;font-size:.8rem;font-weight:800}.application-status.suspended{background:#FFF1F0;color:#B42318}.coverage-note{margin-top:28px;padding:20px 22px;background:#EDF8FF;border-left:3px solid #54CBFF;color:var(--muted);font-size:.9rem}.coverage-note p+p{margin-top:8px}.back-link{display:inline-flex;align-items:center;gap:8px;min-height:44px;margin-top:26px;font-weight:800;text-decoration:none}
footer{max-width:1160px;margin:auto;padding:0 28px 32px;font-size:.8rem;color:var(--muted)}
@media(max-width:700px){.top{padding:16px 20px;min-height:68px}.tag{font-size:.7rem}main{padding:0 20px 48px}.intro{grid-template-columns:1fr;gap:26px;padding:38px 0 32px}.intro h1{font-size:2.4rem}.tagline{font-size:1.05rem}.member{padding-left:16px}.layout{grid-template-columns:1fr;gap:38px;padding-top:34px}.side section{margin-bottom:30px}footer{padding:0 20px 28px}}
@media(max-width:430px){.method{display:grid;grid-template-columns:42px minmax(0,1fr);column-gap:14px;row-gap:3px}.method-icon{grid-row:span 2}.state{grid-column:2;text-align:left}}
@media(max-width:430px){.application-card{align-items:flex-start;padding:18px 16px;gap:12px}.application-card h2{font-size:1rem}.application-status{font-size:.75rem;padding:6px 9px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{animation:none!important;transition:none!important}}
`;

const securityStyle = `
:root{${HAPI_DESIGN_TOKENS}}*{box-sizing:border-box}body{margin:0;color:var(--ink);background:var(--background);font:16px "Avenir Next","Trebuchet MS","Segoe UI",sans-serif}a{color:var(--green-dark)}a:focus-visible{outline:3px solid var(--focus);outline-offset:4px}header{background:#071E49;color:#fff}.top{max-width:1160px;margin:auto;padding:16px 28px;min-height:76px;display:flex;align-items:center;justify-content:space-between;gap:16px}.brand{color:#fff;font-size:1.4rem;font-weight:800;text-decoration:none;min-height:44px;display:inline-flex;align-items:center}.back{color:#C5D9EC;font-size:.875rem;font-weight:700;min-height:44px;display:inline-flex;align-items:center}
main{max-width:1160px;margin:auto;padding:0 28px 72px}h1,h2,h3,p{margin:0}h1,h2,h3{overflow-wrap:anywhere}p{line-height:1.5}.eyebrow{display:flex;align-items:center;gap:8px;color:var(--green);font-size:.75rem;font-weight:800;text-transform:uppercase}.eyebrow:before{content:"";width:16px;height:2px;background:var(--accent)}.intro{padding:48px 0 36px;border-bottom:1px solid var(--line)}h1{font-size:2.6rem;line-height:1.1;margin:10px 0 12px}.intro p{color:var(--muted);max-width:580px}.layout{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,.8fr);gap:52px;padding-top:38px}section{margin-bottom:38px}.heading{display:flex;align-items:start;justify-content:space-between;gap:16px;margin-bottom:18px}.heading h2{font-size:1.4rem;line-height:1.25;margin-top:7px}.heading p{color:var(--muted);margin-top:7px;font-size:.95rem}.action{display:inline-flex;min-height:44px;align-items:center;gap:8px;font-size:.875rem;font-weight:800;text-decoration:none}.action svg{width:17px;height:17px}.action:hover{text-decoration:underline}
.method-list,.activity-list,.session-list{border-top:1px solid var(--line)}.method{display:flex;align-items:center;gap:14px;min-height:76px;padding:15px 0;border-bottom:1px solid var(--line)}.icon{width:42px;height:42px;display:flex;align-items:center;justify-content:center;flex:none;border:1px solid var(--line);border-radius:8px;background:var(--surface)}.icon svg{width:21px;height:21px}.icon.google{color:#1a5db4}.method strong{font-size:.95rem;flex:1;min-width:0}.state{font-size:.82rem;line-height:1.4;font-weight:700;color:var(--muted);text-align:right}.state.connected{color:var(--green-dark)}
.panel{border:1px solid var(--line);background:var(--surface);border-radius:8px;padding:20px}.panel h3{font-size:1rem;margin-bottom:7px}.panel p{font-size:.95rem;color:var(--muted);overflow-wrap:anywhere}.panel p+p{margin-top:10px}.session,.activity{padding:15px 0;border-bottom:1px solid var(--line)}.session strong,.activity strong{font-size:.95rem;overflow-wrap:anywhere}.session p,.activity p{font-size:.85rem;color:var(--muted);margin-top:4px;overflow-wrap:anywhere}.context{font-size:.85rem;color:var(--muted);margin-top:13px}.access-hint{color:var(--muted);font-size:.9rem;margin:0 0 18px}.empty{color:var(--muted);font-size:.95rem;padding:16px 0;border-top:1px solid var(--line)}footer{max-width:1160px;margin:auto;padding:0 28px 32px;font-size:.8rem;color:var(--muted)}
@media(max-width:700px){.top{padding:14px 20px;min-height:68px}main{padding:0 20px 48px}.intro{padding:34px 0 28px}h1{font-size:2rem}.layout{grid-template-columns:1fr;gap:0;padding-top:32px}.heading{flex-wrap:wrap}section{margin-bottom:34px}footer{padding:0 20px 28px}}
@media(max-width:430px){.method{display:grid;grid-template-columns:42px minmax(0,1fr);column-gap:14px;row-gap:3px}.icon{grid-row:span 2}.state{grid-column:2;text-align:left}}@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
`;

const readableDate = (value: string): string | undefined => {
		const date = new Date(value);
		return Number.isFinite(date.getTime()) ? new Intl.DateTimeFormat("en", { dateStyle: "medium", timeZone: "UTC" }).format(date) : undefined;
};

function renderConnectedApplicationsPage({ applications, hasMore }: ConnectedApplicationsPage): { html: string; csp: string } {
	const rows = applications.map(application => {
		const status = application.status === "verified" ? "Verified" : "Suspended";
		const date = escapeHtml(application.connectedAt.slice(0, 10));
		return `<article class="application-card"><div><h2>${escapeHtml(application.name)}</h2><p>Connected ${date}</p></div>
<span class="application-status${application.status === "suspended" ? " suspended" : ""}">${status}</span></article>`;
	}).join("");
	const content = rows || '<div class="ecosystem"><h2>No completed connections recorded</h2><p>No completed connections are currently recorded for this HAPI ID.</p></div>';
	const moreNote = hasMore
		? `<p class="coverage-note">Showing the first ${CONNECTED_APPLICATIONS_PAGE_SIZE} completed connections. Additional links may be recorded.</p>`
		: "";
	const nonce = randomBytes(16).toString("base64");
	const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Connected applications | My HAPI ID</title><style nonce="${nonce}">${style}</style></head>
<body><header><div class="top"><a class="brand" href="/account">HAPI ID</a><span class="tag">Member account</span></div></header>
<main><section class="intro"><div><span class="eyebrow">My HAPI ID &middot; Connections</span><h1>Connected applications</h1><p class="tagline">See the HAPI applications linked to your identity.</p></div></section>
<section aria-labelledby="connections-heading"><div class="section-head"><div><span class="eyebrow">Your connections</span><h2 id="connections-heading">Application status</h2><p>Only completed links recorded for this HAPI ID are shown.</p></div></div>
<div class="application-list">${content}</div>
${moreNote}
<aside class="coverage-note" aria-label="Important connection information"><p>Pending ownership proofs and previously revoked connections are not available in the current connection records, so they may not appear here.</p><p>Application links do not indicate active sign-in sessions or Commerce entitlements.</p></aside>
<a class="back-link" href="/account">&larr; Back to My HAPI ID</a></section></main><footer>Secured by HAPI ID</footer></body></html>`;
	return {
		html,
		csp: `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
	};
}

export async function registerMemberPortal(app: FastifyInstance, dependencies: PortalDependencies): Promise<void> {
		const authenticate = async (request: FastifyRequest, reply: FastifyReply, securityPage = false) => {
				reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer").header("X-Frame-Options", "DENY");
				const requireAuthentication = () => {
						if (!securityPage) reply.code(401).send({ error: "authentication_required" });
						else {
								const nonce = randomBytes(16).toString("base64");
								const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Sign in | HAPI ID</title><style nonce="${nonce}">${securityStyle}</style></head><body><header><div class="top"><span class="brand">HAPI ID</span></div></header><main><div class="intro"><span class="eyebrow">Security Center</span><h1>Sign in to continue</h1><p>Return to the application you were using and sign in again to visit Security Center.</p></div></main><footer>Secured by HAPI ID</footer></body></html>`;
								reply.code(401).header("Content-Security-Policy", `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`)
										.type("text/html; charset=utf-8").send(html);
						}
						return null;
				};
				if (!featureFlags.isMemberPortalEnabled() || !featureFlags.isPersistentSessionsEnabled()) {
						reply.code(404).send({ error: "not_found" }); return null;
				}
				const token = request.headers.cookie?.split(";").map(value => value.trim())
						.find(value => value.startsWith(`${HAPI_SESSION_COOKIE}=`))?.slice(HAPI_SESSION_COOKIE.length + 1);
				if (!token) return requireAuthentication();
				let session;
				try {
						session = await dependencies.sessions().resolveSession(token);
				} catch (error) {
						if (error instanceof HapiSessionError) return requireAuthentication();
						throw error;
				}
				const subject = await (dependencies.subject ?? (id => identityRegistry.findById(id)))(session.identitySubjectId);
				if (!subject || subject.id !== session.identitySubjectId || subject.status !== "ACTIVE") {
						return requireAuthentication();
				}
				return { session, subject };
		};

		app.get("/account/security", async (request, reply) => {
				if (!featureFlags.isSecurityCenterEnabled()) return reply.code(404).send({ error: "not_found" });
				const context = await authenticate(request, reply, true);
				if (!context) return reply;
				const { session, subject } = context;
				const [methods, passkeys, sessions, events] = await Promise.all([
						(dependencies.methods ?? (id => identityFederationService.listAuthenticationMethods(id)))(subject.id),
						(dependencies.passkeys ?? (async id => configuration.getIdentityRegistryDriver() === "postgres"
								? (await new PostgresPasskeyCredentialRepository().activeCredentials(id)).length : undefined))(subject.id),
						dependencies.sessions().listActiveSessions(subject.id),
						(dependencies.audit ?? (id => identityFederationService.listLinkAudit(id)))(subject.id)
				]);
				const connected = (type: IdentityAuthenticationMethod["methodType"]) => methods.some(method =>
						method.identitySubjectId === subject.id && method.methodType === type && method.status !== "revoked");
				const state = (isConnected: boolean, enabled: boolean) => isConnected
						? (enabled ? "Connected" : "Connected &middot; Currently unavailable")
						: (enabled ? "Not connected" : "Not connected &middot; Currently unavailable");
				const rows = [
						{ label: "Email", status: connected("HAPI_EMAIL") ? "Connected" : "Not connected", connected: connected("HAPI_EMAIL") },
						{ label: "Google", status: state(connected("GOOGLE"), featureFlags.isGoogleFederationEnabled()), connected: connected("GOOGLE") },
						{ label: "Apple", status: state(connected("APPLE"), featureFlags.isAppleFederationEnabled()), connected: connected("APPLE") },
						{ label: "Passkeys", status: passkeys === undefined ? "Status unavailable" : state(passkeys > 0, featureFlags.isPasskeyAuthenticationEnabled()), connected: (passkeys ?? 0) > 0 }
				];
				const otherSessions = sessions.filter(item => item.identitySubjectId === subject.id && item.status === "active" && item.id !== session.id);
				const activity = events.filter(event => event.identitySubjectId === subject.id && event.outcome === "SUCCEEDED" &&
						(event.provider === "APPLE" || event.provider === "GOOGLE") && (event.action === "LINK" || event.action === "UNLINK") && readableDate(event.occurredAt))
						.sort((first, second) => Date.parse(second.occurredAt) - Date.parse(first.occurredAt)).slice(0, 5);
				const csrf = request.headers.cookie?.split(";").map(value => value.trim())
						.find(value => value.startsWith(`${HAPI_CSRF_COOKIE}=`))?.slice(HAPI_CSRF_COOKIE.length + 1);
				let canManage = false;
				if (featureFlags.isAccountLinkingApiEnabled() && csrf) {
						try { dependencies.sessions().verifyCsrfToken(session, csrf); canManage = true; } catch { canManage = false; }
				}
				const manage = canManage ? `<a class="action" href="/account/sign-in-methods">Manage methods ${icons.arrow}</a>` : "";
				const manageHint = featureFlags.isAccountLinkingApiEnabled() && !canManage
						? '<p class="access-hint">To manage your sign-in methods, return to your application and sign in again.</p>' : "";
				const emailRecovery = connected("HAPI_EMAIL") && subject.emailVerified === true && subject.email
						? `<p>Verified email: <strong>${escapeHtml(subject.email)}</strong></p><p>Email codes can be used to sign in where supported.</p>`
						: "<p>No verified email sign-in method is available on this account.</p>";
				const passkeySummary = passkeys === undefined ? "Passkey information is unavailable."
						: passkeys === 0 ? "No passkeys are registered." : `${passkeys} ${passkeys === 1 ? "passkey is" : "passkeys are"} registered.`;
				if (featureFlags.isOneHapiBlueUiEnabled()) {
						const appearance = typeof (request.query as { appearance?: unknown }).appearance === "string"
								&& ["light", "dark", "system"].includes((request.query as { appearance: string }).appearance)
								? (request.query as { appearance: "light" | "dark" | "system" }).appearance : "system";
						const blueMethods = rows.map(row => ({ name: row.label === "Passkeys" ? "Passkey" : row.label, status: row.status }));
						const blueSessions = otherSessions.map(item => ({
								label: item.deviceLabel?.trim() || "Other HAPI ID session",
								detail: readableDate(item.lastSeenAt) ? `Last active ${readableDate(item.lastSeenAt)} (UTC)` : "Active session"
						}));
						const blueActivity = activity.map(item => ({
								provider: item.provider as "APPLE" | "GOOGLE",
								action: item.action as "LINK" | "UNLINK",
								occurredAt: readableDate(item.occurredAt)!
						}));
						const securityPage = renderOneHapiBlueSecurityPage({
								name: subject.displayName?.trim(),
								email: subject.emailVerified === true ? subject.email : undefined,
								methods: blueMethods,
								connectedApplicationsEnabled: featureFlags.isConnectedApplicationsEnabled(),
								activeSessionCount: sessions.filter(item => item.status === "active").length,
								recoveryAvailable: connected("HAPI_EMAIL") && subject.emailVerified === true && Boolean(subject.email),
								manageSignInEnabled: canManage,
								activity: blueActivity,
								sessions: blueSessions,
								appearance
						});
						return reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer")
								.header("X-Frame-Options", "DENY").header("Content-Security-Policy", securityPage.contentSecurityPolicy)
								.type("text/html; charset=utf-8").send(securityPage.html);
				}
				const nonce = randomBytes(16).toString("base64");
				const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Security Center | HAPI ID</title><style nonce="${nonce}">${securityStyle}</style></head>
<body><header><div class="top"><a class="brand" href="/account">HAPI ID</a><a class="back" href="/account">My HAPI ID</a></div></header><main><div class="intro"><span class="eyebrow">My HAPI ID</span><h1>Security Center</h1><p>Your sign-in methods and HAPI ID sessions, in one place.</p></div>
<div class="layout"><div><section aria-labelledby="methods-heading"><div class="heading"><div><span class="eyebrow">Sign-in</span><h2 id="methods-heading">Your sign-in methods</h2></div>${manage}</div>${manageHint}<div class="method-list">${rows.map(row => `<div class="method"><span class="icon ${row.label.toLowerCase()}">${icons[row.label as "Email" | "Google" | "Apple" | "Passkeys"]}</span><strong>${row.label}</strong><span class="state${row.connected ? " connected" : ""}">${row.status}</span></div>`).join("")}</div></section>
<section aria-labelledby="passkeys-heading"><div class="heading"><div><span class="eyebrow">Passkeys</span><h2 id="passkeys-heading">Your passkeys</h2></div></div><div class="panel"><h3>${passkeySummary}</h3><p>${featureFlags.isPasskeyAuthenticationEnabled() ? "Passkey settings require a fresh sign-in." : "Passkey sign-in is currently unavailable."}</p></div></section>
<section aria-labelledby="recovery-heading"><div class="heading"><div><span class="eyebrow">Account access</span><h2 id="recovery-heading">Account recovery</h2></div></div><div class="panel">${emailRecovery}</div></section></div>
<div><section aria-labelledby="sessions-heading"><div class="heading"><div><span class="eyebrow">Your access</span><h2 id="sessions-heading">Sessions &amp; devices</h2></div></div><div class="session-list"><div class="session"><strong>This HAPI ID session</strong><p>Current session</p></div>${otherSessions.map(item => `<div class="session"><strong>${escapeHtml(item.deviceLabel?.trim() || "Other HAPI ID session")}</strong><p>${readableDate(item.lastSeenAt) ? `Last active ${escapeHtml(readableDate(item.lastSeenAt)!)} (UTC)` : "Active session"}</p></div>`).join("")}</div><p class="context">Application sessions may remain separate after this account session ends.</p></section>
<section aria-labelledby="activity-heading"><div class="heading"><div><span class="eyebrow">Recent changes</span><h2 id="activity-heading">Security activity</h2><p>Changes to connected sign-in methods.</p></div></div>${activity.length ? `<div class="activity-list">${activity.map(event => `<div class="activity"><strong>${event.provider === "APPLE" ? "Apple" : "Google"} ${event.action === "LINK" ? "connected" : "disconnected"}</strong><p>${escapeHtml(readableDate(event.occurredAt)!)} (UTC)</p></div>`).join("")}</div>` : '<p class="empty">No sign-in method changes recorded.</p>'}</section></div></div></main><footer>Secured by HAPI ID</footer></body></html>`;
				return reply.header("Content-Security-Policy", `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`)
						.type("text/html; charset=utf-8").send(html);
		});

		app.get("/account", async (request, reply) => {
				const context = await authenticate(request, reply);
				if (!context) return reply;
				const { subject } = context;
				const [methods, passkeys] = await Promise.all([
						(dependencies.methods ?? (id => identityFederationService.listAuthenticationMethods(id)))(subject.id),
						(dependencies.passkeys ?? (async id => configuration.getIdentityRegistryDriver() === "postgres"
								? (await new PostgresPasskeyCredentialRepository().activeCredentials(id)).length : undefined))(subject.id)
				]);
				const connected = (type: IdentityAuthenticationMethod["methodType"]) => methods.some(method =>
						method.identitySubjectId === subject.id && method.methodType === type && method.status !== "revoked");
				const state = (isConnected: boolean, enabled: boolean) => isConnected
						? (enabled ? "Connected" : "Connected &middot; Currently unavailable") : (enabled ? "Not connected" : "Not connected &middot; Currently unavailable");
				const rows = [
						{ label: "Email", status: connected("HAPI_EMAIL") ? "Connected" : "Not connected", connected: connected("HAPI_EMAIL") },
						{ label: "Google", status: state(connected("GOOGLE"), featureFlags.isGoogleFederationEnabled()), connected: connected("GOOGLE") },
						{ label: "Apple", status: state(connected("APPLE"), featureFlags.isAppleFederationEnabled()), connected: connected("APPLE") },
						{ label: "Passkeys", status: passkeys === undefined ? "Status unavailable" : state(passkeys > 0, featureFlags.isPasskeyAuthenticationEnabled()), connected: (passkeys ?? 0) > 0 }
				];
				const name = subject.displayName?.trim();
				const email = subject.emailVerified === true && subject.email ? subject.email : undefined;
				const manage = featureFlags.isSecurityCenterEnabled() ? `<a class="primary" href="/account/security">View security ${icons.arrow}</a>`
						: featureFlags.isAccountLinkingApiEnabled() ? `<a class="primary" href="/account/sign-in-methods">Manage sign-in &amp; security ${icons.arrow}</a>` : '';
				const connectedApplications = featureFlags.isConnectedApplicationsEnabled()
						? '<a class="primary" href="/account/connected-apps">View connected applications</a>'
						: "";
				if (featureFlags.isOneHapiBlueUiEnabled()) {
						const activeSessions = await dependencies.sessions().listActiveSessions(subject.id);
						const csrf = request.headers.cookie?.split(";").map(value => value.trim())
								.find(value => value.startsWith(`${HAPI_CSRF_COOKIE}=`))?.slice(HAPI_CSRF_COOKIE.length + 1) ?? "";
						const blueMethods: Array<{ name: string; status: string }> = [];
						if (connected("HAPI_EMAIL")) blueMethods.push({ name: "Email", status: "Verified" });
						if (featureFlags.isPasskeyAuthenticationEnabled() && (passkeys ?? 0) > 0) {
								blueMethods.push({ name: "Passkey", status: "Active" });
						}
						if (featureFlags.isGoogleFederationEnabled() && connected("GOOGLE")) {
								blueMethods.push({ name: "Google", status: "Connected" });
						}
						if (featureFlags.isAppleFederationEnabled() && connected("APPLE")) {
								blueMethods.push({ name: "Apple", status: "Connected" });
						}
						const accountPage = renderOneHapiBlueAccountPage({
								name,
								email,
								methods: blueMethods,
								connectedApplicationsEnabled: featureFlags.isConnectedApplicationsEnabled(),
								securityCenterEnabled: featureFlags.isSecurityCenterEnabled(),
								activeSessionCount: activeSessions.length,
								recoveryAvailable: connected("HAPI_EMAIL") && subject.emailVerified === true && Boolean(subject.email),
								csrf,
								appearance: typeof (request.query as { appearance?: unknown }).appearance === "string"
										&& ["light", "dark", "system"].includes((request.query as { appearance: string }).appearance)
										? (request.query as { appearance: "light" | "dark" | "system" }).appearance : "system",
						});
						return reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer")
								.header("X-Frame-Options", "DENY").header("Content-Security-Policy", accountPage.contentSecurityPolicy)
								.type("text/html; charset=utf-8").send(accountPage.html);
				}
				const nonce = randomBytes(16).toString("base64");
				const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>My HAPI ID</title><style nonce="${nonce}">${style}</style></head>
<body><header><div class="top"><a class="brand" href="/account">HAPI ID</a><span class="tag">Member account</span></div></header>
<main><div class="intro"><div><span class="eyebrow">Your identity, yours</span><h1>My HAPI ID</h1><p class="tagline">One identity. Every HAPI experience.</p>${manage}</div><div class="member">${name ? `<p class="greeting">Welcome, ${escapeHtml(name)}</p>` : ""}${email ? `<p class="verified"><span class="verified-label">${icons.verified} Verified email</span>${escapeHtml(email)}</p>` : ""}</div></div>
<div class="layout"><section aria-labelledby="security"><div class="section-head"><div><span class="eyebrow">Your account</span><h2 id="security">Sign-in &amp; security</h2><p>Your connected sign-in methods.</p></div></div><div class="methods">${rows.map(row => `<div class="method"><span class="method-icon ${row.label.toLowerCase()}">${icons[row.label as "Email" | "Google" | "Apple" | "Passkeys"]}</span><strong>${row.label}</strong><span class="state${row.connected ? " connected" : ""}">${row.status}</span></div>`).join("")}</div></section>
<div class="side"><section aria-labelledby="details"><div class="section-head"><div><span class="eyebrow">Account details</span><h2 id="details">Profile</h2></div></div><div class="detail" id="profile"><h3>Display name</h3><p>${name ? escapeHtml(name) : "No display name available."}</p></div></section><section aria-labelledby="apps"><div class="section-head"><div><span class="eyebrow">Connections</span><h2 id="apps">Connected applications</h2></div></div><div class="ecosystem"><h3>Applications</h3><p>${connectedApplications ? "Review completed application links for your HAPI ID." : "Application connections are not available to view yet."}</p>${connectedApplications}</div></section></div></div></main><footer>Secured by HAPI ID</footer></body></html>`;
				return reply.header("Content-Security-Policy", `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`)
						.type("text/html; charset=utf-8").send(html);
		});

		app.post("/account/logout", { bodyLimit: 4096 }, async (request, reply) => {
				if (!featureFlags.isOneHapiBlueUiEnabled()) {
						return reply.code(404).send({ error: "not_found" });
				}
				const context = await authenticate(request, reply);
				if (!context) return reply;
				const token = request.headers.cookie?.split(";").map(value => value.trim())
						.find(value => value.startsWith(`${HAPI_SESSION_COOKIE}=`))?.slice(HAPI_SESSION_COOKIE.length + 1);
				if (!token) return reply.code(401).send({ error: "authentication_required" });
				const csrf = typeof (request.body as { csrf?: unknown } | undefined)?.csrf === "string"
						? (request.body as { csrf: string }).csrf : "";
				try {
						dependencies.sessions().verifyCsrfToken(context.session, csrf);
				} catch {
						return reply.code(403).send({ error: "csrf_token_invalid" });
				}
				const logout = await dependencies.sessions().logout(token);
				reply.header("Set-Cookie", logout.setCookie);
				reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer");
				return reply.redirect("/login", 303);
		});

		const connectedApplicationsEnabled = () => featureFlags.isConnectedApplicationsEnabled();
		const connectedApplicationsRepository = () => dependencies.applications ?? new PostgresConnectedApplicationsRepository();
		const listConnectedApplications = async (identitySubjectId: string, request: FastifyRequest, reply: FastifyReply) => {
				try {
						return await connectedApplicationsRepository().listByIdentitySubject(identitySubjectId);
				} catch (error) {
						request.log.error({
								event: "CONNECTED_APPLICATIONS_UNAVAILABLE",
								cause: error instanceof Error ? error.name : "UnknownError"
						}, "Connected applications could not be loaded");
						reply.code(503).send({ error: "CONNECTED_APPLICATIONS_UNAVAILABLE" });
						return undefined;
				}
		};

		app.get("/account/connected-apps", async (request, reply) => {
				if (!connectedApplicationsEnabled()) return reply.code(404).send({ error: "not_found" });
				const context = await authenticate(request, reply);
				if (!context) return reply;
				const applications = await listConnectedApplications(context.subject.id, request, reply);
				if (!applications) return reply;
				if (featureFlags.isOneHapiBlueUiEnabled()) {
						const appearance = typeof (request.query as { appearance?: unknown }).appearance === "string"
								&& ["light", "dark", "system"].includes((request.query as { appearance: string }).appearance)
								? (request.query as { appearance: "light" | "dark" | "system" }).appearance : "system";
						const page = renderOneHapiBlueConnectedApplicationsPage(applications.applications, appearance);
						return reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer")
								.header("X-Frame-Options", "DENY").header("Content-Security-Policy", page.contentSecurityPolicy)
								.type("text/html; charset=utf-8").send(page.html);
				}
				const page = renderConnectedApplicationsPage(applications);
				return reply.header("Content-Security-Policy", page.csp)
						.type("text/html; charset=utf-8").send(page.html);
		});

		app.get("/account/connected-apps/data", async (request, reply) => {
				if (!connectedApplicationsEnabled()) return reply.code(404).send({ error: "not_found" });
				const context = await authenticate(request, reply);
				if (!context) return reply;
				const result = await listConnectedApplications(context.subject.id, request, reply);
				if (!result) return reply;
				const { applications, hasMore } = result;
				return {
						applications,
						hasMore,
						completeness: {
								enumeratedStatuses: ["verified", "suspended"],
								registeredApplications: "not_member_connections",
								pendingProofs: "not_enumerated",
								revokedConnections: "not_retained"
						}
				};
		});
}