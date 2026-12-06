import { randomBytes } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { configuration } from "../config/ConfigurationService.js";
import { featureFlags } from "../config/FeatureFlagService.js";
import { identityFederationService } from "../identity/IdentityFederationService.js";
import { identityRegistry } from "../identity/IdentityRegistry.js";
import { PostgresPasskeyCredentialRepository } from "../identity/PostgresPasskeyCredentialRepository.js";
import { HAPI_SESSION_COOKIE, HapiSessionError, HapiSessionService } from "../identity/sessions/HapiSessionService.js";
import type { IdentitySubject } from "../models/IdentitySubject.js";
import type { IdentityAuthenticationMethod } from "../models/ExternalIdentity.js";
import { escapeHtml } from "../presentation/HapiPagePresentation.js";

type PortalDependencies = {
		sessions: () => HapiSessionService;
		subject?: (id: string) => Promise<IdentitySubject | undefined>;
		methods?: (id: string) => Promise<IdentityAuthenticationMethod[]>;
		passkeys?: (id: string) => Promise<number | undefined>;
};

const style = `
*{box-sizing:border-box}body{margin:0;color:#182922;background:#f5f7f4;font-family:Georgia,serif}
a{color:#145c43}a:focus-visible{outline:3px solid #bb662b;outline-offset:4px}header{background:#173e32;color:#fff}
.top{max-width:1080px;margin:auto;padding:20px 24px;display:flex;align-items:center;justify-content:space-between;gap:16px}
.brand{font-family:Georgia,serif;font-size:1.35rem;font-weight:bold;color:white;text-decoration:none}.tag{font:600 .72rem sans-serif;color:#c5e0d1;text-transform:uppercase}
main{max-width:1080px;margin:auto;padding:40px 24px 80px}.eyebrow{font:700 .72rem sans-serif;text-transform:uppercase;color:#597468}
h1{font-size:2.5rem;line-height:1.1;margin:10px 0 12px;overflow-wrap:anywhere}h2{font-size:1.45rem;margin:0 0 8px}h3{font-size:1.1rem;margin:0 0 5px}p{line-height:1.5;margin:0;color:#54665d}
.intro{padding-bottom:32px;border-bottom:1px solid #ccd9d0}.verified{font:600 .78rem sans-serif;color:#176044;margin-top:12px;overflow-wrap:anywhere}
.layout{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(0,1fr);gap:52px;margin-top:38px}section{margin-bottom:38px}.section-head{display:flex;justify-content:space-between;align-items:start;gap:16px;margin-bottom:20px}.section-head a{font:600 .85rem sans-serif;white-space:nowrap}
.methods{border-top:1px solid #ccd9d0}.method{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:17px 0;border-bottom:1px solid #ccd9d0}.method strong{font:600 .95rem sans-serif}.state{font:600 .78rem sans-serif;color:#54665d;text-align:right}.state.connected{color:#176044}
.detail{padding:18px 0;border-top:1px solid #ccd9d0}.detail p{font-size:.95rem}.detail span{display:inline-block;margin-top:8px;font:600 .75rem sans-serif;color:#697b72}.summary{background:#e8f0eb;border-left:3px solid #347859;padding:18px;margin-bottom:32px}.summary p{font-size:.95rem}
footer{max-width:1080px;margin:auto;padding:0 24px 30px;font: .8rem sans-serif;color:#697b72}
@media(max-width:700px){main{padding-top:32px}.layout{grid-template-columns:1fr;gap:0}h1{font-size:2rem}.top{padding:18px 20px}.tag{font-size:.65rem}.section-head{flex-wrap:wrap}}
`;

export async function registerMemberPortal(app: FastifyInstance, dependencies: PortalDependencies): Promise<void> {
		app.get("/account", async (request, reply) => {
				reply.header("Cache-Control", "no-store").header("Referrer-Policy", "no-referrer").header("X-Frame-Options", "DENY");
				if (!featureFlags.isMemberPortalEnabled() || !featureFlags.isPersistentSessionsEnabled()) {
						return reply.code(404).send({ error: "not_found" });
				}
				const token = request.headers.cookie?.split(";").map(value => value.trim())
						.find(value => value.startsWith(`${HAPI_SESSION_COOKIE}=`))?.slice(HAPI_SESSION_COOKIE.length + 1);
				if (!token) return reply.code(401).send({ error: "authentication_required" });
				let session;
				try {
						session = await dependencies.sessions().resolveSession(token);
				} catch (error) {
						if (error instanceof HapiSessionError) return reply.code(401).send({ error: "authentication_required" });
						throw error;
				}
				const subject = await (dependencies.subject ?? (id => identityRegistry.findById(id)))(session.identitySubjectId);
				if (!subject || subject.id !== session.identitySubjectId || subject.status !== "ACTIVE") {
						return reply.code(401).send({ error: "authentication_required" });
				}
				const [methods, passkeys] = await Promise.all([
						(dependencies.methods ?? (id => identityFederationService.listAuthenticationMethods(id)))(subject.id),
						(dependencies.passkeys ?? (async id => configuration.getIdentityRegistryDriver() === "postgres"
								? (await new PostgresPasskeyCredentialRepository().activeCredentials(id)).length : undefined))(subject.id)
				]);
				const connected = (type: IdentityAuthenticationMethod["methodType"]) => methods.some(method =>
						method.identitySubjectId === subject.id && method.methodType === type && method.status !== "revoked");
				const state = (isConnected: boolean, enabled: boolean) => isConnected
						? (enabled ? "Connected" : "Connected &middot; Provider off") : (enabled ? "Not connected" : "Not connected &middot; Provider off");
				const rows = [
						{ label: "Email", status: connected("HAPI_EMAIL") ? "Connected" : "Not connected", connected: connected("HAPI_EMAIL") },
						{ label: "Google", status: state(connected("GOOGLE"), featureFlags.isGoogleFederationEnabled()), connected: connected("GOOGLE") },
						{ label: "Apple", status: state(connected("APPLE"), featureFlags.isAppleFederationEnabled()), connected: connected("APPLE") },
						{ label: "Passkeys", status: passkeys === undefined ? "Status unavailable" : state(passkeys > 0, featureFlags.isPasskeyAuthenticationEnabled()), connected: (passkeys ?? 0) > 0 }
				];
				const name = subject.displayName?.trim();
				const email = subject.emailVerified === true && subject.email ? subject.email : undefined;
				const manage = featureFlags.isAccountLinkingApiEnabled() ? '<a href="/account/sign-in-methods">Manage methods &rarr;</a>' : '';
				const nonce = randomBytes(16).toString("base64");
				const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>My HAPI ID</title><style nonce="${nonce}">${style}</style></head>
<body><header><div class="top"><a class="brand" href="/account">HAPI ID</a><span class="tag">Member account</span></div></header>
<main><div class="intro"><span class="eyebrow">My HAPI ID</span><h1>${name ? `Welcome, ${escapeHtml(name)}` : "My HAPI ID"}</h1><p>Your identity and sign-in settings.</p>${email ? `<div class="verified">Verified email &middot; ${escapeHtml(email)}</div>` : ""}</div>
<div class="layout"><div><section aria-labelledby="security"><div class="section-head"><div><span class="eyebrow">Your account</span><h2 id="security">Sign-in &amp; security</h2><p>Your connected sign-in methods.</p></div>${manage}</div><div class="methods">${rows.map(row => `<div class="method"><strong>${row.label}</strong><span class="state${row.connected ? " connected" : ""}">${row.status}</span></div>`).join("")}</div></section>
<section aria-labelledby="apps"><div class="section-head"><div><span class="eyebrow">Connections</span><h2 id="apps">Connected applications</h2></div></div><div class="detail"><p>Application connections are not available to view yet.</p><span>Coming later</span></div></section></div>
<div><div class="summary"><h3>Account details</h3><p><a href="#profile">Profile</a> &nbsp; <a href="#recovery">Recovery</a></p></div><section aria-labelledby="details"><span class="eyebrow">Account details</span><h2 id="details">Profile &amp; recovery</h2><div class="detail" id="profile"><h3>Profile</h3><p>${name ? `Display name: ${escapeHtml(name)}` : "No display name available."}</p><span>Profile editing not yet available</span></div><div class="detail" id="recovery"><h3>Account recovery</h3><p>Recovery settings are not available yet.</p><span>Coming later</span></div></section></div></div></main><footer>Secured by HAPI ID</footer></body></html>`;
				return reply.header("Content-Security-Policy", `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`)
						.type("text/html; charset=utf-8").send(html);
		});
}