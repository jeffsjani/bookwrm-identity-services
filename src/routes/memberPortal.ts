import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import type { FastifyInstance } from "fastify";
import { siApple, siGoogle } from "simple-icons";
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

const resolveIcon = createRequire(import.meta.url).resolve;
const lucide = (name: string) => readFileSync(resolveIcon(`lucide-static/icons/${name}.svg`), "utf8")
		.replace("<svg ", '<svg aria-hidden="true" focusable="false" ');
const brandIcon = (path: string) => `<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d="${path}"/></svg>`;
const icons = {
		Email: lucide("mail"), Google: brandIcon(siGoogle.path), Apple: brandIcon(siApple.path),
		Passkeys: lucide("key-round"), arrow: lucide("arrow-right"), verified: lucide("badge-check")
};

const style = `
:root{color-scheme:light;--ink:#172b28;--muted:#52645e;--green:#176b4d;--green-dark:#104d39;--line:#d6e1d9;--surface:#fff;--background:#f8faf8;--accent:#b35b2c;--focus:#a8451f}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;color:var(--ink);background:var(--background);font-family:"Avenir Next","Trebuchet MS","Segoe UI",sans-serif;font-size:16px}
a{color:var(--green-dark)}a:focus-visible{outline:3px solid var(--focus);outline-offset:4px}header{background:#153d31;color:#fff}
.top{max-width:1160px;margin:auto;padding:20px 28px;display:flex;align-items:center;justify-content:space-between;gap:16px;min-height:76px}
.brand{display:inline-flex;align-items:center;min-height:44px;font-size:1.4rem;font-weight:800;color:#fff;text-decoration:none}.tag{font-size:.75rem;font-weight:700;color:#d4e6dc;text-transform:uppercase}
main{max-width:1160px;margin:auto;padding:0 28px 72px}h1,h2,h3,p{margin:0}h1,h2,h3{overflow-wrap:anywhere}h1{font-size:3.25rem;line-height:1.08}h2{font-size:1.45rem;line-height:1.25}h3{font-size:1rem;line-height:1.35}p{line-height:1.55}.eyebrow{display:inline-flex;align-items:center;gap:8px;font-size:.75rem;font-weight:800;text-transform:uppercase;color:var(--green)}.eyebrow:before{content:"";width:16px;height:2px;background:var(--accent)}
.intro{padding:54px 0 46px;display:grid;grid-template-columns:minmax(0,1fr) minmax(260px,360px);align-items:end;gap:32px;border-bottom:1px solid var(--line)}.intro h1{margin-top:12px}.tagline{font-size:1.2rem;color:var(--muted);margin-top:12px}.greeting{font-size:1rem;font-weight:700;margin-bottom:9px;overflow-wrap:anywhere}.member{border-left:3px solid #8bb9a1;padding:2px 0 2px 20px}.verified{color:var(--green-dark);font-weight:700;font-size:.9rem;overflow-wrap:anywhere}.verified-label{display:flex;align-items:center;gap:6px;color:var(--muted);font-size:.75rem;font-weight:700;margin-bottom:4px}.verified-label svg{width:16px;height:16px;color:var(--green)}.primary{display:inline-flex;align-items:center;justify-content:center;gap:12px;min-height:48px;padding:12px 20px;margin-top:24px;border-radius:6px;background:var(--green);color:white;text-decoration:none;font-size:.9rem;font-weight:800}.primary svg{width:18px;height:18px}.primary:hover{background:var(--green-dark)}
.layout{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,.8fr);gap:52px;padding-top:42px}.section-head{display:flex;align-items:start;justify-content:space-between;gap:16px;margin-bottom:22px}.section-head h2{margin-top:7px}.section-head p{color:var(--muted);margin-top:8px;font-size:.95rem}
.methods{border-top:1px solid var(--line)}.method{display:flex;align-items:center;gap:14px;min-height:76px;padding:16px 0;border-bottom:1px solid var(--line)}.method strong{font-size:.95rem;flex:1;min-width:0}.method-icon{width:42px;height:42px;display:flex;align-items:center;justify-content:center;flex:none;border:1px solid var(--line);border-radius:8px;background:var(--surface);color:var(--ink)}.method-icon svg{width:21px;height:21px}.method-icon.google{color:#1a5db4}.state{font-size:.82rem;line-height:1.4;font-weight:700;color:var(--muted);text-align:right}.state.connected{color:var(--green-dark)}
.side section{margin-bottom:36px}.detail{padding:20px 0;border-top:1px solid var(--line)}.detail p{font-size:.95rem;color:var(--muted);margin-top:7px}.detail span{display:inline-block;margin-top:10px;font-size:.8rem;font-weight:700;color:var(--muted)}.ecosystem{background:#e9f1eb;border-left:3px solid #6f9e84;padding:20px}.ecosystem p{margin-top:8px;color:var(--muted);font-size:.95rem}
footer{max-width:1160px;margin:auto;padding:0 28px 32px;font-size:.8rem;color:var(--muted)}
@media(max-width:700px){.top{padding:16px 20px;min-height:68px}.tag{font-size:.7rem}main{padding:0 20px 48px}.intro{grid-template-columns:1fr;gap:26px;padding:38px 0 32px}.intro h1{font-size:2.4rem}.tagline{font-size:1.05rem}.member{padding-left:16px}.layout{grid-template-columns:1fr;gap:38px;padding-top:34px}.side section{margin-bottom:30px}footer{padding:0 20px 28px}}
@media(max-width:360px){.method{display:grid;grid-template-columns:42px minmax(0,1fr);column-gap:14px;row-gap:3px}.method-icon{grid-row:span 2}.state{grid-column:2;text-align:left}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{animation:none!important;transition:none!important}}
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
				const manage = featureFlags.isAccountLinkingApiEnabled() ? `<a class="primary" href="/account/sign-in-methods">Manage sign-in &amp; security ${icons.arrow}</a>` : '';
				const nonce = randomBytes(16).toString("base64");
				const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>My HAPI ID</title><style nonce="${nonce}">${style}</style></head>
<body><header><div class="top"><a class="brand" href="/account">HAPI ID</a><span class="tag">Member account</span></div></header>
<main><div class="intro"><div><span class="eyebrow">Your identity, yours</span><h1>My HAPI ID</h1><p class="tagline">One identity. Every HAPI experience.</p>${manage}</div><div class="member">${name ? `<p class="greeting">Welcome, ${escapeHtml(name)}</p>` : ""}${email ? `<p class="verified"><span class="verified-label">${icons.verified} Verified email</span>${escapeHtml(email)}</p>` : ""}</div></div>
<div class="layout"><section aria-labelledby="security"><div class="section-head"><div><span class="eyebrow">Your account</span><h2 id="security">Sign-in &amp; security</h2><p>Your connected sign-in methods.</p></div></div><div class="methods">${rows.map(row => `<div class="method"><span class="method-icon ${row.label.toLowerCase()}">${icons[row.label as "Email" | "Google" | "Apple" | "Passkeys"]}</span><strong>${row.label}</strong><span class="state${row.connected ? " connected" : ""}">${row.status}</span></div>`).join("")}</div></section>
<div class="side"><section aria-labelledby="details"><div class="section-head"><div><span class="eyebrow">Account details</span><h2 id="details">Profile &amp; recovery</h2></div></div><div class="detail" id="profile"><h3>Profile</h3><p>${name ? `Display name: ${escapeHtml(name)}` : "No display name available."}</p><span>Profile editing not yet available</span></div><div class="detail" id="recovery"><h3>Account recovery</h3><p>Recovery settings are not available yet.</p></div></section><section aria-labelledby="apps"><div class="section-head"><div><span class="eyebrow">Connections</span><h2 id="apps">Connected applications</h2></div></div><div class="ecosystem"><h3>Your HAPI ecosystem</h3><p>Application connections are not available to view yet.</p></div></section></div></div></main><footer>Secured by HAPI ID</footer></body></html>`;
				return reply.header("Content-Security-Policy", `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`)
						.type("text/html; charset=utf-8").send(html);
		});
}