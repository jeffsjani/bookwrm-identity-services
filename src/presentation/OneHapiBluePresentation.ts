import { randomBytes } from "node:crypto";
import { HAPI_ICONS } from "./HapiDesignSystem.js";

export type OneHapiAppearance = "light" | "dark" | "system";

export type OneHapiBluePageInput = {
	title: string;
	heading: string;
	body: string;
	context?: string;
	script?: string;
	appearance?: OneHapiAppearance;
	brandName?: string;
	formActionSelf?: boolean;
	connectSelf?: boolean;
};

export type OneHapiBluePage = {
	html: string;
	contentSecurityPolicy: string;
};

export type OneHapiBlueAccountInput = {
	name?: string;
	email?: string;
	methods: Array<{ name: string; status: string }>;
	connectedApplicationsEnabled: boolean;
	securityCenterEnabled: boolean;
	activeSessionCount: number;
	recoveryAvailable?: boolean;
	csrf: string;
	appearance?: "light" | "dark" | "system";
};

export type OneHapiBlueSecurityInput = {
	name?: string;
	email?: string;
	methods: Array<{ name: string; status: string }>;
	connectedApplicationsEnabled: boolean;
	activeSessionCount: number;
	recoveryAvailable: boolean;
	manageSignInEnabled: boolean;
	activity: Array<{ provider: "APPLE" | "GOOGLE"; action: "LINK" | "UNLINK"; occurredAt: string }>;
	sessions: Array<{ label: string; detail: string }>;
	appearance?: "light" | "dark" | "system";
};

export type OneHapiBlueConnectedApplication = {
	name: string;
	status: "verified" | "suspended";
	connectedAt: string;
};

const STYLE = `
:root{color-scheme:light;--hapi-primary:#006FC4;--hapi-primary-hover:#005AA3;--hapi-primary-active:#004A89;--hapi-navy:#071E49;--hapi-text:#334E68;--hapi-background:#EFF8FF;--hapi-sky:#B9E2FF;--hapi-aqua:#A8EDF4;--hapi-surface:#FFFFFF;--hapi-border:#D8E8F5;--hapi-focus:#0074D4;--hapi-success:#13795B;--hapi-error:#B42318}
:root[data-hapi-appearance="dark"]{color-scheme:dark;--hapi-primary:#54CBFF;--hapi-primary-hover:#79D8FF;--hapi-primary-active:#3EB5E7;--hapi-navy:#F5FAFF;--hapi-text:#C5D9EC;--hapi-background:#071A2F;--hapi-sky:#1C4C70;--hapi-aqua:#2A7890;--hapi-surface:#102B45;--hapi-border:#244965;--hapi-focus:#8CE8FF;--hapi-success:#75D7AD;--hapi-error:#FFB4AB;--hapi-dark-primary:#54CBFF;--hapi-dark-accent:#8CE8FF;--hapi-dark-heading:#F5FAFF;--hapi-dark-text:#C5D9EC}
@media(prefers-color-scheme:dark){:root[data-hapi-appearance="system"]{color-scheme:dark;--hapi-primary:#54CBFF;--hapi-primary-hover:#79D8FF;--hapi-primary-active:#3EB5E7;--hapi-navy:#F5FAFF;--hapi-text:#C5D9EC;--hapi-background:#071A2F;--hapi-sky:#1C4C70;--hapi-aqua:#2A7890;--hapi-surface:#102B45;--hapi-border:#244965;--hapi-focus:#8CE8FF;--hapi-success:#75D7AD;--hapi-error:#FFB4AB;--hapi-dark-primary:#54CBFF;--hapi-dark-accent:#8CE8FF;--hapi-dark-heading:#F5FAFF;--hapi-dark-text:#C5D9EC}:root[data-hapi-appearance="system"] .one-hapi-card button{color:#071A2F}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(circle at 8% 2%,color-mix(in srgb,var(--hapi-sky) 78%,transparent),transparent 27%),radial-gradient(circle at 91% 92%,color-mix(in srgb,var(--hapi-aqua) 42%,transparent),transparent 24%),var(--hapi-background);color:var(--hapi-text);font:16px/1.5 Inter,Open Sans,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
:root[data-hapi-appearance="dark"] body{background:radial-gradient(circle at 8% 2%,rgba(67,158,210,.20),transparent 28%),radial-gradient(circle at 88% 90%,rgba(51,159,174,.16),transparent 25%),var(--hapi-background)}
.one-hapi-header{position:absolute;left:36px;right:36px;top:30px;display:flex;justify-content:space-between;align-items:center;color:var(--hapi-navy)}.one-hapi-wordmark{font-size:20px;font-weight:900;letter-spacing:-.03em}.one-hapi-context{font-size:12px;font-weight:800}
.one-hapi-main{min-height:100vh;display:grid;place-items:center;padding:92px 20px 42px}.one-hapi-card{width:min(470px,calc(100vw - 32px));border:1px solid var(--hapi-border);border-radius:24px;background:var(--hapi-surface);box-shadow:0 24px 70px rgba(21,78,125,.13);padding:38px;position:relative}.one-hapi-card:before{content:"";position:absolute;left:32px;right:32px;top:-1px;height:3px;border-radius:0 0 999px 999px;background:linear-gradient(90deg,var(--hapi-primary),var(--hapi-aqua))}
.one-hapi-eyebrow{display:flex;align-items:center;gap:8px;color:var(--hapi-primary);font-size:12px;font-weight:900;text-transform:uppercase;letter-spacing:.08em}.one-hapi-eyebrow:before{content:"";width:7px;height:7px;border-radius:50%;background:var(--hapi-primary)}
.one-hapi-card h1{margin:18px 0 10px;color:var(--hapi-navy);font-size:34px;line-height:1.1;letter-spacing:-.04em}.one-hapi-card p{line-height:1.55}.one-hapi-card form{margin:0}.one-hapi-card label{display:block;font-weight:800;margin:0 0 8px;color:var(--hapi-navy)}
.one-hapi-card input[type=email],.one-hapi-card input[type=text]{width:100%;min-height:52px;padding:12px 14px;margin:0 0 14px;border:1px solid var(--hapi-border);border-radius:12px;background:var(--hapi-surface);color:var(--hapi-navy);font:inherit}
.one-hapi-card button{width:100%;min-height:52px;padding:12px 16px;border:1px solid var(--hapi-primary);border-radius:12px;background:var(--hapi-primary);color:#fff;font:850 16px Inter,Open Sans,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;overflow-wrap:anywhere;display:flex;align-items:center;justify-content:center;gap:10px;cursor:pointer}
.one-hapi-card button svg{width:22px;height:22px;flex:none}
:root[data-hapi-appearance="dark"] .one-hapi-card button{color:#071A2F}
.one-hapi-card button:hover{background:var(--hapi-primary-hover)}.one-hapi-card button:active{background:var(--hapi-primary-active);transform:translateY(1px)}.one-hapi-card button.secondary,.one-hapi-card button.method-button{margin-top:10px;background:var(--hapi-surface);color:var(--hapi-navy);border-color:var(--hapi-border)}
.one-hapi-card button:disabled{cursor:not-allowed;opacity:.58;background:var(--hapi-surface);color:var(--hapi-text);border-color:var(--hapi-border)}
.one-hapi-card form + form{margin-top:10px}
:root[data-hapi-appearance="dark"] .one-hapi-card button.secondary,:root[data-hapi-appearance="dark"] .one-hapi-card button.method-button{background:var(--hapi-surface);color:#F5FAFF;border-color:var(--hapi-border)}
@media(prefers-color-scheme:dark){:root[data-hapi-appearance="system"] .one-hapi-card button.secondary,:root[data-hapi-appearance="system"] .one-hapi-card button.method-button{background:var(--hapi-surface);color:#F5FAFF;border-color:var(--hapi-border)}}
.one-hapi-card a,.one-hapi-card summary{color:var(--hapi-primary);font-weight:800}.one-hapi-card a:focus-visible,.one-hapi-card button:focus-visible,.one-hapi-card input:focus-visible,.one-hapi-card summary:focus-visible{outline:3px solid var(--hapi-focus);outline-offset:3px}
.one-hapi-card form a.primary{display:flex;width:100%;min-height:52px;padding:12px 16px;align-items:center;justify-content:center;border:1px solid var(--hapi-primary);border-radius:12px;background:var(--hapi-primary);color:#fff;text-decoration:none}
:root[data-hapi-appearance="dark"] .one-hapi-card form a.primary{color:#071A2F}
.one-hapi-card .error,.one-hapi-card .notice,.one-hapi-card .neutral,.one-hapi-card .success-indicator{border-radius:12px;padding:12px 14px;border:1px solid var(--hapi-border);line-height:1.45}.one-hapi-card .error{background:color-mix(in srgb,var(--hapi-error) 8%,var(--hapi-surface));color:var(--hapi-error)}.one-hapi-card .notice{background:color-mix(in srgb,var(--hapi-success) 8%,var(--hapi-surface));color:var(--hapi-success)}.one-hapi-card .neutral{background:color-mix(in srgb,var(--hapi-sky) 12%,var(--hapi-surface));color:var(--hapi-text)}.one-hapi-card .success-indicator{background:color-mix(in srgb,var(--hapi-success) 10%,var(--hapi-surface));color:var(--hapi-navy)}.one-hapi-card .success-indicator strong{display:block;color:var(--hapi-success)}.one-hapi-card .success-indicator p{margin:6px 0 0}
.one-hapi-card .otp-code{text-align:center;font-size:22px;font-weight:850;letter-spacing:.28em}.one-hapi-consent-copy{display:grid;gap:4px;margin:16px 0;padding:14px;border:1px solid var(--hapi-border);border-radius:12px;background:color-mix(in srgb,var(--hapi-sky) 10%,var(--hapi-surface));font-size:14px}.one-hapi-consent-section{display:grid;gap:6px;margin:16px 0;padding:14px;border:1px solid var(--hapi-border);border-radius:12px;background:color-mix(in srgb,var(--hapi-sky) 10%,var(--hapi-surface))}.one-hapi-consent-section.one-hapi-application{border:2px solid var(--hapi-primary);box-shadow:0 8px 20px rgba(21,78,125,.08)}.one-hapi-consent-section h2{margin:0;color:var(--hapi-navy);font-size:16px;letter-spacing:.02em}.one-hapi-consent-label{margin:10px 0 2px!important;color:var(--hapi-text);font-size:12px;font-weight:850}.one-hapi-consent-value{margin:0!important;font-weight:800}.one-hapi-consent-value .verified{display:inline-block;margin-left:8px;color:var(--hapi-success);font-size:12px}.one-hapi-footer{text-align:center;margin:18px 0 0;font-size:12px;color:var(--hapi-text)}
.one-hapi-card .returning{margin:14px 0;padding:14px 16px;border-left:3px solid var(--hapi-primary);border-radius:10px;background:color-mix(in srgb,var(--hapi-sky) 12%,var(--hapi-surface))}.one-hapi-card .returning p{margin:0;color:var(--hapi-navy);font-weight:850}.one-hapi-card details{margin:12px 0 0}.one-hapi-card summary{min-height:44px;display:flex;align-items:center;cursor:pointer}
@media(max-width:700px){.one-hapi-header{left:18px;right:18px;top:18px}.one-hapi-context{display:none}.one-hapi-main{padding:76px 16px 24px}.one-hapi-card{padding:26px 20px;border-radius:20px}.one-hapi-card h1{font-size:30px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
:root[data-hapi-appearance="dark"] .one-hapi-card button:not(.secondary):not(.method-button){color:#071A2F}
@media(prefers-color-scheme:dark){:root[data-hapi-appearance="system"] .one-hapi-card button:not(.secondary):not(.method-button){color:#071A2F}}
`;

export function escapeOneHapiText(value: string): string {
	return value.replace(/[&<>"']/g, character => ({
		"&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
	})[character]!);
}

export function renderOneHapiBlueAuthPage(input: OneHapiBluePageInput): OneHapiBluePage {
	const nonce = randomBytes(16).toString("base64");
	const scriptNonce = input.script ? randomBytes(16).toString("base64") : undefined;
	const appearance = input.appearance ?? "system";
	const context = input.context ? `<p class="one-hapi-eyebrow">${escapeOneHapiText(input.context)}</p>` : "";
	const brandContext = input.brandName
		? `<span class="one-hapi-context">Secure identity</span>`
		: `<span class="one-hapi-context">Secure identity</span>`;
	const html = `<!doctype html><html lang="en" data-hapi-appearance="${appearance}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>${escapeOneHapiText(input.title)}</title><style nonce="${nonce}">${STYLE}</style></head>
<body data-hapi-appearance="${appearance}">
<header class="one-hapi-header"><span class="one-hapi-wordmark">HAPI ID</span>${brandContext}</header>
<main class="one-hapi-main"><article class="one-hapi-card">${context}<h1>${escapeOneHapiText(input.heading)}</h1>${input.body}</article></main>
${input.script ? `<script nonce="${scriptNonce}">${input.script}</script>` : ""}
</body></html>`;
	return {
		html,
		contentSecurityPolicy: `default-src 'none'; style-src 'nonce-${nonce}';${scriptNonce ? ` script-src 'nonce-${scriptNonce}';` : ""}${input.connectSelf ? " connect-src 'self';" : ""} base-uri 'none';${input.formActionSelf ? " form-action 'self';" : ""} frame-ancestors 'none'`,
	};
}

const ACCOUNT_STYLE = `
:root{color-scheme:light;--hapi-primary:#006FC4;--hapi-primary-hover:#005AA3;--hapi-navy:#071E49;--hapi-text:#334E68;--hapi-background:#EFF8FF;--hapi-sky:#B9E2FF;--hapi-aqua:#A8EDF4;--hapi-surface:#FFFFFF;--hapi-border:#D8E8F5;--hapi-focus:#0074D4;--hapi-success:#13795B}
:root[data-hapi-appearance="dark"]{color-scheme:dark;--hapi-primary:#54CBFF;--hapi-navy:#F5FAFF;--hapi-text:#C5D9EC;--hapi-background:#071A2F;--hapi-sky:#1C4C70;--hapi-aqua:#2A7890;--hapi-surface:#102B45;--hapi-border:#244965;--hapi-focus:#8CE8FF;--hapi-success:#75D7AD}
@media(prefers-color-scheme:dark){:root[data-hapi-appearance="system"]{color-scheme:dark;--hapi-primary:#54CBFF;--hapi-navy:#F5FAFF;--hapi-text:#C5D9EC;--hapi-background:#071A2F;--hapi-sky:#1C4C70;--hapi-aqua:#2A7890;--hapi-surface:#102B45;--hapi-border:#244965;--hapi-focus:#8CE8FF;--hapi-success:#75D7AD}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(circle at 8% 2%,color-mix(in srgb,var(--hapi-sky) 50%,transparent),transparent 26%),radial-gradient(circle at 92% 92%,color-mix(in srgb,var(--hapi-aqua) 32%,transparent),transparent 24%),var(--hapi-background);color:var(--hapi-text);font:16px/1.5 Inter,Open Sans,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
:root[data-hapi-appearance="dark"] body{background:radial-gradient(circle at 8% 2%,rgba(67,158,210,.16),transparent 28%),var(--hapi-background)}
.account-shell{max-width:1180px;margin:0 auto;padding:28px}.account-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px}.wordmark{color:var(--hapi-navy);font-size:20px;font-weight:900}.appearance-label{font-size:12px;font-weight:800;color:var(--hapi-text)}
.account-header{display:flex;align-items:center;gap:14px;margin-bottom:22px}.avatar{width:62px;height:62px;border-radius:50%;display:grid;place-items:center;background:linear-gradient(135deg,var(--hapi-sky),var(--hapi-aqua));color:var(--hapi-navy);font-weight:900}.account-header h1{margin:0;color:var(--hapi-navy);font-size:32px;line-height:1.1}.account-header p{margin:5px 0 0}
.account-grid{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(280px,.65fr);gap:18px}.stack{display:grid;gap:18px}.panel{border:1px solid var(--hapi-border);border-radius:18px;background:var(--hapi-surface);box-shadow:0 12px 34px rgba(21,78,125,.07);padding:20px}.panel h2{display:flex;align-items:center;gap:8px;margin:0 0 14px;color:var(--hapi-navy);font-size:17px}.panel h2 svg{width:18px;height:18px;flex:none;color:var(--hapi-primary)}.row{display:flex;justify-content:space-between;gap:12px;align-items:center;padding:12px 0;border-top:1px solid var(--hapi-border)}.row:first-of-type{border-top:0}.row-name{font-weight:850;font-size:14px}.status{border-radius:999px;padding:6px 9px;background:color-mix(in srgb,var(--hapi-success) 10%,var(--hapi-surface));color:var(--hapi-success);font-size:12px;font-weight:850}.account-muted{margin:0;color:var(--hapi-text);font-size:14px}.panel a,.panel button{display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:10px 14px;border-radius:10px;text-decoration:none;font-weight:850}.panel a{border:1px solid var(--hapi-border);color:var(--hapi-navy)}.panel .account-action{width:100%;background:var(--hapi-surface);color:var(--hapi-primary);border:1px solid var(--hapi-border)}.panel form{margin:0}.panel form button{width:100%;border:1px solid var(--hapi-border);background:var(--hapi-surface);color:var(--hapi-navy)}
.panel a:focus-visible,.panel button:focus-visible{outline:3px solid var(--hapi-focus);outline-offset:3px}
@media(max-width:700px){.account-shell{padding:18px 14px}.account-header h1{font-size:26px}.account-grid{grid-template-columns:1fr}.panel{padding:16px}.account-header{align-items:flex-start}.appearance-label{display:none}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
`;

export function renderOneHapiBlueAccountPage(input: OneHapiBlueAccountInput): OneHapiBluePage {
	const nonce = randomBytes(16).toString("base64");
	const appearance = input.appearance ?? "system";
	const name = input.name?.trim();
	const email = input.email?.trim();
	const nameMarkup = name ? escapeOneHapiText(name) : "My HAPI ID";
	const emailMarkup = email ? escapeOneHapiText(email) : "No verified email available";
	const methodRows = input.methods.map(method =>
		`<div class="row"><span class="row-name">${escapeOneHapiText(method.name)}</span><span class="status">${escapeOneHapiText(method.status)}</span></div>`
	).join("");
	const securityLink = input.securityCenterEnabled
		? `<a class="account-action" href="/account/security">Manage sign-in and security</a>` : "";
	const applicationsLink = input.connectedApplicationsEnabled
		? `<a class="account-action" href="/account/connected-apps">View connected applications</a>` : '<p class="account-muted">Connected applications are not available to view.</p>';
	const body = `<!doctype html><html lang="en" data-hapi-appearance="${appearance}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>My HAPI ID</title><style nonce="${nonce}">${ACCOUNT_STYLE}</style></head>
<body><main class="account-shell"><div class="account-top"><span class="wordmark">HAPI ID</span><span class="appearance-label">Personal account</span></div>
<header class="account-header"><div class="avatar">${escapeOneHapiText(name ? name.split(/\s+/).map(part => part[0]).join("").slice(0, 2).toUpperCase() : "H")}</div><div><h1>${nameMarkup}</h1><p>${emailMarkup}${email ? " · Verified" : ""}</p></div></header>
<div class="account-grid"><div class="stack">
<section class="panel" aria-labelledby="my-hapi-id-heading"><h2 id="my-hapi-id-heading">${HAPI_ICONS.verified}My HAPI ID</h2><div class="row"><span class="row-name">Display name</span><span>${nameMarkup}</span></div><div class="row"><span class="row-name">Verified email</span><span>${emailMarkup}</span></div></section>
<section class="panel" aria-labelledby="connected-apps-heading"><h2 id="connected-apps-heading">${HAPI_ICONS.arrow}Connected applications</h2>${applicationsLink}</section>
<section class="panel" aria-labelledby="sign-in-security-heading"><h2 id="sign-in-security-heading">${HAPI_ICONS.Passkeys}Sign-in and security</h2>${methodRows || '<div class="row"><span class="row-name">No available methods</span></div>'}${securityLink}</section>
</div><div class="stack">
<section class="panel" aria-labelledby="devices-heading"><h2 id="devices-heading">${HAPI_ICONS.arrow}Devices and sessions</h2><div class="row"><span class="row-name">This browser</span><span class="status">Active</span></div><div class="row"><span class="row-name">Active sessions</span><span>${input.activeSessionCount}</span></div></section>
<section class="panel" aria-labelledby="privacy-heading"><h2 id="privacy-heading">${HAPI_ICONS.verified}Privacy and permissions</h2><p class="account-muted">Applications receive only the information shown when you consent. Review shared information and permissions before approving access.</p></section>
<section class="panel" aria-labelledby="recovery-heading"><h2 id="recovery-heading">${HAPI_ICONS.Email}Account recovery</h2><p class="account-muted">${input.recoveryAvailable ? "Email recovery is available." : "No recovery method is available."}</p></section>
<section class="panel"><h2>Sign out</h2><form method="post" action="/account/logout"><input type="hidden" name="csrf" value="${escapeOneHapiText(input.csrf)}"><button type="submit">Sign out of HAPI ID</button></form></section>
</div></div></main></body></html>`;
	return {
		html: body,
		contentSecurityPolicy: `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
	};
}

export function renderOneHapiBlueSecurityPage(input: OneHapiBlueSecurityInput): OneHapiBluePage {
	const nonce = randomBytes(16).toString("base64");
	const appearance = input.appearance ?? "system";
	const name = input.name?.trim();
	const email = input.email?.trim();
	const methodRows = input.methods.map(method =>
		`<div class="row"><span class="row-name">${escapeOneHapiText(method.name)}</span><span class="status">${escapeOneHapiText(method.status)}</span></div>`
	).join("");
	const sessionRows = input.sessions.map(session =>
		`<div class="row"><span class="row-name">${escapeOneHapiText(session.label)}</span><span>${escapeOneHapiText(session.detail)}</span></div>`
	).join("");
	const activityRows = input.activity.map(item =>
		`<div class="row"><span class="row-name">${item.provider === "APPLE" ? "Apple" : "Google"} ${item.action === "LINK" ? "connected" : "disconnected"}</span><span>${escapeOneHapiText(item.occurredAt)} (UTC)</span></div>`
	).join("");
	const body = `<!doctype html><html lang="en" data-hapi-appearance="${appearance}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Security Center | My HAPI ID</title><style nonce="${nonce}">${ACCOUNT_STYLE}</style></head>
<body><main class="account-shell"><div class="account-top"><a class="wordmark" href="/account" style="text-decoration:none">HAPI ID</a><a class="appearance-label" href="/account" style="text-decoration:none">My HAPI ID</a></div>
<header class="account-header"><div class="avatar">${escapeOneHapiText(name ? name.split(/\s+/).map(part => part[0]).join("").slice(0, 2).toUpperCase() : "H")}</div><div><h1>Security Center</h1><p>My HAPI ID sign-in and security</p></div></header>
<div class="account-grid"><div class="stack">
<section class="panel"><h2>${HAPI_ICONS.verified}My HAPI ID</h2><div class="row"><span class="row-name">Display name</span><span>${escapeOneHapiText(name || "Not available")}</span></div><div class="row"><span class="row-name">Verified email</span><span>${escapeOneHapiText(email || "Not available")}</span></div></section>
<section class="panel"><h2>${HAPI_ICONS.arrow}Connected applications</h2><p class="account-muted">${input.connectedApplicationsEnabled ? "Review application connections from My HAPI ID." : "Connected application management is not available."}</p>${input.connectedApplicationsEnabled ? '<a class="account-action" href="/account/connected-apps">View connected applications</a>' : ""}</section>
<section class="panel"><h2>${HAPI_ICONS.Passkeys}Sign-in and security</h2>${methodRows || '<div class="row"><span class="row-name">No available methods</span></div>'}${input.manageSignInEnabled ? '<a class="account-action" href="/account/sign-in-methods">Manage sign-in methods</a>' : '<p class="account-muted">Sign-in method management requires a fresh account sign-in.</p>'}</section>
</div><div class="stack">
<section class="panel"><h2>${HAPI_ICONS.arrow}Devices and sessions</h2>${sessionRows || '<div class="row"><span class="row-name">This browser</span><span class="status">Active</span></div>'}<div class="row"><span class="row-name">Active sessions</span><span>${input.activeSessionCount}</span></div></section>
<section class="panel"><h2>${HAPI_ICONS.verified}Privacy and permissions</h2><p class="account-muted">Applications receive only the information shown when you consent. Disconnections stop future sign-in authorization; they do not delete application accounts.</p></section>
<section class="panel"><h2>${HAPI_ICONS.Email}Account recovery</h2><p class="account-muted">${input.recoveryAvailable ? "Email recovery is available." : "No recovery method is available."}</p></section>
<section class="panel"><h2>Security activity</h2>${activityRows || '<p class="account-muted">No sign-in method changes recorded.</p>'}</section>
</div></div></main></body></html>`;
	return {
		html: body,
		contentSecurityPolicy: `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
	};
}

export function renderOneHapiBlueConnectedApplicationsPage(applications: OneHapiBlueConnectedApplication[], appearance: "light" | "dark" | "system" = "system"): OneHapiBluePage {
	const nonce = randomBytes(16).toString("base64");
	const rows = applications.map(application =>
		`<div class="row"><div><span class="row-name">${escapeOneHapiText(application.name)}</span><p class="account-muted">Connected ${escapeOneHapiText(application.connectedAt.slice(0, 10))}</p></div><span class="status">${application.status === "verified" ? "Connected" : "Suspended"}</span></div>`
	).join("");
	const body = `<!doctype html><html lang="en" data-hapi-appearance="${appearance}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Connected applications | My HAPI ID</title><style nonce="${nonce}">${ACCOUNT_STYLE}</style></head>
<body><main class="account-shell"><div class="account-top"><a class="wordmark" href="/account" style="text-decoration:none">HAPI ID</a><a class="appearance-label" href="/account" style="text-decoration:none">My HAPI ID</a></div>
<header class="account-header"><div class="avatar">H</div><div><h1>Connected applications</h1><p>Review applications connected to your HAPI ID</p></div></header>
<div class="account-grid"><div class="stack"><section class="panel"><h2>${HAPI_ICONS.arrow}Applications</h2>${rows || '<p class="account-muted">No completed connections are recorded for this HAPI ID.</p>'}</section></div><div class="stack">
<section class="panel"><h2>${HAPI_ICONS.verified}What information is shared</h2><p class="account-muted">Applications receive only the information shown at consent, such as a verified email address or unique account identifier.</p></section>
<section class="panel"><h2>${HAPI_ICONS.Passkeys}Permissions</h2><p class="account-muted">Review permissions in the application consent shown before sign-in. No additional companion or marketplace permissions are assumed here.</p></section>
<section class="panel"><h2>${HAPI_ICONS.arrow}What disconnection means</h2><p class="account-muted">Disconnection stops future HAPI sign-in authorization for the application. It does not delete the application account or remove previously completed data outside HAPI ID.</p></section>
</div></div></main></body></html>`;
	return {
		html: body,
		contentSecurityPolicy: `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
	};
}
