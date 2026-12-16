import { randomBytes } from "node:crypto";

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
	csrf: string;
	appearance?: "light" | "dark" | "system";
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
.one-hapi-card button{width:100%;min-height:52px;padding:12px 16px;border:1px solid var(--hapi-primary);border-radius:12px;background:var(--hapi-primary);color:#fff;font:850 16px Inter,Open Sans,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;overflow-wrap:anywhere;display:flex;align-items:center;justify-content:center;gap:10px}
.one-hapi-card button svg{width:22px;height:22px;flex:none}
:root[data-hapi-appearance="dark"] .one-hapi-card button{color:#071A2F}
.one-hapi-card button:hover{background:var(--hapi-primary-hover)}.one-hapi-card button:active{background:var(--hapi-primary-active);transform:translateY(1px)}.one-hapi-card button.secondary,.one-hapi-card button.method-button{margin-top:10px;background:var(--hapi-surface);color:var(--hapi-navy);border-color:var(--hapi-border)}
:root[data-hapi-appearance="dark"] .one-hapi-card button.secondary,:root[data-hapi-appearance="dark"] .one-hapi-card button.method-button{background:var(--hapi-surface);color:#F5FAFF;border-color:var(--hapi-border)}
@media(prefers-color-scheme:dark){:root[data-hapi-appearance="system"] .one-hapi-card button.secondary,:root[data-hapi-appearance="system"] .one-hapi-card button.method-button{background:var(--hapi-surface);color:#F5FAFF;border-color:var(--hapi-border)}}
.one-hapi-card a,.one-hapi-card summary{color:var(--hapi-primary);font-weight:800}.one-hapi-card a:focus-visible,.one-hapi-card button:focus-visible,.one-hapi-card input:focus-visible,.one-hapi-card summary:focus-visible{outline:3px solid var(--hapi-focus);outline-offset:3px}
.one-hapi-card .error,.one-hapi-card .notice{border-radius:12px;padding:12px 14px;border:1px solid var(--hapi-border);line-height:1.45}.one-hapi-card .error{background:color-mix(in srgb,var(--hapi-error) 8%,var(--hapi-surface));color:var(--hapi-error)}.one-hapi-card .notice{background:color-mix(in srgb,var(--hapi-success) 8%,var(--hapi-surface));color:var(--hapi-success)}
.one-hapi-card .otp-code{text-align:center;font-size:22px;font-weight:850;letter-spacing:.28em}.one-hapi-consent-copy{display:grid;gap:4px;margin:16px 0;padding:14px;border:1px solid var(--hapi-border);border-radius:12px;background:color-mix(in srgb,var(--hapi-sky) 10%,var(--hapi-surface));font-size:14px}.one-hapi-footer{text-align:center;margin:18px 0 0;font-size:12px;color:var(--hapi-text)}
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
.account-grid{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(280px,.65fr);gap:18px}.stack{display:grid;gap:18px}.panel{border:1px solid var(--hapi-border);border-radius:18px;background:var(--hapi-surface);box-shadow:0 12px 34px rgba(21,78,125,.07);padding:20px}.panel h2{margin:0 0 14px;color:var(--hapi-navy);font-size:17px}.row{display:flex;justify-content:space-between;gap:12px;align-items:center;padding:12px 0;border-top:1px solid var(--hapi-border)}.row:first-of-type{border-top:0}.row-name{font-weight:850;font-size:14px}.status{border-radius:999px;padding:6px 9px;background:color-mix(in srgb,var(--hapi-success) 10%,var(--hapi-surface));color:var(--hapi-success);font-size:12px;font-weight:850}.panel a,.panel button{display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:10px 14px;border-radius:10px;text-decoration:none;font-weight:850}.panel a{border:1px solid var(--hapi-border);color:var(--hapi-navy)}.panel form{margin:0}.panel form button{width:100%;border:1px solid var(--hapi-border);background:var(--hapi-surface);color:var(--hapi-navy)}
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
	const managementLink = input.securityCenterEnabled
		? `<div class="row"><span class="row-name">Passkeys & sign-in methods</span><a href="/account/security">Manage passkeys</a></div>`
		: "";
	const securityLink = input.securityCenterEnabled
		? `<a href="/account/security">Security Center</a>` : "";
	const applicationsLink = input.connectedApplicationsEnabled
		? `<a href="/account/connected-apps">Connected applications</a>` : "";
	const body = `<!doctype html><html lang="en" data-hapi-appearance="${appearance}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>My HAPI ID</title><style nonce="${nonce}">${ACCOUNT_STYLE}</style></head>
<body><main class="account-shell"><div class="account-top"><span class="wordmark">HAPI ID</span><span class="appearance-label">Personal account</span></div>
<header class="account-header"><div class="avatar">${escapeOneHapiText(name ? name.split(/\s+/).map(part => part[0]).join("").slice(0, 2).toUpperCase() : "H")}</div><div><h1>${nameMarkup}</h1><p>${emailMarkup}${email ? " · Verified" : ""}</p></div></header>
<div class="account-grid"><div class="stack"><section class="panel"><h2>Sign-in methods</h2>${methodRows || '<div class="row"><span class="row-name">No available methods</span></div>'}${managementLink}</section><section class="panel"><h2>Account access</h2>${securityLink}${applicationsLink}</section></div>
<div class="stack"><section class="panel"><h2>Active sessions</h2><div class="row"><span class="row-name">This browser</span><span class="status">Active</span></div><div class="row"><span class="row-name">Other active sessions</span><span>${input.activeSessionCount}</span></div></section><section class="panel"><h2>Sign out</h2><form method="post" action="/account/logout"><input type="hidden" name="csrf" value="${escapeOneHapiText(input.csrf)}"><button type="submit">Sign out of HAPI ID</button></form></section></div></div></main></body></html>`;
	return {
		html: body,
		contentSecurityPolicy: `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
	};
}
