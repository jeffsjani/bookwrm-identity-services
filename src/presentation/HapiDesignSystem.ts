import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { siApple } from "simple-icons";

export const HAPI_DESIGN_TOKENS = `color-scheme:light;--ink:#071E49;--muted:#334E68;--green:#006FC4;--green-dark:#005AA3;--line:#D8E8F5;--surface:#fff;--background:#EFF8FF;--accent:#54CBFF;--focus:#0074D4`;

const resolveIcon = createRequire(import.meta.url).resolve;
const lucide = (name: string) => readFileSync(resolveIcon(`lucide-static/icons/${name}.svg`), "utf8")
		.replace("<svg ", '<svg aria-hidden="true" focusable="false" ');
const brandIcon = (path: string) => `<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d="${path}"/></svg>`;
const googleIcon = `<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
<path d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" fill="#4285F4"/>
<path d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" fill="#34A853"/>
<path d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" fill="#FBBC05"/>
<path d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" fill="#EA4335"/>
</svg>`;
export const HAPI_ICONS = {
		Email: lucide("mail"), Google: googleIcon, Apple: brandIcon(siApple.path),
		Passkeys: lucide("key-round"), arrow: lucide("arrow-right"), verified: lucide("badge-check")
};