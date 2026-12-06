import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { siApple, siGoogle } from "simple-icons";

export const HAPI_DESIGN_TOKENS = `color-scheme:light;--ink:#172b28;--muted:#52645e;--green:#176b4d;--green-dark:#104d39;--line:#d6e1d9;--surface:#fff;--background:#f8faf8;--accent:#b35b2c;--focus:#a8451f`;

const resolveIcon = createRequire(import.meta.url).resolve;
const lucide = (name: string) => readFileSync(resolveIcon(`lucide-static/icons/${name}.svg`), "utf8")
		.replace("<svg ", '<svg aria-hidden="true" focusable="false" ');
const brandIcon = (path: string) => `<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d="${path}"/></svg>`;
export const HAPI_ICONS = {
		Email: lucide("mail"), Google: brandIcon(siGoogle.path), Apple: brandIcon(siApple.path),
		Passkeys: lucide("key-round"), arrow: lucide("arrow-right"), verified: lucide("badge-check")
};