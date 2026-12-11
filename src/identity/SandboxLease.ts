import { z } from "zod";
import { normalizeEmail } from "../email/EmailNormalizationService.js";
import { VerificationError } from "../email/VerificationChallenge.js";

export const SANDBOX_CLIENT_ID = "eliteplus-sso-sandbox";
const MAX_LEASE_MS = 25 * 60 * 1000;
const grantsSchema = z.array(z.object({
	applicationId: z.string().uuid(),
	tenantId: z.string().uuid(),
	emails: z.array(z.string()).min(1),
	enabled: z.boolean()
}).strict());

function utcTimestamp(value: string | undefined): number {
	if (!value || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(value)) return NaN;
	const time = Date.parse(value);
	if (!Number.isFinite(time)) return NaN;
	const canonical = value.replace(/(?:\.(\d{1,3}))?Z$/, (_, fraction: string | undefined) =>
		`.${(fraction ?? "").padEnd(3, "0")}Z`);
	return new Date(time).toISOString() === canonical ? time : NaN;
}

export function sandboxLeaseBinding(clientId: string): string | undefined {
	if (clientId !== SANDBOX_CLIENT_ID) return undefined;
	return `${process.env.HAPI_SSO_SANDBOX_STARTS_AT ?? ""}/${process.env.HAPI_SSO_SANDBOX_EXPIRES_AT ?? ""}`;
}

export function requireSandboxLeaseBinding(clientId: string, binding: string | undefined): void {
	if (clientId !== SANDBOX_CLIENT_ID) return;
	if (!binding || binding !== sandboxLeaseBinding(clientId) ||
		!(Date.now() < utcTimestamp(process.env.HAPI_SSO_SANDBOX_EXPIRES_AT))) {
		throw new VerificationError("UNAUTHORIZED", 401);
	}
}

export function requireSandboxLease(clientId: string, applicationId: string, tenantId: string, email?: string): void {
	if (clientId !== SANDBOX_CLIENT_ID) return;
	const deny = () => { throw new VerificationError("UNAUTHORIZED", 401); };
	const start = utcTimestamp(process.env.HAPI_SSO_SANDBOX_STARTS_AT);
	const end = utcTimestamp(process.env.HAPI_SSO_SANDBOX_EXPIRES_AT);
	const now = Date.now();
	if (!(start <= now && now < end && end - start <= MAX_LEASE_MS)) deny();
	let raw: unknown;
	try {
		raw = JSON.parse(process.env.HAPI_EMAIL_APPLICATION_ALLOWLISTS ?? "");
	} catch (error) {
		if (!(error instanceof SyntaxError)) throw error;
		return deny();
	}
	const parsed = grantsSchema.safeParse(raw);
	if (!parsed.success) return deny();
	const matches = parsed.data.filter(grant => grant.applicationId.toLowerCase() === applicationId.toLowerCase());
	if (matches.length !== 1 || !matches[0].enabled || matches[0].emails.length !== 1 ||
		matches[0].tenantId.toLowerCase() !== tenantId.toLowerCase()) return deny();
	try {
		const allowed = normalizeEmail(matches[0].emails[0]);
		if (email !== undefined && normalizeEmail(email) !== allowed) deny();
	} catch (error) {
		if (!(error instanceof VerificationError)) throw error;
		return deny();
	}
}
