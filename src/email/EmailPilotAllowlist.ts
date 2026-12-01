import { normalizeEmail } from "./EmailNormalizationService.js";
import type { VerificationContext } from "./VerificationChallenge.js";

export type EmailPilotAllowlist = {
	configured: boolean;
	allows(email: string, context?: VerificationContext): boolean;
};

export function emailPilotAllowlistFromEnvironment(
	env: NodeJS.ProcessEnv,
	production = false
): EmailPilotAllowlist {
	const raw = env.HAPI_EMAIL_PILOT_ALLOWLIST;
	const applicationId = env.HAPI_EMAIL_PILOT_APPLICATION_ID?.trim().toLowerCase();
	const emails = new Set<string>();
	if (raw !== undefined) {
		const entries = raw.split(",");
		if (entries.some(entry => !entry.trim())) throw new Error("HAPI_EMAIL_PILOT_ALLOWLIST must contain exact email addresses");
		for (const entry of entries) {
			try {
				emails.add(normalizeEmail(entry));
			} catch {
				throw new Error("HAPI_EMAIL_PILOT_ALLOWLIST must contain exact email addresses");
			}
		}
	}
	if (applicationId && !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(applicationId)) {
		throw new Error("HAPI_EMAIL_PILOT_APPLICATION_ID must be a UUID");
	}
	const configured = emails.size > 0 && Boolean(applicationId);
	if (production && (raw !== undefined || applicationId !== undefined) && !configured) {
		throw new Error("HAPI_EMAIL_PILOT_ALLOWLIST and HAPI_EMAIL_PILOT_APPLICATION_ID must be configured together");
	}
	const applications = applicationAllowlistsFromEnvironment(env.HAPI_EMAIL_APPLICATION_ALLOWLISTS);
	return {
		configured: production ? configured : emails.size > 0,
		allows: (email, context) => {
			if (!production && raw === undefined && applicationId === undefined) return true;
			const normalized = normalizeEmail(email);
			const pilot = emails.has(normalized) &&
				(!production && !applicationId || Boolean(applicationId && context?.applicationId?.toLowerCase() === applicationId));
			if (pilot) return true;
			// Additive, per-application grants: an unknown application, a different tenant or an unlisted email never matches.
			const grant = context?.applicationId
				? applications.get(context.applicationId.toLowerCase()) : undefined;
			return Boolean(grant && grant.enabled && context?.tenantId?.toLowerCase() === grant.tenantId &&
				grant.emails.has(normalized));
		}
	};
}

type ApplicationGrant = { tenantId: string; emails: Set<string>; enabled: boolean };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// HAPI_EMAIL_APPLICATION_ALLOWLISTS: JSON array of
// { "applicationId": UUID, "tenantId": UUID, "emails": ["exact@address", ...], "enabled": true|false }.
// Unset means no additional application is granted. Any malformed entry fails startup closed.
function applicationAllowlistsFromEnvironment(raw: string | undefined): Map<string, ApplicationGrant> {
	const grants = new Map<string, ApplicationGrant>();
	if (raw === undefined) return grants;
	const invalid = () => new Error("HAPI_EMAIL_APPLICATION_ALLOWLISTS must be a JSON array of exact application grants");
	let parsed: unknown;
	try { parsed = JSON.parse(raw); } catch { throw invalid(); }
	if (!Array.isArray(parsed)) throw invalid();
	for (const entry of parsed) {
		if (typeof entry !== "object" || entry === null) throw invalid();
		const { applicationId, tenantId, emails, enabled, ...extra } = entry as Record<string, unknown>;
		if (Object.keys(extra).length || typeof applicationId !== "string" || typeof tenantId !== "string" ||
			!UUID.test(applicationId) || !UUID.test(tenantId) || typeof enabled !== "boolean" ||
			!Array.isArray(emails) || emails.length === 0 || emails.some(item => typeof item !== "string")) throw invalid();
		const key = applicationId.toLowerCase();
		if (grants.has(key)) throw invalid();
		const set = new Set<string>();
		for (const item of emails as string[]) {
			try { set.add(normalizeEmail(item)); } catch { throw invalid(); }
		}
		grants.set(key, { tenantId: tenantId.toLowerCase(), emails: set, enabled });
	}
	return grants;
}