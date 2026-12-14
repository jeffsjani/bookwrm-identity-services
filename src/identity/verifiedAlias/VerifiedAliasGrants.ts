import { configuration } from "../../config/ConfigurationService.js";

export const PRODUCTION_ALIAS_CLIENT_ID = "eliteplus-web";
export const LOCAL_STAGING_ALIAS_CLIENT_ID = "eliteplus-attestation-local";
export const STAGING_ALIAS_CLIENT_ID = "eliteplus-staging-sso";
export const PRODUCTION_ALIAS_GRANTS_ENV = "HAPI_PRODUCTION_ALIAS_CLIENT_GRANTS";
export const PRODUCTION_ALIAS_PILOT_SUBJECTS_ENV = "HAPI_PRODUCTION_ALIAS_PILOT_SUBJECTS";

export type ProductionAliasGrant = {
	clientId: string;
	applicationId: string;
	tenantId: string;
};

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export class InvalidProductionAliasConfiguration extends Error {
	constructor(readonly setting: string) {
		super(`Invalid ${setting}`);
	}
}

export function parseProductionAliasGrants(value: string | undefined): ProductionAliasGrant[] {
	if (!value?.trim()) return [];
	let parsed: unknown;
	try {
		parsed = JSON.parse(value);
	} catch {
		throw new InvalidProductionAliasConfiguration(PRODUCTION_ALIAS_GRANTS_ENV);
	}
	if (!Array.isArray(parsed)) throw new InvalidProductionAliasConfiguration(PRODUCTION_ALIAS_GRANTS_ENV);

	const grants = parsed.map((entry): ProductionAliasGrant => {
		if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
			throw new InvalidProductionAliasConfiguration(PRODUCTION_ALIAS_GRANTS_ENV);
		}
		const grant = entry as Record<string, unknown>;
		if (Object.keys(grant).sort().join(",") !== "applicationId,clientId,tenantId" ||
			grant.clientId !== PRODUCTION_ALIAS_CLIENT_ID ||
			typeof grant.applicationId !== "string" || !uuid.test(grant.applicationId) ||
			typeof grant.tenantId !== "string" || !uuid.test(grant.tenantId)) {
			throw new InvalidProductionAliasConfiguration(PRODUCTION_ALIAS_GRANTS_ENV);
		}
		return { clientId: grant.clientId, applicationId: grant.applicationId, tenantId: grant.tenantId };
	});

	const keys = grants.map(grant => `${grant.clientId}\0${grant.applicationId}\0${grant.tenantId}`);
	if (new Set(keys).size !== keys.length) throw new InvalidProductionAliasConfiguration(PRODUCTION_ALIAS_GRANTS_ENV);
	return grants;
}

export function parseProductionAliasPilotSubjects(value: string | undefined): Set<string> {
	if (!value?.trim()) return new Set();
	const subjects = value.split(",").map(subject => subject.trim()).filter(Boolean);
	if (subjects.some(subject => !uuid.test(subject))) {
		throw new InvalidProductionAliasConfiguration(PRODUCTION_ALIAS_PILOT_SUBJECTS_ENV);
	}
	return new Set(subjects);
}

export function configuredProductionAliasGrants(): ProductionAliasGrant[] {
	return parseProductionAliasGrants(configuration.get(PRODUCTION_ALIAS_GRANTS_ENV));
}

export function configuredProductionAliasPilotSubjects(): Set<string> {
	return parseProductionAliasPilotSubjects(configuration.get(PRODUCTION_ALIAS_PILOT_SUBJECTS_ENV));
}
