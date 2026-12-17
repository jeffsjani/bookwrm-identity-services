import { createHash } from "node:crypto";

export type ConsentDisclosureInput = {
	identitySubjectId: string;
	oidcSubject: string;
	tenantId: string;
	applicationId: string;
	clientId: string;
	scope: string;
	canonicalEmail?: string;
	canonicalEmailVerified?: boolean;
	applicationAlias?: {
		email: string;
		emailVerified: true;
	};
};

export type AuthorizedConsentDisclosure = {
	primaryEmail?: string;
	primaryEmailVerified: boolean;
	sharedEmail?: string;
	sharedEmailVerified: boolean;
	name?: string;
	fingerprint: string;
};

export class UnauthorizedConsentDisclosure extends Error {
	constructor(readonly reason: "missing_alias" | "unauthorized_fallback") {
		super(reason);
	}
}

export function authorizedConsentDisclosure(input: ConsentDisclosureInput): AuthorizedConsentDisclosure {
	const scopes = new Set(input.scope.split(/\s+/).filter(Boolean));
	const canonicalVerified = input.canonicalEmailVerified === true;
	if (scopes.has("email") && canonicalVerified && input.applicationAlias === undefined) {
		return {
			primaryEmail: input.canonicalEmail,
			primaryEmailVerified: canonicalVerified,
			sharedEmail: input.canonicalEmail,
			sharedEmailVerified: canonicalVerified,
			fingerprint: consentDisclosureFingerprint(input)
		};
	}
	if (scopes.has("email") && input.applicationAlias !== undefined) {
		if (!input.applicationAlias.email.trim() || input.applicationAlias.emailVerified !== true) {
			throw new UnauthorizedConsentDisclosure("missing_alias");
		}
		return {
			primaryEmail: input.canonicalEmail,
			primaryEmailVerified: canonicalVerified,
			sharedEmail: input.applicationAlias.email,
			sharedEmailVerified: true,
			fingerprint: consentDisclosureFingerprint(input)
		};
	}
	if (scopes.has("email") && !canonicalVerified) {
		throw new UnauthorizedConsentDisclosure("unauthorized_fallback");
	}
	return {
		primaryEmail: input.canonicalEmail,
		primaryEmailVerified: canonicalVerified,
		sharedEmail: undefined,
		sharedEmailVerified: false,
		fingerprint: consentDisclosureFingerprint(input)
	};
}

export function consentDisclosureFingerprint(input: ConsentDisclosureInput): string {
	return createHash("sha256").update(JSON.stringify({
		identitySubjectId: input.identitySubjectId,
		oidcSubject: input.oidcSubject,
		tenantId: input.tenantId,
		applicationId: input.applicationId,
		clientId: input.clientId,
		scope: input.scope,
		canonicalEmail: input.canonicalEmail ?? null,
		canonicalEmailVerified: input.canonicalEmailVerified === true,
		applicationAlias: input.applicationAlias?.email ?? null,
		applicationAliasVerified: input.applicationAlias?.emailVerified === true
	})).digest("base64url");
}
