import { configuration } from "../../config/ConfigurationService.js";
import { featureFlags } from "../../config/FeatureFlagService.js";
import { HAPI_PRODUCTION_ISSUER } from "../../config/IssuerPolicy.js";
import {
		ApplicationAccountLinkCeremony,
		ApplicationAccountLinkTransactionStore
} from "../ApplicationAccountLinkCeremony.js";
import { PostgresApplicationAccountLinks } from "../ApplicationAccountLinks.js";
import { getPostgresPool, withPostgresTransaction } from "../infrastructure/PostgresInfrastructure.js";
import { PostgresApplicationOwnershipProofRecovery } from "../ApplicationOwnershipProofRecovery.js";
import {
		Base44OwnershipProofVerifier,
		type BridgeTransport,
		type OwnershipExchangeRegistration
} from "./Base44OwnershipProofBridge.js";

export const ELITEPLUS_CLIENT_ID = "eliteplus-web";
export const ELITEPLUS_TENANT_ID = "e550fc5d-bde2-4ce5-9b0b-a085ce0b4209";
export const ELITEPLUS_APPLICATION_ID = "3e30e60d-b8c8-4b02-ab22-978f9785c0fc";
export const ELITEPLUS_RESPONSE_ISSUER = "base44:6a89a92c780c9ffa5ba886bc";
export const ELITEPLUS_EXCHANGE_URL =
		"https://waves-elite-sync.base44.app/functions/hapiOwnershipProofExchange";

export type ElitePlusOwnershipPilotScope = {
	tenantId: string;
	applicationId: string;
	clientId: string;
	identitySubjectId: string;
};

const REQUIRED_CONFIGURATION = [
		"HAPI_ELITEPLUS_APPLICATION_ID",
		"HAPI_ELITEPLUS_ALLOWED_SUBJECT_ID",
		"HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID",
		"HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET",
		"HAPI_ELITEPLUS_RESPONSE_ISSUER"
] as const;
const NEXT_KEY_CONFIGURATION = [
		"HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET_NEXT",
		"HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID_NEXT"
] as const;

function createTransport(url: string): BridgeTransport {
	return async ({ headers, body }) => {
		const controller = new AbortController();
		const timeout = setTimeout(() => controller.abort(), 10_000);
		try {
			const response = await fetch(url, {
				method: "POST",
				headers,
				body,
				redirect: "error",
				cache: "no-store",
				signal: controller.signal
			});
			const contentLength = Number(response.headers.get("content-length"));
			if (Number.isFinite(contentLength) && contentLength > 16_384) {
				throw new Error("Ownership bridge response exceeded the size limit");
			}
			const responseBody = await response.text();
			if (Buffer.byteLength(responseBody) > 16_384) {
				throw new Error("Ownership bridge response exceeded the size limit");
			}
			return {
				status: response.status,
				headers: {
					"x-hapi-bridge-response-timestamp":
						response.headers.get("x-hapi-bridge-response-timestamp") ?? undefined,
					"x-hapi-bridge-response-signature":
						response.headers.get("x-hapi-bridge-response-signature") ?? undefined
				},
				body: responseBody
			};
		} finally {
			clearTimeout(timeout);
		}
	};
}

function readRegistration(): (OwnershipExchangeRegistration & { allowedSubjectId: string }) | undefined {
	const nextConfigured = NEXT_KEY_CONFIGURATION.filter(key => Boolean(configuration.get(key)?.trim()));
	if (nextConfigured.length) {
		throw new Error("Elite+ bridge NEXT keys are not supported until explicit key-ID mappings are approved on both systems");
	}

	const supplied = [...REQUIRED_CONFIGURATION, "HAPI_ELITEPLUS_OWNERSHIP_EXCHANGE_URL"]
		.some(key => Boolean(configuration.get(key)?.trim()));
	if (!supplied) return undefined;

	const missing = REQUIRED_CONFIGURATION.filter(key => !configuration.get(key)?.trim());
	if (missing.length) {
		throw new Error(`Incomplete Elite+ ownership bridge configuration: ${missing.join(", ")}`);
	}

	const applicationId = configuration.require("HAPI_ELITEPLUS_APPLICATION_ID").trim().toLowerCase();
	if (applicationId !== ELITEPLUS_APPLICATION_ID) {
		throw new Error("HAPI_ELITEPLUS_APPLICATION_ID must match the approved Elite+ application UUID");
	}
	const allowedSubjectId = configuration.require("HAPI_ELITEPLUS_ALLOWED_SUBJECT_ID").trim().toLowerCase();
	if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(allowedSubjectId)) {
		throw new Error("HAPI_ELITEPLUS_ALLOWED_SUBJECT_ID must be one HAPI identity subject UUID");
	}

	const keyId = configuration.require("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_KEY_ID").trim();
	const secret = configuration.require("HAPI_ELITEPLUS_OWNERSHIP_BRIDGE_SECRET");
	if (!/^[A-Za-z0-9._-]{1,64}$/.test(keyId) || Buffer.byteLength(secret) < 32) {
		throw new Error("Elite+ ownership bridge primary key configuration is invalid");
	}

	const responseIssuer = configuration.require("HAPI_ELITEPLUS_RESPONSE_ISSUER").trim();
	if (responseIssuer !== ELITEPLUS_RESPONSE_ISSUER) {
		throw new Error("HAPI_ELITEPLUS_RESPONSE_ISSUER does not match the verified Elite+ Base44 issuer");
	}

	const exchangeUrl = configuration.get("HAPI_ELITEPLUS_OWNERSHIP_EXCHANGE_URL", ELITEPLUS_EXCHANGE_URL)!.trim();
	const parsedUrl = new URL(exchangeUrl);
	if (parsedUrl.href !== ELITEPLUS_EXCHANGE_URL) {
		throw new Error("Elite+ ownership exchange URL must match the pinned Base44 endpoint");
	}

	return {
		applicationId,
		allowedSubjectId,
		clientId: ELITEPLUS_CLIENT_ID,
		responseIssuer,
		keys: [{ keyId, secret }]
	};
}

export function configureElitePlusOwnershipProof(
		issuer: string
): { ceremony: ApplicationAccountLinkCeremony; pilot?: ElitePlusOwnershipPilotScope } | undefined {
	const pilotEnabled = configuration.getFeatureFlag("HAPI_ELITEPLUS_OWNERSHIP_PILOT_ENABLED", false);
	if (issuer !== HAPI_PRODUCTION_ISSUER) {
		if (pilotEnabled) throw new Error("Elite+ ownership pilot requires the HAPI production issuer");
		return undefined;
	}
	if (pilotEnabled && featureFlags.isAccountLinkingApiEnabled()) {
		throw new Error("Elite+ ownership pilot requires global account linking to be disabled");
	}
	const registration = readRegistration();
	if (!registration) {
		if (pilotEnabled) throw new Error("Elite+ ownership pilot requires bridge configuration");
		return undefined;
	}
	const scope = {
		tenantId: ELITEPLUS_TENANT_ID,
		applicationId: registration.applicationId,
		clientId: registration.clientId,
		identitySubjectId: registration.allowedSubjectId
	};
	const allowedMemberId = pilotEnabled ? configuration.require("HAPI_ELITEPLUS_ALLOWED_BASE44_MEMBER_ID").trim() : undefined;

	const verifier = new Base44OwnershipProofVerifier(
		[registration],
		createTransport(ELITEPLUS_EXCHANGE_URL)
	);
	const pool = getPostgresPool();
	return {
		ceremony: new ApplicationAccountLinkCeremony(
			new PostgresApplicationAccountLinks(pool, {
				tenantId: scope.tenantId,
				applicationId: scope.applicationId,
				clientId: scope.clientId,
				allowedSubjectId: scope.identitySubjectId
			}, fn => withPostgresTransaction(fn, undefined, { acquisitionTimeoutMs: 2000, queryTimeoutMs: 5000 })),
			new ApplicationAccountLinkTransactionStore(),
			verifier,
			Date.now,
			new PostgresApplicationOwnershipProofRecovery(pool),
			allowedMemberId
		),
		...(pilotEnabled ? { pilot: scope } : {})
	};
}
