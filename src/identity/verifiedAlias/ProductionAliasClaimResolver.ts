import { featureFlags } from "../../config/FeatureFlagService.js";
import {
	configuredProductionAliasGrants,
	configuredProductionAliasPilotSubjects,
	InvalidProductionAliasConfiguration,
	LOCAL_STAGING_ALIAS_CLIENT_ID,
	PRODUCTION_ALIAS_CLIENT_ID,
	STAGING_ALIAS_CLIENT_ID,
	type ProductionAliasGrant
} from "./VerifiedAliasGrants.js";

export type AliasResolverClientId =
	typeof PRODUCTION_ALIAS_CLIENT_ID | typeof LOCAL_STAGING_ALIAS_CLIENT_ID | typeof STAGING_ALIAS_CLIENT_ID;

export type ProductionAliasLookup = {
	oidcSubject: string;
	identitySubjectId: string;
	tenantId: string;
	applicationId: string;
	clientId: string;
};

export type VerifiedProductionAlias = {
	email: string;
	emailVerified: boolean;
};

export interface ProductionAliasRepository {
	resolveActiveAlias(context: ProductionAliasLookup): Promise<VerifiedProductionAlias | undefined>;
}

export class ProductionAliasClaimDenied extends Error {
	constructor() {
		super("production_alias_claim_denied");
	}
}

export type ProductionAliasPolicy = {
	claimsEnabled(): boolean;
	grants(): ProductionAliasGrant[];
	pilotSubjects(): Set<string>;
};

const defaultPolicy: ProductionAliasPolicy = {
	claimsEnabled: () => featureFlags.isProductionAliasClaimsEnabled(),
	grants: configuredProductionAliasGrants,
	pilotSubjects: configuredProductionAliasPilotSubjects
};

export class ProductionAliasClaimResolver {
	constructor(
		private readonly repository: ProductionAliasRepository,
		private readonly policy: ProductionAliasPolicy = defaultPolicy,
		private readonly clientId: AliasResolverClientId = PRODUCTION_ALIAS_CLIENT_ID
	) {}

	async resolve(context: ProductionAliasLookup): Promise<VerifiedProductionAlias> {
		if (context.clientId !== this.clientId || !this.policy.claimsEnabled()) {
			throw new ProductionAliasClaimDenied();
		}
		try {
			const grant = this.policy.grants().find(candidate =>
				candidate.clientId === context.clientId &&
				candidate.applicationId === context.applicationId &&
				candidate.tenantId === context.tenantId);
			if (!grant || !this.policy.pilotSubjects().has(context.oidcSubject)) {
				throw new ProductionAliasClaimDenied();
			}
		} catch (error) {
			if (error instanceof ProductionAliasClaimDenied) throw error;
			if (error instanceof InvalidProductionAliasConfiguration) throw new ProductionAliasClaimDenied();
			throw error;
		}

		const alias = await this.repository.resolveActiveAlias(context);
		if (!alias || alias.emailVerified !== true || !alias.email.trim()) {
			throw new ProductionAliasClaimDenied();
		}
		return alias;
	}
}
