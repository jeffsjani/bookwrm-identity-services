import type pg from "pg";
import type { EmailVerificationService } from "../../email/EmailVerificationService.js";
import { StagingAliasEnrollmentCore } from "./StagingAliasEnrollmentCore.js";
import { STAGING_ALIAS_CONSENT_VERSION, type StagingAliasRuntimeConfiguration } from "./StagingAliasRuntimeConfiguration.js";
import { STAGING_ALIAS_CLIENT_ID } from "./VerifiedAliasGrants.js";

const STAGING_VERIFIED_ALIAS_VALIDITY_SECONDS = 15 * 60;

// B5.3A runtime enrollment for the single approved staging subject, Base44 User.id and mailbox.
export class StagingAliasEnrollment extends StagingAliasEnrollmentCore {
	constructor(pool: pg.Pool, verification: Pick<EmailVerificationService, "start" | "verify">,
		readonly config: StagingAliasRuntimeConfiguration) {
		super(pool, verification, config.approval, {
			table: "staging_alias_challenges",
			clientId: STAGING_ALIAS_CLIENT_ID,
			consentVersion: STAGING_ALIAS_CONSENT_VERSION,
			requireConsentBeforeMailbox: true,
			createOwnershipLink: true,
			verifiedAliasValiditySeconds: STAGING_VERIFIED_ALIAS_VALIDITY_SECONDS
		});
	}
}
