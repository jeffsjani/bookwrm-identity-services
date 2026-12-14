import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import pg from "pg";
import { PostgresVerificationChallengeRepository } from "../../adapters/email/PostgresVerificationChallengeRepository.js";
import { InMemoryEmailDeliveryProvider } from "../../email/EmailDeliveryProvider.js";
import { normalizeEmail } from "../../email/EmailNormalizationService.js";
import { EmailVerificationService } from "../../email/EmailVerificationService.js";
import { defaultVerificationPolicy } from "../../email/VerificationPolicy.js";
import { VerificationSecrets } from "../../email/VerificationSecrets.js";
import { withPostgresTransaction } from "../infrastructure/PostgresInfrastructure.js";
import type { ProductionAliasClaimResolver } from "./ProductionAliasClaimResolver.js";
import { StagingAliasEnrollmentCore, type StagingApproval } from "./StagingAliasEnrollmentCore.js";
import { LOCAL_STAGING_ALIAS_CLIENT_ID } from "./VerifiedAliasGrants.js";

export const LOCAL_STAGING_ALIAS_CONSENT_VERSION = "local-staging-alias-v1";

function localDatabaseUrl(input: string): URL {
	const url = new URL(input);
	if (url.protocol !== "postgresql:" || url.hostname !== "127.0.0.1" || !url.port ||
		!/^\/b52c_test_[0-9a-f]{32}$/.test(url.pathname) || url.search || url.hash) {
		throw new Error("Local staging enrollment requires a disposable b52c loopback PostgreSQL database");
	}
	return url;
}

function localParts(databaseUrl: string, approval: StagingApproval) {
	const url = localDatabaseUrl(databaseUrl);
	if (approval.clientId !== LOCAL_STAGING_ALIAS_CLIENT_ID || !approval.externalAccountId.startsWith("synthetic-") ||
		!approval.email.endsWith(".test") || approval.email !== normalizeEmail(approval.email).toLowerCase()) {
		throw new Error("Local staging enrollment requires an explicitly approved synthetic scope and account");
	}
	const mailbox = new InMemoryEmailDeliveryProvider();
	const pool = new pg.Pool({ connectionString: url.href, ssl: false, options: "-c search_path=public" });
	const verification = new EmailVerificationService(new PostgresVerificationChallengeRepository(pool),
		mailbox, new VerificationSecrets(randomBytes(32).toString("hex")), defaultVerificationPolicy);
	return { mailbox, pool, verification };
}

// B5.2C disposable-database harness: owns its pool and an in-memory mailbox; never used by the server.
export class LocalStagingAliasEnrollment extends StagingAliasEnrollmentCore {
	readonly mailbox: InMemoryEmailDeliveryProvider;

	constructor(databaseUrl: string, approval: StagingApproval) {
		const parts = localParts(databaseUrl, approval);
		super(parts.pool, parts.verification, approval, {
			table: "local_staging_alias_challenges",
			clientId: LOCAL_STAGING_ALIAS_CLIENT_ID,
			consentVersion: LOCAL_STAGING_ALIAS_CONSENT_VERSION
		});
		this.mailbox = parts.mailbox;
	}

	async ensureSchema(): Promise<void> {
		await withPostgresTransaction(async client => {
			await client.query(readFileSync(new URL("./local-staging-schema.sql", import.meta.url), "utf8"));
		}, this.pool);
	}

	close(): Promise<void> {
		return this.pool.end();
	}

	override claimResolver(): ProductionAliasClaimResolver {
		return super.claimResolver(() => true);
	}
}
