import { configuration } from "./config/ConfigurationService.js";
import { enforceDeploymentIssuerPin } from "./config/IssuerPolicy.js";
import { migrateDatabaseSchema } from "./identity/DatabaseSchema.js";
import { closePostgresPool } from "./identity/infrastructure/PostgresInfrastructure.js";

try {
	if (process.env.HAPI_SCHEMA_MIGRATION_ACKNOWLEDGED !== "true" || configuration.getIdentityRegistryDriver() !== "postgres") {
		throw new Error("Schema migration requires an approved PostgreSQL target and HAPI_SCHEMA_MIGRATION_ACKNOWLEDGED=true");
	}
	enforceDeploymentIssuerPin();
	await migrateDatabaseSchema();
	console.log("HAPI database migration complete");
} finally {
	await closePostgresPool();
}
