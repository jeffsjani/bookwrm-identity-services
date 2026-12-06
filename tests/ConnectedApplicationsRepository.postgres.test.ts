import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PostgresConnectedApplicationsRepository } from "../src/identity/ConnectedApplicationsRepository.js";

const databaseUrl = process.env.HAPI_CONNECTED_APPLICATIONS_TEST_DATABASE_URL;
const schema = "connected_apps_" + randomUUID().replaceAll("-", "");

describe.skipIf(!databaseUrl)("Postgres connected applications enumeration", () => {
	const admin = new pg.Pool({ connectionString: databaseUrl });
	const pool = new pg.Pool({ connectionString: databaseUrl, options: `-c search_path=${schema}` });
	const repository = new PostgresConnectedApplicationsRepository(pool);
	const tenantId = randomUUID();
	const suspendedTenantId = randomUUID();
	const subjectId = randomUUID();
	const otherSubjectId = randomUUID();
	const applicationIds = {
		verified: randomUUID(),
		suspendedLink: randomUUID(),
		suspendedApplication: randomUUID(),
		suspendedTenant: randomUUID(),
		registeredOnly: randomUUID(),
		otherMember: randomUUID()
	};
	const ddl = readFileSync(new URL("../src/identity/schema.sql", import.meta.url), "utf8");

	beforeAll(async () => {
		await admin.query(`CREATE SCHEMA ${schema}`);
		await pool.query(ddl);
		const now = new Date("2026-12-01T10:00:00.000Z");
		await pool.query(
			`INSERT INTO tenants (id,name,slug,status,created_at,updated_at) VALUES
			 ($1,'Synthetic tenant','synthetic','active',$3,$3),
			 ($2,'Suspended tenant','suspended','suspended',$3,$3)`,
			[tenantId, suspendedTenantId, now]
		);
		await pool.query(
			`INSERT INTO identity_subjects
			 (id,oidc_subject,primary_provider,primary_provider_subject,status,created_at,updated_at)
			 VALUES ($1,$1,'HAPI_EMAIL','member-one@example.test','ACTIVE',$3,$3),
			        ($2,$2,'HAPI_EMAIL','member-two@example.test','ACTIVE',$3,$3)`,
			[subjectId, otherSubjectId, now]
		);

		const applications = [
			[applicationIds.verified, tenantId, "Verified application", "active"],
			[applicationIds.suspendedLink, tenantId, "Suspended link application", "active"],
			[applicationIds.suspendedApplication, tenantId, "Suspended application", "suspended"],
			[applicationIds.suspendedTenant, suspendedTenantId, "Suspended tenant application", "active"],
			[applicationIds.registeredOnly, tenantId, "Registered only application", "active"],
			[applicationIds.otherMember, tenantId, "Other member application", "active"]
		] as const;
		for (const [id, applicationTenantId, name, status] of applications) {
			await pool.query(
				`INSERT INTO applications
				 (id,tenant_id,name,slug,status,created_at,updated_at,application_key)
				 VALUES ($1,$2,$3,$1::uuid::text,$4,$5,$5,$1::uuid::text)`,
				[id, applicationTenantId, name, status, now]
			);
		}

		const links = [
			[subjectId, applicationIds.verified, "synthetic-private-external-verified", "active", "2026-12-01T10:00:00.000Z"],
			[subjectId, applicationIds.suspendedLink, "synthetic-private-external-suspended", "suspended", "2026-12-02T10:00:00.000Z"],
			[subjectId, applicationIds.suspendedApplication, "synthetic-private-external-app", "active", "2026-12-03T10:00:00.000Z"],
			[subjectId, applicationIds.suspendedTenant, "synthetic-private-external-tenant", "active", "2026-12-04T10:00:00.000Z"],
			[otherSubjectId, applicationIds.otherMember, "synthetic-private-external-other", "active", "2026-12-05T10:00:00.000Z"]
		] as const;
		for (const [identityId, applicationId, externalId, status, createdAt] of links) {
			await pool.query(
				`INSERT INTO application_account_links
				 (id,identity_subject_id,application_id,external_account_id,status,created_at,updated_at)
				 VALUES ($1,$2,$3,$4,$5,$6,$6)`,
				[randomUUID(), identityId, applicationId, externalId, status, createdAt]
			);
		}
	});

	afterAll(async () => {
		await pool.end();
		await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
		await admin.end();
	});

	it("returns only current links owned by the requested subject and maps all suspension sources", async () => {
		const result = await repository.listByIdentitySubject(subjectId);

		expect(result.hasMore).toBe(false);
		expect(result.applications).toEqual([
			{ name: "Verified application", status: "verified", connectedAt: "2026-12-01T10:00:00.000Z" },
			{ name: "Suspended link application", status: "suspended", connectedAt: "2026-12-02T10:00:00.000Z" },
			{ name: "Suspended application", status: "suspended", connectedAt: "2026-12-03T10:00:00.000Z" },
			{ name: "Suspended tenant application", status: "suspended", connectedAt: "2026-12-04T10:00:00.000Z" }
		]);
		expect(JSON.stringify(result)).not.toContain("synthetic-private-external");
		expect(JSON.stringify(result)).not.toMatch(/token|credential|entitlement|session/i);
		expect(result.applications.map(application => application.name)).not.toContain("Registered only application");
		expect(result.applications.map(application => application.name)).not.toContain("Other member application");

		const indexes = await pool.query<{ indexdef: string }>(
			"SELECT indexdef FROM pg_indexes WHERE schemaname=$1 AND tablename='application_account_links'",
			[schema]
		);
		expect(indexes.rows.some(({ indexdef }) => indexdef.includes("(identity_subject_id, application_id)"))).toBe(true);

		await expect(pool.query(
			`INSERT INTO application_account_links
			 (id,identity_subject_id,application_id,external_account_id,status,created_at,updated_at)
			 VALUES ($1,$2,$3,'synthetic-revoked-account','revoked',NOW(),NOW())`,
			[randomUUID(), subjectId, applicationIds.verified]
		)).rejects.toMatchObject({ code: "23514" });
	});

	it("caps query results and reports overflow instead of silently truncating", async () => {
		const ids = Array.from({ length: 101 }, () => randomUUID());
		await pool.query(
			`INSERT INTO applications
			 (id,tenant_id,name,slug,status,created_at,updated_at,application_key)
			 SELECT id,$1,'Limit application',id::text,'active',NOW(),NOW(),id::text
			 FROM unnest($2::uuid[]) AS items(id)`,
			[tenantId, ids]
		);
		await pool.query(
			`INSERT INTO application_account_links
			 (id,identity_subject_id,application_id,external_account_id,status,created_at,updated_at)
			 SELECT gen_random_uuid(),$1,id,'limit-' || id::text,'active',NOW(),NOW()
			 FROM unnest($2::uuid[]) AS items(id)`,
			[subjectId, ids]
		);

		const result = await repository.listByIdentitySubject(subjectId);
		expect(result.applications).toHaveLength(100);
		expect(result.hasMore).toBe(true);
	});
});
