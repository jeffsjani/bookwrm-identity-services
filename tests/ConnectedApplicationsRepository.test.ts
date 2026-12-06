import { describe, expect, it } from "vitest";

import type { PostgresClient } from "../src/identity/infrastructure/PostgresInfrastructure.js";
import {
	CONNECTED_APPLICATIONS_PAGE_SIZE,
	PostgresConnectedApplicationsRepository
} from "../src/identity/ConnectedApplicationsRepository.js";

describe("PostgresConnectedApplicationsRepository", () => {
	it("maps only the requested active subject's link records and distinguishes suspension", async () => {
		const rows = [
			{
				name: "Verified App",
				link_status: "active",
				application_status: "active",
				tenant_status: "active",
				created_at: new Date("2026-12-01T10:00:00.000Z")
			},
			{
				name: "Suspended App",
				link_status: "active",
				application_status: "suspended",
				tenant_status: "active",
				created_at: "2026-12-02T10:00:00.000Z"
			},
			{
				name: "Member Suspended App",
				link_status: "suspended",
				application_status: "active",
				tenant_status: "active",
				created_at: "2026-12-03T10:00:00.000Z"
			},
			{
				name: "Suspended Tenant App",
				link_status: "active",
				application_status: "active",
				tenant_status: "suspended",
				created_at: "2026-12-04T10:00:00.000Z"
			}
		];
		let queryText = "";
		let queryValues: unknown[] | undefined;
		const client: PostgresClient = {
			async query<T extends Record<string, unknown>>(text: string, values?: unknown[]) {
				queryText = text;
				queryValues = values;
				return { rows: [...rows] as T[] };
			}
		};
		const repository = new PostgresConnectedApplicationsRepository(client);
		const results = await repository.listByIdentitySubject("synthetic-member-one");

		expect(queryText).toContain("l.identity_subject_id = $1");
		expect(queryText).toContain("i.status = 'ACTIVE'");
		expect(queryText).toContain("LIMIT $2");
		expect(queryValues).toEqual(["synthetic-member-one", CONNECTED_APPLICATIONS_PAGE_SIZE + 1]);
		expect(results).toEqual({
			hasMore: false,
			applications: [
			{ name: "Verified App", status: "verified", connectedAt: "2026-12-01T10:00:00.000Z" },
			{ name: "Suspended App", status: "suspended", connectedAt: "2026-12-02T10:00:00.000Z" },
			{ name: "Member Suspended App", status: "suspended", connectedAt: "2026-12-03T10:00:00.000Z" },
			{ name: "Suspended Tenant App", status: "suspended", connectedAt: "2026-12-04T10:00:00.000Z" }
			]
		});
	});

	it("caps each result page and marks when more rows exist", async () => {
		const rows = Array.from({ length: CONNECTED_APPLICATIONS_PAGE_SIZE + 1 }, (_, index) => ({
			name: `Application ${index}`,
			link_status: "active",
			application_status: "active",
			tenant_status: "active",
			created_at: new Date("2026-12-01T10:00:00.000Z")
		}));
		const client: PostgresClient = {
			async query<T extends Record<string, unknown>>() {
				return { rows: [...rows] as T[] };
			}
		};
		const repository = new PostgresConnectedApplicationsRepository(client);
		const result = await repository.listByIdentitySubject("synthetic-member-one");

		expect(result.applications).toHaveLength(CONNECTED_APPLICATIONS_PAGE_SIZE);
		expect(result.hasMore).toBe(true);
	});
});
