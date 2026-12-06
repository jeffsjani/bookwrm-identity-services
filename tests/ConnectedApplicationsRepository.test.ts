import { describe, expect, it } from "vitest";

import type { PostgresClient } from "../src/identity/infrastructure/PostgresInfrastructure.js";
import { PostgresConnectedApplicationsRepository } from "../src/identity/ConnectedApplicationsRepository.js";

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
		expect(queryValues).toEqual(["synthetic-member-one"]);
		expect(results).toEqual([
			{ name: "Verified App", status: "verified", connectedAt: "2026-12-01T10:00:00.000Z" },
			{ name: "Suspended App", status: "suspended", connectedAt: "2026-12-02T10:00:00.000Z" },
			{ name: "Member Suspended App", status: "suspended", connectedAt: "2026-12-03T10:00:00.000Z" },
			{ name: "Suspended Tenant App", status: "suspended", connectedAt: "2026-12-04T10:00:00.000Z" }
		]);
	});
});
