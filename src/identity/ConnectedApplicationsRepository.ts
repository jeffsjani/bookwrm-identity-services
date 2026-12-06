import type { PostgresClient } from "./infrastructure/PostgresInfrastructure.js";
import { getPostgresPool } from "./infrastructure/PostgresInfrastructure.js";

export type ConnectedApplicationStatus = "verified" | "suspended";

export type ConnectedApplication = {
	name: string;
	status: ConnectedApplicationStatus;
	connectedAt: string;
};

export type ConnectedApplicationsPage = {
	applications: ConnectedApplication[];
	hasMore: boolean;
};

export const CONNECTED_APPLICATIONS_PAGE_SIZE = 100;

export interface ConnectedApplicationsRepository {
	listByIdentitySubject(identitySubjectId: string): Promise<ConnectedApplicationsPage>;
}

type ConnectedApplicationRow = {
	name: string;
	link_status: string;
	application_status: string;
	tenant_status: string;
	created_at: string | Date;
};

function toIsoString(value: string | Date): string {
	return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

export class PostgresConnectedApplicationsRepository implements ConnectedApplicationsRepository {
	constructor(private readonly client: PostgresClient = getPostgresPool()) {}

	async listByIdentitySubject(identitySubjectId: string): Promise<ConnectedApplicationsPage> {
		const result = await this.client.query<ConnectedApplicationRow>(
			`SELECT a.name, l.status AS link_status, a.status AS application_status, t.status AS tenant_status,
				l.created_at
			 FROM application_account_links l
			 JOIN identity_subjects i ON i.id = l.identity_subject_id AND i.status = 'ACTIVE'
			 JOIN applications a ON a.id = l.application_id
			 JOIN tenants t ON t.id = a.tenant_id
			 WHERE l.identity_subject_id = $1
			 ORDER BY l.created_at ASC, a.name ASC
			 LIMIT $2`,
			[identitySubjectId, CONNECTED_APPLICATIONS_PAGE_SIZE + 1]
		);

		const hasMore = result.rows.length > CONNECTED_APPLICATIONS_PAGE_SIZE;
		return {
			applications: result.rows.slice(0, CONNECTED_APPLICATIONS_PAGE_SIZE).map(row => ({
				name: row.name,
				status: row.link_status === "active" && row.application_status === "active" && row.tenant_status === "active"
					? "verified"
					: "suspended",
				connectedAt: toIsoString(row.created_at)
			})),
			hasMore
		};
	}
}
