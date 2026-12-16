# HAPI ID Issue #25 Production Cutover Runbook

**Status:** Prepared, not approved for execution. No production writes, backups, migrations, role changes, credential changes, or deployments were performed while preparing this runbook.

## Production target

| Resource | Verified target |
|---|---|
| Railway project | `hapi-id-production` / `c62f8911-c750-4f4b-a5e0-4ebe692e0f0c` |
| Environment | `production` / `33e171c1-f9ff-4f5e-9fdf-20297115e7e1` |
| Backend | `bookwrm-identity-services` / `c2009353-c913-4681-96eb-c73686d23e09` |
| PostgreSQL | `Postgres` / `1cb07cc5-f108-4597-949e-b74e5d008560` |
| Database/schema | `railway` / `public` |
| PostgreSQL system identifier | `7711044137697259579` |
| Production issuer | `https://id.hapiinc.com` |
| Deployed baseline | `74d0aae2853e952e7b4385f90f0e6604c299bc2f`, deployment `dbe91dc0-8ef9-41ad-9c96-fad7bfc245f3` |
| Local candidate | `ac5ad0e853e3b10f6ff053cf118e998c9ff86171`, based on deployed production baseline |

Always pass these project, environment, service, and Postgres IDs to Railway commands. Never use the repository's implicit Railway link. A push or merge to `release/hapi-id-production` auto-deploys; candidate preparation must not push either release branch.

## Candidate scope

The candidate applies only the Issue #25 schema migration/verify-only startup correction to production SHA `74d0aae…`. It retains production schema assets and adds `npm run migrate`; it changes no dependencies or lockfile. B5 staging alias schemas, migration scripts, staging clients, test accounts, and B5 flags are excluded. Existing production B4B sandbox tables/configuration remain unchanged and its feature flag remains off.

Production runtime grants intentionally do **not** include `UPDATE oidc_clients.redirect_uris` or client-secret updates. The matching SQL exists only in the staging callback-registration operation, and production does not run that operation. The production grant candidate is in `scripts/issue25-production-grant-runtime.sql`; role creation/ownership is in `scripts/issue25-production-create-roles.sql`. Both scripts are unexecuted and fail closed unless the live target fingerprint matches.

## Readiness evidence and blockers

- Production is currently on SHA `74d0aae…`; Railway metadata omitted `commitSha`, but its deployment branch/commit message match the fetched remote production ref.
- Production health/readiness and OIDC discovery passed. JWKS fingerprint: `f4d43d27465165608d142ba225ba627c9ba1975b2c1ed5eaf187850a442c0479`.
- Production database has 36 tables, schema version `1.4.0`, 2 identities, 4 clients, 1 application account link, 6 identity audit rows, and only the `postgres` superuser login. The current runtime therefore has unrestricted privileges.
- Production enabled paths: OIDC, Universal Login, HAPI email OTP, and PrivateID authentication. Persistent session issuance, refresh grants, passkeys, Apple/Google federation, B4B sandbox, HAPI account-linking API, and Elite+ ownership pilot are off. Existing HAPI sessions are all revoked.
- The deployed production source still registers the service-authenticated legacy `/internal/identity/account-link` endpoint (unlike the separate account-linking feature flag). The production runtime matrix therefore retains `INSERT identity_account_links`; its trigger writes the mirrored application link and audit. Do not remove this grant unless that route is separately disabled in an approved code release.
- The Base44 health probe reports `degraded`; HAPI readiness remains `ready`. The health route probes the separate Identity Platform adapter in the background. OIDC authorization, token issuance and JWKS do not call this probe. It does not block HAPI OIDC, though Base44's own upstream identity API may independently be unhealthy; investigate that adapter before relying on its legacy `/identity/*` operations.
- Railway's production staged patch is empty. Deployment rollback is available.
- Latest listed production backup: `f5a07813-a75b-49a4-b9b2-f1f085fe1bb3`, created `2026-12-12T20:26:54Z`, expires `2027-01-11T20:26:53Z`. PITR is disabled. No independently verified isolated restore rehearsal or current production fingerprint comparison was found. **Production recovery readiness is BLOCKED** until a fresh backup and isolated restore/fingerprint rehearsal are authorized and recorded.
- `DATABASE_URL` is currently a direct `postgres` credential. Its present Railway reference is readable, but no separate credential escrow/recovery record is evidenced. Before any credential switch, place the old value in the approved secret manager and verify a recovery operator can retrieve it without exposing it in chat/logs.
- Base44 production account roster/roles/entitlements cannot be verified from HAPI/Railway. No Base44 configuration or account changes are authorized here.

## Ordered cutover procedure

### A. Authorization and preflight

1. Obtain explicit owner authorization for the **production** cutover and an approved change window. This runbook alone is not authorization.
2. Verify Railway project/environment/backend/Postgres IDs, DB name/schema/system identifier, source commit, feature flags, and empty staged patch. Stop if any differ from the table above.
3. Create a fresh production Postgres backup through the approved Railway process. Confirm it remains available and record its ID/expiry. Restore it to a **new isolated service**, never over the live database; compare table names/counts and identity/client/link/audit fingerprints. Stop unless the restore rehearsal passes.
4. Capture read-only production counts and fingerprints for identities, clients, ownership links, identity/account-link audits, `schema_migrations`, JWKS, and OIDC discovery. Save them in the change record without PII or secrets.
5. Escrow the current privileged `DATABASE_URL` in the approved secret manager. Confirm rollback access. Confirm the previous deployment can be redeployed. Record that Railway auto-deploys a release-branch push.
6. Confirm the production candidate contains only approved production changes and that no B5/staging client, flag, or test data appears in the release diff.

### B. Migration and grants

1. Connect only to the exact production Postgres target as the current administrator. Generate separate local secrets through the approved secret manager and expose them to the psql process only as `HAPI_MIGRATOR_PASSWORD` and `HAPI_RUNTIME_PASSWORD`; run `scripts/issue25-production-create-roles.sql` with the exact database fingerprint. It creates separate `hapi_migrator` and `hapi_runtime` non-superuser roles; the migrator owns the `public` HAPI schema, existing HAPI tables and trigger function. Runtime receives only schema `USAGE` at this stage.
2. Run the candidate build through CI or the approved release workflow. Run `npm run migrate` as `hapi_migrator`, with `NODE_ENV=production`, the pinned production issuer, and `HAPI_SCHEMA_MIGRATION_ACKNOWLEDGED=true`. Do not pass credentials in command-line arguments or logs.
3. Verify migration `1.5.0`, the exact target fingerprint, and unchanged identity/client/link/audit counts. Stop on any unexpected row/table/client change or migration error.
4. Run `scripts/issue25-production-grant-runtime.sql` as the administrator. It grants the reviewed H2/H3/PrivateID/admin operations, column-limited updates, and no schema ownership, DDL, sequences, client redirect/client-secret updates, or migrator membership. Validate catalog privileges and DDL denial on a production-like isolated restore before proceeding.

### C. Deploy and switch credentials

1. Deploy candidate `ac5ad0e…` to the production backend **while it still uses the previous privileged credential**. Because release pushes auto-deploy, use the protected PR/merge process; do not use an implicit `railway up` or push directly to the release branch.
2. Verify the exact deployed revision using source metadata plus runtime/build evidence. Confirm verify-only startup, schema version `1.5.0`, readiness, OIDC discovery, and unchanged JWKS fingerprint. Stop before credential switch if any check fails.
3. Switch only production backend `DATABASE_URL` to the securely generated `hapi_runtime` credential via Railway's secret-safe input path. Never expose the URL in terminal output, logs, PRs, or chat.
4. Verify the new deployment and restart are healthy; execute synthetic/read-only auth checks, OIDC discovery/JWKS, and required database operations. Confirm existing identities, clients, links, audits, feature flags, and Base44 user state remain unchanged. Do not send real OTPs or perform attended SSO without separate authorization.
5. Verify the runtime is non-superuser, not a member of `hapi_migrator`, has no schema `CREATE`/ownership, cannot DDL, and has no OIDC-client redirect update grant. Confirm no staged Railway patch remains.

### D. Automatic stop and recovery

- Stop immediately on any target mismatch, non-empty staged patch, stale/unavailable backup, failed restore fingerprint, unknown role/table/feature, failed migration, failed startup/readiness/OIDC/JWKS check, data-count drift, or unexpected role/privilege.
- Before credential switch, keep the old production deployment and URL active; if the candidate is unhealthy, redeploy the previous production deployment.
- After credential switch, restore the escrowed old `DATABASE_URL` first, then redeploy the previous application if needed. Do not blindly roll back schema `1.5.0`; the migration is additive. Use the verified backup only if data integrity requires it, and restore only to a newly isolated service until the exact recovery target and recovery action are explicitly approved.
- Stop after production validation. Do not enable Elite+ B5, change Base44, rotate signing keys/client secrets, or alter member accounts/entitlements as part of Issue #25.

## Current decision

**NO-GO for production cutover.** Required recovery evidence is incomplete: obtain a fresh production backup, perform an isolated Railway restore rehearsal with matching fingerprints, and securely escrow/verify recovery access to the current database credential. No production changes have been made.