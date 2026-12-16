# HAPI ID Issue #25 Production Cutover Runbook

**Status:** First cutover attempt was rolled back after runtime restriction validation exposed the B3 trigger defect. The corrected candidate has completed local, isolated PostgreSQL and staging-equivalent validation. No production retry is authorized until a separate owner action.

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
| Corrected source candidate | `41af2e98e7c5aad61a10ab52b31f0d99578129fa`, reconciled from `eb788dfb72521ac931deebae5775ab581e52f536`, based on deployed production baseline `74d0aae…`, including the B3 definer-trigger repair and final migration/test/security hardening |
| Original failed source candidate | `5d6b4fccf4cc0c674fe9beb1316768578145a59f` |
| Certified backup | `dde37b5b-3080-4597-a978-c847136ee359`, name `Issue25-production-recovery-2026-12-16`, created `2026-12-16T00:43:00.912Z` |
| Native restore rehearsal | Completed in isolated `NEW_SERVICE` restore; temporary restore service removed |
| Recovery volume instance | `731610af-ba65-465d-9981-950f94b0facb` |

Always pass these project, environment, service, and Postgres IDs to Railway commands. Never use the repository's implicit Railway link. A push or merge to `release/hapi-id-production` auto-deploys; candidate preparation must not push either release branch.

## Candidate scope

The corrected candidate applies the Issue #25 migration/verify-only startup correction and the narrow B3 definer-trigger repair to production SHA `74d0aae…`. It retains production schema assets, adds `npm run migrate`, and adds no unrelated application features. B5 staging alias schemas, migration scripts, staging clients, test accounts, and B5 flags are excluded. Existing production B4B sandbox tables/configuration remain unchanged and its feature flag remains off.

Production runtime grants intentionally do **not** include `UPDATE oidc_clients.redirect_uris` or client-secret updates. The matching SQL exists only in the staging callback-registration operation, and production does not run that operation. The production grant candidate is in `scripts/issue25-production-grant-runtime.sql`; role creation/ownership is in `scripts/issue25-production-create-roles.sql`. Both scripts are unexecuted and fail closed unless the live target fingerprint matches.

## Readiness evidence and blockers

- Production is currently on SHA `74d0aae…`; Railway metadata omitted `commitSha`, but its deployment branch/commit message match the fetched remote production ref.
- Production health/readiness and OIDC discovery passed. Canonical JWKS evidence: raw response SHA-256 `3a6dc16b17a09472c65baadc716068bb413e8f427eedeff2b11777515e7ed937`, key ID `rsa-1-B6mWv7MqEv3fWJdN`, and RFC 7638 RSA thumbprint `YH5PJ_UOWEA05QWPbz7FW1FToQweJYm3WLp3PS6oADk`. The earlier `e4c6c1d…` label was not traceable to a saved public-key snapshot; all saved pre/post/rollback snapshots match `3a6dc16…` and the same key ID.
- After rollback, production database state is schema `1.5.0`, exactly one `1.5.0` migration record, public/schema owner `hapi_migrator`, 36 tables, 86 indexes, 465 constraints, 2 identities, 4 clients, 1 application account link, 1 application-link audit row and 6 identity-link audit rows. The active rollback credential is the restored legacy credential, whose live `current_user` is `postgres` and is superuser; this is not the target restricted runtime state.
- Production enabled paths: OIDC, Universal Login, HAPI email OTP, and PrivateID authentication. Persistent session issuance, refresh grants, passkeys, Apple/Google federation, B4B sandbox, HAPI account-linking API, and Elite+ ownership pilot are off. Existing HAPI sessions are all revoked.
- The deployed production source still registers the service-authenticated legacy `/internal/identity/account-link` endpoint (unlike the separate account-linking feature flag). The production runtime matrix therefore retains `INSERT identity_account_links`; its trigger writes the mirrored application link and audit. Do not remove this grant unless that route is separately disabled in an approved code release.
- The Base44 health probe reports `degraded`; HAPI readiness remains `ready`. The health route probes the separate Identity Platform adapter in the background. OIDC authorization, token issuance and JWKS do not call this probe. It does not block HAPI OIDC, though Base44's own upstream identity API may independently be unhealthy; investigate that adapter before relying on its legacy `/identity/*` operations.
- Railway's production staged patch is empty. Deployment rollback is available.
- Certified production backup `dde37...` remains listed and available with no expiration. It was used for the completed native `NEW_SERVICE` restore rehearsal; do not repeat backup or restore unless material database changes or backup availability invalidate this evidence.
- Security-review residual: live rollback `DATABASE_URL` is still the legacy `postgres` superuser credential. The runtime role is not a substitute until the corrected migration, restricted-runtime validation, and separate owner cutover authorization are complete.
- Security-review startup control: production startup is verify-only and must not execute boot-time DDL. Schema changes are permitted only through the explicit migrator migration entrypoint.
- Security-review staging isolation: the staging superuser risk exception is staging-only. It does not authorize the same privileged runtime model for production.
- Security-review correction 1: the live `postgres` rollback credential was the root cause of privileged-runtime exposure. The impact was that a service restart could retain unrestricted database access. The production entrypoint now has an explicit `HAPI_REQUIRE_RESTRICTED_DATABASE_ROLE=true` opt-in that rejects `postgres`, `hapi_migrator`, migrator membership, and public `CREATE`; it is enabled only after the runtime credential switch.
- Security-review correction 2: boot-time DDL was the root cause of restricted-runtime startup risk. The impact was startup failure or accidental privilege growth for a runtime role without schema ownership. The server now performs read-only schema verification, and `npm run migrate` is the only migration entrypoint.
- Security-review correction 3: the staging superuser exception was the root-cause gap for production reuse. The impact was that an allowed staging control could be mistaken for a production control. The staging environment example explicitly disables the production runtime guard, while production role scripts remain pinned to the exact Railway database fingerprint and non-superuser role model.
- Structural restore integrity passed: live/restored database `railway`, system identifier `7711044137697259579`, 36 tables, 86 public indexes, 465 public constraints, 36 table-size objects, and table-size fingerprint `bb532cb88f4ac40d98b30c55896b7f76` matched. Both schemas showed `1.4.0` before the cutover migration.
- Data-level restore integrity also passed: 2 identities, 4 OIDC clients, 1 application ownership link, 1 application-link audit row, 6 identity-link audit rows, 2 B4B sandbox alias bindings, 4 B4B sandbox alias audits, and 5 migration records matched. These data counts are aggregate evidence, not PII disclosure.
- `DATABASE_URL` remains present and recoverable in the live backend and Postgres Railway variable sets. Variable values were not printed or changed. The previous successful deployment `dbe91dc0-...` remains redeployable together with the existing credential configuration.
- The HAPI runtime grant design is compatible with rollback: the `hapi_migrator` and `hapi_runtime` roles are additive and the migration is additive. The corrected B3 trigger executes as `SECURITY DEFINER` under migrator ownership, so runtime does not receive direct canonical-link or application-link-audit mutation. Rollback first restores the escrowed pre-cutover `DATABASE_URL` and redeploys the previous application; do not remove roles or reverse `1.5.0` unless a separately approved data-recovery action requires it.
- Base44 production account roster/roles/entitlements cannot be verified from HAPI/Railway. No Base44 configuration or account changes are authorized here.

## Ordered cutover procedure

### A. Authorization and preflight

1. Obtain explicit owner authorization for the **production** cutover and an approved change window. This runbook alone is not authorization.
2. Verify Railway project/environment/backend/Postgres IDs, DB name/schema/system identifier, source commit, feature flags, and empty staged patch. Stop if any differ from the table above.
3. Do not create a new backup or repeat the restore solely for this runbook unless material database changes or the certified backup's availability invalidate the existing evidence. If policy requires a fresh pre-cutover backup, create it through the approved Railway process, verify availability, and restore only to a **new isolated service**; never restore over the live database. Stop unless the record is current and restore evidence remains consistent.
4. Capture read-only production counts and fingerprints for identities, clients, ownership links, identity/account-link audits, `schema_migrations`, JWKS, and OIDC discovery. Save them in the change record without PII or secrets.
5. Escrow the current privileged `DATABASE_URL` in the approved secret manager. Confirm rollback access. Confirm the previous deployment can be redeployed. Record that Railway auto-deploys a release-branch push.
6. Confirm the production candidate contains only approved production changes and that no B5/staging client, flag, or test data appears in the release diff.

### B. Migration and grants

1. Connect only to the exact production Postgres target as the current administrator. Generate separate local secrets through the approved secret manager and expose them to the psql process only as `HAPI_MIGRATOR_PASSWORD` and `HAPI_RUNTIME_PASSWORD`. Because a prior attempt already provisioned `hapi_migrator` and `hapi_runtime`, do not rerun role creation if the exact roles, owners and migration state match; instead rotate only if a separately approved script explicitly provisions them. The next run may begin from `1.5.0` with `hapi_migrator` as public/table owner.
2. Run the corrected candidate build through CI or the approved release workflow. Re-run `npm run migrate` idempotently as `hapi_migrator`, with `NODE_ENV=production`, the pinned production issuer, and `HAPI_SCHEMA_MIGRATION_ACKNOWLEDGED=true`. The entrypoint must preserve the existing `1.5.0` record exactly once and insert exactly one `1.5.1` repair record; it must replace the B3 trigger function with `SECURITY DEFINER`, pinned `search_path`, and `hapi_migrator` ownership. Do not pass credentials in command-line arguments or logs.
3. Verify exactly one `1.5.0` record, exactly one `1.5.1` record, the repaired trigger owner/definer state, the exact target fingerprint, and unchanged identity/client/link/audit counts. Stop on any unexpected row/table/client change or migration error.
4. Run `scripts/issue25-production-grant-runtime.sql` as the administrator. The script grants the reviewed H2/H3/PrivateID/admin operations and direct `identity_link_audit` INSERT coverage; it does not grant direct `application_account_links` or `application_account_link_audit` INSERT/UPDATE, schema ownership, DDL, migrator membership, or OIDC client secret/redirect mutation. It additionally fails closed unless the B3 trigger is security-definer and owned by `hapi_migrator`. Validate catalog privileges and DDL denial on a production-like isolated database before proceeding.

### C. Deploy and switch credentials

1. Deploy corrected source candidate `41af2e98e7c5aad61a10ab52b31f0d99578129fa` to the production backend **while it still uses the previous privileged credential**. Do not merge or push to `release/hapi-id-production` without the owner cutover authorization: Railway automatically deploys a release-branch advance. Because release pushes auto-deploy, use the protected PR/merge process; do not use an implicit `railway up` or push directly to the release branch.
2. Verify the exact deployed revision using source metadata plus runtime/build evidence. Confirm verify-only startup, schema records `1.5.0` plus `1.5.1`, repaired trigger ownership/definer state, readiness, OIDC discovery, and unchanged JWKS fingerprint. Stop before credential switch if any check fails.
3. Before credential switch, prove the B3 trigger in a transaction that will be rolled back: insert one synthetic `identity_account_links` row under `hapi_runtime`, verify exactly one canonical link and audit row exist inside the transaction, verify direct canonical-link/audit mutation is denied, then `ROLLBACK`; confirm no synthetic row or audit remains. Switch only production backend `DATABASE_URL` to the securely generated `hapi_runtime` credential via Railway's secret-safe input path. Never expose the URL in terminal output, logs, PRs, or chat.
   Set `HAPI_REQUIRE_RESTRICTED_DATABASE_ROLE=true` only after the runtime credential switch. The production entrypoint will fail closed if `DATABASE_URL` resolves to `postgres`, `hapi_migrator`, or a role with public `CREATE` or migrator membership.
4. Verify the new deployment and restart are healthy; execute synthetic/read-only auth checks, OIDC discovery/JWKS, and required database operations. Confirm existing identities, clients, links, audits, feature flags, and Base44 user state remain unchanged. Do not send real OTPs or perform attended SSO without separate authorization.
5. Verify the runtime is non-superuser, not a member of `hapi_migrator`, has no schema `CREATE`/ownership, cannot DDL, and has no OIDC-client redirect update grant. Confirm no staged Railway patch remains.

### D. Automatic stop and recovery

- Stop immediately on any target mismatch, non-empty staged patch, stale/unavailable backup, failed restore fingerprint, unknown role/table/feature, failed migration, failed startup/readiness/OIDC/JWKS check, data-count drift, or unexpected role/privilege.
- Before credential switch, keep the old production deployment and URL active; if the candidate is unhealthy, redeploy the previous production deployment.
- After credential switch, restore the escrowed old `DATABASE_URL` first, then redeploy the previous application if needed. Do not blindly roll back schema `1.5.0`; the migration is additive. Use the verified backup only if data integrity requires it, and restore only to a newly isolated service until the exact recovery target and recovery action are explicitly approved.
- Stop after production validation. Do not enable Elite+ B5, change Base44, rotate signing keys/client secrets, or alter member accounts/entitlements as part of Issue #25.

## Current decision

**NO-GO — no production retry until separate owner authorization.**

Execution passed preflight, created a fresh backup `13be7357-978c-4b47-a48f-60c6da66d161`, provisioned non-superuser migrator/runtime roles, migrated live schema to `1.5.0`, and deployed the original candidate `5d6b4fccf4cc0c674fe9beb1316768578145a59f`. Runtime validation found that the legacy B3 identity-link trigger write was denied as `42501` under `hapi_runtime`; B3 continuity was the material blocker. The corrected candidate `eb788dfb72521ac931deebae5775ab581e52f536` changes the trigger to a migrator-owned, pinned-search-path `SECURITY DEFINER` function and adds direct `identity_link_audit` INSERT coverage without direct canonical-link/audit mutation.

The live `DATABASE_URL` was restored to the escrowed pre-cutover reference. Deployment `12a34f51-210e-4039-8159-566e8ee0a2ce` from baseline `74d0aae2853e952e7b4385f90f0e6604c299bc2f` succeeded; candidate deployment `00b8cba7-1366-4dd9-886f-6d5f621828e2` was removed. The release branch is restored to `74d0aae2853e952e7b4385f90f0e6604c299bc2f`. Live health, readiness, discovery and JWKS remain healthy; no live database row restore or data deletion was performed.

Residual state: schema `1.5.0` and exactly one `1.5.0` migration record remain; `hapi_migrator` owns public and migrator/runtime roles remain non-superuser. A candidate fix must add or correct the trigger/runtime grant behavior for B3 link continuity, rerun local and live-safe restricted-role tests, and obtain a new cutover authorization before another production attempt.