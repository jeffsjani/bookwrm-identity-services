\set ON_ERROR_STOP on

-- Prepared only. Run after the production migration succeeds, before switching DATABASE_URL.
-- This intentionally does not grant UPDATE on oidc_clients.redirect_uris or client secrets.

SELECT current_user = 'postgres'
   AND (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)
   AND current_database() = 'railway'
   AND current_schema() = 'public'
   AND (SELECT system_identifier::text FROM pg_control_system()) = '7711044137697259579'
   AND (SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE') = 36
   AND (SELECT max(version) FROM public.schema_migrations) IN ('1.5.0','1.5.1')
   AND (SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public') = 'hapi_migrator'
   AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hapi_migrator' AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole)
   AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hapi_runtime' AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole)
   AND NOT pg_has_role('hapi_runtime', 'hapi_migrator', 'MEMBER')
   AND NOT has_schema_privilege('hapi_runtime', 'public', 'CREATE')
   AND EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
              WHERE n.nspname = 'public' AND p.proname = 'mirror_bookwrm_account_link'
                AND p.prosecdef AND pg_get_userbyid(p.proowner) = 'hapi_migrator') AS target_ok
\gset

\if :target_ok
\else
\echo 'STOP: production target, migration, ownership, or role checks failed.'
\quit
\endif

BEGIN;

REVOKE ALL ON SCHEMA public FROM hapi_runtime;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM hapi_runtime;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM hapi_runtime;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM hapi_runtime;
REVOKE hapi_migrator FROM hapi_runtime;
REVOKE EXECUTE ON FUNCTION public.mirror_bookwrm_account_link() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.mirror_bookwrm_account_link() FROM hapi_runtime;
GRANT EXECUTE ON FUNCTION public.mirror_bookwrm_account_link() TO hapi_migrator;
GRANT CONNECT ON DATABASE railway TO hapi_runtime;
GRANT USAGE ON SCHEMA public TO hapi_runtime;

-- Read paths: HAPI email/Universal Login, OIDC registry, PrivateID login,
-- protected identity administration, diagnostics, and existing session/link lookups.
GRANT SELECT ON TABLE
  public.applications,
  public.tenants,
  public.oidc_clients,
  public.schema_migrations,
  public.identity_subjects,
  public.identity_claim_provenance,
  public.verification_challenges,
  public.verification_delivery_events,
  public.email_verification_audit,
  public.email_authentication_results,
  public.registration_evidence,
  public.authenticator_login_transactions,
  public.user_authenticators,
  public.privateid_webhook_diagnostics,
  public.hapi_sessions,
  public.application_account_links
TO hapi_runtime;

-- HAPI email OTP, registration/audit, identity provenance, PrivateID callback/login,
-- and diagnostics writes that are reachable under the currently enabled production flags.
GRANT INSERT ON TABLE
  public.identity_subjects,
  public.verification_challenges,
  public.verification_delivery_events,
  public.email_verification_audit,
  public.email_authentication_audit,
  public.email_authentication_results,
  public.registration_evidence,
  public.identity_registration_audit,
  public.identity_link_audit,
  public.identity_claim_provenance,
  public.identity_account_links,
  public.authenticator_login_transactions,
  public.privateid_webhook_diagnostics
TO hapi_runtime;

GRANT UPDATE (email, email_verified, display_name, status, primary_provider_subject,
              updated_at, last_authenticated_at)
  ON TABLE public.identity_subjects TO hapi_runtime;
GRANT UPDATE (code_hash, status, expires_at, attempt_count, send_count, last_sent_at,
              verified_at, consumed_at, updated_at)
  ON TABLE public.verification_challenges TO hapi_runtime;
GRANT UPDATE (consumed_at) ON TABLE public.email_authentication_results TO hapi_runtime;
GRANT UPDATE (source, updated_at) ON TABLE public.identity_claim_provenance TO hapi_runtime;
GRANT UPDATE (provider_transaction_id, status, provider_subject, resolved_user_id, completed_at)
  ON TABLE public.authenticator_login_transactions TO hapi_runtime;
GRANT UPDATE (received_at, transaction_id, status, raw_webhook_json)
  ON TABLE public.privateid_webhook_diagnostics TO hapi_runtime;
GRANT UPDATE (user_id, updated_at) ON TABLE public.user_authenticators TO hapi_runtime;

COMMIT;

SELECT (SELECT has_schema_privilege('hapi_runtime', 'public', 'CREATE')) AS runtime_schema_create,
       (SELECT pg_has_role('hapi_runtime', 'hapi_migrator', 'MEMBER')) AS runtime_migrator_member,
       (SELECT count(*) FROM information_schema.role_table_grants
         WHERE grantee = 'hapi_runtime' AND table_schema = 'public'
           AND privilege_type = 'UPDATE' AND table_name = 'oidc_clients') AS oidc_client_update_grants,
       (SELECT count(*) FROM information_schema.role_table_grants
         WHERE grantee = 'hapi_runtime' AND table_schema = 'public'
           AND is_grantable = 'YES') AS grant_options,
       (SELECT p.prosecdef FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'public' AND p.proname = 'mirror_bookwrm_account_link') AS b3_trigger_security_definer,
       (SELECT pg_get_userbyid(p.proowner) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'public' AND p.proname = 'mirror_bookwrm_account_link') AS b3_trigger_owner,
       (SELECT count(*) FROM information_schema.routine_privileges
         WHERE routine_schema = 'public' AND routine_name = 'mirror_bookwrm_account_link'
           AND grantee = 'PUBLIC' AND privilege_type = 'EXECUTE') AS b3_public_execute_grants,