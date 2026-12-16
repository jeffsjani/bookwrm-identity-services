\set ON_ERROR_STOP on

-- Prepared only. Do not execute until a fresh production backup and isolated restore are certified.
-- Connect with the existing production administrator credential. Supply fresh, unique
-- HAPI_MIGRATOR_PASSWORD and HAPI_RUNTIME_PASSWORD values through the protected process
-- environment (for example, `openssl rand -hex 32` piped through the approved secret store).
-- Never place them in command arguments, output, shell history, chat, or Git.
-- This script transfers only the existing public HAPI application schema.

SELECT current_user = 'postgres'
   AND (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)
   AND current_database() = 'railway'
   AND current_schema() = 'public'
   AND (SELECT system_identifier::text FROM pg_control_system()) = '7711044137697259579'
   AND (SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE') = 36
   AND (SELECT max(version) FROM public.schema_migrations) = '1.4.0' AS target_ok
\gset

\if :target_ok
\else
\echo 'STOP: production database identity, schema, table count, or migration version changed.'
\quit
\endif

SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('hapi_migrator', 'hapi_runtime')) AS roles_absent
\gset

\if :roles_absent
\else
\echo 'STOP: one or both Issue #25 roles already exist; inspect manually.'
\quit
\endif

\getenv hapi_migrator_password HAPI_MIGRATOR_PASSWORD
\getenv hapi_runtime_password HAPI_RUNTIME_PASSWORD

SELECT length(:'hapi_migrator_password') >= 32
  AND length(:'hapi_runtime_password') >= 32 AS passwords_ok
\gset

\if :passwords_ok
\else
\echo 'STOP: supply unique passwords of at least 32 characters through the protected environment.'
\quit
\endif

BEGIN;

SELECT format(
  'CREATE ROLE hapi_migrator LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'hapi_migrator_password'
) \gexec

SELECT format(
  'CREATE ROLE hapi_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'hapi_runtime_password'
) \gexec

GRANT CONNECT ON DATABASE railway TO hapi_migrator, hapi_runtime;
ALTER SCHEMA public OWNER TO hapi_migrator;

DO $$
DECLARE item record;
BEGIN
  FOR item IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' LOOP
    EXECUTE format('ALTER TABLE public.%I OWNER TO hapi_migrator', item.tablename);
  END LOOP;
END
$$;

ALTER FUNCTION public.mirror_bookwrm_account_link() OWNER TO hapi_migrator;
GRANT USAGE ON SCHEMA public TO hapi_runtime;

COMMIT;

SELECT (SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public') AS schema_owner,
       (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND c.relkind = 'r'
           AND pg_get_userbyid(c.relowner) = 'hapi_migrator') AS migrator_owned_tables,
       (SELECT rolsuper FROM pg_roles WHERE rolname = 'hapi_migrator') AS migrator_super,
       (SELECT rolsuper FROM pg_roles WHERE rolname = 'hapi_runtime') AS runtime_super;