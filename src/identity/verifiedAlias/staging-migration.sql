-- HAPI ID B5.3A: staging-only, additive verified-alias migration.
-- Run only through StagingAliasMigration (scripts/migrate-b53a-staging-alias.mjs), which sets the
-- transaction-local expectations read below. Every check re-runs inside the same transaction.
SELECT pg_advisory_xact_lock(hashtext('hapi_b53a_staging_alias_migration'));

DO $$
DECLARE
	expected_issuer TEXT := current_setting('hapi.b53a_expected_issuer', true);
	expected_system TEXT := current_setting('hapi.b53a_expected_system_identifier', true);
	v_tenant UUID;
	v_application UUID;
BEGIN
	IF expected_issuer IS DISTINCT FROM 'https://id-staging.hapiinc.com' THEN
		RAISE EXCEPTION 'B5.3A migration refused: expected issuer is not the HAPI staging issuer';
	END IF;
	IF expected_system IS NULL OR expected_system !~ '^[1-9][0-9]{0,19}$' OR
		(SELECT system_identifier::text FROM pg_control_system()) IS DISTINCT FROM expected_system THEN
		RAISE EXCEPTION 'B5.3A migration refused: PostgreSQL system identifier differs from the approved staging database';
	END IF;
	IF current_database() IS DISTINCT FROM current_setting('hapi.b53a_expected_database', true) OR
		current_schema() IS DISTINCT FROM current_setting('hapi.b53a_expected_schema', true) THEN
		RAISE EXCEPTION 'B5.3A migration refused: database or schema differs from the approved staging target';
	END IF;
	SELECT id INTO v_tenant FROM tenants WHERE slug = 'hapi-staging' AND status = 'active';
	SELECT id INTO v_application FROM applications
		WHERE application_key = 'HAPI_STAGING' AND tenant_id = v_tenant AND status = 'active';
	IF v_application IS NULL OR (SELECT count(*) FROM oidc_clients
		WHERE application_id = v_application AND client_id IN ('staging-web', 'staging-native')) <> 2 THEN
		RAISE EXCEPTION 'B5.3A migration refused: HAPI staging registry fingerprint is absent';
	END IF;
	IF EXISTS (SELECT 1 FROM oidc_clients WHERE client_id IN ('eliteplus-web', 'eliteplus-enrollment', 'eliteplus-sso-sandbox')) THEN
		RAISE EXCEPTION 'B5.3A migration refused: production or certified sandbox Elite+ clients are present';
	END IF;
END
$$;

CREATE TABLE IF NOT EXISTS hapi_environment_marker (
	singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
	issuer TEXT NOT NULL CHECK (issuer = 'https://id-staging.hapiinc.com'),
	system_identifier TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO hapi_environment_marker (singleton, issuer, system_identifier)
	VALUES (TRUE, current_setting('hapi.b53a_expected_issuer'), current_setting('hapi.b53a_expected_system_identifier'))
	ON CONFLICT (singleton) DO NOTHING;
DO $$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM hapi_environment_marker WHERE singleton
		AND issuer = current_setting('hapi.b53a_expected_issuer')
		AND system_identifier = current_setting('hapi.b53a_expected_system_identifier')) THEN
		RAISE EXCEPTION 'B5.3A migration refused: environment marker belongs to a different database';
	END IF;
END
$$;

-- Additive: keeps every existing purpose (including B4B SANDBOX_ALIAS) and adds PRODUCTION_ALIAS.
DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint WHERE conrelid = 'verification_challenges'::regclass
		AND conname = 'verification_challenges_purpose_check'
		AND pg_get_constraintdef(oid) LIKE '%PRODUCTION_ALIAS%'
	) THEN
		ALTER TABLE verification_challenges DROP CONSTRAINT IF EXISTS verification_challenges_purpose_check;
		ALTER TABLE verification_challenges ADD CONSTRAINT verification_challenges_purpose_check
			CHECK (purpose IN ('REGISTRATION', 'INVITATION', 'RECOVERY', 'EMAIL_CHANGE', 'AUTHENTICATION', 'SANDBOX_ALIAS', 'PRODUCTION_ALIAS'));
	END IF;
END
$$;

CREATE TABLE IF NOT EXISTS staging_alias_challenges (
	challenge_hash TEXT PRIMARY KEY,
	session_id UUID NOT NULL REFERENCES hapi_sessions(id),
	identity_subject_id UUID NOT NULL REFERENCES identity_subjects(id),
	oidc_subject UUID NOT NULL,
	application_id UUID NOT NULL REFERENCES applications(id),
	tenant_id UUID NOT NULL REFERENCES tenants(id),
	client_id TEXT NOT NULL REFERENCES oidc_clients(client_id) CHECK (client_id = 'eliteplus-staging-sso'),
	account_link_id UUID REFERENCES application_account_links(id),
	external_account_id TEXT NOT NULL,
	email TEXT NOT NULL,
	issued_at TIMESTAMPTZ NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	attestation_id UUID,
	attested_at TIMESTAMPTZ,
	attestation_expires_at TIMESTAMPTZ,
	verification_id UUID UNIQUE REFERENCES verification_challenges(id),
	consumed_at TIMESTAMPTZ,
	CHECK (expires_at > issued_at),
	CHECK ((attestation_id IS NULL) = (attested_at IS NULL) AND (attestation_id IS NULL) = (attestation_expires_at IS NULL)),
	CHECK (verification_id IS NULL OR attestation_id IS NOT NULL),
	CHECK (consumed_at IS NULL OR verification_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS staging_alias_challenges_session_idx ON staging_alias_challenges (session_id, expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS staging_alias_challenges_attestation_unique_idx
	ON staging_alias_challenges (attestation_id) WHERE attestation_id IS NOT NULL;
ALTER TABLE staging_alias_challenges ALTER COLUMN account_link_id DROP NOT NULL;
