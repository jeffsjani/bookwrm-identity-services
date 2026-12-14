-- This file is installed only in the dedicated disposable B5.2C database.
DO $$
BEGIN
	IF current_database() !~ '^b52c_test_[0-9a-f]{32}$' THEN
		RAISE EXCEPTION 'local staging schema requires a disposable B5.2C database';
	END IF;
END
$$;

ALTER TABLE verification_challenges DROP CONSTRAINT verification_challenges_purpose_check;
ALTER TABLE verification_challenges ADD CONSTRAINT verification_challenges_purpose_check
	CHECK (purpose IN ('REGISTRATION', 'INVITATION', 'RECOVERY', 'EMAIL_CHANGE', 'AUTHENTICATION', 'SANDBOX_ALIAS', 'PRODUCTION_ALIAS'));

CREATE TABLE IF NOT EXISTS local_staging_alias_challenges (
	challenge_hash TEXT PRIMARY KEY,
	session_id UUID NOT NULL REFERENCES hapi_sessions(id),
	identity_subject_id UUID NOT NULL REFERENCES identity_subjects(id),
	oidc_subject UUID NOT NULL,
	application_id UUID NOT NULL REFERENCES applications(id),
	tenant_id UUID NOT NULL REFERENCES tenants(id),
	client_id TEXT NOT NULL REFERENCES oidc_clients(client_id) CHECK (client_id = 'eliteplus-attestation-local'),
	account_link_id UUID NOT NULL REFERENCES application_account_links(id),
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
