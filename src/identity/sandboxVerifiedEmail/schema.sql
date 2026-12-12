CREATE TABLE IF NOT EXISTS b4b_sandbox_proof_challenges (
	id UUID PRIMARY KEY,
	key_id TEXT NOT NULL,
	identity_subject_id UUID NOT NULL REFERENCES identity_subjects(id),
	hapi_subject TEXT NOT NULL,
	hapi_session_id UUID NOT NULL REFERENCES hapi_sessions(id),
	tenant_id UUID NOT NULL REFERENCES tenants(id),
	application_id UUID NOT NULL REFERENCES applications(id),
	client_id TEXT NOT NULL,
	base44_account_id TEXT NOT NULL,
	email TEXT NOT NULL,
	nonce TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('PENDING', 'CONSUMED'))
);

CREATE INDEX IF NOT EXISTS b4b_sandbox_proof_challenge_expiry_idx
	ON b4b_sandbox_proof_challenges (expires_at) WHERE status = 'PENDING';

CREATE TABLE IF NOT EXISTS b4b_sandbox_verified_email_bindings (
	id UUID PRIMARY KEY,
	identity_subject_id UUID NOT NULL REFERENCES identity_subjects(id),
	hapi_subject UUID NOT NULL,
	consented_session_id UUID NOT NULL REFERENCES hapi_sessions(id),
	tenant_id UUID NOT NULL REFERENCES tenants(id),
	application_id UUID NOT NULL REFERENCES applications(id),
	client_id TEXT NOT NULL,
	base44_account_id TEXT NOT NULL,
	base44_email TEXT NOT NULL,
	consented_at TIMESTAMPTZ NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
	alias_email TEXT,
	alias_verified_at TIMESTAMPTZ,
	alias_verification_id UUID REFERENCES verification_challenges(id),
	pending_email_challenge_id UUID REFERENCES verification_challenges(id),
	pending_email_session_id UUID REFERENCES hapi_sessions(id),
	updated_at TIMESTAMPTZ NOT NULL,
	CHECK ((alias_email IS NULL) = (alias_verified_at IS NULL)),
	CHECK ((alias_email IS NULL) = (alias_verification_id IS NULL)),
	CHECK ((pending_email_challenge_id IS NULL) = (pending_email_session_id IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS b4b_sandbox_binding_subject_active_idx
	ON b4b_sandbox_verified_email_bindings (application_id, client_id, identity_subject_id) WHERE status = 'ACTIVE';
CREATE UNIQUE INDEX IF NOT EXISTS b4b_sandbox_binding_account_active_idx
	ON b4b_sandbox_verified_email_bindings (application_id, client_id, base44_account_id) WHERE status = 'ACTIVE';

CREATE TABLE IF NOT EXISTS b4b_sandbox_verified_email_audit (
	id UUID PRIMARY KEY,
	binding_id UUID NOT NULL,
	identity_subject_id UUID NOT NULL,
	tenant_id UUID NOT NULL,
	application_id UUID NOT NULL,
	client_id TEXT NOT NULL,
	verification_id UUID REFERENCES verification_challenges(id),
	event_type TEXT NOT NULL CHECK (event_type IN ('ACCOUNT_BOUND', 'EMAIL_VERIFIED', 'BINDING_REVOKED')),
	occurred_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS b4b_sandbox_verified_email_audit_binding_idx
	ON b4b_sandbox_verified_email_audit (binding_id, occurred_at);