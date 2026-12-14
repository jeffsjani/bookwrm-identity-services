-- Binds each consumed PRODUCTION_ALIAS OTP to the exact authenticated HAPI session that consumed it.
CREATE TABLE IF NOT EXISTS production_alias_otp_session_proofs (
	verification_id UUID PRIMARY KEY REFERENCES verification_challenges(id) ON DELETE RESTRICT,
	consumed_session_id UUID NOT NULL REFERENCES hapi_sessions(id) ON DELETE RESTRICT,
	identity_subject_id UUID NOT NULL REFERENCES identity_subjects(id),
	client_id TEXT NOT NULL REFERENCES oidc_clients(client_id),
	consumed_at TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL
);

CREATE OR REPLACE FUNCTION guard_production_alias_otp_session_proof() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF TG_OP <> 'INSERT' THEN
		RAISE EXCEPTION 'production alias OTP session proofs are immutable';
	END IF;
	IF NOT EXISTS (
		SELECT 1 FROM verification_challenges v
		JOIN hapi_sessions h ON h.id = NEW.consumed_session_id
		WHERE v.id = NEW.verification_id AND v.channel = 'EMAIL' AND v.purpose = 'PRODUCTION_ALIAS'
			AND v.status = 'CONSUMED' AND v.consumed_at = NEW.consumed_at AND v.consumed_at <= v.expires_at
			AND NEW.consumed_at <= NOW() AND NEW.consumed_at >= NOW() - INTERVAL '10 minutes'
			AND h.identity_subject_id = NEW.identity_subject_id AND h.client_id = NEW.client_id
			AND h.authentication_method = 'HAPI_EMAIL' AND h.status = 'active'
			AND h.idle_expires_at > NOW() AND h.absolute_expires_at > NOW()
			AND h.authenticated_at <= NEW.consumed_at
	) THEN
		RAISE EXCEPTION 'production alias OTP must be consumed by an active authenticated HAPI session';
	END IF;
	RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS production_alias_otp_session_proof_guard ON production_alias_otp_session_proofs;
CREATE TRIGGER production_alias_otp_session_proof_guard
	BEFORE INSERT OR UPDATE OR DELETE ON production_alias_otp_session_proofs
	FOR EACH ROW EXECUTE FUNCTION guard_production_alias_otp_session_proof();

CREATE TABLE IF NOT EXISTS application_verified_email_bindings (
	id UUID PRIMARY KEY,
	identity_subject_id UUID NOT NULL REFERENCES identity_subjects(id),
	hapi_subject UUID NOT NULL,
	tenant_id UUID NOT NULL REFERENCES tenants(id),
	application_id UUID NOT NULL REFERENCES applications(id),
	client_id TEXT NOT NULL REFERENCES oidc_clients(client_id),
	account_link_id UUID NOT NULL REFERENCES application_account_links(id) ON DELETE RESTRICT,
	external_account_id TEXT NOT NULL CHECK (length(trim(external_account_id)) > 0),
	base44_email TEXT NOT NULL CHECK (length(trim(base44_email)) > 0 AND base44_email = btrim(base44_email)),
	base44_email_verified BOOLEAN NOT NULL CHECK (base44_email_verified IS TRUE),
	verified_email TEXT NOT NULL CHECK (
		length(trim(verified_email)) > 0 AND verified_email = lower(btrim(verified_email))
	),
	base44_attestation_id TEXT NOT NULL CHECK (length(trim(base44_attestation_id)) > 0),
	base44_attested_at TIMESTAMPTZ NOT NULL,
	base44_attestation_valid_until TIMESTAMPTZ NOT NULL,
	hapi_verification_id UUID NOT NULL REFERENCES verification_challenges(id),
	hapi_verified_at TIMESTAMPTZ NOT NULL,
	consented_session_id UUID NOT NULL REFERENCES hapi_sessions(id),
	consent_version TEXT NOT NULL CHECK (length(trim(consent_version)) > 0),
	consented_at TIMESTAMPTZ NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
	revoked_at TIMESTAMPTZ,
	revocation_reason TEXT,
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	CHECK (lower(base44_email) = lower(verified_email)),
	UNIQUE (base44_attestation_id),
	UNIQUE (hapi_verification_id),
	CHECK (base44_attestation_valid_until > base44_attested_at),
	CHECK ((status = 'ACTIVE' AND revoked_at IS NULL AND revocation_reason IS NULL) OR
		(status = 'REVOKED' AND revoked_at IS NOT NULL AND revocation_reason IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS application_verified_email_subject_active_idx
	ON application_verified_email_bindings (application_id, client_id, identity_subject_id)
	WHERE status = 'ACTIVE';
CREATE UNIQUE INDEX IF NOT EXISTS application_verified_email_account_active_idx
	ON application_verified_email_bindings (application_id, client_id, external_account_id)
	WHERE status = 'ACTIVE';
CREATE UNIQUE INDEX IF NOT EXISTS application_verified_email_collision_active_idx
	ON application_verified_email_bindings (application_id, lower(verified_email))
	WHERE status = 'ACTIVE';

CREATE TABLE IF NOT EXISTS application_verified_email_audit (
	id UUID PRIMARY KEY,
	binding_id UUID NOT NULL REFERENCES application_verified_email_bindings(id) ON DELETE RESTRICT,
	identity_subject_id UUID NOT NULL REFERENCES identity_subjects(id),
	tenant_id UUID NOT NULL REFERENCES tenants(id),
	application_id UUID NOT NULL REFERENCES applications(id),
	client_id TEXT NOT NULL,
	event_type TEXT NOT NULL CHECK (event_type IN
		('ATTESTED', 'EMAIL_VERIFIED', 'CONSENTED', 'ACTIVATED', 'REVOKED', 'INVALIDATED', 'B3_LINK_REVOKED')),
	event_reference TEXT,
	occurred_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS application_verified_email_audit_binding_idx
	ON application_verified_email_audit (binding_id, occurred_at);

CREATE OR REPLACE FUNCTION guard_application_verified_email_binding() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE linked_record RECORD;
	staging_suspended BOOLEAN := FALSE;
BEGIN
	IF TG_OP = 'INSERT' THEN
		IF NEW.status <> 'ACTIVE' OR NEW.revoked_at IS NOT NULL OR NEW.revocation_reason IS NOT NULL THEN
			RAISE EXCEPTION 'production alias bindings must be created active and unrevoked';
		END IF;
		SELECT l.identity_subject_id, l.application_id, l.external_account_id, l.status,
			a.tenant_id, a.status AS application_status, c.status AS client_status,
			t.status AS tenant_status, c.application_id AS client_application_id, s.oidc_subject,
			s.primary_provider, s.status AS subject_status, s.email_verified,
			h.identity_subject_id AS consent_identity_subject_id, h.client_id AS consent_client_id,
			h.authentication_method AS consent_authentication_method, h.status AS consent_session_status,
			h.authenticated_at, h.idle_expires_at, h.absolute_expires_at,
			v.expires_at AS verification_expires_at, v.channel AS verification_channel, v.purpose AS verification_purpose,
			v.status AS verification_status, v.tenant_id AS verification_tenant_id,
			v.application_id AS verification_application_id, v.destination_normalized, v.consumed_at
		INTO linked_record
		FROM application_account_links l
		JOIN applications a ON a.id = l.application_id
		JOIN tenants t ON t.id = a.tenant_id
		JOIN oidc_clients c ON c.client_id = NEW.client_id
		JOIN identity_subjects s ON s.id = l.identity_subject_id
		JOIN hapi_sessions h ON h.id = NEW.consented_session_id
		JOIN verification_challenges v ON v.id = NEW.hapi_verification_id
		WHERE l.id = NEW.account_link_id;
		IF NOT FOUND THEN
			RAISE EXCEPTION 'production alias requires the exact active B3 account link';
		END IF;
		IF NEW.client_id = 'eliteplus-staging-sso' AND linked_record.client_status = 'suspended'
			AND to_regclass('hapi_environment_marker') IS NOT NULL THEN
			EXECUTE 'SELECT EXISTS (SELECT 1 FROM hapi_environment_marker WHERE singleton AND issuer = $1)'
				INTO staging_suspended USING 'https://id-staging.hapiinc.com';
		END IF;
		IF linked_record.status <> 'active' OR
			linked_record.application_status <> 'active' OR
			(linked_record.client_status <> 'active' AND NOT staging_suspended) OR linked_record.tenant_status <> 'active' OR
			linked_record.identity_subject_id <> NEW.identity_subject_id OR
			linked_record.application_id <> NEW.application_id OR
			linked_record.external_account_id <> NEW.external_account_id OR
			linked_record.tenant_id <> NEW.tenant_id OR
			linked_record.client_application_id <> NEW.application_id OR
			linked_record.oidc_subject <> NEW.hapi_subject OR
			linked_record.primary_provider <> 'HAPI_EMAIL' OR
			linked_record.subject_status <> 'ACTIVE' OR linked_record.email_verified IS NOT TRUE OR
			linked_record.consent_identity_subject_id <> NEW.identity_subject_id OR
			linked_record.consent_client_id IS DISTINCT FROM NEW.client_id OR
			linked_record.consent_authentication_method <> 'HAPI_EMAIL' OR
			linked_record.consent_session_status <> 'active' OR
			linked_record.idle_expires_at <= NOW() OR linked_record.absolute_expires_at <= NOW() OR
			NEW.consented_at > NOW() OR NEW.consented_at < NOW() - INTERVAL '10 minutes' OR
			linked_record.authenticated_at > NEW.consented_at OR
			linked_record.authenticated_at < NEW.consented_at - INTERVAL '10 minutes' OR
			linked_record.verification_channel <> 'EMAIL' OR
			linked_record.verification_purpose <> 'PRODUCTION_ALIAS' OR
			linked_record.verification_status <> 'CONSUMED' OR
			linked_record.verification_tenant_id <> NEW.tenant_id OR
			linked_record.verification_application_id IS DISTINCT FROM NEW.application_id OR
			linked_record.destination_normalized <> lower(NEW.verified_email) OR
			linked_record.consumed_at IS DISTINCT FROM NEW.hapi_verified_at OR
			NEW.hapi_verified_at < linked_record.authenticated_at OR
			NEW.hapi_verified_at > NEW.consented_at OR
			NEW.hapi_verified_at > linked_record.verification_expires_at OR
			NEW.base44_attested_at > NOW() OR NEW.base44_attestation_valid_until <= NOW() OR
			NEW.base44_email_verified IS NOT TRUE THEN
			RAISE EXCEPTION 'production alias requires the exact active B3 account link';
		END IF;
		IF NOT EXISTS (
			SELECT 1 FROM production_alias_otp_session_proofs p
			WHERE p.verification_id = NEW.hapi_verification_id
				AND p.consumed_session_id = NEW.consented_session_id
				AND p.identity_subject_id = NEW.identity_subject_id
				AND p.client_id = NEW.client_id AND p.consumed_at = NEW.hapi_verified_at
		) THEN
			RAISE EXCEPTION 'production alias consent session must be the session that consumed the OTP';
		END IF;
		RETURN NEW;
	END IF;

	IF ROW(NEW.id, NEW.identity_subject_id, NEW.hapi_subject, NEW.tenant_id, NEW.application_id,
		NEW.client_id, NEW.account_link_id, NEW.external_account_id, NEW.base44_email, NEW.base44_email_verified, NEW.verified_email,
		NEW.base44_attestation_id, NEW.base44_attested_at, NEW.base44_attestation_valid_until,
		NEW.hapi_verification_id, NEW.hapi_verified_at, NEW.consented_session_id, NEW.consent_version,
		NEW.consented_at, NEW.expires_at, NEW.created_at)
		IS DISTINCT FROM
		ROW(OLD.id, OLD.identity_subject_id, OLD.hapi_subject, OLD.tenant_id, OLD.application_id,
		OLD.client_id, OLD.account_link_id, OLD.external_account_id, OLD.base44_email, OLD.base44_email_verified, OLD.verified_email,
		OLD.base44_attestation_id, OLD.base44_attested_at, OLD.base44_attestation_valid_until,
		OLD.hapi_verification_id, OLD.hapi_verified_at, OLD.consented_session_id, OLD.consent_version,
		OLD.consented_at, OLD.expires_at, OLD.created_at) THEN
		RAISE EXCEPTION 'production alias identity, email and provenance are immutable';
	END IF;
	IF OLD.status = 'REVOKED' AND NEW.status <> 'REVOKED' THEN
		RAISE EXCEPTION 'production alias revocation is terminal';
	END IF;
	IF OLD.status = 'ACTIVE' AND NEW.status = 'REVOKED' THEN
		NEW.revoked_at := COALESCE(NEW.revoked_at, NOW());
		NEW.revocation_reason := COALESCE(NEW.revocation_reason, 'operator_revocation');
	ELSIF NEW.revoked_at IS DISTINCT FROM OLD.revoked_at OR
		NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason THEN
		RAISE EXCEPTION 'production alias revocation metadata is immutable';
	END IF;
	RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS application_verified_email_binding_guard ON application_verified_email_bindings;
CREATE TRIGGER application_verified_email_binding_guard
	BEFORE INSERT OR UPDATE ON application_verified_email_bindings
	FOR EACH ROW EXECUTE FUNCTION guard_application_verified_email_binding();

CREATE OR REPLACE FUNCTION audit_application_verified_email_binding() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE event_name TEXT;
BEGIN
	IF TG_OP = 'INSERT' THEN
		event_name := 'ACTIVATED';
	ELSE
		IF NEW.status = OLD.status THEN RETURN NEW; END IF;
		event_name := CASE WHEN NEW.revocation_reason = 'b3_link_revoked' THEN 'B3_LINK_REVOKED' ELSE 'REVOKED' END;
	END IF;
	INSERT INTO application_verified_email_audit
		(id, binding_id, identity_subject_id, tenant_id, application_id, client_id,
		 event_type, event_reference, occurred_at)
	VALUES
		(gen_random_uuid(), NEW.id, NEW.identity_subject_id, NEW.tenant_id, NEW.application_id,
		 NEW.client_id, event_name, NEW.revocation_reason, COALESCE(NEW.revoked_at, NEW.created_at));
	RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS application_verified_email_binding_audit ON application_verified_email_bindings;
CREATE TRIGGER application_verified_email_binding_audit
	AFTER INSERT OR UPDATE ON application_verified_email_bindings
	FOR EACH ROW EXECUTE FUNCTION audit_application_verified_email_binding();

CREATE OR REPLACE FUNCTION revoke_application_verified_email_on_b3_link_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	-- Reassigning an active link's owner, application or Base44 account revokes like suspension,
	-- so reverting the reassignment can never revive the earlier consent.
	IF OLD.status = 'active' AND (NEW.status <> 'active' OR
		NEW.identity_subject_id IS DISTINCT FROM OLD.identity_subject_id OR
		NEW.application_id IS DISTINCT FROM OLD.application_id OR
		NEW.external_account_id IS DISTINCT FROM OLD.external_account_id) THEN
		UPDATE application_verified_email_bindings
		SET status = 'REVOKED', revoked_at = NOW(), revocation_reason = 'b3_link_revoked', updated_at = NOW()
		WHERE account_link_id = NEW.id AND status = 'ACTIVE';
	END IF;
	RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS application_verified_email_b3_link_revoke ON application_account_links;
CREATE TRIGGER application_verified_email_b3_link_revoke
	AFTER UPDATE OF status, identity_subject_id, application_id, external_account_id ON application_account_links
	FOR EACH ROW EXECUTE FUNCTION revoke_application_verified_email_on_b3_link_update();
