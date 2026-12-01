-- FOR REVIEW ONLY. Not applied, not referenced by ensureSchema, not part of any deploy.
-- Optional durable administrative audit for application/client provisioning and activation.
CREATE TABLE IF NOT EXISTS application_provisioning_audit (
	id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	action TEXT NOT NULL CHECK (action IN ('PROVISIONED', 'ACTIVATED', 'SUSPENDED', 'REFUSED')),
	tenant_id UUID,
	application_id UUID,
	client_id TEXT NOT NULL,
	operator_reference TEXT NOT NULL,   -- approval ticket id, never a person's email or a secret
	detail TEXT
);
CREATE INDEX IF NOT EXISTS application_provisioning_audit_client_idx ON application_provisioning_audit (client_id, occurred_at);
