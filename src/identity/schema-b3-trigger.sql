-- Forward repair: Issue #25 B3 legacy account-link trigger.
-- Runs as the schema migration owner and preserves the 1.5.0 migration record.
CREATE OR REPLACE FUNCTION public.mirror_bookwrm_account_link()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE app_id UUID;
BEGIN
	SELECT id INTO STRICT app_id FROM applications WHERE application_key='BOOKWRM';
	INSERT INTO application_account_links
		(id,identity_subject_id,application_id,external_account_id,status,created_at,updated_at)
	VALUES (NEW.id,NEW.identity_subject_id,app_id,NEW.external_user_id,NEW.status,NEW.linked_at,NEW.updated_at);
	INSERT INTO application_account_link_audit
		(id,identity_subject_id,application_id,external_account_id,authority,request_id,result)
	VALUES (NEW.id,NEW.identity_subject_id,app_id,NEW.external_user_id,'BOOKWRM_SERVICE_CONTINUITY',NEW.id::text,'created');
	RETURN NEW;
END
$$;

REVOKE EXECUTE ON FUNCTION public.mirror_bookwrm_account_link() FROM PUBLIC;
