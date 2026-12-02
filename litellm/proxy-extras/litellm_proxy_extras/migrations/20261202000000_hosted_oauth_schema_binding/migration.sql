CREATE OR REPLACE FUNCTION litellm_hosted_scim_deactivate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- data-migration-ok: this trigger updates at most one subject via its unique userId, only on later user writes.
    EXECUTE format(
        'UPDATE %I."LiteLLM_HostedOAuthSubject" SET version = version + 1 WHERE "userId" = $1',
        TG_TABLE_SCHEMA
    ) USING NEW.user_id;
    RETURN NEW;
END;
$$;
