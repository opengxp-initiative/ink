-- Existing unbound requests are deliberately ineligible for signing.
ALTER TABLE signature_requests ADD COLUMN policy_digest text REFERENCES policies(digest);
CREATE FUNCTION ink_immutable_request_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.policy_digest IS DISTINCT FROM OLD.policy_digest OR OLD.status IN ('complete','cancelled','expired')
    OR NEW.status='open' THEN
   RAISE EXCEPTION 'a request cannot be rebound or reopened';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER immutable_request_policy BEFORE UPDATE ON signature_requests
FOR EACH ROW EXECUTE FUNCTION ink_immutable_request_policy();

CREATE UNIQUE INDEX distinct_credential_public_keys ON credentials(public_key);
CREATE INDEX recent_events ON events ((payload->>'actor'), recorded_at);
CREATE INDEX roster_lookup ON roster_events(user_id,role,valid_from DESC,id DESC);
CREATE INDEX request_signatures ON signatures(request_id);
