-- Ink signature service: initial data model (plan Section 6.3, Packet IK-1). SCAFFOLD: applied by no server code yet (milestone M2).
-- Append-only tables refuse UPDATE, DELETE and TRUNCATE through triggers, as in Pin's migration 0014; narrow triggers guard
-- request status transitions, single-decision enrollments, one-time manifest consumption, and credential sign-count / revocation.

CREATE TABLE persons (
  user_id      text PRIMARY KEY,
  printed_name text NOT NULL,
  status       text NOT NULL CHECK (status IN ('active', 'suspended', 'left')),
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE roster_events (
  id            bigserial PRIMARY KEY,
  user_id       text NOT NULL REFERENCES persons (user_id),
  role          text NOT NULL,
  action        text NOT NULL CHECK (action IN ('grant', 'revoke')),
  valid_from    timestamptz NOT NULL,
  valid_until   timestamptz,
  requested_by  text NOT NULL,
  approved_by   text NOT NULL,
  recorded_at   timestamptz NOT NULL DEFAULT now(),
  CHECK (approved_by <> requested_by)
);

CREATE TABLE enrollments (
  id            text PRIMARY KEY,
  user_id       text NOT NULL REFERENCES persons (user_id),
  credential_id text NOT NULL UNIQUE,
  public_key    bytea NOT NULL,
  aaguid        text,
  enrolled_by   text NOT NULL,
  proofing_ref  text NOT NULL,
  status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
  approved_by   text,
  decided_at    timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  CHECK (enrolled_by <> user_id),
  CHECK (approved_by IS NULL OR (approved_by <> enrolled_by AND approved_by <> user_id)),
  CHECK (status <> 'approved' OR approved_by IS NOT NULL)
);

CREATE TABLE credentials (
  credential_id text PRIMARY KEY,
  user_id       text NOT NULL REFERENCES persons (user_id),
  public_key    bytea NOT NULL,
  aaguid        text,
  sign_count    bigint NOT NULL DEFAULT 0,
  enrolled_by   text NOT NULL,
  approved_by   text NOT NULL,
  proofing_ref  text NOT NULL,
  enrolled_at   timestamptz NOT NULL DEFAULT now(),
  revoked_at    timestamptz,
  revoke_reason text,
  CHECK (approved_by <> enrolled_by),
  CHECK (approved_by <> user_id AND enrolled_by <> user_id)
);

CREATE TABLE policies (
  digest      text PRIMARY KEY,
  policy_id   text NOT NULL,
  version     text NOT NULL,
  record      bytea NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (policy_id, version)
);

CREATE TABLE signature_requests (
  id            text PRIMARY KEY,
  class         text NOT NULL,
  subjects      jsonb NOT NULL,
  requester     jsonb NOT NULL,
  presentation  jsonb NOT NULL,
  callback      text,
  status        text NOT NULL CHECK (status IN ('open', 'partially-signed', 'complete', 'cancelled', 'expired')),
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE issued_manifests (
  manifest_digest text PRIMARY KEY,
  request_id      text NOT NULL REFERENCES signature_requests (id),
  user_id         text NOT NULL REFERENCES persons (user_id),
  manifest        jsonb NOT NULL,
  challenge       text NOT NULL,
  oidc_state      text,
  oidc_nonce      text,
  issued_at       timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  consumed_at     timestamptz,
  CHECK (expires_at > issued_at)
);

CREATE TABLE content_blobs (
  digest      text PRIMARY KEY,
  media_type  text NOT NULL,
  bytes       bytea NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE signatures (
  chain           text NOT NULL,
  seq             bigint NOT NULL,
  prev            text NOT NULL,
  digest          text NOT NULL UNIQUE,
  request_id      text NOT NULL REFERENCES signature_requests (id),
  manifest_digest text NOT NULL UNIQUE,
  record          bytea NOT NULL,
  recorded_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (chain, seq)
);

CREATE TABLE anchors (
  id          bigserial PRIMARY KEY,
  chain       text NOT NULL,
  seq         bigint NOT NULL,
  head        text NOT NULL,
  bundle      bytea NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE events (
  seq         bigserial PRIMARY KEY,
  prev_hash   text NOT NULL,
  hash        text NOT NULL UNIQUE,
  kind        text NOT NULL,
  payload     jsonb NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION ink_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'table % is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END;
$$;

-- Status transitions, one-time consumption/decision, and credential sign-count/revocation are the only updates.
CREATE FUNCTION ink_request_status_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.id, NEW.class, NEW.subjects, NEW.requester, NEW.presentation, NEW.callback, NEW.created_at)
     IS DISTINCT FROM (OLD.id, OLD.class, OLD.subjects, OLD.requester, OLD.presentation, OLD.callback, OLD.created_at) THEN
    RAISE EXCEPTION 'only the status of a signature request may change';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION ink_enrollment_decision_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status <> 'pending'
     OR NEW.status = 'pending'
     OR (NEW.id, NEW.user_id, NEW.credential_id, NEW.public_key, NEW.aaguid, NEW.enrolled_by, NEW.proofing_ref, NEW.created_at)
        IS DISTINCT FROM (OLD.id, OLD.user_id, OLD.credential_id, OLD.public_key, OLD.aaguid, OLD.enrolled_by, OLD.proofing_ref, OLD.created_at) THEN
    RAISE EXCEPTION 'an enrollment may only transition once from pending to a final decision';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION ink_manifest_consume_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL
     OR (NEW.manifest_digest, NEW.request_id, NEW.user_id, NEW.manifest, NEW.challenge, NEW.oidc_state, NEW.oidc_nonce, NEW.issued_at, NEW.expires_at)
        IS DISTINCT FROM (OLD.manifest_digest, OLD.request_id, OLD.user_id, OLD.manifest, OLD.challenge, OLD.oidc_state, OLD.oidc_nonce, OLD.issued_at, OLD.expires_at) THEN
    RAISE EXCEPTION 'an issued manifest may only be consumed once';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION ink_credential_revoke_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.revoked_at IS NOT NULL
     OR (NEW.credential_id, NEW.user_id, NEW.public_key, NEW.aaguid, NEW.enrolled_by, NEW.approved_by, NEW.proofing_ref, NEW.enrolled_at)
        IS DISTINCT FROM (OLD.credential_id, OLD.user_id, OLD.public_key, OLD.aaguid, OLD.enrolled_by, OLD.approved_by, OLD.proofing_ref, OLD.enrolled_at)
     OR NEW.sign_count < OLD.sign_count
     OR (NEW.revoked_at IS NULL AND (NEW.revoke_reason IS NOT NULL OR NEW.sign_count <= OLD.sign_count)) THEN
    RAISE EXCEPTION 'an active credential may only increment sign_count or be revoked once; its sign count never decreases';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER roster_events_append_only BEFORE UPDATE OR DELETE ON roster_events FOR EACH ROW EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER roster_events_no_truncate BEFORE TRUNCATE ON roster_events FOR EACH STATEMENT EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER policies_append_only BEFORE UPDATE OR DELETE ON policies FOR EACH ROW EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER policies_no_truncate BEFORE TRUNCATE ON policies FOR EACH STATEMENT EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER signatures_append_only BEFORE UPDATE OR DELETE ON signatures FOR EACH ROW EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER signatures_no_truncate BEFORE TRUNCATE ON signatures FOR EACH STATEMENT EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER anchors_append_only BEFORE UPDATE OR DELETE ON anchors FOR EACH ROW EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER anchors_no_truncate BEFORE TRUNCATE ON anchors FOR EACH STATEMENT EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER events_append_only BEFORE UPDATE OR DELETE ON events FOR EACH ROW EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER events_no_truncate BEFORE TRUNCATE ON events FOR EACH STATEMENT EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER content_blobs_append_only BEFORE UPDATE OR DELETE ON content_blobs FOR EACH ROW EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER content_blobs_no_truncate BEFORE TRUNCATE ON content_blobs FOR EACH STATEMENT EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER enrollments_decision_only BEFORE UPDATE ON enrollments FOR EACH ROW EXECUTE FUNCTION ink_enrollment_decision_only();
CREATE TRIGGER enrollments_no_delete BEFORE DELETE ON enrollments FOR EACH ROW EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER enrollments_no_truncate BEFORE TRUNCATE ON enrollments FOR EACH STATEMENT EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER issued_manifests_consume_only BEFORE UPDATE ON issued_manifests FOR EACH ROW EXECUTE FUNCTION ink_manifest_consume_only();
CREATE TRIGGER issued_manifests_no_delete BEFORE DELETE ON issued_manifests FOR EACH ROW EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER issued_manifests_no_truncate BEFORE TRUNCATE ON issued_manifests FOR EACH STATEMENT EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER signature_requests_status_only BEFORE UPDATE ON signature_requests FOR EACH ROW EXECUTE FUNCTION ink_request_status_only();
CREATE TRIGGER signature_requests_no_delete BEFORE DELETE ON signature_requests FOR EACH ROW EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER signature_requests_no_truncate BEFORE TRUNCATE ON signature_requests FOR EACH STATEMENT EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER credentials_revoke_only BEFORE UPDATE ON credentials FOR EACH ROW EXECUTE FUNCTION ink_credential_revoke_only();
CREATE TRIGGER credentials_no_delete BEFORE DELETE ON credentials FOR EACH ROW EXECUTE FUNCTION ink_append_only();
CREATE TRIGGER credentials_no_truncate BEFORE TRUNCATE ON credentials FOR EACH STATEMENT EXECUTE FUNCTION ink_append_only();
