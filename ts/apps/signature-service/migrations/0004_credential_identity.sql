-- The canonical Ed25519 SPKI identifies one credential for its lifetime, even after revocation.
-- Existing conflicts require an explicit operator investigation before migration.
CREATE UNIQUE INDEX credentials_public_key ON credentials(public_key);
CREATE UNIQUE INDEX enrollments_public_key ON enrollments(public_key) WHERE status IN ('pending', 'approved');
CREATE INDEX credential_revocations ON events ((payload->>'object')) WHERE kind='credential.revoked';
