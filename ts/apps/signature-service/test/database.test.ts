import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import test, { type TestContext } from 'node:test';
import { Client } from 'pg';

const databaseUrl = process.env.INK_TEST_DATABASE_URL;
const postgres = { skip: databaseUrl ? false : 'INK_TEST_DATABASE_URL is unset' };
const migrationDirectory = new URL('../migrations/', import.meta.url);

const credentialGuard = {
  code: 'P0001',
  message: /an active credential may only increment sign_count or be revoked once/,
};

// @req INK-FR-25
test('PostgreSQL permits a strict sign-count increase and preserves the credential key', postgres, async t => {
  const client = await isolatedSchema(t);
  await addCredential(client);

  const update = await client.query(
    `UPDATE credentials SET sign_count = 2 WHERE credential_id = 'credential-fixture'
     RETURNING sign_count::integer AS count, encode(public_key, 'hex') AS key, revoked_at`,
  );
  assert.deepEqual(update.rows, [{ count: 2, key: '01', revoked_at: null }]);

  for (const assignment of [
    'sign_count = 2',
    'sign_count = 1',
    "sign_count = 3, public_key = decode('02', 'hex')",
    "sign_count = 3, revoke_reason = 'fixture without revocation'",
  ]) {
    await assert.rejects(client.query(`UPDATE credentials SET ${assignment}`), credentialGuard);
  }
  assert.deepEqual(
    (await client.query("SELECT sign_count::integer AS count, encode(public_key, 'hex') AS key FROM credentials")).rows,
    [{ count: 2, key: '01' }],
  );
});

// @req INK-FR-25
test('PostgreSQL permits one revocation and rejects subsequent credential changes', postgres, async t => {
  const client = await isolatedSchema(t);
  await addCredential(client);
  await client.query('UPDATE credentials SET sign_count = 3');
  await assert.rejects(client.query('UPDATE credentials SET revoked_at = now(), sign_count = 2'), credentialGuard);

  const revokedAt = '2026-01-02T03:04:05.000Z';
  const revocation = await client.query(
    `UPDATE credentials SET revoked_at = $1, revoke_reason = $2
     WHERE credential_id = 'credential-fixture'
     RETURNING revoked_at, revoke_reason, sign_count::integer AS count`,
    [revokedAt, 'Fixture revocation'],
  );
  assert.deepEqual(revocation.rows, [
    { revoked_at: new Date(revokedAt), revoke_reason: 'Fixture revocation', count: 3 },
  ]);

  for (const assignment of [
    'revoked_at = NULL',
    "revoked_at = revoked_at + interval '1 second'",
    "revoke_reason = 'different reason'",
    'sign_count = 4',
  ]) {
    await assert.rejects(client.query(`UPDATE credentials SET ${assignment}`), credentialGuard);
  }
  assert.deepEqual(
    (await client.query('SELECT revoked_at, revoke_reason, sign_count::integer AS count FROM credentials')).rows,
    revocation.rows,
  );
});

// @req INK-FR-25
test('PostgreSQL prevents updating, deleting or truncating append-only records', postgres, async t => {
  const client = await isolatedSchema(t);
  await seedAppendOnlyTables(client);

  const appendOnlyTables = {
    roster_events: 'id',
    policies: 'digest',
    signatures: 'seq',
    anchors: 'id',
    events: 'seq',
    content_blobs: 'digest',
  };
  for (const [table, column] of Object.entries(appendOnlyTables)) {
    const guard = { code: '42501', message: `table ${table} is append-only` };
    await assert.rejects(client.query(`UPDATE ${table} SET ${column} = ${column}`), guard);
    await assert.rejects(client.query(`DELETE FROM ${table}`), guard);
    await assert.rejects(client.query(`TRUNCATE TABLE ${table} CASCADE`), guard);
    assert.deepEqual((await client.query(`SELECT count(*)::integer AS count FROM ${table}`)).rows, [{ count: 1 }]);
  }
});

async function isolatedSchema(t: TestContext): Promise<Client> {
  const schema = `"ink_test_${randomBytes(12).toString('hex')}"`;
  const client = new Client({
    connectionString: databaseUrl,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 5_000,
  });
  let created = false;
  t.after(async () => {
    try {
      if (created) await client.query(`DROP SCHEMA ${schema} CASCADE`);
    } finally {
      await client.end();
    }
  });

  await client.connect();
  await client.query(`CREATE SCHEMA ${schema}`);
  created = true;
  await client.query(`SET search_path TO ${schema}`);
  const migrations = (await readdir(migrationDirectory)).filter(file => file.endsWith('.sql')).sort();
  for (const file of migrations) {
    await client.query(await readFile(new URL(file, migrationDirectory), 'utf8'));
  }
  return client;
}

async function addCredential(client: Client) {
  await client.query(`
    INSERT INTO persons (user_id, printed_name, status)
    VALUES ('person-fixture', 'Synthetic person', 'active');

    INSERT INTO credentials (credential_id, user_id, public_key, enrolled_by, approved_by, proofing_ref)
    VALUES ('credential-fixture', 'person-fixture', decode('01', 'hex'), 'synthetic-enroller',
            'synthetic-approver', 'proofing-fixture');
  `);
}

async function seedAppendOnlyTables(client: Client) {
  await client.query(`
    INSERT INTO persons (user_id, printed_name, status)
    VALUES ('person-fixture', 'Synthetic person', 'active');

    INSERT INTO roster_events (user_id, role, action, valid_from, requested_by, approved_by)
    VALUES ('person-fixture', 'qa', 'grant', '2026-01-01T00:00:00Z', 'synthetic-admin', 'synthetic-approver');

    INSERT INTO policies (digest, policy_id, version, record)
    VALUES ('fixture-policy-digest', 'fixture-policy', '1', decode('01', 'hex'));

    INSERT INTO signature_requests (id, class, subjects, requester, presentation, status)
    VALUES ('fixture-request', 'review', '[]', '{}', '{}', 'open');

    INSERT INTO signatures (chain, seq, prev, digest, request_id, manifest_digest, record)
    VALUES ('fixture-chain', 1, 'fixture-prev', 'fixture-signature-digest', 'fixture-request', 'fixture-manifest', decode('01', 'hex'));

    INSERT INTO anchors (chain, seq, head, bundle)
    VALUES ('fixture-chain', 1, 'fixture-signature-digest', decode('01', 'hex'));

    INSERT INTO events (prev_hash, hash, kind, payload)
    VALUES ('fixture-prev', 'fixture-event-digest', 'fixture-event', '{}');

    INSERT INTO content_blobs (digest, media_type, bytes)
    VALUES ('fixture-blob-digest', 'application/octet-stream', decode('01', 'hex'));
  `);
}
