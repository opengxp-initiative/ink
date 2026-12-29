import { readFile } from 'node:fs/promises';
import { canonicalDigest, digestOf } from '@opengxp/kit';
import { GENESIS } from '@opengxp/ink-format';
import type { Pool, PoolClient } from 'pg';

export class Refusal extends Error {
  constructor(
    readonly status: number,
    reason: string,
  ) {
    super(reason);
  }
}
export function requireThat(value: unknown, reason: string, status = 403): asserts value {
  if (!value) throw new Refusal(status, reason);
}
export async function transaction<T>(pool: Pool, operation: (db: PoolClient) => Promise<T>) {
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    const result = await operation(db);
    await db.query('COMMIT');
    return result;
  } catch (error) {
    await db.query('ROLLBACK');
    throw error;
  } finally {
    db.release();
  }
}

export function migrate(pool: Pool) {
  return transaction(pool, async db => {
    await db.query("SELECT pg_advisory_xact_lock(hashtext('ink-migrations'))");
    await db.query('CREATE TABLE IF NOT EXISTS ink_migrations (name text PRIMARY KEY, digest text NOT NULL)');
    for (const file of [
      '0001_initial.sql',
      '0002_request_policy.sql',
      '0003_anchor_lookup.sql',
      '0004_credential_identity.sql',
    ]) {
      const sql = await readFile(new URL('../migrations/' + file, import.meta.url), 'utf8');
      const known = (await db.query('SELECT digest FROM ink_migrations WHERE name=$1', [file])).rows[0];
      if (known) {
        requireThat(known.digest === digestOf(sql), 'Migration checksum mismatch', 409);
        continue;
      }
      await db.query(sql);
      await db.query('INSERT INTO ink_migrations VALUES ($1,$2)', [file, digestOf(sql)]);
    }
  });
}

export async function event(db: PoolClient, kind: string, actor: string, object: string) {
  await db.query("SELECT pg_advisory_xact_lock(hashtext('ink-events'))");
  const prev = (await db.query('SELECT hash FROM events ORDER BY seq DESC LIMIT 1')).rows[0]?.hash ?? GENESIS;
  const payload = { actor, object, at: new Date().toISOString() };
  await db.query('INSERT INTO events(prev_hash,hash,kind,payload) VALUES ($1,$2,$3,$4)', [
    prev,
    canonicalDigest({ prev, kind, payload }),
    kind,
    payload,
  ]);
}

export async function blob(db: PoolClient, bytes: Buffer, type: string) {
  const digest = digestOf(bytes);
  await db.query('INSERT INTO content_blobs(digest,media_type,bytes) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING', [
    digest,
    type,
    bytes,
  ]);
  return digest;
}
