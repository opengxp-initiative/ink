import type { PoolClient } from 'pg';
import { GENESIS } from '@opengxp/ink-format';
import { digest } from '@opengxp/ink-format/schemas';
import { canonicalDigest, digestOf } from '@opengxp/kit';
import { auditEvent, auditPage, auditPageSize, credentialHistory } from './api.ts';
import { requireThat } from './db.ts';

/** Recompute the same canonical bytes as the writer. Sequence numbers can skip after a rollback. */
export function verifyAuditPage(after: string, input: unknown) {
  const parsed = auditPage.safeParse(input);
  requireThat(parsed.success && digest.safeParse(after).success, 'Invalid audit page', 500);
  const { events, more } = parsed.data;
  requireThat(!more || events.length === auditPageSize, 'Incomplete audit page', 500);
  let head = after;
  for (const { prev, kind, payload, hash } of events) {
    requireThat(prev === head && canonicalDigest({ prev, kind, payload }) === hash, 'Broken event chain', 500);
    head = hash;
  }
  return { events, more, head };
}

export async function readEvents(db: PoolClient, after: string) {
  requireThat(digest.safeParse(after).success, 'Invalid event digest', 400);
  let position = '0';
  if (after !== GENESIS) {
    const cursor = await db.query('SELECT seq FROM events WHERE hash=$1', [after]);
    requireThat(cursor.rowCount === 1, 'Event checkpoint unavailable', 409);
    position = cursor.rows[0].seq;
  }
  const { rows } = await db.query(
    'SELECT prev_hash AS prev,hash,kind,payload FROM events WHERE seq>$1 ORDER BY seq LIMIT $2',
    [position, auditPageSize + 1],
  );
  const page = { events: rows.slice(0, auditPageSize), more: rows.length > auditPageSize };
  verifyAuditPage(after, page);
  return page;
}

/** Read the credential and its single revocation in one snapshot, including the authenticated actor. */
export async function readCredential(db: PoolClient, id: string) {
  const { rows } = await db.query(
    `SELECT c.*, e.prev_hash AS prev, e.hash, e.kind, e.payload
     FROM credentials c LEFT JOIN events e ON e.kind='credential.revoked' AND e.payload->>'object'=c.credential_id
     WHERE c.credential_id=$1 LIMIT 2`,
    [id],
  );
  requireThat(rows.length, 'Unknown credential', 404);
  const row = rows[0];
  const incomplete = 'Incomplete credential history';
  requireThat(
    rows.length === 1 && !!row.revoked_at === !!row.hash && !!row.revoked_at === !!row.revoke_reason,
    incomplete,
    500,
  );
  let revocation = null;
  if (row.revoked_at) {
    const { prev, hash, kind, payload } = row;
    const event = auditEvent.safeParse({ prev, hash, kind, payload });
    requireThat(event.success && canonicalDigest({ prev, kind, payload }) === hash, incomplete, 500);
    revocation = { at: row.revoked_at.toISOString(), by: payload.actor, reason: row.revoke_reason, event: hash };
  }
  const result = credentialHistory.safeParse({
    id,
    userId: row.user_id,
    publicKeyDigest: digestOf(row.public_key),
    enrolledAt: row.enrolled_at.toISOString(),
    enrolledBy: row.enrolled_by,
    approvedBy: row.approved_by,
    proofing: row.proofing_ref,
    revocation,
  });
  requireThat(result.success, incomplete, 500);
  return result.data;
}
