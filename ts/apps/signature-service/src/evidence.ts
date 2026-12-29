import type { PoolClient } from 'pg';
import { GENESIS, payloadOf, predicateSchemas, predicateType } from '@opengxp/ink-format';
import { anchorStatement } from '@opengxp/ink-format/schemas';
import { digestOf } from '@opengxp/kit';
import { Refusal, requireThat } from './db.ts';

type Entry = {
  seq: string;
  prev: string | null;
  digest: string | null;
  record: Buffer | null;
  head: string | null;
  bundle: Buffer | null;
};
type Source = { system: string; chain: string };
export type Checkpoint = { anchor: string; seq: number; head: string };
const mismatch = 'Retained signing checkpoint does not match';

/** Match the exact operator-retained bytes against a contiguous export before accepting traffic. */
export async function restoreCheckpoint(db: PoolClient, source: Source, anchor: string | undefined) {
  requireThat(typeof anchor === 'string' && anchor.length, 'Invalid retained signing checkpoint', 503);
  const { records, anchors, digests } = await readChain(db, source);
  const index = anchors.indexOf(anchor);
  requireThat(index >= 0, mismatch, 503);
  await proofs(db, digests);
  return { anchor, seq: index + 1, head: digestOf(records[index]) };
}

/** A standby may have the pinned signature but lack the corresponding anchor. */
export async function requireCheckpoint(db: PoolClient, chain: string, pin: Checkpoint) {
  const { rows } = await db.query<{ record: Buffer; head: string; bundle: Buffer }>(
    `SELECT record,head,bundle FROM signatures JOIN anchors USING(chain,seq)
     WHERE chain=$1 AND seq=$2 AND digest=$3 LIMIT 2`,
    [chain, pin.seq, pin.head],
  );
  requireThat(
    rows.length === 1 &&
      rows[0].head === pin.head &&
      rows[0].bundle.equals(Buffer.from(pin.anchor)) &&
      digestOf(rows[0].record) === pin.head,
    mismatch,
    503,
  );
}

export async function exportChain(db: PoolClient, source: Source, pin?: Checkpoint) {
  const { records, anchors, digests } = await readChain(db, source);
  if (pin) requireThat(anchors[pin.seq - 1] === pin.anchor, mismatch, 503);
  const blobs = await proofs(db, digests);
  const contents = blobs.map(b => ({ digest: b.digest, mediaType: b.media_type, base64: b.bytes.toString('base64') }));
  return { records, anchors, contents };
}

/** An inner join silently drops unmatched rows after a partial restore. Check both sides in one snapshot. */
async function readChain(db: PoolClient, { chain, system }: Source) {
  const { rows } = await db.query<Entry>(
    `SELECT seq,prev,digest,record,head,bundle FROM signatures FULL JOIN anchors USING(chain,seq)
     WHERE chain=$1 ORDER BY seq`,
    [chain],
  );
  const records: string[] = [];
  const anchors: string[] = [];
  const digests = new Set<string>();
  let previous: string = GENESIS;
  for (const row of rows) {
    const seq = records.length + 1;
    requireThat(
      row.record &&
        row.bundle &&
        row.digest &&
        row.head === row.digest &&
        Number(row.seq) === seq &&
        row.prev === previous,
      'Incomplete evidence',
      500,
    );
    const record = storedRecord(row.record, row.digest);
    const anchor = row.bundle.toString();
    const { approval, checkpoint } = readPair(record, anchor);
    const trail = approval.header.trail;
    requireThat(
      approval.header.system === system &&
        trail.name === chain &&
        trail.seq === seq &&
        trail.prev === previous &&
        approval.chain.seq === seq &&
        approval.chain.prev === previous &&
        checkpoint.name === chain &&
        checkpoint.seq === seq &&
        checkpoint.head === row.digest,
      'Incomplete evidence',
      500,
    );
    for (const item of approval.authentication) digests.add(item.method === 'webauthn' ? item.assertion : item.idToken);
    records.push(record);
    anchors.push(anchor);
    previous = row.digest;
  }
  return { records, anchors, digests };
}

export function storedRecord(bytes: Buffer, digest: string) {
  requireThat(digestOf(bytes) === digest, 'Incomplete evidence', 500);
  return bytes.toString();
}

// Check storage consistency here. Authenticity and authorization are checked by the offline verifier.
function readPair(record: string, anchor: string) {
  try {
    const statement = JSON.parse(Buffer.from(payloadOf(JSON.parse(record))).toString());
    const checkpoint = JSON.parse(Buffer.from(payloadOf(JSON.parse(anchor).dsseEnvelope)).toString());
    requireThat(
      statement.predicateType === predicateType('approval-signature') &&
        checkpoint.predicateType === predicateType('anchor'),
      'Incomplete evidence',
      500,
    );
    return {
      approval: predicateSchemas['approval-signature'].parse(statement.predicate),
      checkpoint: anchorStatement.parse(checkpoint.predicate).trail,
    };
  } catch {
    throw new Refusal(500, 'Incomplete evidence');
  }
}

async function proofs(db: PoolClient, digests: Set<string>) {
  if (!digests.size) return [];
  const { rows } = await db.query<{ digest: string; media_type: string; bytes: Buffer }>(
    'SELECT digest,media_type,bytes FROM content_blobs WHERE digest=ANY($1::text[]) ORDER BY digest',
    [Array.from(digests)],
  );
  requireThat(
    rows.length === digests.size && rows.every(b => digestOf(b.bytes) === b.digest),
    'Incomplete evidence',
    500,
  );
  return rows;
}
