import { createPublicKey, randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { credentialRevoke, enrollmentApprove, enrollmentCreate } from './api.ts';
import { requireThat, event, Refusal } from './db.ts';

export async function enroll(db: PoolClient, actor: string, body: unknown) {
  const { userId, printedName, proofing, credential } = enrollmentCreate.parse(body);
  const key = Buffer.from(credential.publicKey, 'base64');
  let parsed;
  try {
    parsed = createPublicKey({ key, format: 'der', type: 'spki' });
  } catch {
    throw new Refusal(400, 'Expected Ed25519 SPKI');
  }
  requireThat(
    parsed.asymmetricKeyType === 'ed25519' && parsed.export({ format: 'der', type: 'spki' }).equals(key),
    'Expected Ed25519 SPKI',
    400,
  );
  requireThat(userId !== actor, 'Enroller cannot be the signer');
  const id = randomUUID();
  await db.query("INSERT INTO persons(user_id,printed_name,status) VALUES ($1,$2,'active') ON CONFLICT DO NOTHING", [
    userId,
    printedName,
  ]);
  requireThat(
    (
      await db.query("SELECT 1 FROM persons WHERE user_id=$1 AND printed_name=$2 AND status='active'", [
        userId,
        printedName,
      ])
    ).rowCount,
    'Roster mismatch',
  );
  const pending = await db.query(
    `INSERT INTO enrollments(id,user_id,credential_id,public_key,aaguid,enrolled_by,proofing_ref)
     SELECT $1,$2,$3,$4,$5,$6,$7 WHERE NOT EXISTS (SELECT 1 FROM credentials WHERE public_key=$4 OR credential_id=$3)
     ON CONFLICT DO NOTHING`,
    [id, userId, credential.id, key, credential.aaguid, actor, proofing],
  );
  requireThat(pending.rowCount, 'Credential already registered', 409);
  await event(db, 'enrollment.requested', actor, id);
  return { id, status: 'pending-approval' };
}
export async function approve(db: PoolClient, actor: string, id: string, body: unknown) {
  requireThat(enrollmentApprove.parse(body).approver === actor, 'Approver must be the authenticated actor');
  const en = (
    await db.query(
      `UPDATE enrollments SET status='approved',approved_by=$1,decided_at=clock_timestamp()
 WHERE id=$2 AND status='pending' AND enrolled_by<>$1 AND user_id<>$1 RETURNING *`,
      [actor, id],
    )
  ).rows[0];
  requireThat(en, 'Independent approval of a pending enrollment required');
  const added = await db.query(
    `INSERT INTO credentials(credential_id,user_id,public_key,aaguid,enrolled_by,approved_by,proofing_ref)
 SELECT credential_id,user_id,public_key,aaguid,enrolled_by,approved_by,proofing_ref FROM enrollments WHERE id=$1
 ON CONFLICT DO NOTHING`,
    [id],
  );
  requireThat(added.rowCount, 'Credential already registered', 409);
  await event(db, 'enrollment.approved', actor, id);
  return { id: en.credential_id, status: 'active' };
}
export async function revoke(db: PoolClient, actor: string, id: string, body: unknown) {
  const { reason } = credentialRevoke.parse(body);
  requireThat(reason.trim(), 'Revocation reason required', 400);
  const item = (
    await db.query(
      'UPDATE credentials SET revoked_at=clock_timestamp(),revoke_reason=$2 WHERE credential_id=$1 AND revoked_at IS NULL RETURNING revoked_at',
      [id, reason],
    )
  ).rows[0];
  requireThat(item, 'Active credential required', 409);
  await event(db, 'credential.revoked', actor, id);
  return { id, revokedAt: item.revoked_at.toISOString() };
}
