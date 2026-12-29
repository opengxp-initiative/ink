import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { canonicalDigest, canonicalJson, digestOf } from '@opengxp/kit';
import {
  Emitter,
  GENESIS,
  createAnchor,
  type Predicate,
  type Signer,
  type TimestampAuthority,
} from '@opengxp/ink-format';
import { manifestCreate, signatureCreate } from './api.ts';
import { authorization, identity, passkey, type IdentityProvider } from './proof.ts';
import { blob, event, requireThat } from './db.ts';

export type SigningPolicy = Predicate<'policy'>['signatureClasses'][number];
export type Request = {
  id: string;
  subjects: Record<string, string>[];
  requester: { userId: string; system: string };
  presentation: unknown;
  status: string;
  class: string;
  created_at: Date;
};
export type Settings = {
  system: string;
  chain: string;
  seal: Signer;
  rpId: string;
  idp: IdentityProvider;
  tsa?: TimestampAuthority;
  freshnessMs: number;
  lockoutAfter: number;
  policy: { id: string; version: string; digest: string };
};
type SignerInfo = { userId: string; name: string; role: string };
type Context = { db: PoolClient; options: Settings; request: Request; rule: SigningPolicy; signer: SignerInfo };
export async function roster(
  db: PoolClient,
  request: Request,
  rule: SigningPolicy,
  userId: string,
): Promise<SignerInfo> {
  requireThat(['open', 'partially-signed'].includes(request.status), 'Request closed', 409);
  requireThat(rule.requesterMaySign || request.requester.userId !== userId, 'Requester cannot sign');
  const person = (
    await db.query("SELECT printed_name FROM persons WHERE user_id=$1 AND status='active' FOR SHARE", [userId])
  ).rows[0];
  requireThat(person, 'Active signer required');
  const entry = (
    await db.query(
      `SELECT role FROM (
 SELECT DISTINCT ON (role) role,action,valid_until FROM roster_events
 WHERE user_id=$1 AND role=ANY($2) AND valid_from<=clock_timestamp()
 ORDER BY role,valid_from DESC,id DESC) r WHERE action='grant' AND (valid_until IS NULL OR valid_until>clock_timestamp()) ORDER BY role LIMIT 1`,
      [userId, rule.roles],
    )
  ).rows[0];
  requireThat(entry, 'Signer role missing or expired');
  const previous = await db.query(
    'SELECT 1 FROM signatures s JOIN issued_manifests m USING (manifest_digest) WHERE s.request_id=$1 AND m.user_id=$2',
    [request.id, userId],
  );
  requireThat(!previous.rowCount, 'Already signed', 409);
  return { userId, name: person.printed_name, role: entry.role };
}
export async function issue({ db, request, options, rule, signer }: Context, body: unknown) {
  const { meaning, comment } = manifestCreate.parse(body);
  requireThat(!comment, 'Comments are not supported by this profile', 400);
  requireThat(rule.meanings.includes(meaning), 'Meaning outside vocabulary');
  const authMode = rule.authModes.includes('passkey+idp') ? 'passkey+idp' : 'passkey';
  const signedAt = new Date().toISOString();
  const manifest = {
    class: request.class,
    meaning,
    requestId: request.id,
    requester: { userId: request.requester.userId },
    signer,
    subjects: request.subjects,
    policy: options.policy,
    signedAt,
    timeZone: 'UTC',
    authMode,
  } as const;
  const manifestDigest = canonicalDigest(manifest);
  const challenge = Buffer.from(manifestDigest).toString('base64url');
  const state = 'pkce.' + randomUUID();
  const expiresAt = new Date(Date.parse(signedAt) + options.freshnessMs).toISOString();
  await db.query(
    `INSERT INTO issued_manifests(manifest_digest,request_id,user_id,manifest,challenge,oidc_state,oidc_nonce,issued_at,expires_at)
 VALUES ($1,$2,$3,$4,$5,$6,$1,$7,$8)`,
    [manifestDigest, request.id, signer.userId, manifest, challenge, state, signedAt, expiresAt],
  );
  await event(db, 'manifest.issued', signer.userId, manifestDigest);
  return {
    manifest,
    manifestDigest,
    webauthn: { challenge, rpId: options.rpId, userVerification: 'required', timeoutMs: options.freshnessMs },
    ...(authMode === 'passkey+idp'
      ? { oidc: { authorizationUrl: authorization(options.idp, manifestDigest, state), nonce: manifestDigest } }
      : {}),
    expiresAt,
  };
}

export async function complete(ctx: Context, body: unknown) {
  const { db, options, request, signer, rule } = ctx;
  const input = signatureCreate.parse(body);
  const digest = input.manifestDigest;
  const issued = (
    await db.query(
      `SELECT * FROM issued_manifests WHERE manifest_digest=$1 AND user_id=$2 AND request_id=$3 AND consumed_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE`,
      [digest, signer.userId, request.id],
    )
  ).rows[0];
  requireThat(
    issued &&
      canonicalDigest(issued.manifest) === digest &&
      canonicalJson(issued.manifest.signer) === canonicalJson(signer),
    'Stale or unknown ceremony',
    409,
  );
  const manifest = issued.manifest as Predicate<'approval-signature'>['manifest'];
  requireThat(
    rule.authModes.includes(manifest.authMode) &&
      rule.meanings.includes(manifest.meaning) &&
      manifest.policy.digest === options.policy.digest,
    'Policy changed',
  );
  const credential = (
    await db.query(
      'SELECT * FROM credentials WHERE credential_id=$1 AND user_id=$2 AND revoked_at IS NULL FOR UPDATE',
      [input.webauthn.credentialId, signer.userId],
    )
  ).rows[0];
  requireThat(credential, 'Active credential required');
  const proof = passkey(input.webauthn, digest, options.rpId, credential.public_key, Number(credential.sign_count));
  if (proof.count)
    await db.query('UPDATE credentials SET sign_count=$2 WHERE credential_id=$1', [proof.credentialId, proof.count]);
  const authentication: Predicate<'approval-signature'>['authentication'] = [
    {
      method: 'webauthn',
      credentialId: proof.credentialId,
      userVerified: true,
      challenge: digest,
      assertion: await blob(db, proof.bytes, 'application/json'),
    },
  ];
  if (manifest.authMode === 'passkey+idp') {
    const token = await identity(
      options.idp,
      input.oidc,
      issued.oidc_state,
      digest,
      signer.userId,
      issued.issued_at.valueOf(),
      options.freshnessMs,
    );
    authentication.push({
      method: 'oidc',
      issuer: options.idp.issuer,
      amr: token.amr,
      nonce: digest,
      authTime: token.authTime,
      idToken: await blob(db, Buffer.from(token.raw), 'application/jwt'),
    });
  } else requireThat(!input.oidc, 'Unexpected identity component');
  await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['ink-signatures/' + options.chain]);
  const active = await roster(db, request, rule, signer.userId);
  requireThat(canonicalJson(active) === canonicalJson(signer), 'Signing role changed');
  const used = await db.query(
    'UPDATE issued_manifests SET consumed_at=clock_timestamp() WHERE manifest_digest=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp() RETURNING consumed_at',
    [digest],
  );
  requireThat(used.rowCount, 'Expired ceremony', 409);
  const previous = (
    await db.query('SELECT seq,digest FROM signatures WHERE chain=$1 ORDER BY seq DESC LIMIT 1', [options.chain])
  ).rows[0];
  const seq = Number(previous?.seq ?? 0),
    prev = previous?.digest ?? GENESIS;
  const emitter = new Emitter({
    system: options.system,
    signer: options.seal,
    issuer: { kind: 'service', id: 'ink-signature-service' },
    trail: { name: options.chain, seq, prev },
    policy: options.policy,
  });
  const record = emitter.emit(
    'approval-signature',
    { manifest, manifestDigest: digest, authentication, chain: { seq: seq + 1, prev } },
    {
      subject: request.subjects.map(s => ({
        name: s.repo ?? s.name ?? request.id,
        digest: Object.fromEntries(Object.entries(s).filter(([k]) => ['gitCommit', 'gitTree', 'sha256'].includes(k))),
      })),
      issuedAt: used.rows[0].consumed_at.toISOString(),
    },
  );
  await db.query(
    'INSERT INTO signatures(chain,seq,prev,digest,request_id,manifest_digest,record) VALUES ($1,$2,$3,$4,$5,$6,$7)',
    [options.chain, seq + 1, prev, record.digest, request.id, digest, record.bytes],
  );
  const anchor = await createAnchor({
    trail: { name: options.chain, seq: seq + 1, head: record.digest },
    anchoredAt: new Date().toISOString(),
    signer: options.seal,
    index: seq + 1,
    tsa: options.tsa,
  });
  await db.query('INSERT INTO anchors(chain,seq,head,bundle) VALUES ($1,$2,$3,$4)', [
    options.chain,
    seq + 1,
    record.digest,
    anchor.bytes,
  ]);
  await db.query(
    `UPDATE signature_requests SET status=CASE WHEN (SELECT count(*) FROM signatures WHERE request_id=$1)>=$2 THEN 'complete' ELSE 'partially-signed' END WHERE id=$1`,
    [request.id, rule.distinctSigners],
  );
  await event(db, 'signature.sealed', signer.userId, record.digest);
  return { digest: record.digest, record: Buffer.from(record.bytes).toString() };
}
