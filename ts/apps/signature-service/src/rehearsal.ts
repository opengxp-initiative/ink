import { createHmac, generateKeySync, timingSafeEqual } from 'node:crypto';
import type { Pool } from 'pg';
import { canonicalDigest, canonicalJson, digestOf, sha256Hex } from '@opengxp/kit';
import { createRecord, payloadOf, predicateType, signerFromSeed, verifyEnvelope } from '@opengxp/ink-format';
import { approvalSignature, statement } from '@opengxp/ink-format/schemas';
import { chainExport, manifestIssued, signatureRecord, signatureRequest } from './api.ts';
import { type Principal, SignatureService, type ServiceOptions } from './server.ts';

const system = 'synthetic-rehearsal';
const role = 'Synthetic reviewer';
const credentialId = 'ink-synthetic-passkey';
const rpId = 'rehearsal.invalid';
const meaning = 'Rehearsal only';
const signatureClass = 'synthetic-review';
const actors = {
  tool: { system, id: 'synthetic-requester', access: 'tool' },
  signer: { system, id: 'synthetic-reviewer', access: 'signer' },
  auditor: { system, id: 'synthetic-auditor', access: 'auditor' },
} as const;
type Access = keyof typeof actors;
const chain = 'synthetic-signatures';
const exportPath = '/v1/chains/' + chain + '/export';

/** Separate, disposable identities for each installation. No operational keys or external providers. */
export function rehearsal(seed: Buffer) {
  if (seed.length !== 32) throw Error('Invalid rehearsal seed');
  const derive = (use: string) =>
    createHmac('sha256', seed)
      .update('ink-rehearsal/' + use)
      .digest();
  const qa = signerFromSeed(derive('qa'));
  const seal = signerFromSeed(derive('service'));
  const passkey = signerFromSeed(derive('passkey'));
  const policy = createRecord(
    {
      predicate: 'policy',
      subject: [{ name: system, digest: { sha256: sha256Hex(system) } }],
      body: {
        header: {
          recordId: 'ink:rehearsal/policy',
          system,
          issuedAt: '2026-01-01T00:00:00Z',
          issuer: { id: 'synthetic-qa', kind: 'person', keyId: qa.keyId },
        },
        id: 'ink-rehearsal',
        version: '1',
        meanings: [meaning],
        rules: [{ id: 'one', rule: 'require', params: { kind: 'approval-signature' } }],
        signatureClasses: [
          {
            class: signatureClass,
            meanings: [meaning],
            roles: [role],
            distinctSigners: 1,
            requesterMaySign: false,
            authModes: ['passkey'],
            passkeyOnlyRationale: digestOf('Isolated synthetic exercise without an identity provider'),
          },
        ],
      },
    },
    qa,
  );
  const settings: ServiceOptions = {
    system,
    chain,
    seal,
    rpId,
    tsa: 'unstamped-rehearsal',
    policyBytes: policy.bytes,
    policyKey: qa.publicKey,
    freshnessMs: 120_000,
    lockoutAfter: 5,
    idp: {
      issuer: 'https://issuer.invalid',
      clientId: system,
      authorizationEndpoint: 'https://issuer.invalid/authorize',
      redirectUri: 'https://rehearsal.invalid/return',
      kid: 'disabled',
      signingKey: signerFromSeed(derive('disabled-idp')).publicKey,
      pkceKey: generateKeySync('hmac', { length: 256 }),
      async exchange() {
        throw Error('No external identity provider in rehearsal');
      },
    },
  };
  const authorization = (access: Access) => 'Bearer ' + derive('http/' + access).toString('base64url');
  const authenticate = async ({ headers }: { headers: { authorization?: string } }): Promise<Principal | null> => {
    const supplied = Buffer.from(headers.authorization ?? '');
    for (const access of Object.keys(actors) as Access[]) {
      const expected = Buffer.from(authorization(access));
      if (supplied.length === expected.length && timingSafeEqual(supplied, expected)) return actors[access];
    }
    return null;
  };
  return { settings, passkey, authorization, authenticate };
}
type Rehearsal = ReturnType<typeof rehearsal>;

/** Provision once, using the same two approval calls as the API. Neither admin is exposed over HTTP. */
export async function provision(pool: Pool, profile: Rehearsal) {
  const service = await SignatureService.open(pool, profile.settings);
  const userId = actors.signer.id;
  const admin = (id: string): Principal => ({ system, access: 'admin', id });
  const first = admin('synthetic-admin-one'),
    second = admin('synthetic-admin-two');
  const known = (await pool.query('SELECT id,status FROM enrollments WHERE credential_id=$1', [credentialId])).rows[0];
  if (known?.status !== 'approved') {
    const entry =
      known ??
      (await service.handle(first, 'POST', '/v1/enrollments', {
        userId,
        printedName: 'Synthetic reviewer',
        proofing: digestOf('Rehearsal only'),
        credential: { id: credentialId, publicKey: profile.passkey.publicKeySpki },
      }));
    await service.handle(second, 'POST', '/v1/enrollments/' + entry.id + '/approve', { approver: second.id });
  }
  await pool.query(
    `INSERT INTO roster_events(user_id,role,action,valid_from,requested_by,approved_by)
      SELECT $1,$2,'grant',now(),$3,$4 WHERE NOT EXISTS (SELECT 1 FROM roster_events WHERE user_id=$1 AND role=$2)`,
    [userId, role, first.id, second.id],
  );
  await requireReady(pool, profile);
}

export async function requireReady(pool: Pool, { settings, passkey }: Rehearsal) {
  const result = await pool.query(
    `SELECT 1 FROM credentials c JOIN persons p USING(user_id)
    WHERE c.user_id=$1 AND p.status='active' AND c.credential_id=$2 AND c.revoked_at IS NULL
      AND c.sign_count=0 AND c.public_key=$3 AND EXISTS (SELECT 1 FROM policies WHERE digest=$4 AND record=$5)
      AND (SELECT action='grant' AND (valid_until IS NULL OR valid_until>now()) FROM roster_events
           WHERE user_id=$1 AND role=$6 AND valid_from<=now() ORDER BY valid_from DESC,id DESC LIMIT 1)
      AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'`,
    [
      actors.signer.id,
      credentialId,
      Buffer.from(passkey.publicKeySpki, 'base64'),
      digestOf(settings.policyBytes),
      settings.policyBytes,
      role,
    ],
  );
  if (result.rowCount !== 1) throw Error('Rehearsal state unavailable');
}

/** Exercise only the fixed synthetic subject. The periodic health probe never creates a decision. */
export async function probe(port: number, profile: Rehearsal, sign = false) {
  const origin = 'http://127.0.0.1:' + port;
  const anonymous = await fetch(origin + exportPath, { redirect: 'error', signal: AbortSignal.timeout(5000) });
  await anonymous.body?.cancel();
  if (anonymous.status !== 401) throw Error('Expected anonymous export refusal');
  const request = async (access: Access, path: string, body?: unknown) => {
    const response = await fetch(origin + path, {
      method: body ? 'POST' : 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
      headers: { authorization: profile.authorization(access), 'content-type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!response.ok) throw Error('Rehearsal API unavailable');
    return response.json();
  };
  let signed;
  if (sign) {
    const subject = { sha256: sha256Hex('Synthetic rehearsal subject') };
    const created = signatureRequest.parse(
      await request('tool', '/v1/signature-requests', {
        class: signatureClass,
        subjects: [subject],
        requester: { system, userId: actors.tool.id },
        presentation: { title: 'Synthetic rehearsal only' },
      }),
    );
    if (
      created.status !== 'open' ||
      created.class !== signatureClass ||
      canonicalJson(created.subjects) !== canonicalJson([subject])
    )
      throw Error('Unexpected rehearsal request');
    const path = '/v1/signature-requests/' + created.id;
    const issued = manifestIssued.parse(await request('signer', path + '/manifest', { meaning }));
    const { manifest, manifestDigest, webauthn } = issued;
    if (
      manifest.requestId !== created.id ||
      manifest.class !== signatureClass ||
      manifest.meaning !== meaning ||
      manifest.signer.userId !== actors.signer.id ||
      canonicalJson(manifest.subjects) !== canonicalJson([subject]) ||
      canonicalDigest(manifest) !== manifestDigest ||
      webauthn.rpId !== rpId ||
      webauthn.challenge !== Buffer.from(manifestDigest).toString('base64url')
    )
      throw Error('Unexpected rehearsal manifest');
    const client = Buffer.from(
      canonicalJson({ type: 'webauthn.get', origin: 'https://' + rpId, challenge: issued.webauthn.challenge }),
    );
    const data = Buffer.concat([Buffer.from(sha256Hex(rpId), 'hex'), Buffer.from([5, 0, 0, 0, 0])]);
    const signature = profile.passkey.sign(Buffer.concat([data, Buffer.from(sha256Hex(client), 'hex')]));
    signed = signatureRecord.parse(
      await request('signer', path + '/signatures', {
        manifestDigest: issued.manifestDigest,
        webauthn: {
          credentialId,
          authenticatorData: data.toString('base64'),
          clientDataJSON: client.toString('base64'),
          signature: Buffer.from(signature).toString('base64'),
        },
      }),
    );
    const { seal } = profile.settings;
    const envelope = JSON.parse(signed.record);
    if (digestOf(signed.record) !== signed.digest || !verifyEnvelope(envelope, new Map([[seal.keyId, seal.publicKey]])))
      throw Error('Synthetic signature did not verify');
    const record = statement.parse(JSON.parse(Buffer.from(payloadOf(envelope)).toString()));
    const approval = approvalSignature.parse(record.predicate);
    if (
      record.predicateType !== predicateType('approval-signature') ||
      canonicalJson(record.subject) !== canonicalJson([{ name: created.id, digest: subject }]) ||
      approval.manifestDigest !== manifestDigest ||
      canonicalDigest(approval.manifest) !== manifestDigest
    )
      throw Error('Synthetic signature did not match this request');
  }
  const archive = chainExport.safeParse(await request('auditor', exportPath));
  if (
    !archive.success ||
    archive.data.records.length !== archive.data.anchors.length ||
    (signed && !archive.data.records.includes(signed.record))
  )
    throw Error('Rehearsal export unavailable');
  return { mode: system, decisions: archive.data.records.length, exercise: sign, timestamped: false };
}
