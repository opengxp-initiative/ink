import { rfc3161, TimestampError, type TimestampSettings } from '@opengxp/ink-format/rfc3161';
import { checkProvider } from './oidc.ts';
import { createServer, type IncomingMessage } from 'node:http';
import { randomUUID, type KeyObject } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { ZodError } from 'zod';
import { PAYLOAD_TYPE, keyIdOf, payloadOf, verifyEnvelope, predicateType, predicateSchemas } from '@opengxp/ink-format';
import { canonicalJson, digestOf } from '@opengxp/kit';
import { routes, signatureRequestCreate } from './api.ts';
import { event, Refusal, requireThat, transaction } from './db.ts';
import { type Checkpoint, exportChain, requireCheckpoint, restoreCheckpoint, storedRecord } from './evidence.ts';
import { enroll, approve, revoke } from './enrollment.ts';
import { readCredential, readEvents } from './audit.ts';
import { renderDecision, wantsHtml } from './render.ts';
import { complete, issue, roster, type Request, type Settings, type SigningPolicy } from './ceremony.ts';

export type Principal = { id: string; access: 'tool' | 'signer' | 'admin' | 'auditor'; system: string };
export type ServiceOptions = Omit<Settings, 'policy' | 'tsa'> & {
  tsa: 'unstamped-rehearsal' | (TimestampSettings & { send?: typeof fetch });
  policyBytes: Uint8Array;
  policyKey: KeyObject;
  /** Exact last anchor string from an independently verified export, retained outside the database. */
  retainedAnchor?: string;
};
type ActorResolver = (request: IncomingMessage) => Promise<Principal | null>;

export class SignatureService {
  readonly #options: Settings;
  readonly #rules: SigningPolicy[];
  private constructor(
    private readonly pool: Pool,
    options: Settings,
    rules: SigningPolicy[],
    private readonly checkpoint?: Checkpoint,
  ) {
    this.#options = options;
    this.#rules = rules;
  }
  static async open(pool: Pool, { policyBytes, policyKey, tsa, ...settings }: ServiceOptions) {
    checkProvider(settings.idp);
    requireThat(tsa, 'Explicit timestamp settings required');
    const stamp = tsa === 'unstamped-rehearsal' ? undefined : rfc3161(tsa, tsa.send).stamp;
    const env = JSON.parse(Buffer.from(policyBytes).toString());
    const key = keyIdOf(policyKey);
    requireThat(
      settings.seal.keyId !== key &&
        env.payloadType === PAYLOAD_TYPE &&
        env.signatures.length === 1 &&
        verifyEnvelope(env, new Map([[key, policyKey]])),
      'Untrusted policy',
    );
    const raw = Buffer.from(payloadOf(env)).toString(),
      statement = JSON.parse(raw);
    requireThat(
      statement.predicateType === predicateType('policy') &&
        canonicalJson(statement) === raw &&
        canonicalJson(env) === Buffer.from(policyBytes).toString(),
      'Invalid policy',
    );
    const p = predicateSchemas.policy.parse(statement.predicate);
    requireThat(
      p.header.issuer.keyId === key &&
        p.header.system === settings.system &&
        new Set(p.signatureClasses.map(c => c.class)).size === p.signatureClasses.length &&
        p.signatureClasses.every(c => c.meanings.every(m => p.meanings.includes(m))),
      'Ambiguous policy or system',
    );
    requireThat(
      Number.isInteger(settings.freshnessMs) &&
        settings.freshnessMs >= 1000 &&
        settings.freshnessMs <= 120000 &&
        Number.isInteger(settings.lockoutAfter) &&
        settings.lockoutAfter >= 1 &&
        settings.lockoutAfter <= 10,
      'Unsafe configuration',
    );
    const policy = { id: p.id, version: p.version, digest: digestOf(policyBytes) };
    const checkpoint = Object.hasOwn(settings, 'retainedAnchor')
      ? await transaction(pool, db => restoreCheckpoint(db, settings, settings.retainedAnchor))
      : undefined;
    await pool.query(
      'INSERT INTO policies(digest,policy_id,version,record) VALUES ($1,$2,$3,$4) ON CONFLICT (digest) DO NOTHING',
      [policy.digest, p.id, p.version, policyBytes],
    );
    return new SignatureService(pool, { ...settings, policy, tsa: stamp }, p.signatureClasses, checkpoint);
  }
  // The adapter must supply a server-authenticated principal. There is no header or body fallback.
  server(authenticate: ActorResolver) {
    return createServer(async (req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
      try {
        const actor = await authenticate(req);
        requireThat(actor, 'Authentication required', 401);
        const url = new URL(req.url ?? '/', 'https://ink.invalid');
        const data = await this.handle(actor, req.method ?? '', url.pathname, await readBody(req));
        if (req.method === 'GET' && url.pathname.startsWith('/v1/signatures/') && wantsHtml(url)) {
          const digest = decodeURIComponent(url.pathname.slice('/v1/signatures/'.length));
          const rendered = renderDecision(data, digest, this.#options.seal.publicKey);
          res.setHeader('Content-Security-Policy', rendered.contentSecurityPolicy);
          res.setHeader('Content-Digest', rendered.contentDigest);
          res.setHeader('Content-Type', 'text/html; charset=utf-8');
          res.end(rendered.html);
          return;
        }
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(data));
      } catch (error) {
        const failure =
          error instanceof Refusal
            ? error
            : error instanceof ZodError || error instanceof SyntaxError
              ? new Refusal(400, 'Invalid request')
              : new Refusal(500, 'Operation failed');
        res.writeHead(failure.status, { 'Content-Type': 'application/problem+json' });
        res.end(JSON.stringify({ type: 'about:blank', status: failure.status, title: failure.message }));
      }
    });
  }
  async handle(actor: Principal, method: string, path: string, body?: unknown) {
    const options = this.#options;
    requireThat(actor.system === options.system && actor.id.trim(), 'Access denied');
    const route = routes.find(
      r => r.method === method.toLowerCase() && new RegExp('^' + r.path.replace(/\{\w+\}/g, '[^/]+') + '$').test(path),
    );
    requireThat(route, 'Unknown route', 404);
    const [, , resource, segment, action] = path.split('/');
    const id = decodeURIComponent(segment ?? '');
    const signing = resource === 'signature-requests' && action === 'signatures';
    return transaction(this.pool, async db => {
      let priorFailures = 0;
      if (signing) {
        requireThat(actor.access === 'signer', 'Signer required');
        if (this.checkpoint) await requireCheckpoint(db, options.chain, this.checkpoint);
        await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['ink-auth/' + actor.id]);
        const failures = await db.query(
          `SELECT count(*) FROM events WHERE payload->>'actor'=$1 AND kind='step-up.failed' AND recorded_at>clock_timestamp()-interval '15 minutes'`,
          [actor.id],
        );
        priorFailures = Number(failures.rows[0].count);
        requireThat(priorFailures < options.lockoutAfter, 'Temporarily locked', 429);
        await db.query('SAVEPOINT ceremony');
      }
      try {
        const result = await this.dispatch(db, actor, resource, id, action, route.body?.parse(body));
        return { value: route.response.parse(result) };
      } catch (error) {
        if (!signing) throw error;
        await db.query('ROLLBACK TO SAVEPOINT ceremony');
        if (error instanceof TimestampError) {
          await event(db, 'timestamp.failed', actor.id, id);
          return { failure: new Refusal(503, 'Timestamp unavailable') };
        }
        await event(db, 'step-up.failed', actor.id, id);
        if (priorFailures + 1 === options.lockoutAfter) await event(db, 'signer.locked', actor.id, id);
        return { failure: new Refusal(403, 'Signing refused') };
      }
    }).then(result => {
      if (result.failure) throw result.failure;
      return result.value;
    });
  }
  private rule(name: string) {
    const found = this.#rules.find(r => r.class === name);
    requireThat(found, 'Unknown signature class', 400);
    return found;
  }
  private async dispatch(
    db: PoolClient,
    actor: Principal,
    resource: string,
    id: string,
    action: string,
    body: unknown,
  ) {
    const options = this.#options;
    switch (resource) {
      case 'events':
        requireThat(actor.access === 'auditor', 'Auditor required');
        return readEvents(db, id);
      case 'credentials':
        if (action === 'history') {
          requireThat(actor.access === 'auditor', 'Auditor required');
          return readCredential(db, id);
        }
        requireThat(actor.access === 'admin', 'Administrator required');
        return revoke(db, actor.id, id, body);
      case 'enrollments':
        requireThat(actor.access === 'admin', 'Administrator required');
        return action ? approve(db, actor.id, id, body) : enroll(db, actor.id, body);
      case 'chains':
        requireThat(actor.access === 'auditor' && id === options.chain, 'Auditor required');
        return exportChain(db, options, this.checkpoint);
      case 'signatures': {
        requireThat(actor.access === 'auditor', 'Auditor required');
        const r = (await db.query('SELECT record FROM signatures WHERE digest=$1 AND chain=$2', [id, options.chain]))
          .rows[0];
        requireThat(r, 'Unknown signature', 404);
        return { digest: id, record: storedRecord(r.record, id) };
      }
      case 'signature-requests':
        break;
      default:
        throw new Refusal(404, 'Unknown resource');
    }
    if (!id) {
      requireThat(actor.access === 'tool', 'Tool required');
      const input = signatureRequestCreate.parse(body);
      requireThat(
        !input.callback && input.requester.system === actor.system && input.requester.userId === actor.id,
        'Authenticated requester required. Callbacks are disabled.',
      );
      requireThat(
        input.subjects.every(s =>
          Object.keys(s).some(k =>
            k === 'sha256'
              ? /^[a-f0-9]{64}$/.test(s[k])
              : ['gitCommit', 'gitTree'].includes(k) && /^[a-f0-9]{40}([a-f0-9]{24})?$/.test(s[k]),
          ),
        ),
        'Digest subject required',
        400,
      );
      this.rule(input.class);
      id = randomUUID();
      await db.query(
        `INSERT INTO signature_requests(id,class,subjects,requester,presentation,status,policy_digest) VALUES ($1,$2,$3,$4,$5,'open',$6)`,
        [id, input.class, JSON.stringify(input.subjects), input.requester, input.presentation, options.policy.digest],
      );
      await event(db, 'request.created', actor.id, id);
    }
    const request: Request = (
      await db.query('SELECT * FROM signature_requests WHERE id=$1 AND policy_digest=$2 FOR UPDATE', [
        id,
        options.policy.digest,
      ])
    ).rows[0];
    requireThat(request, 'Unknown request for this policy', 404);
    const rule = this.rule(request.class);
    if (!action) {
      requireThat(
        actor.access === 'auditor' || (actor.access === 'tool' && actor.id === request.requester.userId),
        'Access denied',
      );
      const records = await db.query('SELECT digest FROM signatures WHERE request_id=$1 ORDER BY seq', [id]);
      return {
        id,
        status: request.status,
        subjects: request.subjects,
        class: request.class,
        createdAt: request.created_at.toISOString(),
        signatures: records.rows.map(r => r.digest),
        required: { roles: rule.roles, distinctSigners: rule.distinctSigners },
      };
    }
    requireThat(actor.access === 'signer', 'Signer required');
    const signer = await roster(db, request, rule, actor.id);
    if (action === 'ceremony')
      return {
        requestId: id,
        presentation: request.presentation,
        subjects: request.subjects,
        meanings: rule.meanings,
        modes: rule.authModes,
      };
    const context = { db, options, request, rule, signer };
    return action === 'manifest' ? issue(context, body) : complete(context, body);
  }
}
async function readBody(req: IncomingMessage) {
  if (req.method !== 'POST') return;
  requireThat(req.headers['content-type']?.split(';')[0] === 'application/json', 'JSON required', 415);
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of req) {
    length += chunk.length;
    requireThat(length <= 131072, 'Request too large', 413);
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString());
}
