import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import { Pool } from 'pg';
import { migrate, transaction } from './db.ts';
import { probe, provision, rehearsal, requireReady } from './rehearsal.ts';
import { SignatureService } from './server.ts';

const ownerPassword = '/run/ink-owner/password';
const appPassword = '/run/ink-runtime/password';
const seed = '/run/ink-runtime/seed';
const port = 8080;

function secret(path: string) {
  const value = readFileSync(path, 'utf8');
  if (!/^[\w-]{43}$/.test(value)) throw Error('Invalid rehearsal material');
  return value;
}

function initialize() {
  // Only the initialization job can write these isolated volumes. Never replace a damaged key.
  for (const file of [ownerPassword, appPassword, seed]) {
    if (!existsSync(file)) writeFileSync(file, randomBytes(32).toString('base64url'), { flag: 'wx', mode: 0o444 });
    secret(file);
  }
}

function database(owner: boolean) {
  const pool = new Pool({
    host: '/var/run/postgresql',
    port: 5432,
    database: 'ink_rehearsal',
    user: owner ? 'ink_owner' : 'ink_runtime',
    password: secret(owner ? ownerPassword : appPassword),
    connectionTimeoutMillis: 4000,
    statement_timeout: 10000,
    max: 5,
  });
  pool.on('error', () => console.error('Rehearsal database connection lost'));
  return pool;
}

async function prepare(db: Pool) {
  await migrate(db);
  await transaction(db, async client => {
    await client.query("SELECT set_config('ink.initial_password',$1,true)", [secret(appPassword)]);
    await client.query(`
      DO $$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='ink_runtime') THEN
          EXECUTE format('CREATE ROLE ink_runtime LOGIN NOINHERIT PASSWORD %L',
                         current_setting('ink.initial_password'));
        END IF;
      END $$;
      REVOKE ALL ON DATABASE ink_rehearsal FROM PUBLIC;
      REVOKE ALL ON SCHEMA public FROM PUBLIC;
      GRANT CONNECT ON DATABASE ink_rehearsal TO ink_runtime;
      GRANT USAGE ON SCHEMA public TO ink_runtime;
      GRANT SELECT ON persons, roster_events, credentials, policies, signature_requests, issued_manifests,
        content_blobs, signatures, anchors, events TO ink_runtime;
      GRANT INSERT ON policies, signature_requests, issued_manifests, content_blobs, signatures,
        anchors, events TO ink_runtime;
      GRANT UPDATE(status) ON signature_requests, persons TO ink_runtime;
      GRANT UPDATE(sign_count) ON credentials TO ink_runtime;
      GRANT UPDATE(consumed_at) ON issued_manifests TO ink_runtime;
      GRANT USAGE ON SEQUENCE anchors_id_seq, events_seq_seq TO ink_runtime;
    `);
  });
}

async function main(command: string) {
  if (process.env.INK_MODE !== 'synthetic-rehearsal') throw Error('Explicit rehearsal mode required');
  if (command === 'init') return initialize();
  if (!['migrate', 'serve', 'probe', 'exercise'].includes(command)) throw Error('Unknown command');
  const profile = rehearsal(Buffer.from(secret(seed), 'base64url'));
  const db = database(command === 'migrate');
  try {
    if (command === 'migrate') {
      await prepare(db);
      await provision(db, profile);
      console.log('Synthetic signing schema and rehearsal identities prepared');
      return;
    }
    await requireReady(db, profile);
    if (command !== 'serve') {
      console.log(JSON.stringify(await probe(port, profile, command === 'exercise')));
      return;
    }
    const service = await SignatureService.open(db, profile.settings);
    const server = service.server(profile.authenticate);
    server.requestTimeout = 15000;
    server.headersTimeout = 10000;
    server.listen(port, '127.0.0.1');
    await once(server, 'listening');
    console.log('Synthetic signing rehearsal listening on container loopback');
    const close = () => server.close();
    process.once('SIGINT', close);
    process.once('SIGTERM', close);
    await once(server, 'close');
  } finally {
    await db.end();
  }
}

main(process.argv[2]).catch(error => {
  const code = typeof error?.code === 'string' && /^[A-Z0-9]{5}$/.test(error.code) ? error.code : 'unavailable';
  console.error('Synthetic signing rehearsal failed (' + code + ')');
  process.exitCode = 1;
});
