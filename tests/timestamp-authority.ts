import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { TestContext } from 'node:test';
import { digestOf, sha256Hex } from '@opengxp/kit';

/** Issue fresh replies to the exact nonce-bearing requests in these tests. No network or corpus cache. */
export function syntheticTsa(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ink-test-tsa-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = (path: string) => resolve('testdata/tsa', path);
  const rootPem = readFileSync(file('root.pem'), 'utf8');
  const settings = {
    endpoint: 'https://tsa.example/stamp',
    rootPem,
    expectedRoot: digestOf(new X509Certificate(rootPem).raw),
  };
  const openssl = (...args: string[]) =>
    execFileSync('openssl', ['ts', ...args], { cwd: dir, timeout: 10000, stdio: ['ignore', 'pipe', 'pipe'] });
  writeFileSync(join(dir, 'serial'), '01\n');
  return {
    settings,
    reply(query: Buffer) {
      writeFileSync(join(dir, 'request.tsq'), query);
      return openssl(
        '-reply',
        '-config',
        file('openssl.cnf'),
        '-queryfile',
        'request.tsq',
        '-signer',
        file('tsa.pem'),
        '-inkey',
        file('tsa.key'),
        '-chain',
        file('root.pem'),
      );
    },
    verifyToken(token: Buffer, signature: Buffer) {
      writeFileSync(join(dir, 'token.tst'), token);
      openssl(
        '-verify',
        '-token_in',
        '-in',
        'token.tst',
        '-digest',
        sha256Hex(signature),
        '-sha256',
        '-CAfile',
        file('root.pem'),
      );
    },
  };
}
