import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { sha256Hex } from '@opengxp/kit';
import type { TimestampAuthority } from '@opengxp/ink-format';

/**
 * The corpus's timestamp authority: the synthetic test PKI in testdata/tsa/ (scripts/corpus/make-tsa.sh), driven
 * through `openssl ts`. Tokens are cached by imprint in testdata/tsa/tokens/, so a corpus rebuild is byte-identical
 * and needs no OpenSSL unless a new anchor has to be stamped. `stamp: false` (used by --check) refuses to make one.
 */
export function fixtureTsa(root: string, stamp: boolean): TimestampAuthority {
  const dir = resolve(root, 'testdata/tsa');
  return signature => {
    const imprint = sha256Hex(signature);
    const file = join(dir, 'tokens', `${imprint}.tst`);
    if (existsSync(file)) return new Uint8Array(readFileSync(file));
    if (!stamp) throw new Error(`no cached RFC 3161 token for imprint ${imprint}: run npm run corpus`);
    mkdirSync(join(dir, 'tokens'), { recursive: true });
    const work = mkdtempSync(join(tmpdir(), 'ink-tsa-'));
    try {
      writeFileSync(join(work, 'serial'), `${imprint.slice(0, 16)}\n`);
      const query = join(work, 'request.tsq');
      execFileSync('openssl', ['ts', '-query', '-digest', imprint, '-sha256', '-cert', '-no_nonce', '-out', query], {
        stdio: ['ignore', 'ignore', 'pipe'],
      });
      execFileSync(
        'openssl',
        [
          'ts',
          '-reply',
          '-config',
          join(dir, 'openssl.cnf'),
          '-queryfile',
          query,
          '-signer',
          join(dir, 'tsa.pem'),
          '-inkey',
          join(dir, 'tsa.key'),
          '-chain',
          join(dir, 'root.pem'),
          '-token_out',
          '-out',
          file,
        ],
        { cwd: work, stdio: ['ignore', 'ignore', 'pipe'] },
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
    return new Uint8Array(readFileSync(file));
  };
}

/** DER certificates of the test TSA chain, leaf first, for trust/trusted_root.json. */
export function tsaChain(root: string): Uint8Array[] {
  return ['tsa.pem', 'root.pem'].map(name => pemToDer(readFileSync(resolve(root, 'testdata/tsa', name), 'utf8')));
}

function pemToDer(pem: string): Uint8Array {
  const body = pem.replace(/-----(BEGIN|END) CERTIFICATE-----/g, '').replace(/\s+/g, '');
  return new Uint8Array(Buffer.from(body, 'base64'));
}
