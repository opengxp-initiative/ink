import { createPublicKey } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { renderDecision } from '../ts/apps/signature-service/src/render.ts';

const [record, publicKey, digest, ...rest] = process.argv.slice(2);
if (!record || !publicKey || !digest || (rest.length && (rest.length !== 2 || rest[0] !== '--check'))) {
  console.error('Usage: render-decision.ts record.json service-public.pem sha256:<hex> [--check decision.html]');
  process.exitCode = 2;
} else {
  try {
    const pem = await readFile(publicKey, 'utf8');
    if (!pem.trimStart().startsWith('-----BEGIN PUBLIC KEY-----')) throw Error('Expected SPKI public key');
    const input = JSON.parse(await readFile(record, 'utf8'));
    const { html } = renderDecision(input, digest, createPublicKey(pem));
    if (!rest.length) process.stdout.write(html);
    else if (Buffer.from(html).equals(await readFile(rest[1]))) console.log('Exact rendering match');
    else {
      console.error('Rendering differs from the signed record');
      process.exitCode = 1;
    }
  } catch {
    console.error('Cannot read inputs or verify this decision');
    process.exitCode = 2;
  }
}
