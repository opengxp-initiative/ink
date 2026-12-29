import { createHash, createPublicKey } from 'node:crypto';
import { open, readFile, writeFile } from 'node:fs/promises';
import { canonicalJson } from '@opengxp/kit';
import { signatureRequestCreate } from '../ts/apps/signature-service/src/api.ts';
import { checkedApproval } from '../ts/apps/signature-service/src/check-approval.ts';

async function fileSubject(path: string) {
  const file = await open(path, 'r');
  try {
    const before = await file.stat({ bigint: true });
    if (!before.isFile() || !before.size) throw Error();
    const hash = createHash('sha256');
    for await (const chunk of file.createReadStream({ autoClose: false })) hash.update(chunk);
    const after = await file.stat({ bigint: true });
    if (before.size !== after.size || before.ctimeNs !== after.ctimeNs) throw Error();
    return { sha256: hash.digest('hex') };
  } finally {
    await file.close();
  }
}

async function run([mode, path, ...args]: string[]) {
  if (mode === 'request' && args.length === 5) {
    const [system, userId, signatureClass, title, output] = args;
    const subject = await fileSubject(path);
    const request = signatureRequestCreate.parse({
      class: signatureClass,
      subjects: [subject],
      requester: { system, userId },
      presentation: { title, summary: 'Check the exact file against SHA-256 ' + subject.sha256 + ' before signing.' },
    });
    await writeFile(output, canonicalJson(request) + '\n', { flag: 'wx', mode: 0o600 });
    console.log('Prepared request for sha256:' + subject.sha256);
    return;
  }
  if (mode === 'check' && args.length === 6) {
    const [record, key, digest, requestId, signatureClass, meaning] = args;
    const pem = await readFile(key, 'utf8');
    if (!pem.trimStart().startsWith('-----BEGIN PUBLIC KEY-----')) throw Error();
    const input = JSON.parse(await readFile(record, 'utf8'));
    const { approval, subject } = checkedApproval(input, digest, createPublicKey(pem));
    const { manifest } = approval;
    const expected = await fileSubject(path);
    if (
      manifest.requestId !== requestId ||
      manifest.class !== signatureClass ||
      manifest.meaning !== meaning ||
      canonicalJson(manifest.subjects) !== canonicalJson([expected]) ||
      canonicalJson(subject) !== canonicalJson([{ name: requestId, digest: expected }])
    )
      throw Error();
    console.log('File, decision and service seal match. Verify identity, authority, time and policy separately.');
    return;
  }
  console.error('Usage: decision:file -- request FILE SYSTEM TOOL CLASS TITLE OUTPUT');
  console.error('       decision:file -- check FILE RECORD PUBLIC_KEY RECORD_DIGEST REQUEST_ID CLASS MEANING');
  process.exitCode = 2;
}

run(process.argv.slice(2)).catch(() => {
  console.error('Cannot prepare or match the file decision. Check inputs, permissions and existing outputs.');
  process.exitCode = 1;
});
