import { createHash, type KeyObject } from 'node:crypto';
import { canonicalJson } from '@opengxp/kit';
import { fingerprintOf } from '@opengxp/ink-format';
import { checkedApproval } from './check-approval.ts';
import { Refusal } from './db.ts';

const css = `body{color:#1c2927;background:white;font:16px/1.5 system-ui,sans-serif;max-width:48rem;margin:auto;padding:2rem}
h1{font-size:1.75rem;margin:.5rem 0}h2{font-size:1.15rem;border-top:2px solid #176b62;padding-top:1rem}
dl{display:grid;grid-template-columns:12rem minmax(0,1fr);gap:.5rem}dt{font-weight:600}dd{margin:0}
code,dd{white-space:pre-wrap;overflow-wrap:anywhere;unicode-bidi:isolate}code{font-size:.875rem}
@media(max-width:36rem){body{padding:1rem}dl{display:block}dd{margin-bottom:.75rem}}
@media print{body{padding:0;font-size:10pt}code{font-size:9pt}h2,dt{break-after:avoid}dd{break-inside:avoid}}`;
const base64Hash = (text: string) => createHash('sha256').update(text).digest('base64');
const policy = `default-src 'none'; base-uri 'none'; form-action 'none'; style-src 'sha256-${base64Hash(css)}'`;

/** The GET handler preserves the signed instant and zone without local conversion. */
export function wantsHtml(url: URL) {
  const query = url.searchParams;
  if (!query.size) return false;
  if (query.size !== 1 || !['html', 'json'].includes(query.get('format') ?? ''))
    throw new Refusal(400, 'Use format=html or format=json');
  return query.get('format') === 'html';
}

/** Untrusted record fields occur only as text. Make invisible direction controls explicit in the copy. */
function escapeText(value: string) {
  return value
    .replace(/[\p{Cc}\p{Cf}]/gu, c => '\\u{' + c.codePointAt(0)!.toString(16) + '}')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

function fields(rows: [string, string, boolean?][]) {
  return (
    '<dl>' +
    rows
      .map(([label, value, code]) => {
        const text = escapeText(value);
        return '<dt>' + label + '</dt><dd>' + (code ? '<code>' + text + '</code>' : text) + '</dd>';
      })
      .join('\n') +
    '</dl>'
  );
}

export function renderDecision(input: unknown, expectedDigest: string, servicePublicKey: KeyObject) {
  const { header, manifest, manifestDigest } = checkedApproval(input, expectedDigest, servicePublicKey).approval;
  const { signer } = manifest;
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${policy}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ink signature record</title><style>${css}</style></head>
<body><main>
<h1>Ink signature record</h1>
<p>Service seal and manifest digest checked. Verify the complete bundle separately for signer identity, authority, timestamps and policy.</p>
<h2>Decision</h2>
${fields([
  ['Printed name', signer.name],
  ['User ID', signer.userId],
  ['Role', signer.role],
  ['Meaning', manifest.meaning],
  ['Class', manifest.class],
  ['Signed at', manifest.signedAt],
  ['Time zone', manifest.timeZone],
  ['Authentication mode', manifest.authMode],
])}
<h2>Signed scope</h2>
${fields([
  ['System', header.system],
  ['Request', manifest.requestId],
  ['Requester', manifest.requester?.userId ?? 'Unspecified'],
  ['Subjects', canonicalJson(manifest.subjects), true],
  ['Policy ID', manifest.policy.id],
  ['Policy version', manifest.policy.version],
  ['Policy digest', manifest.policy.digest, true],
])}
<h2>Compare with retained evidence</h2>
${fields([
  ['Record digest', expectedDigest, true],
  ['Manifest digest', manifestDigest, true],
  ['Seal fingerprint', fingerprintOf(servicePublicKey), true],
])}
<p>This printable copy is unsigned. Recreate it from the retained record and compare the exact HTML bytes.</p>
</main></body></html>
`;
  return {
    html,
    contentDigest: 'sha-256=:' + base64Hash(html) + ':',
    contentSecurityPolicy: policy + "; frame-ancestors 'none'",
  };
}
