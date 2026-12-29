import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const viewer = fileURLToPath(new URL('../', import.meta.url));
const repository = fileURLToPath(new URL('../../../../', import.meta.url));
const rust = join(repository, 'rust');
const target = join(rust, 'target');
const bindgenVersion = '0.2.130';

export function assembleHtml(template: string, css: string, script: string, svg: string) {
  const contents = template
    .replace(/%%(CSS|JS|ICON)%%/g, (_, key: string) => {
      if (key === 'CSS') return css;
      if (key === 'JS') return script;
      return 'data:image/svg+xml;base64,' + Buffer.from(svg).toString('base64');
    })
    .replace(/\r\n?/g, '\n');
  const hash = (text: string) => "'sha256-" + createHash('sha256').update(text).digest('base64') + "'";
  // CSP hashes cover the exact inline text, including template indentation and browser-normalized newlines.
  const inlineScript = contents.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  const inlineStyle = contents.match(/<style>([\s\S]*?)<\/style>/)?.[1];
  if (!inlineScript || !inlineStyle || !contents.includes('%%CSP%%'))
    throw new Error('Invalid offline viewer template.');
  const csp = [
    "default-src 'none'",
    "base-uri 'none'",
    "connect-src 'none'",
    "form-action 'none'",
    "script-src 'wasm-unsafe-eval' " + hash(inlineScript),
    'style-src ' + hash(inlineStyle),
    'img-src data:',
  ].join('; ');
  const html = contents.replace('%%CSP%%', csp);
  if (Buffer.byteLength(html) >= 20_000_000) throw new Error('The offline viewer exceeds the 20 MB limit.');
  return html;
}

async function buildViewer() {
  const actual = execFileSync('wasm-bindgen', ['--version'], { encoding: 'utf8' }).trim();
  if (actual !== 'wasm-bindgen ' + bindgenVersion)
    throw new Error('Expected wasm-bindgen ' + bindgenVersion + ', got ' + actual);
  execFileSync(
    'cargo',
    [
      'build',
      '--locked',
      '--release',
      '--package',
      'ink-wasm',
      '--target',
      'wasm32-unknown-unknown',
      '--target-dir',
      target,
    ],
    { cwd: rust, stdio: 'inherit' },
  );

  const temporary = await mkdtemp(join(target, 'viewer-build-'));
  try {
    const raw = join(target, 'wasm32-unknown-unknown/release/ink_wasm.wasm');
    execFileSync(
      'wasm-bindgen',
      [
        raw,
        '--target',
        'web',
        '--no-typescript',
        '--omit-default-module-path',
        '--remove-name-section',
        '--remove-producers-section',
        '--out-dir',
        temporary,
      ],
      { stdio: 'inherit' },
    );
    const [template, css, svg, wasm] = await Promise.all([
      readFile(join(viewer, 'src/index.html'), 'utf8'),
      readFile(join(viewer, 'src/style.css'), 'utf8'),
      readFile(join(repository, 'brand/nib/ink-nib-small.svg'), 'utf8'),
      readFile(join(temporary, 'ink_wasm_bg.wasm')),
    ]);
    const script = await bundleScript(temporary, wasm);
    const html = assembleHtml(template, css, script, svg);
    await mkdir(join(viewer, 'dist'), { recursive: true });
    await writeFile(join(viewer, 'dist/viewer.html'), html);
    console.log('Built dist/viewer.html (' + Buffer.byteLength(html).toLocaleString('en-US') + ' bytes)');
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

async function bundleScript(temporary: string, wasm: Buffer) {
  const { outputFiles } = await build({
    stdin: {
      contents: [
        'import { initSync, inspect_expected } from ' + JSON.stringify(join(temporary, 'ink_wasm.js')),
        'import { mountViewer } from "./src/main.ts"',
        'let initialized = false',
        'mountViewer((bundle, roots, asOf, policy, commit, signature) => {',
        '  if (!initialized) {',
        '    const bytes = Uint8Array.from(atob(' +
          JSON.stringify(wasm.toString('base64')) +
          '), char => char.charCodeAt(0))',
        '    initSync({ module: bytes })',
        '    initialized = true',
        '  }',
        '  return inspect_expected(bundle, roots, asOf, policy, commit, signature)',
        '})',
      ].join('\n'),
      resolveDir: viewer,
      sourcefile: 'viewer-entry.js',
    },
    bundle: true,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    minify: true,
    legalComments: 'inline',
    write: false,
  });
  // An HTML script token can end independently of JavaScript string or comment delimiters.
  return outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
}

if (import.meta.main) {
  await buildViewer();
}
