import { readFile, writeFile } from 'node:fs/promises';
import { openApi } from '../src/openapi.ts';

/** Writes ts/apps/signature-service/openapi.json from the zod contract; `--check` fails when it is out of date. */
const target = new URL('../openapi.json', import.meta.url);
const text = JSON.stringify(openApi(), null, 2) + '\n';
if (process.argv.includes('--check')) {
  if ((await readFile(target, 'utf8').catch(() => '')) !== text) {
    process.stderr.write('openapi.json is out of date: run npm run openapi\n');
    process.exit(1);
  }
  process.stdout.write('openapi.json up to date\n');
} else {
  await writeFile(target, text);
  process.stdout.write('wrote openapi.json\n');
}
