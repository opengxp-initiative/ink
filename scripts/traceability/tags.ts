// Adapted from the Pin repository (Apache-2.0, OpenGxP Initiative): scripts/traceability/tags.ts at commit e3010fc.
// Ink changes: registry path, ID pattern, test folders and Rust crate groups; the tag discipline is unchanged.
import { readdir, readFile } from 'node:fs/promises';
import { join, relative } from 'node:path';
import ts from 'typescript';

/**
 * Requirement tags on tests. Convention: a `// @req ID [ID ...]` comment in the comment block directly above each
 * `test(` call, so titles stay readable. Several `@req` lines in one block add up.
 */
export type TaggedTest = { file: string; line: number; title: string; tags: string[]; skip: boolean };

/** The suites CI runs, including the packaged viewer check. Every test here requires a tag. */
export const testDirs = [
  'ts/packages/kit/test',
  'ts/packages/format/test',
  'ts/apps/signature-service/test',
  'ts/apps/viewer/test',
  'tests',
];

const TAG_LINE = /^\s*\/\/\s*@req\s+(.+)$/;

export async function testFiles(root: string) {
  const files: string[] = [];
  for (const dir of testDirs) {
    const names = await readdir(join(root, dir)).catch(() => [] as string[]);
    for (const name of names.filter(n => n.endsWith('.test.ts') || n.endsWith('.integration.ts')).sort()) {
      files.push(`${dir}/${name}`);
    }
  }
  return files;
}

export async function scanTests(root: string): Promise<TaggedTest[]> {
  const tests: TaggedTest[] = [];
  for (const file of await testFiles(root)) tests.push(...scanSource(file, await readFile(join(root, file), 'utf8')));
  return tests;
}

/** Every top-level or looped `test(` call with its title and the tags in the comment block above it. */
export function scanSource(file: string, source: string): TaggedTest[] {
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest);
  const lines = source.split('\n');
  const found: TaggedTest[] = [];
  function visit(node: ts.Node) {
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(tree);
      if (['test', 'test.skip', 'test.todo', 'test.only'].includes(callee)) {
        const index = tree.getLineAndCharacterOfPosition(node.getStart(tree)).line;
        const [name, options] = node.arguments;
        const title = name && ts.isStringLiteralLike(name) ? name.text : (name?.getText(tree).slice(1, -1) ?? '');
        const skip = callee === 'test.skip' || callee === 'test.todo' || disabled(options);
        found.push({ file, line: index + 1, title, tags: tagsAbove(lines, index), skip });
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  return found;
}

// Runtime conditions (for example the disposable database URL) are resolved by the test reporter.
function disabled(options?: ts.Expression) {
  return (
    !!options &&
    ts.isObjectLiteralExpression(options) &&
    options.properties.some(
      property =>
        ts.isPropertyAssignment(property) &&
        (ts.isIdentifier(property.name) || ts.isStringLiteral(property.name)) &&
        ['skip', 'todo'].includes(property.name.text) &&
        (property.initializer.kind === ts.SyntaxKind.TrueKeyword || ts.isStringLiteralLike(property.initializer)),
    )
  );
}

function tagsAbove(lines: string[], index: number) {
  const tags: string[] = [];
  for (let i = index - 1; i >= 0 && /^\s*\/\//.test(lines[i]); i--) {
    const match = TAG_LINE.exec(lines[i]);
    if (match) tags.unshift(...match[1].trim().split(/[\s,]+/));
  }
  return tags;
}

/** Matches a reported test name against a source title; `${...}` placeholders match any text. */
export function titleMatcher(title: string) {
  const parts = title.split(/\$\{[^}]*\}/).map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  return new RegExp(`^${parts.join('.*?')}$`, 's');
}

export const relativeTo = (root: string, path: string) => relative(root, path).split('\\').join('/');
