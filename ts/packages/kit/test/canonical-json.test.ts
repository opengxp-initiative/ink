import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import fc from 'fast-check';
import { canonicalDigest, canonicalJson, digestOf, hexOf, isDigest, sha256Hex } from '@opengxp/kit';

/** Behaviour tests adapted from Pin's tests/canonical-json.test.ts (commit 5929cf3); the vectors are shared with Rust. */
const vectors = JSON.parse(readFileSync(new URL('../../../../testdata/jcs/vectors.json', import.meta.url), 'utf8')) as {
  objects: { name: string; input: string; canonical: string }[];
  numbers: { input: string; canonical: string }[];
  invalid: { name: string; input: string }[];
};

// @req INK-FR-01
test('RFC 8785: every shared object vector canonicalises to its expected bytes', () => {
  assert.ok(vectors.objects.length >= 8);
  for (const v of vectors.objects) assert.equal(canonicalJson(JSON.parse(v.input)), v.canonical, v.name);
});

// @req INK-FR-01
test('RFC 8785: every shared number vector follows ECMAScript Number::toString', () => {
  assert.ok(vectors.numbers.length > 2000);
  for (const v of vectors.numbers) assert.equal(canonicalJson(JSON.parse(v.input)), v.canonical, v.input);
});

// @req INK-FR-01
test('RFC 8785: invalid vectors (lone surrogates, overflow) are refused, never coerced', () => {
  for (const v of vectors.invalid) assert.throws(() => canonicalJson(JSON.parse(v.input)), TypeError, v.name);
  for (const value of [NaN, Infinity, -Infinity]) assert.throws(() => canonicalJson({ n: value }), TypeError);
  assert.throws(() => canonicalJson([1n]), TypeError);
});

// @req INK-FR-01
test('canonical JSON drops undefined members, keeps array order and honours toJSON', () => {
  const value = { b: 1, a: { d: [1, { z: 1, y: 2 }, undefined], c: undefined, e: null }, f: new Date(0) };
  assert.equal(
    canonicalJson(value),
    '{"a":{"d":[1,{"y":2,"z":1},null],"e":null},"b":1,"f":"1970-01-01T00:00:00.000Z"}',
  );
  assert.equal(canonicalJson(undefined), 'null');
});

// @req INK-FR-01
test('property: canonical JSON is stable under key order, re-parsing and pretty-printing', () => {
  fc.assert(
    fc.property(fc.jsonValue(), value => {
      const text = canonicalJson(value);
      assert.deepEqual(JSON.parse(text), JSON.parse(JSON.stringify(value)));
      assert.equal(canonicalJson(JSON.parse(text)), text);
      assert.equal(canonicalJson(JSON.parse(JSON.stringify(value, null, 2))), text);
      assert.equal(canonicalJson(reversed(value)), text);
    }),
    { numRuns: 500 },
  );
});

// @req INK-FR-02
test('digests are sha256:<hex> over exact bytes, or over canonical JSON for objects hashed on their own', () => {
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(digestOf('abc'), 'sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(canonicalDigest({ b: 1, a: 2 }), canonicalDigest({ a: 2, b: 1 }));
  assert.equal(canonicalDigest({ a: 1 }), digestOf('{"a":1}'));
  assert.ok(isDigest(digestOf(new Uint8Array())));
  for (const bad of ['sha256:ABC', `sha256:${'0'.repeat(63)}`, `sha512:${'0'.repeat(64)}`, 42])
    assert.equal(isDigest(bad), false, String(bad));
  assert.throws(() => hexOf('sha1:00'), TypeError);
});

/** The same JSON value with every object's members in reverse order. */
function reversed(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(reversed);
  if (value && typeof value === 'object')
    return Object.fromEntries(
      Object.entries(value)
        .reverse()
        .map(([k, v]) => [k, reversed(v)]),
    );
  return value;
}
