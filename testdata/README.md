# Test data

Synthetic only. Every key here signs test material and nothing else.

| Folder | Contents | Made by |
|---|---|---|
| `jcs/vectors.json` | RFC 8785 vectors (objects, 2,026 numbers, invalid inputs) shared by `@opengxp/kit` and `ink-verify` | `scripts/jcs-vectors.ts` |
| `vectors/records.json` | Stored envelopes with the digest, key id, payload and manifest digest the producer computed, including the signed example of whitepaper 3 Appendix A.6 | `scripts/corpus/build.ts` |
| `conformance/` | The conformance corpus: `good/` and `bad/<code>/` bundles, `root.pem`, and `manifest.json` with the expected result and code of every case | `scripts/corpus/build.ts` |
| `tsa/` | A synthetic RFC 3161 PKI (P-256 root and timestamping leaf) and the cached tokens of the corpus anchors | `scripts/corpus/make-tsa.sh`, `scripts/corpus/tsa.ts` |

**TEST ONLY.** `tsa/root.key` and `tsa/tsa.key` are committed on purpose so that the corpus can be stamped reproducibly; the corpus signing keys are derived from published seeds (`sha256("ink-test-seed/<name>")`, `scripts/corpus/fixture.ts`). Nothing outside tests may trust the test TSA root or any of these keys.

`npm run corpus:check` rebuilds everything in memory and fails unless every file here is byte-identical, which is the cross-language contract: the TypeScript producer writes these bytes and the Rust verifier is tested against them (`cargo test` in `rust/`).
