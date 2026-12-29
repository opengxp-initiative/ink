# Signed policy evaluation

The recipient supplies a root and a verification instant. Use `--expect-policy sha256:<hex>` and `--expect-commit <full Git object id>` from the change ticket to constrain a review. A matching root alone permits other changes signed by the same organization. With a commit constraint the statement must contain exactly one Git commit.

Use `--require-signature <class>` when the review requires a decision for every submitted subject. The class must occur in the signed manifest's `bindingClasses` even for a bundle without a release declaration. An approval appearing only in the history cannot meet this expectation. Normal authority, subject binding, proof, role, distinct signer and policy checks still apply.

The signed manifest selects a policy by id, version and digest. Its system and all record policy references must agree. Each of 1–128 rules has a unique nonempty `id`, a `rule` and a strict `params` object. All must pass. Every selection must contain evidence. A field starts at the predicate body and follows up to eight dot-separated object names, at most 128 characters in total. No wildcards, scripts or external lookups run.

```json
[
  {"id":"one-change","rule":"count","params":{"kind":"change-record","min":1,"max":1}},
  {"id":"passed","rule":"require","params":{"kind":"requirement-verification","result":"pass"}}
]
```

| Rule | Required evidence |
| --- | --- |
| require | Select `kind`, optionally restricted to `tier` (riskTier or tier). If specified, every result must match `result`. |
| count | Count of `kind` between `min` and optional `max`, inclusive, within 1–20,000. |
| for-each | Every record of `kind` has the string `equals` at `field`. |
| link | For every record of `kind`, `field` holds a digest or nonempty array of digests of included records of kind `to`. |
| distinct | Each `field` of `kind` is a different nonempty string. |
| max-age | UTC `field` of `kind` is at most `days` old and never in the future. Days are 86,400 seconds. |
| issuer-in | Every issuer key of `kind` is in `keys`. Key authorization is checked separately. |
| meaning-in | Every approval of `class` has a meaning in `meanings`. |

A missing selection fails with `C-REQ-MISSING`. A wrong value fails with `C-RESULT`, a missing or mistyped link with `C-LINK`, and an unsupported rule or inconsistent policy with `C-POLICY`. An open deviation fails with `C-DEVIATION-OPEN`. Future records, policies and manifests, a past review due date or an exceeded age limit fail with `C-OVERDUE`. If configured, the periodic review clock starts at policy issuance and advances with later review records.

When `witness.required` names a record kind, an anchor covering that trail position must also carry a separate authorized witness signature. An omitted or invalid required proof fails with `TM-WITNESS`. An unanchored timestamp cannot establish time. The verifier cannot discover evidence deliberately omitted from a selection unless a rule, reference or trail requires it. Use a separate frozen requirement inventory to evaluate coverage.

See [the generated schema](../schemas/v0.1/policy.json) and [labelled examples](../testdata/conformance/manifest.json). Rendering a policy with `gxp-ink policy-render` only displays its contents. Always run verification separately.
