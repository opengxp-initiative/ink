# Reproduce an offline review

This exercise uses synthetic evidence, a public test key and a fixed test clock. It requires no account, signing service or network connection. A reviewer needs only the offline reader, two bundles and independently retained review inputs.

## Prepare the handoff

1. Build the [CLI](../README.md#try-it) and [viewer](../ts/apps/viewer/README.md#build-and-check) from the reviewed source. Record the source revision, target platform and hashes of the reader files. The recipient should authenticate or rebuild the readers separately before running them.
2. Transfer `testdata/conformance/good/release.ink` and `testdata/conformance/bad/I-DIGEST/tampered-byte.ink`. Keep the original bytes. Do not unpack or modify the archives.
3. Keep the approval of the inputs separate from the bundle. This exercise uses the following test values. For an actual review, obtain each value from your own approved records. Never copy trust settings from the submission or a previous receipt.

| Input | Synthetic value |
| --- | --- |
| Public key fingerprint | `sha256:0415d1cc5b5759519a030606f07cc3c6f7c4a571961d1275dc9e9a1fed7a4087` |
| Policy digest | `sha256:d23e45cebe30b0abf72cf922f2c3e74379a1ccdab470cf0f44613c1fcff56fa8` |
| Git commit | `9f2c4e1a5b7d3c6e8f0a1b2c3d4e5f60718293a4` |
| Required signature class | `release-approval` |
| Verification instant | `2027-07-14T09:00:00Z` |

## Review on an isolated machine

Run the reader in a fresh directory containing both bundles. This example assumes a compatible `gxp-ink` executable in that directory.

```sh
review_bundle() {
  ./gxp-ink verify "$1" --receipt \
    --trust-root sha256:0415d1cc5b5759519a030606f07cc3c6f7c4a571961d1275dc9e9a1fed7a4087 \
    --expect-policy sha256:d23e45cebe30b0abf72cf922f2c3e74379a1ccdab470cf0f44613c1fcff56fa8 \
    --expect-commit 9f2c4e1a5b7d3c6e8f0a1b2c3d4e5f60718293a4 \
    --require-signature release-approval \
    --as-of 2027-07-14T09:00:00Z
}
review_bundle release.ink > release.json
review_bundle tampered-byte.ink > tampered.json
```

The first command must exit 0 with `report.result` equal to `PASS`. The second must exit 1 with `FAIL` and an `I-DIGEST` finding. Exit 3 means the result is indeterminate. An input error exits 2 and produces no receipt.

Open the single HTML viewer offline. Paste the fingerprint under **Trust root text**, enter the same policy, commit, required signature class and instant, then verify each file. The passing case should show the requirement `REQ-142` and its linked evidence under **Traceability**. The second verification must withhold those views. Save a receipt for each and compare it with its CLI counterpart using `cmp`. Use the same input forms and root order in both readers. A PEM and its fingerprint have different report descriptions.

Repeat the passing case with the first commit digit changed to `0`. Expect `S-REVISION`. Restore the commit and change the policy digest instead to get `C-POLICY`.

## Require an approval in CI

Run the check on every candidate revision in a trusted job that the candidate cannot modify. Supply the executable, trust root and approved policy through an independent protected configuration. Treat the bundle as data only. Obtain the exact commit being evaluated from the job context, for example `CI_COMMIT_SHA` in a GitLab branch pipeline. A merge result and its source branch can name different commits.

```sh
set -eu
"$INK_READER" verify "$INK_BUNDLE" \
  --trust-root "$INK_TRUST_ROOT" \
  --expect-policy "$INK_POLICY" \
  --expect-commit "$CI_COMMIT_SHA" \
  --require-signature release-approval \
  --receipt > ink-review.json
```

Only a zero exit status can satisfy the check. Preserve the receipt on failed and indeterminate runs too. Publish the outcome only for that commit and require a fresh check for each new head. The command operates offline. The CI host controls branch protections, status updates and artifact access.

To exercise the distinction, run the synthetic example with `testdata/conformance/good/non-release.ink`. Its signed manifest omits the binding class despite retaining approval history. Generic verification passes. Requesting `release-approval` fails with `S-REVISION`.

## Retain the outcome

Investigate any disagreement before relying on the result. Keep the receipt, original bytes, reader identification, independently approved inputs, reviewer decision and rationale together under access controls. Receipts contain untrusted report strings and may identify signers. They exclude content previews and authentication files. A matching unsigned receipt shows that the readers produced identical output for this exercise. It does not authenticate another reviewer or establish the truth of the submission.
