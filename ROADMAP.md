# Ink release criteria

The developer preview uses format v0.1. Preserve that identifier until compatibility and archive migration have been demonstrated. See the [policy language](spec/policy-language.md), [signing service](spec/signature-service.md) and [synthetic rehearsal](deploy/README.md).

1. **Offline verification.** Rebuild schemas, vectors and the conformance corpus. The viewer test now compares CLI and WebAssembly receipts for every conformance case. Repeat the [independent review exercise](docs/independent-review.md) on an external Jig bundle and verify the verdict, reason codes and stated limits. Missing evidence must never produce a pass.
2. **Signing service.** Repeat the synthetic concurrent approval, [credential rotation](spec/signature-service.md#rotate-a-credential) and revocation tests with a second operator. Restore a real backup and replay the audit trail, including failed attempts. Exercise the real identity and timestamp integrations under an operator's control.
3. **Independent acceptance.** Freeze the trust profile, dependencies and schema. Give a reviewer a valid bundle and a single-defect bundle, the independently retained root and the runbook. Reproduce the result offline on a second machine.
4. **Before 1.0.** Require an independent build, an external security assessment, migration of archived bundles and a pilot exchange. Record residual risks, a reporting owner and a human decision covering the exact artefact digests.

Synthetic credentials, public fixture keys and test clocks have no production authority.
