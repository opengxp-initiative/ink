# Contributing to Ink

For suspected vulnerabilities use [private reporting](SECURITY.md). For an ordinary bug include the revision, operating system, exact command, expected result and observed result. Reproduce with invented data and remove secrets, personal details and private paths from logs.

## What to test

Build the Rust CLI first. Use OpenSSL 3 and a fresh disposable PostgreSQL database for INK_TEST_DATABASE_URL. Without that URL database tests skip. Never point tests at a shared database.

A verifier change needs a valid example and a one-property mutation with the expected stable failure code. Add a requirement tag and check both the Rust and TypeScript results. Keep fixture keys in testdata isolated from every real trust store. Explain any change in bundle compatibility.

## Local checks

GitHub Actions is disabled for this preview. Maintainers run reviewed revisions on private CI. Include your local test results with your pull request.

Use Node.js 24.22.1 and the committed lockfile. Run from the repository root.

```sh
set -e
npm ci
(cd rust && cargo build --locked -p gxp-ink && cargo test --locked)
npm run typecheck && npm run format:check && npm run schemas:check
npm run openapi:check && npm run corpus:check
npm run licences && npm run traceability:check && npm test
```

Open a focused pull request with the reason for the change, how to reproduce it and which checks passed, failed or were skipped. Include any new dependency and its licence. A passing example alone does not establish suitability for a regulated workflow.
