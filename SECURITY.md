# Security policy

Ink is OpenGxP's evidence format, offline verifier and signature service. People rely on the verifier's answer, so a
flaw that makes it accept a bad record is a data-integrity problem as well as a security problem.

## Reporting a vulnerability

Please report privately. Do **not** open a public issue, pull request or discussion for a suspected vulnerability.

1. [Report a vulnerability privately on GitHub](https://github.com/opengxp-initiative/ink/security/advisories/new). Sign in to GitHub to open the private form.
2. **By e-mail:** `security@opengxp.net`, in English or German. We do not publish a PGP key; send a first message
   without sensitive details and we will open a private advisory for the exchange.

Include the affected part (specification, schemas, TypeScript producer, Rust verifier, command line, signature
service), the version or commit, and steps to reproduce. A bundle that shows the problem is the most useful report;
use synthetic keys and data only.

## What we treat as a vulnerability

- The verifier reports a bundle as intact, complete or correctly signed when it is not, or two conforming
  implementations disagree about the same bundle.
- A signature that can be moved to another record, revision, signer or meaning.
- Canonicalisation, parsing or archive handling that lets two readers see different content in one bundle.
- A crash, hang or excessive resource use in the verifier on a crafted bundle.
- In the signature service: signing without the required authentication, role or separation of signers.
- A way to get unreviewed code or dependencies into a build.

What the verifier does not check yet is listed in the README and in each verification report as "not checked".
Those gaps are known; a way to make the report hide them is a vulnerability.

## What to expect

Acknowledgement within 3 working days, a first assessment within 10 working days, and a fix or mitigation for a
confirmed high or critical issue within 30 days or on a date we agree with you. We follow coordinated disclosure, ask
for up to 90 days before publication, and publish confirmed issues as GitHub Security Advisories, crediting you unless
you ask otherwise. A fix to the verifier that changes a result ships with a conformance-corpus case that fails
without it. There is no bug bounty.

## Rules for testing

Test only your own installation, with synthetic keys and data. The keys under `testdata/` are test keys by
construction and are not secrets. We will not pursue legal action against good-faith research that follows these rules.

## Supported versions

Ink is pre-1.0. Fixes are made on the current main line only.
