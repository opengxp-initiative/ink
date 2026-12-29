# Ink Viewer

The viewer opens an Ink evidence bundle in a browser and runs the same Rust verifier as `gxp-ink`. The built viewer is one HTML file with the verifier embedded as WebAssembly. Open it locally with a browser that supports WebAssembly and script hashes in a Content Security Policy. The viewer does not use a server.

## Open and inspect a bundle

1. Open `dist/viewer.html` in your browser and choose the `.ink` bundle.
2. Select public-key PEM or fingerprint files obtained independently of the bundle. You can also paste one PEM or one fingerprint per line. A fingerprint is `sha256:` followed by the full lower-case hex digest of the root's SPKI.
3. Keep the current UTC time or enter the RFC 3339 instant to verify as of. If you have an independently approved policy digest, Git commit or required signature class, enter it before selecting **Verify bundle**. A blank field leaves that expectation unchecked. A mismatch withholds all evidence views.
4. Open **Traceability** to search requirement versions and review linked records, or **V-model** to inspect the available policy, risk, qualification, and release evidence. The **Report** lists the verifier's findings and the properties outside its checks.
5. In **Timeline**, filter signed records by kind. Check deviation detection and disposition, review period and next due date, or the exact subjects and manifest digest of an approval. Records appear in UTC issue order. At equal instants the display groups trails and preserves sequence within each trail. The ordering cannot establish causality between trails.

The evidence views open after a passing result. To print a view, select the tab, expand any excerpts you want to include, and choose **Print view**. The printed view carries the verification result, bundle digest, and the digest beside each evidence record. Text previews are available for UTF-8 requirement versions, test logs and periodic review findings included in the signed manifest. Previews are capped at 16 KiB per item and 512 KiB per bundle. The viewer accepts bundle files up to 512 MiB.

Try `testdata/conformance/good/history.ink` with `testdata/conformance/root.pem` at `2027-07-14T09:00:00Z`. Find deviation `DEV-014`, qualification check `OQ-14` and the review finding about instrument labels. The verifier passes the supplied evidence even though the recorded review conclusion requires action. Recheck at `2027-11-04T00:00:00Z` to see an overdue failure with the timeline withheld.

Select **Save receipt** to retain unsigned JSON for any completed verification, including failures and indeterminate results. It contains the full report, which may include names, plus the file digest and any recipient expectations. Changing any input clears the receipt. Follow the [independent review exercise](../../../docs/independent-review.md) to compare it with a CLI run.

## Build and check

From the repository root, with the pinned Rust toolchain and Node 24 or later:

```sh
npm ci
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
npm run viewer:check
```

`npm run viewer:build` writes `ts/apps/viewer/dist/viewer.html`. The check builds the native CLI, compares its receipts with those downloaded from the packaged WebAssembly viewer for every conformance case and checks the network restrictions. It uses a simulated DOM and cannot assess browser layout or print pagination.
