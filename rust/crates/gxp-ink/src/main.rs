//! `gxp-ink`: the offline Ink verifier (spec/ink-format.md section 10.12). The only I/O of the verifier lives here:
//! reading the bundle and the trust-root files, reading the clock for the default instant, and printing the report.
#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ink_verify::{parse_root, verify::review, Limits, Options, Root};

const USAGE: &str = "usage: gxp-ink verify <bundle.ink> --trust-root <public-key.pem | sha256:<fingerprint>> \
[--trust-root ...] [--as-of <RFC 3339 UTC instant>] [--expect-policy sha256:<hex>] [--expect-commit <hex>] \
[--require-signature <class>] [--json | --receipt]
       gxp-ink policy-render <bundle.ink | policy.dsse.json>
       gxp-ink --version

exit status: 0 pass, 1 fail, 2 usage error, 3 indeterminate (some time or trust not established)";

enum Output {
    Text,
    Json,
    Receipt,
}

struct Args {
    bundle: String,
    roots: Vec<Root>,
    as_of: Option<i64>,
    output: Output,
    policy: Option<String>,
    commit: Option<String>,
    signature: Option<String>,
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) == Some("--version") {
        println!("gxp-ink {} (spec {})", env!("CARGO_PKG_VERSION"), ink_verify::format::SPEC_VERSION);
        return ExitCode::SUCCESS;
    }
    if let [command, path] = argv.as_slice() {
        if command == "policy-render" {
            return match std::fs::read(path).map_err(|e| e.to_string()).and_then(|b| ink_verify::policy::render(&b)) {
                Ok(table) => {
                    print!("{table}");
                    ExitCode::SUCCESS
                }
                Err(why) => {
                    eprintln!("gxp-ink: {why}");
                    ExitCode::from(2)
                }
            };
        }
    }
    let args = match parse(&argv) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("gxp-ink: {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let bundle = match std::fs::read(&args.bundle) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("gxp-ink: cannot read {}: {e}", args.bundle);
            return ExitCode::from(2);
        }
    };
    let options = Options { roots: args.roots, as_of: args.as_of.unwrap_or_else(now), limits: Limits::default() };
    let receipt = review(&bundle, &options, args.policy.as_deref(), args.commit.as_deref(), args.signature.as_deref());
    match args.output {
        Output::Text => print!("{}", receipt.report.to_text()),
        Output::Json => println!("{}", receipt.report.to_json()),
        Output::Receipt => print!("{}", receipt.to_json()),
    }
    ExitCode::from(receipt.report.exit_code() as u8)
}

fn parse(argv: &[String]) -> Result<Args, String> {
    let mut rest = argv.iter();
    if rest.next().map(String::as_str) != Some("verify") {
        return Err("expected verify or policy-render".into());
    }
    let (mut bundle, mut roots, mut as_of, mut output) = (None, Vec::new(), None, Output::Text);
    let (mut policy, mut commit, mut signature) = (None, None, None);
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--trust-root" => roots.push(root(rest.next().ok_or("--trust-root needs a value")?)?),
            "--expect-policy" if policy.is_none() => {
                policy = Some(
                    rest.next()
                        .filter(|v| ink_verify::format::is_digest(v))
                        .ok_or("expected sha256:<64 lowercase hex>")?
                        .clone(),
                );
            }
            "--expect-commit" if commit.is_none() => {
                commit = Some(
                    rest.next()
                        .filter(|v| ink_verify::format::is_git_commit(v))
                        .ok_or("expected a full lowercase Git object id")?
                        .clone(),
                );
            }
            "--require-signature" if signature.is_none() => {
                signature = Some(
                    rest.next()
                        .filter(|v| ink_verify::format::is_signature_class(v))
                        .ok_or("expected a signature class")?
                        .clone(),
                );
            }
            "--as-of" if as_of.is_none() => {
                let text = rest.next().ok_or("--as-of needs a value")?;
                as_of = Some(
                    ink_verify::time::parse_utc(text)
                        .ok_or(format!("--as-of {text} is not an RFC 3339 UTC instant"))?,
                );
            }
            "--json" if !matches!(output, Output::Receipt) => output = Output::Json,
            "--receipt" if matches!(output, Output::Text) => output = Output::Receipt,
            "--json" | "--receipt" => return Err("select only one output format".into()),
            flag if flag.starts_with('-') => return Err(format!("unknown option {flag}")),
            path if bundle.is_none() => bundle = Some(path.to_string()),
            extra => return Err(format!("unexpected argument {extra}")),
        }
    }
    if roots.is_empty() {
        return Err("at least one --trust-root is required: the root is never taken from the bundle".into());
    }
    Ok(Args { bundle: bundle.ok_or("no bundle given")?, roots, as_of, output, policy, commit, signature })
}

/// A fingerprint is used as given; anything else names a PEM file holding the root's public key.
fn root(value: &str) -> Result<Root, String> {
    if value.starts_with("sha256:") {
        return parse_root(value);
    }
    let pem = std::fs::read_to_string(value).map_err(|e| format!("cannot read trust root {value}: {e}"))?;
    parse_root(&pem).map_err(|e| format!("trust root {value}: {e}"))
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}
