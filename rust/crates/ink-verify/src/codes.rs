//! Checks and failure codes (whitepaper 3 v0.2 Appendix G, the authoritative list; spec/ink-format.md section 11).
//! A code is never renamed or reused. `B-READ` is the one code this implementation adds to Appendix G (a container
//! that cannot be read at all); it is proposed for the next revision of the paper.
use serde::{Serialize, Serializer};

/// The checks in the order the verifier runs and reports them (Appendix G, G1 to G8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Check {
    Bundle,
    Trust,
    Integrity,
    Time,
    Authority,
    Chains,
    Signers,
    Complete,
}

impl Check {
    pub const ALL: [Check; 8] = [
        Check::Bundle,
        Check::Trust,
        Check::Integrity,
        Check::Time,
        Check::Authority,
        Check::Chains,
        Check::Signers,
        Check::Complete,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Check::Bundle => "bundle",
            Check::Trust => "trust",
            Check::Integrity => "integrity",
            Check::Time => "time",
            Check::Authority => "authority",
            Check::Chains => "chains",
            Check::Signers => "signers",
            Check::Complete => "complete",
        }
    }

    /// Checks this build does not perform; the report lists them as not checked, never as passed.
    pub fn implemented(self) -> bool {
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// The result is FAIL (exit 1).
    Fail,
    /// The result is INDETERMINATE (exit 3) unless a failure is present.
    Indeterminate,
    /// Reported; changes nothing.
    Warning,
}

macro_rules! codes {
    ($($variant:ident => $text:literal, $check:ident, $severity:ident, $what:literal;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Code { $($variant,)* }

        impl Code {
            pub const ALL: &'static [Code] = &[$(Code::$variant,)*];

            pub fn as_str(self) -> &'static str {
                match self { $(Code::$variant => $text,)* }
            }

            pub fn check(self) -> Check {
                match self { $(Code::$variant => Check::$check,)* }
            }

            pub fn severity(self) -> Severity {
                match self { $(Code::$variant => Severity::$severity,)* }
            }

            /// When the code is raised, as Appendix G states it.
            pub fn meaning(self) -> &'static str {
                match self { $(Code::$variant => $what,)* }
            }
        }
    };
}

codes! {
    CReqMissing => "C-REQ-MISSING", Complete, Fail, "a required record is missing or the count is outside its bounds";
    CResult => "C-RESULT", Complete, Fail, "a record violates a required result, value or distinctness constraint";
    CLink => "C-LINK", Complete, Fail, "a policy link does not resolve to the required record kind";
    CDeviationOpen => "C-DEVIATION-OPEN", Complete, Fail, "a deviation is unresolved";
    COverdue => "C-OVERDUE", Complete, Fail, "evidence is expired or dated after the evaluation instant";
    CPolicy => "C-POLICY", Complete, Fail, "missing, ambiguous, unsupported or inconsistent governing policy";
    BRead => "B-READ", Bundle, Fail, "the container is not a readable ZIP archive (truncated, corrupt, unsupported feature) [proposed addition]";
    BLimit => "B-LIMIT", Bundle, Fail, "entry count, size or nesting exceeds the reader's limits";
    BPath => "B-PATH", Bundle, Fail, "an entry path escapes the archive or is duplicated";
    BSchema => "B-SCHEMA", Bundle, Fail, "a record, anchor or the manifest does not validate against its schema";
    BUnknown => "B-UNKNOWN", Bundle, Warning, "an unknown top-level entry or an entry the manifest does not list is present";
    TRoot => "T-ROOT", Trust, Fail, "the supplied root does not match the root the bundle's authorizations chain to";
    TUnvouched => "T-UNVOUCHED", Trust, Fail, "a key, TSA root or credential is not vouched for by an authorization chaining to the root";
    TSelfRooted => "T-SELF-ROOTED", Trust, Fail, "the bundle offers its own root in place of the supplied one";
    TInterval => "T-INTERVAL", Trust, Fail, "an authorization was not valid at the time it is used for";
    IManifest => "I-MANIFEST", Integrity, Fail, "the bundle manifest's signature does not verify";
    IDigest => "I-DIGEST", Integrity, Fail, "a file or record does not match the digest that names it";
    ISignature => "I-SIGNATURE", Integrity, Fail, "a record's DSSE signature does not verify, or its header names a key that did not sign";
    IDangling => "I-DANGLING", Integrity, Fail, "a reference points at a record or file that is not in the bundle";
    INonCanonical => "I-NONCANONICAL", Integrity, Warning, "a payload is not in RFC 8785 form (re-serialized on the way)";
    TmAnchor => "TM-ANCHOR", Time, Fail, "an anchor's timestamp token does not verify against its vouched-for keys";
    TmReplay => "TM-REPLAY", Time, Fail, "an anchor covers a digest other than this chain head";
    TmOrder => "TM-ORDER", Time, Fail, "a record's claimed time contradicts its chain or an anchor (backdating or forward-dating)";
    TmWitness => "TM-WITNESS", Time, Fail, "a required anchor lacks a vouched independent countersignature";
    TmClaimed => "TM-CLAIMED", Time, Indeterminate, "a record's time is claimed only; no timestamped anchor covers it";
    AKind => "A-KIND", Authority, Fail, "an issuer produced a record kind (or system) it was not authorized for";
    ChGap => "CH-GAP", Chains, Fail, "a sequence number is missing or a prev link does not match";
    ChFork => "CH-FORK", Chains, Fail, "two records claim the same position in one issuer's chain";
    ChRewrite => "CH-REWRITE", Chains, Fail, "two anchors fix different heads for the same position of one chain";
    SManifest => "S-MANIFEST", Signers, Fail, "the recomputed manifest digest differs from the recorded one";
    SAuthn => "S-AUTHN", Signers, Fail, "authentication evidence is missing for the mode or is not over the manifest digest";
    SUv => "S-UV", Signers, Fail, "the passkey assertion lacks user verification";
    SKnowledge => "S-KNOWLEDGE", Signers, Fail, "no fresh knowledge factor in the authenticated identity claims";
    SRole => "S-ROLE", Signers, Fail, "signer role or printed name not vouched for at signing time";
    SDistinct => "S-DISTINCT", Signers, Fail, "insufficient distinct signers or a requester signed their own approval";
    SReplay => "S-REPLAY", Signers, Fail, "a signing request or authenticator counter was reused";
    SMode => "S-MODE", Signers, Fail, "the signature's mode is not allowed for its class by the policy";
    SMeaning => "S-MEANING", Signers, Fail, "the meaning is outside the class vocabulary";
    SRevision => "S-REVISION", Signers, Fail, "a required signature binds a different revision than the bundle's subjects";
    SQesAttached => "S-QES-ATTACHED", Signers, Warning, "a qualified signature is attached and bound to the manifest digest; not validated by this verifier";
}

impl Serialize for Code {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// @req INK-INV-03
    #[test]
    fn every_code_is_unique_well_formed_and_belongs_to_an_implemented_check() {
        let texts: BTreeSet<&str> = Code::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(texts.len(), Code::ALL.len());
        for code in Code::ALL {
            let text = code.as_str();
            let prefix = text.split('-').next().unwrap();
            assert!(["B", "T", "I", "TM", "A", "CH", "S", "C"].contains(&prefix), "{text}");
            assert!(text.bytes().all(|b| b.is_ascii_uppercase() || b == b'-'), "{text}");
            assert!(code.check().implemented(), "{text} belongs to a check that is not implemented");
            assert!(!code.meaning().is_empty());
        }
        assert_eq!(Code::TmClaimed.severity(), Severity::Indeterminate);
        assert_eq!(Code::INonCanonical.severity(), Severity::Warning);
    }
}
