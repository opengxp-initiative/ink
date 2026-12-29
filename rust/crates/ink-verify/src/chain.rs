//! Trails (spec/ink-format.md section 10.8, check `chains`): each issuer's records form a hash chain in which
//! `trail.prev` is the digest of the previous stored envelope and `trail.seq` its position. A bundle may hold a
//! contiguous segment of a trail; inside it there must be no fork, no gap, no broken link and no step back in time.
use std::collections::BTreeMap;

use crate::codes::Code;
use crate::format::GENESIS;
use crate::records::Rec;
use crate::report::Findings;

/// Records by trail name and sequence number; several records at one position are a fork.
pub type Trails<'a> = BTreeMap<String, BTreeMap<u64, Vec<&'a Rec>>>;

pub fn trails(recs: &[Rec]) -> Trails<'_> {
    let mut out: Trails = BTreeMap::new();
    for rec in recs {
        if let Some(trail) = &rec.header.trail {
            out.entry(trail.name.clone()).or_default().entry(trail.seq).or_default().push(rec);
        }
    }
    out
}

pub fn check(trails: &Trails, findings: &mut Findings) {
    for (name, positions) in trails {
        let mut previous: Option<(u64, &Rec)> = None;
        for (&seq, recs) in positions {
            if recs.len() > 1 {
                let paths: Vec<&str> = recs.iter().map(|r| r.path.as_str()).collect();
                findings.add(
                    Code::ChFork,
                    None,
                    format!("trail {name} has {} records at seq {seq}: {}", recs.len(), paths.join(", ")),
                );
            }
            let rec = recs[0];
            let prev = &rec.header.trail.as_ref().expect("grouped by trail").prev;
            match previous {
                None if seq == 1 && prev != GENESIS => {
                    findings.add(
                        Code::ChGap,
                        Some(&rec.path),
                        format!("trail {name} seq 1 must link to the genesis digest"),
                    );
                }
                None => {}
                Some((last, _)) if seq != last + 1 => {
                    findings.add(Code::ChGap, None, format!("trail {name} jumps from seq {last} to {seq}"));
                }
                Some((_, before)) => {
                    if prev != &before.digest {
                        findings.add(
                            Code::ChGap,
                            Some(&rec.path),
                            format!("trail {name} seq {seq} does not link to seq {}", seq - 1),
                        );
                    }
                    if rec.header.issued_at < before.header.issued_at {
                        findings.add(
                            Code::TmOrder,
                            Some(&rec.path),
                            format!("trail {name} seq {seq} claims a time before seq {}", seq - 1),
                        );
                    }
                }
            }
            previous = Some((seq, rec));
        }
    }
}

/// `name seq a-b` for the report.
pub fn describe(trails: &Trails) -> Vec<String> {
    trails
        .iter()
        .map(|(name, positions)| {
            let first = positions.keys().next().copied().unwrap_or(0);
            let last = positions.keys().next_back().copied().unwrap_or(0);
            format!("{name} seq {first}-{last}")
        })
        .collect()
}
