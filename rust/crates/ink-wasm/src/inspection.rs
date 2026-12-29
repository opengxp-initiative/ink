use std::collections::{BTreeMap, BTreeSet};

use ink_verify::{
    checks,
    format::{is_digest, values_at},
    records::{self, Place, Rec},
    report::Findings,
    zip::{self, Limits},
};
use serde::Serialize;
use serde_json::Value;

const PREVIEW_BYTES: usize = 16 * 1024;
const TOTAL_PREVIEW_BYTES: usize = 512 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    manifest_digest: String,
    manifest: Value,
    records: Vec<DisplayRecord>,
    previews: BTreeMap<String, Preview>,
}

#[derive(Serialize)]
struct DisplayRecord {
    digest: String,
    kind: &'static str,
    statement: Value,
}

#[derive(Serialize)]
struct Preview {
    text: String,
    truncated: bool,
}

/// Reuse the verifier's reader on the same bytes after a pass. Unlisted entries may generate only a warning,
/// so the signed manifest is the allow-list of records and content eligible for display.
pub fn inspect(bundle: &[u8], limits: Limits) -> Result<Evidence, String> {
    let files = zip::read(bundle, limits).map_err(|error| error.message)?;
    let manifest = read(&files, "manifest.dsse.json", Place::Manifest).ok_or("Cannot read the passing manifest.")?;
    let records: Vec<DisplayRecord> = listed_records(&manifest, &files, "policies", "policy/", Place::Policies)
        .chain(listed_records(&manifest, &files, "records", "records/", Place::Records))
        .collect();
    let previews = previews(&manifest, &files, &records);
    Ok(Evidence { manifest_digest: manifest.digest, manifest: manifest.statement, records, previews })
}

fn listed_records<'a>(
    manifest: &'a Rec,
    files: &'a BTreeMap<String, Vec<u8>>,
    list: &'a str,
    prefix: &'a str,
    place: Place,
) -> impl Iterator<Item = DisplayRecord> + 'a {
    let mut seen = BTreeSet::new();
    manifest.body()[list].as_array().into_iter().flatten().filter_map(move |item| {
        let path = item["path"].as_str()?.strip_prefix(prefix)?;
        let path = format!("{prefix}{path}");
        if !checks::in_layout(&path) || !seen.insert(path.clone()) {
            return None;
        }
        let record = read(files, &path, place)?;
        (item["digest"].as_str() == Some(&record.digest)).then_some(DisplayRecord {
            digest: record.digest,
            kind: record.predicate,
            statement: record.statement,
        })
    })
}

fn read(files: &BTreeMap<String, Vec<u8>>, path: &str, place: Place) -> Option<Rec> {
    records::read(path, files.get(path)?, place, &mut Findings::default())
}

fn previews(manifest: &Rec, files: &BTreeMap<String, Vec<u8>>, records: &[DisplayRecord]) -> BTreeMap<String, Preview> {
    let mut requested = BTreeSet::new();
    for record in records {
        let members: &[&str] = match record.kind {
            "change-record" => &["requirements.*.digest"],
            "requirement-verification" => &["requirement.digest", "tests.*.log"],
            "check-receipt" => &["outputs.stdout", "outputs.stderr"],
            "periodic-review" => &["findings.*.text"],
            _ => continue,
        };
        for member in members {
            requested.extend(values_at(&record.statement["predicate"], member));
        }
    }

    let mut remaining = TOTAL_PREVIEW_BYTES;
    let mut previews = BTreeMap::new();
    for item in manifest.body()["contents"].as_array().into_iter().flatten() {
        let Some(digest) = item["digest"].as_str().filter(|digest| is_digest(digest)) else { continue };
        if remaining == 0 {
            break;
        }
        let path = format!("content/sha256-{}", &digest[7..]);
        if item["path"].as_str() != Some(&path) || !requested.remove(digest) {
            continue;
        }
        let Some(bytes) = files.get(&path) else { continue };
        let Ok(text) = std::str::from_utf8(bytes) else { continue };
        if text.contains('\0') {
            continue;
        }
        let mut length = text.len().min(remaining.min(PREVIEW_BYTES));
        while !text.is_char_boundary(length) {
            length -= 1;
        }
        remaining -= length;
        previews
            .insert(digest.to_string(), Preview { text: text[..length].to_string(), truncated: length < text.len() });
    }
    previews
}
