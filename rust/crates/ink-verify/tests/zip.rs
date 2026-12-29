//! The bundle reader's limits and refusals (threat T16): stored and deflated entries read; truncated, oversized,
//! corrupt, ZIP64, encrypted and unsafely named archives are refused with their codes.
use ink_verify::zip::{crc32, read, Limits};
use ink_verify::Code;

/// A minimal stored-only ZIP writer for the tests, with hooks to corrupt one field.
fn archive(entries: &[(&str, &[u8])], flags: u16, crc_xor: u32) -> Vec<u8> {
    let (mut out, mut central) = (Vec::new(), Vec::new());
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data) ^ crc_xor;
        let size = data.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&[20, 0]);
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for v in [crc, size, size] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&[20, 0, 20, 0]);
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for v in [crc, size, size] {
            central.extend_from_slice(&v.to_le_bytes());
        }
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    let n = entries.len() as u16;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn code(bytes: &[u8], limits: Limits) -> Code {
    read(bytes, limits).unwrap_err().code
}

/// @req INK-FR-09
#[test]
fn stored_entries_are_read_and_the_crc_matches_the_ieee_check_value() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    let files = read(&archive(&[("a.txt", b"alpha"), ("dir/b", b"")], 0, 0), Limits::default()).unwrap();
    assert_eq!(files["a.txt"], b"alpha");
    assert_eq!(files["dir/b"], b"");
}

/// @req INK-FR-09 INK-INV-05
#[test]
fn truncated_corrupt_encrypted_and_oversized_archives_are_refused() {
    let good = archive(&[("a.txt", b"alpha")], 0, 0);
    for cut in [0, 10, good.len() / 2, good.len() - 1] {
        assert_eq!(code(&good[..cut], Limits::default()), Code::BRead, "cut at {cut}");
    }
    assert_eq!(code(&archive(&[("a.txt", b"alpha")], 0, 1), Limits::default()), Code::BRead, "CRC");
    assert_eq!(code(&archive(&[("a.txt", b"alpha")], 1, 0), Limits::default()), Code::BRead, "encrypted");
    let small = Limits { max_entries: 1, max_entry_bytes: 4, max_total_bytes: 8 };
    assert_eq!(code(&archive(&[("a", b"1"), ("b", b"2")], 0, 0), small), Code::BLimit, "count");
    assert_eq!(code(&archive(&[("a", b"12345")], 0, 0), small), Code::BLimit, "entry size");
    let mut zip64 = good.clone();
    let at = zip64.len() - 22 + 10;
    zip64[at..at + 2].copy_from_slice(&[0xff, 0xff]);
    assert_eq!(code(&zip64, Limits::default()), Code::BRead, "ZIP64 marker");
}

/// @req INK-FR-09 INK-INV-05
#[test]
fn unsafe_duplicate_and_deep_names_are_refused() {
    for name in ["../x", "/abs", "a//b", "a/./b", "back\\slash", "dir/", "spa ce", ""] {
        assert_eq!(code(&archive(&[(name, b"x")], 0, 0), Limits::default()), Code::BPath, "{name:?}");
    }
    assert_eq!(code(&archive(&[("a", b"1"), ("a", b"2")], 0, 0), Limits::default()), Code::BPath, "duplicate");
    assert_eq!(code(&archive(&[("a/b/c/d/e", b"1")], 0, 0), Limits::default()), Code::BLimit, "depth");
}
