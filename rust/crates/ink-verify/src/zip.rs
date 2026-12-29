//! A small, strict ZIP reader for `.ink` bundles (spec/ink-format.md section 6.2; threat T16).
//!
//! In-house rather than the `zip` crate: that crate's non-optional dependencies (`getrandom`, `nix`, `libc`) do not
//! build for `wasm32-unknown-unknown` without extra configuration and widen the trusted dependency set. This reader
//! supports exactly what a bundle needs: one disk, no ZIP64, no encryption, methods 0 (stored) and 8 (deflate,
//! via `miniz_oxide`), CRC-32 and size checks, and hard limits on entry count, entry size and total size.
use std::collections::BTreeMap;

use crate::codes::Code;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_entries: usize,
    pub max_entry_bytes: usize,
    pub max_total_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_entries: 20_000, max_entry_bytes: 64 << 20, max_total_bytes: 512 << 20 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipError {
    pub code: Code,
    pub message: String,
}

fn err<T>(code: Code, message: impl Into<String>) -> Result<T, ZipError> {
    Err(ZipError { code, message: message.into() })
}

const EOCD: u32 = 0x0605_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;

/// Every entry by name, uncompressed. Fails on the first structural problem: a bundle is read whole or not at all.
pub fn read(data: &[u8], limits: Limits) -> Result<BTreeMap<String, Vec<u8>>, ZipError> {
    let eocd = find_eocd(data)?;
    if u16_at(data, eocd + 4)? != 0 || u16_at(data, eocd + 6)? != 0 {
        return err(Code::BRead, "multi-disk archives are not supported");
    }
    let count = usize::from(u16_at(data, eocd + 10)?);
    let cd_size = u32_at(data, eocd + 12)? as usize;
    let cd_offset = u32_at(data, eocd + 16)? as usize;
    if count == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        return err(Code::BRead, "ZIP64 archives are not supported");
    }
    if count > limits.max_entries {
        return err(Code::BLimit, format!("{count} entries exceed the limit of {}", limits.max_entries));
    }
    if cd_offset.checked_add(cd_size).is_none_or(|end| end > eocd) {
        return err(Code::BRead, "central directory lies outside the archive");
    }
    let mut entries = BTreeMap::new();
    let mut total = 0usize;
    let mut at = cd_offset;
    for _ in 0..count {
        let (name, bytes, next) = read_entry(data, at, limits)?;
        total = total.saturating_add(bytes.len());
        if total > limits.max_total_bytes {
            return err(Code::BLimit, format!("uncompressed size exceeds {} bytes", limits.max_total_bytes));
        }
        check_name(&name)?;
        if entries.insert(name.clone(), bytes).is_some() {
            return err(Code::BPath, format!("duplicate entry {name}"));
        }
        at = next;
    }
    if at != cd_offset + cd_size {
        return err(Code::BRead, "central directory size does not match its entries");
    }
    Ok(entries)
}

/// One central-directory record at `at`: the entry's name, its uncompressed bytes, and the next record's offset.
fn read_entry(data: &[u8], at: usize, limits: Limits) -> Result<(String, Vec<u8>, usize), ZipError> {
    if u32_at(data, at)? != CENTRAL {
        return err(Code::BRead, "bad central directory signature");
    }
    let flags = u16_at(data, at + 8)?;
    let method = u16_at(data, at + 10)?;
    let crc = u32_at(data, at + 16)?;
    let compressed = u32_at(data, at + 20)? as usize;
    let size = u32_at(data, at + 24)? as usize;
    let name_len = usize::from(u16_at(data, at + 28)?);
    let extra_len = usize::from(u16_at(data, at + 30)?);
    let comment_len = usize::from(u16_at(data, at + 32)?);
    let local = u32_at(data, at + 42)? as usize;
    let name_bytes = slice(data, at + 46, name_len)?;
    let name = String::from_utf8(name_bytes.to_vec()).or_else(|_| err(Code::BPath, "entry name is not UTF-8"))?;
    if flags & 0x0001 != 0 {
        return err(Code::BRead, format!("{name}: encrypted entries are not supported"));
    }
    if size > limits.max_entry_bytes {
        return err(Code::BLimit, format!("{name}: {size} bytes exceed the entry limit"));
    }
    let raw = local_data(data, local, name_bytes, compressed)?;
    let bytes = match method {
        0 if compressed == size => raw.to_vec(),
        0 => return err(Code::BRead, format!("{name}: stored entry sizes differ")),
        8 => miniz_oxide::inflate::decompress_to_vec_with_limit(raw, size)
            .or_else(|_| err(Code::BRead, format!("{name}: deflate data is corrupt or too large")))?,
        other => return err(Code::BRead, format!("{name}: compression method {other} is not supported")),
    };
    if bytes.len() != size || crc32(&bytes) != crc {
        return err(Code::BRead, format!("{name}: size or CRC-32 does not match"));
    }
    Ok((name, bytes, at + 46 + name_len + extra_len + comment_len))
}

/// The compressed data of the entry whose local header is at `at`; the local name must equal the central one.
fn local_data<'a>(data: &'a [u8], at: usize, name: &[u8], compressed: usize) -> Result<&'a [u8], ZipError> {
    if u32_at(data, at)? != LOCAL {
        return err(Code::BRead, "bad local header signature");
    }
    let name_len = usize::from(u16_at(data, at + 26)?);
    let extra_len = usize::from(u16_at(data, at + 28)?);
    if slice(data, at + 30, name_len)? != name {
        return err(Code::BPath, "local and central entry names differ");
    }
    slice(data, at + 30 + name_len + extra_len, compressed)
}

/// Bundle names: relative, `/`-separated, printable ASCII, no empty, `.` or `..` segment, no directories.
fn check_name(name: &str) -> Result<(), ZipError> {
    let printable = name.bytes().all(|b| (0x21..0x7f).contains(&b) && b != b'\\');
    let segments_ok = name.split('/').all(|s| !s.is_empty() && s != "." && s != "..");
    if name.is_empty() || name.len() > 255 || !printable || !segments_ok {
        return err(Code::BPath, format!("unsafe entry name {name:?}"));
    }
    if name.split('/').count() > 4 {
        return err(Code::BLimit, format!("{name}: nested too deep"));
    }
    Ok(())
}

/// The end-of-central-directory record, searched backwards over the maximum comment length.
fn find_eocd(data: &[u8]) -> Result<usize, ZipError> {
    if data.len() < 22 {
        return err(Code::BRead, "too short to be a ZIP archive");
    }
    let lowest = data.len().saturating_sub(22 + 0xFFFF);
    (lowest..=data.len() - 22)
        .rev()
        .find(|&at| u32_at(data, at) == Ok(EOCD))
        .map_or_else(|| err(Code::BRead, "no end of central directory: truncated or not a ZIP"), Ok)
}

fn slice(data: &[u8], at: usize, len: usize) -> Result<&[u8], ZipError> {
    at.checked_add(len)
        .and_then(|end| data.get(at..end))
        .map_or_else(|| err(Code::BRead, "entry runs past the end of the archive"), Ok)
}

fn u16_at(data: &[u8], at: usize) -> Result<u16, ZipError> {
    slice(data, at, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Result<u32, ZipError> {
    slice(data, at, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320), the checksum ZIP stores.
pub fn crc32(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
                k += 1;
            }
            table[i] = c;
            i += 1;
        }
        table
    };
    !bytes.iter().fold(!0u32, |c, &b| TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8))
}
