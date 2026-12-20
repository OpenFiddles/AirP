use crate::meta::{
    sha256_bytes, tree_hash, unix_mode, validate_meta_object, validate_symlink_target,
    PayloadFile, ValidatedMeta,
};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use zip::read::ZipArchive;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

pub const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_PACKAGE_FILES: usize = 10000;

pub struct Built {
    pub out: PathBuf,
    pub size: u64,
    pub file_sha: String,
    pub name: String,
    pub version: String,
    pub payload_count: usize,
    pub symlink_count: usize,
    pub payload_sha: String,
    pub protected: bool,
    /// Signing key id when the archive was signed, else None.
    pub signed_key_id: Option<String>,
}

pub fn build_airp(
    folder: &Path,
    meta: &Map<String, Value>,
    validated: &ValidatedMeta,
    payload: &[PayloadFile],
    out: &Path,
    sign_key: Option<&Path>,
) -> Result<Built, String> {
    let payload_sha = crate::meta::payload_hash(payload);
    let mut stamped = meta.clone();
    // Stamp the normalized format-3 fields (default-deny permissions etc.)
    // so the archive manifest is explicit even for format-2 sources.
    let format3 = crate::format3::normalize_format3(&mut stamped, &validated.version)?;
    stamped.insert("sha256".to_string(), Value::String(payload_sha.clone()));
    // A signature in the source folder covers the source manifest, not
    // this stamped archive manifest, so it is never carried over: the
    // archive is signed fresh below or shipped unsigned.
    stamped.remove("signature");
    if sign_key.is_some() || format3.protected {
        // Signing and protected packages are format-3 features.
        stamped.insert("format".to_string(), Value::from(3));
    }
    let signed_key_id = match sign_key {
        Some(key_path) => {
            let key = crate::format3::load_signing_key(key_path)?;
            Some(crate::format3::sign_meta(&mut stamped, &key))
        }
        None if format3.protected => {
            return Err(format!(
                "{} is a protected (system) package and must be signed; build with `airp make --sign-key <secret.key>` (make a key with `aircake keygen`)",
                validated.name
            ));
        }
        None => None,
    };
    let mut pkg_text =
        serde_json::to_string_pretty(&Value::Object(stamped)).map_err(|e| e.to_string())?;
    pkg_text.push('\n');

    let file = File::create(out).map_err(|e| format!("{}: {}", out.display(), e))?;
    let mut writer = ZipWriter::new(std::io::BufWriter::new(file));
    let base = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(DateTime::default());

    writer
        .start_file("package.json", base.unix_permissions(0o644))
        .map_err(|e| e.to_string())?;
    writer
        .write_all(pkg_text.as_bytes())
        .map_err(|e| e.to_string())?;

    for item in payload {
        if let Some(target) = &item.symlink_target {
            writer
                .add_symlink(
                    item.archive_name.as_str(),
                    target.as_str(),
                    base.unix_permissions(0o777),
                )
                .map_err(|e| e.to_string())?;
            continue;
        }
        let mode = if item.mode == 0 {
            0o644
        } else {
            item.mode & 0o777
        };
        writer
            .start_file(item.archive_name.as_str(), base.unix_permissions(mode))
            .map_err(|e| e.to_string())?;
        writer.write_all(&item.data).map_err(|e| e.to_string())?;
    }

    let icon = validated.icon.trim();
    if !icon.is_empty() {
        let icon_path = folder.join(icon);
        if icon_path.is_file() {
            let data =
                fs::read(&icon_path).map_err(|e| format!("{}: {}", icon_path.display(), e))?;
            let mode = unix_mode(
                &fs::symlink_metadata(&icon_path)
                    .map_err(|e| format!("{}: {}", icon_path.display(), e))?,
            );
            let name = icon.trim_start_matches("./");
            writer
                .start_file(
                    name,
                    base.unix_permissions(if mode == 0 { 0o644 } else { mode & 0o777 }),
                )
                .map_err(|e| e.to_string())?;
            writer.write_all(&data).map_err(|e| e.to_string())?;
        }
    }

    let mut buf = writer.finish().map_err(|e| e.to_string())?;
    buf.flush()
        .map_err(|e| format!("{}: {}", out.display(), e))?;

    let bytes = fs::read(out).map_err(|e| format!("{}: {}", out.display(), e))?;
    let symlink_count = payload.iter().filter(|p| p.symlink_target.is_some()).count();
    Ok(Built {
        out: out.to_path_buf(),
        size: bytes.len() as u64,
        file_sha: sha256_bytes(&bytes),
        name: validated.name.clone(),
        version: validated.version.clone(),
        payload_count: payload.len() - symlink_count,
        symlink_count,
        payload_sha,
        protected: format3.protected,
        signed_key_id,
    })
}

pub struct ArchiveEntry {
    pub index: usize,
    pub name: String,
    pub norm: String,
    pub size: u64,
    pub is_symlink: bool,
}

pub struct LoadedArchive {
    pub path: String,
    pub data: Vec<u8>,
    pub meta: Map<String, Value>,
    pub validated: ValidatedMeta,
    pub entries: Vec<ArchiveEntry>,
    pub payload: Vec<(String, usize, u64, bool)>,
}

pub struct VerifyOutcome {
    pub name: String,
    pub version: String,
    pub payload_count: usize,
    pub symlink_count: usize,
    pub hash_recorded: bool,
    pub protected: bool,
    /// Signing key id when a signature was present and verified.
    pub signed_key_id: Option<String>,
}

impl VerifyOutcome {
    pub fn line(&self) -> String {
        let status = if self.hash_recorded {
            "payload hash verified"
        } else {
            "no payload hash recorded"
        };
        let signature = match &self.signed_key_id {
            Some(key_id) if !key_id.is_empty() => {
                format!(", signature verified (key {})", key_id)
            }
            Some(_) => ", signature verified".to_string(),
            None => ", unsigned".to_string(),
        };
        let protected = if self.protected { ", protected" } else { "" };
        format!(
            "{} {}: ok ({} payload file(s), {} symlink(s), {}{}{})",
            self.name,
            self.version,
            self.payload_count,
            self.symlink_count,
            status,
            signature,
            protected
        )
    }
}

fn normalize_path(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return None;
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let mut parts = Vec::new();
    for part in name.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        parts.push(part);
    }
    Some(parts.join("/"))
}

fn find_eocd(path: &str, data: &[u8]) -> Result<usize, String> {
    if data.len() < 22 {
        return Err(format!(
            "{}: not a .airp package (too small to be a zip archive)",
            path
        ));
    }
    let min = data.len().saturating_sub(65557);
    let mut trailing: Option<usize> = None;
    let mut i = data.len() - 4;
    loop {
        if &data[i..i + 4] == b"PK\x05\x06" && i + 22 <= data.len() {
            let comment_len = u16::from_le_bytes([data[i + 20], data[i + 21]]) as usize;
            let end = i + 22 + comment_len;
            if end == data.len() {
                return Ok(i);
            }
            if end < data.len() && trailing.is_none() {
                trailing = Some(data.len() - end);
            }
        }
        if i <= min || i == 0 {
            break;
        }
        i -= 1;
    }
    if let Some(extra) = trailing {
        return Err(format!(
            "{}: trailing garbage after zip archive ({} extra byte(s)); refusing",
            path, extra
        ));
    }
    Err(format!(
        "{}: not a .airp package (no zip end-of-central-directory)",
        path
    ))
}

fn central_directory_info(data: &[u8], eocd: usize) -> (u64, u64, u64) {
    let entries16 = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as u64;
    let size32 = u32::from_le_bytes([
        data[eocd + 12],
        data[eocd + 13],
        data[eocd + 14],
        data[eocd + 15],
    ]) as u64;
    let offset32 = u32::from_le_bytes([
        data[eocd + 16],
        data[eocd + 17],
        data[eocd + 18],
        data[eocd + 19],
    ]) as u64;
    if (entries16 == 0xffff || size32 == 0xffff_ffff || offset32 == 0xffff_ffff)
        && eocd >= 20
        && &data[eocd - 20..eocd - 16] == b"PK\x06\x07"
    {
        let z64 =
            u64::from_le_bytes(data[eocd - 12..eocd - 4].try_into().unwrap_or([0u8; 8])) as usize;
        if z64 + 56 <= data.len() && &data[z64..z64 + 4] == b"PK\x06\x06" {
            let entries = u64::from_le_bytes(data[z64 + 32..z64 + 40].try_into().unwrap());
            let size = u64::from_le_bytes(data[z64 + 40..z64 + 48].try_into().unwrap());
            let offset = u64::from_le_bytes(data[z64 + 48..z64 + 56].try_into().unwrap());
            return (entries, size, offset);
        }
    }
    (entries16, size32, offset32)
}

/// Scan the central directory before ZipArchive de-duplicates names, so that
/// duplicate entries, unsafe paths, special files and cap violations are all
/// refused.
fn precheck_central_directory(path: &str, data: &[u8], eocd: usize) -> Result<(), String> {
    let (entries, _cd_size, cd_offset) = central_directory_info(data, eocd);
    let mut pos = cd_offset as usize;
    let mut seen: HashSet<String> = HashSet::new();
    let mut count = 0usize;
    let mut total = 0u64;
    for _ in 0..entries {
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let size = u32::from_le_bytes([
            data[pos + 24],
            data[pos + 25],
            data[pos + 26],
            data[pos + 27],
        ]) as u64;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let external = u32::from_le_bytes([
            data[pos + 38],
            data[pos + 39],
            data[pos + 40],
            data[pos + 41],
        ]);
        let name_end = pos + 46 + name_len;
        if name_end > data.len() {
            break;
        }
        let raw_name = String::from_utf8_lossy(&data[pos + 46..name_end]).to_string();
        let next = name_end + extra_len + comment_len;
        if next > data.len() {
            break;
        }
        pos = next;

        let norm = normalize_path(&raw_name)
            .ok_or_else(|| format!("unsafe path in archive: {}", raw_name))?;
        let mode = external >> 16;
        let kind = mode & 0o170000;
        if kind != 0 && kind != 0o100000 && kind != 0o040000 && kind != 0o120000 {
            return Err(format!(
                "refusing non-regular file in archive: {} (devices and fifos are not allowed)",
                raw_name
            ));
        }
        let is_dir = raw_name.ends_with('/') || kind == 0o040000 || norm.is_empty();
        if is_dir {
            continue;
        }
        if !seen.insert(norm) {
            return Err(format!("duplicate file in archive: {}", raw_name));
        }
        count += 1;
        total = total.saturating_add(size);
        if count > MAX_PACKAGE_FILES || total > MAX_PACKAGE_BYTES {
            return Err("package archive is too large to unpack safely".to_string());
        }
    }
    let _ = path;
    Ok(())
}

fn read_index_entry(data: &[u8], index: usize, path: &str) -> Result<Vec<u8>, String> {
    let mut archive = ZipArchive::new(Cursor::new(data))
        .map_err(|_| format!("{} is not a .airp package (not a zip archive)", path))?;
    let mut entry = archive
        .by_index(index)
        .map_err(|e| format!("{}: {}", path, e))?;
    let mut buf = Vec::new();
    entry
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {}", path, e))?;
    Ok(buf)
}

impl LoadedArchive {
    pub fn read_entry(&self, index: usize) -> Result<Vec<u8>, String> {
        read_index_entry(&self.data, index, &self.path)
    }

    pub fn verify_payload(&self) -> Result<VerifyOutcome, String> {
        if self.payload.is_empty() {
            return Err(format!(
                "{}: no files/ payload in archive",
                self.validated.name
            ));
        }
        let mut files = Vec::with_capacity(self.payload.len());
        let mut symlink_count = 0usize;
        for (rel, index, _, is_symlink) in &self.payload {
            let bytes = self.read_entry(*index)?;
            if *is_symlink {
                let target = String::from_utf8(bytes).map_err(|_| {
                    format!(
                        "{}: symlink {} has a non-UTF-8 target",
                        self.validated.name, rel
                    )
                })?;
                validate_symlink_target(rel, &target)?;
                symlink_count += 1;
            } else {
                files.push((rel.clone(), bytes));
            }
        }
        let actual = tree_hash(&files);
        let recorded = self
            .meta
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let hash_recorded = !recorded.is_empty();
        if hash_recorded && recorded != actual {
            let says: String = recorded.chars().take(12).collect();
            let holds: String = actual.chars().take(12).collect();
            return Err(format!(
                "{}: payload hash mismatch (package.json says {}…, archive holds {}…)",
                self.validated.name, says, holds
            ));
        }
        // Signature: verified whenever present; required for protected
        // (system) packages. The signature covers the manifest including
        // the payload hash, so it also binds the payload.
        let signed_key_id = crate::format3::verify_signature(&self.meta)
            .map_err(|e| format!("{}: {}", self.validated.name, e))?;
        if self.validated.format3.protected && signed_key_id.is_none() {
            return Err(format!(
                "{}: protected (system) package is unsigned; refusing (build it with `airp make --sign-key <secret.key>`)",
                self.validated.name
            ));
        }
        Ok(VerifyOutcome {
            name: self.validated.name.clone(),
            version: self.validated.version.clone(),
            payload_count: files.len(),
            symlink_count,
            hash_recorded,
            protected: self.validated.format3.protected,
            signed_key_id,
        })
    }
}

pub fn load_archive(path: &str) -> Result<LoadedArchive, String> {
    let data = fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let eocd = find_eocd(path, &data)?;
    precheck_central_directory(path, &data, eocd)?;
    let mut archive = ZipArchive::new(Cursor::new(data.as_slice()))
        .map_err(|_| format!("{} is not a .airp package (not a zip archive)", path))?;

    let mut entries = Vec::new();
    let mut payload = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut count = 0usize;
    let mut total = 0u64;
    let mut pkg_index: Option<usize> = None;

    for index in 0..archive.len() {
        let file = archive
            .by_index(index)
            .map_err(|e| format!("{}: {}", path, e))?;
        let raw_name = file.name().to_string();
        let mode = file.unix_mode().unwrap_or(0);
        let size = file.size();
        let kind = mode & 0o170000;

        let norm = normalize_path(&raw_name)
            .ok_or_else(|| format!("unsafe path in archive: {}", raw_name))?;

        if kind != 0 && kind != 0o100000 && kind != 0o040000 && kind != 0o120000 {
            return Err(format!(
                "refusing non-regular file in archive: {} (devices and fifos are not allowed)",
                raw_name
            ));
        }

        let is_dir = raw_name.ends_with('/') || kind == 0o040000 || norm.is_empty();
        if is_dir {
            continue;
        }
        if !seen.insert(norm.clone()) {
            return Err(format!("duplicate file in archive: {}", raw_name));
        }
        count += 1;
        total = total.saturating_add(size);
        if count > MAX_PACKAGE_FILES || total > MAX_PACKAGE_BYTES {
            return Err("package archive is too large to unpack safely".to_string());
        }

        let is_symlink = kind == 0o120000;
        entries.push(ArchiveEntry {
            index,
            name: raw_name.clone(),
            norm: norm.clone(),
            size,
            is_symlink,
        });
        if norm == "package.json" {
            pkg_index = Some(index);
        }
        if let Some(rel) = norm.strip_prefix("files/") {
            if !rel.is_empty() {
                payload.push((rel.to_string(), index, size, is_symlink));
            }
        }
    }

    let pkg_index = pkg_index.ok_or_else(|| {
        format!(
            "{} is not a .airp package (no package.json at its root)",
            path
        )
    })?;
    let pkg_bytes = read_index_entry(&data, pkg_index, path)?;
    let pkg_text =
        String::from_utf8(pkg_bytes).map_err(|_| "package.json: invalid UTF-8".to_string())?;
    let value: Value =
        serde_json::from_str(&pkg_text).map_err(|e| format!("package.json: {}", e))?;
    let meta = match value {
        Value::Object(map) => map,
        _ => return Err("package.json: metadata is not an object".to_string()),
    };
    let validated = validate_meta_object(&meta)?;

    Ok(LoadedArchive {
        path: path.to_string(),
        data,
        meta,
        validated,
        entries,
        payload,
    })
}

pub fn verify_path(path: &str) -> Result<VerifyOutcome, String> {
    let archive = load_archive(path)?;
    archive.verify_payload()
}
