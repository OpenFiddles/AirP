use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct ValidatedMeta {
    pub name: String,
    pub version: String,
    pub release: u64,
    pub arch: Value,
    pub license: String,
    pub maintainer: String,
    pub homepage: String,
    pub description: String,
    pub icon: String,
    pub requires: Value,
    /// Normalized format-3 view (format, permissions, protected, compat,
    /// rollback, signature presence). Format-2 manifests get defaults.
    pub format3: crate::format3::Format3,
}

pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    chars
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '+' | '-'))
}

pub fn valid_version(version: &str) -> bool {
    let mut chars = version.chars();
    match chars.next() {
        Some(c) if c.is_ascii_digit() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
}

fn value_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string().trim_matches('"').to_string(),
    }
}

pub fn field_str(meta: &Map<String, Value>, key: &str) -> String {
    meta.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

pub fn field_u64(meta: &Map<String, Value>, key: &str, default: u64) -> u64 {
    match meta.get(key) {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(default),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(default),
        _ => default,
    }
}

pub fn validate_meta_object(meta: &Map<String, Value>) -> Result<ValidatedMeta, String> {
    let name = value_text(meta.get("name")).trim().to_lowercase();
    if !valid_name(&name) {
        return Err(format!(
            "package.json: bad or missing package name {:?}",
            name
        ));
    }
    let version = value_text(meta.get("version")).trim().to_string();
    if !valid_version(&version) {
        return Err(format!(
            "package.json: bad or missing version {:?}",
            version
        ));
    }
    let release = field_u64(meta, "release", 1);
    let requires = match meta.get("requires") {
        Some(v) if !v.is_null() => v.clone(),
        _ => Value::Object(Map::new()),
    };
    // Validate/normalize the format-3 fields on a copy; the caller's map
    // is left untouched (build_airp stamps the normalized form).
    let mut normalized = meta.clone();
    let format3 = crate::format3::normalize_format3(&mut normalized, &version)?;
    let arch = normalized
        .get("arch")
        .cloned()
        .unwrap_or_else(|| Value::Array(vec![Value::String("any".to_string())]));
    Ok(ValidatedMeta {
        name,
        version,
        release,
        arch,
        license: field_str(meta, "license"),
        maintainer: field_str(meta, "maintainer"),
        homepage: field_str(meta, "homepage"),
        description: field_str(meta, "description"),
        icon: field_str(meta, "icon"),
        requires,
        format3,
    })
}

pub fn read_meta_file(path: &Path) -> Result<Map<String, Value>, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "{}: {} (run `airp init` to scaffold one)",
                path.display(),
                e
            ));
        }
        Err(e) => return Err(format!("{}: {}", path.display(), e)),
    };
    let value: Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {}", path.display(), e))?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(format!(
            "{}: package.json: metadata is not an object",
            path.display()
        )),
    }
}

pub fn write_meta_file(path: &Path, meta: &Map<String, Value>) -> Result<(), String> {
    let mut text =
        serde_json::to_string_pretty(&Value::Object(meta.clone())).map_err(|e| e.to_string())?;
    text.push('\n');
    fs::write(path, text).map_err(|e| format!("{}: {}", path.display(), e))
}

pub fn write_value_file(path: &Path, value: &Value) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    text.push('\n');
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
        }
    }
    fs::write(path, text).map_err(|e| format!("{}: {}", path.display(), e))
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex(&hasher.finalize())
}

/// SHA-256 over sorted relative path + NUL + file bytes (the index tree hash).
pub fn tree_hash(files: &[(String, Vec<u8>)]) -> String {
    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (rel, data) in sorted {
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        hasher.update(data);
    }
    hex(&hasher.finalize())
}

#[derive(Clone, Debug)]
pub struct PayloadFile {
    pub rel: String,
    pub archive_name: String,
    pub mode: u32,
    pub data: Vec<u8>,
    pub symlink_target: Option<String>,
}

/// Refuse symlink targets that are empty, absolute, or escape the package tree.
pub fn validate_symlink_target(rel: &str, target: &str) -> Result<(), String> {
    if target.is_empty() || target.contains('\0') {
        return Err(format!(
            "refusing symlink {}: empty or invalid target",
            rel
        ));
    }
    if target.starts_with('/') || target.starts_with('\\') {
        return Err(format!(
            "refusing symlink {}: absolute target '{}'",
            rel, target
        ));
    }
    let mut parts: Vec<&str> = rel.split('/').collect();
    parts.pop();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(format!(
                        "refusing symlink {}: target '{}' escapes payload root",
                        rel, target
                    ));
                }
            }
            p => parts.push(p),
        }
    }
    Ok(())
}

pub fn collect_payload(folder: &Path, name: &str) -> Result<Vec<PayloadFile>, String> {
    let root = folder.join("files");
    if !root.is_dir() {
        return Err(format!(
            "{}: no files/ payload tree (files/bin/<name> etc.)",
            name
        ));
    }
    let mut files = Vec::new();
    walk_payload(&root, &root, &mut files)?;
    if files.is_empty() {
        return Err(format!("{}: files/ payload is empty", name));
    }
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(files)
}

fn walk_payload(root: &Path, dir: &Path, out: &mut Vec<PayloadFile>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {}", dir.display(), e))?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {}", path.display(), e))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let rel_path = path.strip_prefix(root).map_err(|e| e.to_string())?;
            let rel = rel_path
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let target = fs::read_link(&path)
                .map_err(|e| format!("{}: {}", path.display(), e))?
                .to_string_lossy()
                .to_string();
            validate_symlink_target(&rel, &target)?;
            out.push(PayloadFile {
                archive_name: format!("files/{}", rel),
                rel,
                mode: 0o777,
                data: target.as_bytes().to_vec(),
                symlink_target: Some(target),
            });
        } else if ft.is_dir() {
            walk_payload(root, &path, out)?;
        } else if ft.is_file() {
            let rel_path = path.strip_prefix(root).map_err(|e| e.to_string())?;
            let rel = rel_path
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let data = fs::read(&path).map_err(|e| format!("{}: {}", path.display(), e))?;
            out.push(PayloadFile {
                archive_name: format!("files/{}", rel),
                rel,
                mode: unix_mode(&meta),
                data,
                symlink_target: None,
            });
        } else {
            return Err(format!(
                "refusing non-regular file in payload: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

pub fn tree_hash_folder(folder: &Path) -> Result<String, String> {
    let mut files = Vec::new();
    collect_folder_files(folder, folder, &mut files)?;
    Ok(tree_hash(&files))
}

fn collect_folder_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {}", dir.display(), e))?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_folder_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel_path = path.strip_prefix(root).map_err(|e| e.to_string())?;
            let rel = rel_path
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let data = fs::read(&path).map_err(|e| format!("{}: {}", path.display(), e))?;
            out.push((rel, data));
        }
    }
    Ok(())
}

pub fn unix_mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o644
    }
}

pub fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(mode & 0o777);
        fs::set_permissions(path, perms).map_err(|e| format!("{}: {}", path.display(), e))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

pub fn file_mode(path: &Path) -> u32 {
    match fs::symlink_metadata(path) {
        Ok(m) => unix_mode(&m),
        Err(_) => 0o644,
    }
}

/// SHA-256 over the regular payload files only. Symlinks are validated and
/// recorded in the archive, but the tree hash matches AirCake's, which hashes
/// regular files only.
pub fn payload_hash(files: &[PayloadFile]) -> String {
    let pairs: Vec<(String, Vec<u8>)> = files
        .iter()
        .filter(|p| p.symlink_target.is_none())
        .map(|p| (p.rel.clone(), p.data.clone()))
        .collect();
    tree_hash(&pairs)
}
