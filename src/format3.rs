//! Format-3 `.airp` manifest additions, backward-compatible with format 2.
//!
//! Format 3 adds these optional `package.json` fields (format-2 packages
//! without them keep working and get the same default-deny defaults):
//!
//! - `permissions`: sandbox manifest. Default-deny: an absent field means
//!   no filesystem scopes, no network, no devices.
//!   `{ "filesystem": {"read": [scope...], "write": [scope...]},
//!      "network": "none"|"client"|"server"|"full",
//!      "devices": ["audio"|"camera"|...] }`
//!   A filesystem scope is a named scope (`home`, `documents`, ...) or a
//!   path scope (`~/Pictures`, `/usr/share/fonts`). Write scopes into
//!   system directories are refused.
//! - `protected`: boolean system-app flag (`system_app` is an accepted
//!   alias). Protected packages must be signed; AirCake refuses to remove
//!   them without an explicit override.
//! - `arch`: validated against the known architecture list.
//! - `compat`: `{ "targets": ["native"|"windows"|"macos"|"android"|...],
//!   "runtimes": ["native"|"wine"|"art"|...], "min_os": "x.y.z" }`.
//! - `signature`: Ed25519 signature over the canonical manifest (see
//!   [`signature_payload`]). The signing key is a minisign unencrypted
//!   secret key, the same format AirCake uses for index signing
//!   (`aircake keygen`). The public key travels in the manifest, so the
//!   signature proves integrity; trust anchoring is AirCake's job (it
//!   checks the key against its trusted keys for protected packages).
//! - `rollback`: `{ "previous_version": "x.y.z",
//!   "previous_sha256": "<64 hex>" }` — pointer to the previous release.
//! - `critical`: list of field names a reader must understand. A reader
//!   that does not know a listed field must refuse the package.

use base64::Engine;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::Path;

pub const MAX_FORMAT: u64 = 3;

pub const KNOWN_FIELDS: &[&str] = &[
    "arch", "compat", "conffiles", "conflicts", "critical", "description",
    "format", "groups", "hardware", "homepage", "hooks", "icon", "kind",
    "license", "maintainer", "name", "path", "permissions", "protected",
    "provides", "release", "requires", "rollback", "scope", "sha256",
    "signature", "size", "source", "system_app", "triggers", "url",
    "users", "version",
];

pub const KNOWN_ARCH: &[&str] = &[
    "any", "x86_64", "aarch64", "arm", "armv6", "armv7", "i386", "i686",
    "riscv64", "loongarch64",
];

pub const NAMED_SCOPES: &[&str] = &[
    "home", "documents", "downloads", "pictures", "music", "videos",
    "config", "cache", "data", "tmp", "removable-media",
];

pub const KNOWN_DEVICES: &[&str] = &[
    "audio", "camera", "microphone", "gpu", "input", "usb", "bluetooth",
    "location", "sensors",
];

pub const KNOWN_NETWORK: &[&str] = &["none", "client", "server", "full"];

pub const KNOWN_COMPAT_TARGETS: &[&str] = &[
    "native", "flairiumos", "linux", "windows", "macos", "android", "ios",
];

pub const KNOWN_RUNTIMES: &[&str] = &[
    "native", "airpacket", "wine", "proton", "darling", "art",
];

/// System prefixes a package may never claim write access to, and may
/// never claim read access to for the kernel/device ones.
const WRITE_FORBIDDEN_PREFIXES: &[&str] = &[
    "/etc", "/usr", "/bin", "/sbin", "/boot", "/dev", "/proc", "/sys",
    "/root", "/var/lib/aircake",
];
const READ_FORBIDDEN_PREFIXES: &[&str] = &["/dev", "/proc", "/sys", "/root"];

#[derive(Clone, Debug)]
pub struct Format3 {
    pub format: u64,
    pub permissions: Value,
    pub protected: bool,
    pub compat: Value,
    pub rollback: Option<Value>,
    /// (key_id_hex, public_key_base64) when a signature object is present.
    pub signature: Option<(String, String)>,
}

pub fn default_permissions() -> Value {
    json!({
        "devices": [],
        "filesystem": {"read": [], "write": []},
        "network": "none",
    })
}

pub fn default_compat() -> Value {
    json!({"runtimes": ["native"], "targets": ["native"]})
}

fn err(msg: impl Into<String>) -> String {
    format!("package.json: {}", msg.into())
}

fn string_list(value: &Value, field: &str) -> Result<Vec<String>, String> {
    let items = value
        .as_array()
        .ok_or_else(|| err(format!("{} must be a list of strings", field)))?;
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let s = item
            .as_str()
            .ok_or_else(|| err(format!("{} must be a list of strings", field)))?;
        let s = s.trim().to_string();
        if s.is_empty() {
            return Err(err(format!("{} contains an empty entry", field)));
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out.sort();
    Ok(out)
}

fn check_scope(scope: &str, write: bool) -> Result<(), String> {
    let kind = if write { "write" } else { "read" };
    if NAMED_SCOPES.contains(&scope) {
        return Ok(());
    }
    if scope.len() > 256
        || scope.contains('\0')
        || scope.contains('\\')
        || scope.contains('*')
        || scope.split('/').any(|p| p == "..")
        || !scope
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '~'))
    {
        return Err(err(format!(
            "permissions.filesystem.{}: bad scope {:?}",
            kind, scope
        )));
    }
    if scope == "~" || scope == "~/" {
        // Whole-home access must be spelled as the named "home" scope so
        // reviewers see how broad it is.
        return Err(err(format!(
            "permissions.filesystem.{}: use the named \"home\" scope instead of {:?}",
            kind, scope
        )));
    }
    if !(scope.starts_with("~/") || scope.starts_with('/')) {
        return Err(err(format!(
            "permissions.filesystem.{}: unknown scope {:?} (named scopes: {}; or a ~/... or /... path)",
            kind,
            scope,
            NAMED_SCOPES.join(", ")
        )));
    }
    if scope == "/" {
        return Err(err(format!(
            "permissions.filesystem.{}: scope \"/\" is too broad",
            kind
        )));
    }
    let forbidden = if write {
        WRITE_FORBIDDEN_PREFIXES
    } else {
        READ_FORBIDDEN_PREFIXES
    };
    for prefix in forbidden {
        if scope == *prefix || scope.starts_with(&format!("{}/", prefix)) {
            return Err(err(format!(
                "permissions.filesystem.{}: scope {:?} is a protected system path",
                kind, scope
            )));
        }
    }
    Ok(())
}

pub fn normalize_permissions(raw: Option<&Value>) -> Result<Value, String> {
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok(default_permissions());
    };
    let obj = raw
        .as_object()
        .ok_or_else(|| err("permissions must be an object"))?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "filesystem" | "network" | "devices") {
            return Err(err(format!(
                "permissions: unknown key {:?} (want filesystem, network, devices)",
                key
            )));
        }
    }
    let (mut read, mut write) = (Vec::new(), Vec::new());
    if let Some(fs_val) = obj.get("filesystem").filter(|v| !v.is_null()) {
        let fs_obj = fs_val
            .as_object()
            .ok_or_else(|| err("permissions.filesystem must be an object"))?;
        for key in fs_obj.keys() {
            if !matches!(key.as_str(), "read" | "write") {
                return Err(err(format!(
                    "permissions.filesystem: unknown key {:?} (want read, write)",
                    key
                )));
            }
        }
        if let Some(v) = fs_obj.get("read") {
            read = string_list(v, "permissions.filesystem.read")?;
            for scope in &read {
                check_scope(scope, false)?;
            }
        }
        if let Some(v) = fs_obj.get("write") {
            write = string_list(v, "permissions.filesystem.write")?;
            for scope in &write {
                check_scope(scope, true)?;
            }
        }
    }
    let network = match obj.get("network") {
        None | Some(Value::Null) => "none".to_string(),
        Some(Value::Bool(false)) => "none".to_string(),
        Some(Value::Bool(true)) => "client".to_string(),
        Some(Value::String(s)) => {
            let s = s.trim().to_lowercase();
            if !KNOWN_NETWORK.contains(&s.as_str()) {
                return Err(err(format!(
                    "permissions.network: unknown value {:?} (want {})",
                    s,
                    KNOWN_NETWORK.join(", ")
                )));
            }
            s
        }
        Some(_) => return Err(err("permissions.network must be a string")),
    };
    let devices = match obj.get("devices") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => {
            let list = string_list(v, "permissions.devices")?;
            for d in &list {
                if !KNOWN_DEVICES.contains(&d.as_str()) {
                    return Err(err(format!(
                        "permissions.devices: unknown device {:?} (want {})",
                        d,
                        KNOWN_DEVICES.join(", ")
                    )));
                }
            }
            list
        }
    };
    Ok(json!({
        "devices": devices,
        "filesystem": {"read": read, "write": write},
        "network": network,
    }))
}

pub fn normalize_compat(raw: Option<&Value>) -> Result<Value, String> {
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok(default_compat());
    };
    let obj = raw
        .as_object()
        .ok_or_else(|| err("compat must be an object"))?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "targets" | "runtimes" | "min_os") {
            return Err(err(format!(
                "compat: unknown key {:?} (want targets, runtimes, min_os)",
                key
            )));
        }
    }
    let targets = match obj.get("targets") {
        None | Some(Value::Null) => vec!["native".to_string()],
        Some(v) => {
            let list = string_list(v, "compat.targets")?;
            if list.is_empty() {
                return Err(err("compat.targets must not be empty"));
            }
            for t in &list {
                if !KNOWN_COMPAT_TARGETS.contains(&t.as_str()) {
                    return Err(err(format!(
                        "compat.targets: unknown target {:?} (want {})",
                        t,
                        KNOWN_COMPAT_TARGETS.join(", ")
                    )));
                }
            }
            list
        }
    };
    let runtimes = match obj.get("runtimes") {
        None | Some(Value::Null) => vec!["native".to_string()],
        Some(v) => {
            let list = string_list(v, "compat.runtimes")?;
            for r in &list {
                if !KNOWN_RUNTIMES.contains(&r.as_str()) {
                    return Err(err(format!(
                        "compat.runtimes: unknown runtime {:?} (want {})",
                        r,
                        KNOWN_RUNTIMES.join(", ")
                    )));
                }
            }
            list
        }
    };
    let mut out = Map::new();
    out.insert("runtimes".into(), json!(runtimes));
    out.insert("targets".into(), json!(targets));
    if let Some(min_os) = obj.get("min_os").filter(|v| !v.is_null()) {
        let s = min_os
            .as_str()
            .ok_or_else(|| err("compat.min_os must be a version string"))?;
        if !crate::meta::valid_version(s.trim()) {
            return Err(err(format!("compat.min_os: bad version {:?}", s)));
        }
        out.insert("min_os".into(), Value::String(s.trim().to_string()));
    }
    Ok(Value::Object(out))
}

pub fn normalize_rollback(
    raw: Option<&Value>,
    current_version: &str,
) -> Result<Option<Value>, String> {
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let obj = raw
        .as_object()
        .ok_or_else(|| err("rollback must be an object"))?;
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "previous_version" | "previous_release" | "previous_sha256"
        ) {
            return Err(err(format!(
                "rollback: unknown key {:?} (want previous_version, previous_release, previous_sha256)",
                key
            )));
        }
    }
    let prev = obj
        .get("previous_version")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err("rollback.previous_version is required"))?;
    if !crate::meta::valid_version(&prev) {
        return Err(err(format!(
            "rollback.previous_version: bad version {:?}",
            prev
        )));
    }
    if prev == current_version {
        return Err(err(
            "rollback.previous_version must differ from the package version",
        ));
    }
    let mut out = Map::new();
    out.insert("previous_version".into(), Value::String(prev));
    if let Some(rel) = obj.get("previous_release").filter(|v| !v.is_null()) {
        let n = rel
            .as_u64()
            .filter(|n| *n >= 1)
            .ok_or_else(|| err("rollback.previous_release must be a positive integer"))?;
        out.insert("previous_release".into(), json!(n));
    }
    if let Some(sha) = obj.get("previous_sha256").filter(|v| !v.is_null()) {
        let s = sha
            .as_str()
            .ok_or_else(|| err("rollback.previous_sha256 must be a string"))?
            .trim()
            .to_lowercase();
        if s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(err(
                "rollback.previous_sha256 must be 64 hex characters",
            ));
        }
        out.insert("previous_sha256".into(), Value::String(s));
    }
    Ok(Some(Value::Object(out)))
}

pub fn normalize_arch(raw: Option<&Value>) -> Result<Value, String> {
    let list: Vec<String> = match raw {
        None | Some(Value::Null) => vec!["any".to_string()],
        Some(Value::String(s)) => vec![s.trim().to_lowercase()],
        Some(Value::Array(_)) => {
            let v = raw.unwrap();
            string_list(v, "arch")?
                .into_iter()
                .map(|s| s.to_lowercase())
                .collect()
        }
        Some(_) => return Err(err("arch must be a string or a list of strings")),
    };
    if list.is_empty() {
        return Err(err("arch must not be empty"));
    }
    for a in &list {
        if !KNOWN_ARCH.contains(&a.as_str()) {
            return Err(err(format!(
                "arch: unknown architecture {:?} (want {})",
                a,
                KNOWN_ARCH.join(", ")
            )));
        }
    }
    let mut dedup: Vec<String> = Vec::new();
    for a in list {
        if !dedup.contains(&a) {
            dedup.push(a);
        }
    }
    dedup.sort();
    Ok(json!(dedup))
}

fn bool_field(meta: &Map<String, Value>, key: &str) -> Result<Option<bool>, String> {
    match meta.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(err(format!("{} must be true or false", key))),
    }
}

fn b64_decode(value: &str, field: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|_| err(format!("{}: invalid base64", field)))
}

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Validate the shape of a `signature` object. Returns
/// (key_id_hex, public_key_base64, signature_bytes).
pub fn parse_signature(raw: &Value) -> Result<(String, String, Vec<u8>), String> {
    let obj = raw
        .as_object()
        .ok_or_else(|| err("signature must be an object"))?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "algorithm" | "public_key" | "signature" | "key_id") {
            return Err(err(format!(
                "signature: unknown key {:?} (want algorithm, public_key, signature, key_id)",
                key
            )));
        }
    }
    let algorithm = obj
        .get("algorithm")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if algorithm != "ed25519" {
        return Err(err(format!(
            "signature.algorithm: unsupported {:?} (want \"ed25519\")",
            algorithm
        )));
    }
    let public_key = obj
        .get("public_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("signature.public_key is required"))?
        .trim()
        .to_string();
    if b64_decode(&public_key, "signature.public_key")?.len() != 32 {
        return Err(err("signature.public_key must decode to 32 bytes"));
    }
    let sig_text = obj
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("signature.signature is required"))?;
    let sig = b64_decode(sig_text, "signature.signature")?;
    if sig.len() != 64 {
        return Err(err("signature.signature must decode to 64 bytes"));
    }
    let key_id = match obj.get("key_id") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => {
            let s = s.trim().to_uppercase();
            if s.len() != 16 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(err("signature.key_id must be 16 hex characters"));
            }
            s
        }
        Some(_) => return Err(err("signature.key_id must be a string")),
    };
    Ok((key_id, public_key, sig))
}

/// The exact bytes an Ed25519 package signature covers: a domain-separation
/// prefix plus the compact JSON of the manifest with the `signature` field
/// removed. serde_json maps are key-sorted, so this is canonical for a
/// given manifest value in both AirP and AirCake.
pub fn signature_payload(meta: &Map<String, Value>) -> Vec<u8> {
    let mut unsigned = meta.clone();
    unsigned.remove("signature");
    let text = serde_json::to_string(&Value::Object(unsigned)).unwrap_or_default();
    format!("airp-package-signature-v1\n{}\n", text).into_bytes()
}

/// Verify a manifest signature cryptographically. Ok(None) = unsigned,
/// Ok(Some(key_id)) = verified, Err = present but invalid.
pub fn verify_signature(meta: &Map<String, Value>) -> Result<Option<String>, String> {
    let Some(raw) = meta.get("signature").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let (key_id, public_key, sig_bytes) = parse_signature(raw)?;
    let pub_bytes = b64_decode(&public_key, "signature.public_key")?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| err("signature.public_key must decode to 32 bytes"))?;
    let verifying = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|_| err("signature.public_key is not a valid Ed25519 key"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| err("signature.signature must decode to 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying
        .verify(&signature_payload(meta), &sig)
        .map_err(|_| {
            err("signature verification failed (the manifest or payload hash was changed after signing)")
        })?;
    Ok(Some(key_id))
}

/// A minisign unencrypted secret key, as produced by `aircake keygen`.
pub struct SigningMaterial {
    pub seed: [u8; 32],
    pub public_key: Vec<u8>,
    pub key_id_hex: String,
}

pub fn load_signing_key(path: &Path) -> Result<SigningMaterial, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read signing key {}: {}", path.display(), e))?;
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Err(format!("{}: empty secret key file", path.display()));
    }
    let encoded = if lines[0].starts_with("untrusted comment:") && lines.len() > 1 {
        lines[1]
    } else {
        lines[0]
    };
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| format!("{}: invalid base64 secret key", path.display()))?;
    if raw.len() != 158 {
        return Err(format!(
            "{}: bad minisign secret key length ({} bytes, want 158); make one with `aircake keygen`",
            path.display(),
            raw.len()
        ));
    }
    if &raw[0..2] != b"Ed" || &raw[4..6] != b"B2" {
        return Err(format!(
            "{}: unsupported minisign secret key format",
            path.display()
        ));
    }
    if &raw[2..4] != b"\0\0" {
        return Err(format!(
            "{}: passphrase-protected minisign secret keys are not supported; make an unencrypted key with `aircake keygen`",
            path.display()
        ));
    }
    let key_id = &raw[54..62];
    let sk = &raw[62..126];
    let checksum = &raw[126..158];
    let seed: [u8; 32] = sk[..32].try_into().unwrap();
    let public = sk[32..64].to_vec();
    let signing = SigningKey::from_bytes(&seed);
    if signing.verifying_key().to_bytes().to_vec() != public {
        return Err(format!(
            "{}: secret key seed and public key do not match",
            path.display()
        ));
    }
    let mut h = Blake2b::<U32>::new();
    h.update(b"Ed");
    h.update(key_id);
    h.update(sk);
    let expected = h.finalize();
    if checksum != [0u8; 32].as_slice() && checksum != expected.as_slice() {
        return Err(format!(
            "{}: secret key checksum mismatch (wrong or corrupt key)",
            path.display()
        ));
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(key_id);
    Ok(SigningMaterial {
        seed,
        public_key: public,
        key_id_hex: format!("{:016X}", u64::from_le_bytes(id)),
    })
}

/// Sign a manifest in place: replaces any existing `signature` field.
/// The caller must stamp `sha256` (and normalize) before signing, because
/// the signature covers the whole manifest.
pub fn sign_meta(meta: &mut Map<String, Value>, key: &SigningMaterial) -> String {
    meta.remove("signature");
    let signing = SigningKey::from_bytes(&key.seed);
    let sig = signing.sign(&signature_payload(meta)).to_bytes();
    meta.insert(
        "signature".into(),
        json!({
            "algorithm": "ed25519",
            "key_id": key.key_id_hex,
            "public_key": b64_encode(&key.public_key),
            "signature": b64_encode(&sig),
        }),
    );
    key.key_id_hex.clone()
}

/// Validate + normalize the format-3 fields of a manifest in place and
/// return the normalized view. Unknown fields are preserved (forward
/// compatibility) unless listed in `critical`.
pub fn normalize_format3(
    meta: &mut Map<String, Value>,
    current_version: &str,
) -> Result<Format3, String> {
    let format = match meta.get("format") {
        None | Some(Value::Null) => 1,
        Some(Value::Number(n)) => n
            .as_u64()
            .filter(|f| *f >= 1)
            .ok_or_else(|| err("format must be a positive integer"))?,
        Some(Value::String(s)) => s
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|f| *f >= 1)
            .ok_or_else(|| err("format must be a positive integer"))?,
        Some(_) => return Err(err("format must be a positive integer")),
    };
    if format > MAX_FORMAT {
        return Err(err(format!(
            "unsupported package format {} (this tool understands up to format {})",
            format, MAX_FORMAT
        )));
    }
    meta.insert("format".into(), json!(format));

    if let Some(critical) = meta.get("critical").filter(|v| !v.is_null()) {
        for field in string_list(critical, "critical")? {
            if !KNOWN_FIELDS.contains(&field.as_str()) {
                return Err(err(format!(
                    "critical field {:?} is not understood by this tool; refusing the package",
                    field
                )));
            }
        }
    }

    let arch = normalize_arch(meta.get("arch"))?;
    meta.insert("arch".into(), arch);

    let permissions = normalize_permissions(meta.get("permissions"))?;
    meta.insert("permissions".into(), permissions.clone());

    let protected = bool_field(meta, "protected")?.unwrap_or(false)
        || bool_field(meta, "system_app")?.unwrap_or(false);
    meta.insert("protected".into(), json!(protected));
    meta.remove("system_app");

    let compat = normalize_compat(meta.get("compat"))?;
    meta.insert("compat".into(), compat.clone());

    let rollback = normalize_rollback(meta.get("rollback"), current_version)?;
    match &rollback {
        Some(v) => {
            meta.insert("rollback".into(), v.clone());
        }
        None => {
            meta.remove("rollback");
        }
    }

    let signature = match meta.get("signature").filter(|v| !v.is_null()) {
        Some(raw) => {
            let (key_id, public_key, _) = parse_signature(raw)?;
            Some((key_id, public_key))
        }
        None => None,
    };

    Ok(Format3 {
        format,
        permissions,
        protected,
        compat,
        rollback,
        signature,
    })
}

/// One-line human summary of a normalized permissions object, for
/// `info`/`list` output.
pub fn permissions_summary(permissions: &Value) -> String {
    let read = permissions
        .pointer("/filesystem/read")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let write = permissions
        .pointer("/filesystem/write")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let network = permissions
        .get("network")
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    let devices = permissions
        .get("devices")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    if read == 0 && write == 0 && network == "none" && devices == 0 {
        return "default-deny (no filesystem scopes, no network, no devices)".to_string();
    }
    format!(
        "filesystem read x{}, write x{}; network {}; devices x{}",
        read, write, network, devices
    )
}
