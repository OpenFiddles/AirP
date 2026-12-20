use crate::archive::{build_airp, load_archive, verify_path, Built, LoadedArchive, VerifyOutcome};
use crate::meta::{
    collect_payload, field_str, field_u64, file_mode, payload_hash, read_meta_file, set_mode,
    sha256_bytes, tree_hash_folder, valid_name, valid_version, validate_meta_object,
    write_meta_file, write_value_file,
};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const SVG_ICON: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\"><rect width=\"64\" height=\"64\" rx=\"12\" fill=\"#e8622c\"/></svg>";

fn bad_name(name: &str) -> String {
    format!(
        "bad package name {:?} (lowercase letters, digits, -_+. )",
        name
    )
}

fn base_package_json(name: &str, description: &str, icon: &str) -> Value {
    json!({
        "arch": ["any"],
        "compat": {"runtimes": ["native"], "targets": ["native"]},
        "conflicts": [],
        "description": description,
        "format": 3,
        "homepage": "",
        "icon": icon,
        "license": "MIT",
        "maintainer": "",
        "name": name,
        // Default-deny sandbox manifest: grant scopes/network/devices
        // explicitly in package.json when the app needs them.
        "permissions": {
            "devices": [],
            "filesystem": {"read": [], "write": []},
            "network": "none"
        },
        "protected": false,
        "provides": [],
        "release": 1,
        "requires": {},
        "version": "0.1.0"
    })
}

fn write_package_json(folder: &Path, value: &Value) -> Result<(), String> {
    write_value_file(&folder.join("package.json"), value)
}

fn make_writable(path: &Path, data: &str, mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
    }
    fs::write(path, data).map_err(|e| format!("{}: {}", path.display(), e))?;
    set_mode(path, mode)
}

pub fn init(args: &[String]) -> Result<(), String> {
    let name_arg = args.iter().find(|a| !a.starts_with("--")).cloned();
    let (name, target) = if let Some(raw) = name_arg {
        let name = raw.trim().to_lowercase();
        if !valid_name(&name) {
            return Err(bad_name(&name));
        }
        (name.clone(), PathBuf::from(name))
    } else {
        let cwd = env::current_dir().map_err(|e| e.to_string())?;
        let name = cwd
            .file_name()
            .map(|s| s.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if !valid_name(&name) {
            return Err(bad_name(&name));
        }
        (name, cwd)
    };
    if target.join("package.json").exists() {
        return Err(format!("{} already has a package.json", target.display()));
    }

    let description = format!("{} for FlairiumOS", name);
    let value = base_package_json(&name, &description, "");
    write_package_json(&target, &value)?;

    let script = format!(
        "#!/bin/sh\n# {} -- replace me with the real program.\necho \"hello from {}\"\n",
        name, name
    );
    make_writable(&target.join("files/bin").join(&name), &script, 0o755)?;
    let readme = format!(
        "# {name}\n\nA FlairiumOS .airp package. Payload lives in `files/` and mirrors\nthe install root (`files/bin/{name}` -> `/usr/local/bin/{name}`).\n\nBuild it:  `airp make .`\nInstall it: `aircake install ./{name}-0.1.0.airp`\n"
    );
    make_writable(&target.join("README.md"), &readme, 0o644)?;

    println!("scaffolded {} package in {}", name, target.display());
    println!("  package.json          format-3 metadata (edit description/license/permissions)");
    println!("  files/bin/{}   placeholder program (replace it)", name);
    println!("  README.md");
    println!("build with: airp make {}", target.display());
    Ok(())
}

pub fn create(args: &[String]) -> Result<(), String> {
    let mut template = "bin";
    let mut name: Option<String> = None;
    for arg in args {
        match arg.as_str() {
            "--bin" => template = "bin",
            "--desktop" => template = "desktop",
            "--tui" => template = "tui",
            other if other.starts_with("--") => {
                return Err(format!("unknown create option: {}", other));
            }
            other if name.is_none() => name = Some(other.to_string()),
            _ => {}
        }
    }
    let raw = name.ok_or_else(|| {
        "create needs a package name: airp create <name> [--bin|--desktop|--tui]".to_string()
    })?;
    let name = raw.trim().to_lowercase();
    if !valid_name(&name) {
        return Err(bad_name(&name));
    }
    let target = PathBuf::from(&name);
    if target.exists() {
        let non_empty = if target.is_dir() {
            fs::read_dir(&target)
                .map(|mut d| d.next().is_some())
                .unwrap_or(true)
        } else {
            true
        };
        if non_empty {
            return Err(format!(
                "{} already exists and is not empty; refusing to overwrite (use `airp init` inside an existing folder)",
                name
            ));
        }
    }
    fs::create_dir_all(&target).map_err(|e| format!("{}: {}", target.display(), e))?;

    let description = match template {
        "desktop" => format!("{} for FlairiumOS (desktop app)", name),
        "tui" => format!("{} for FlairiumOS (terminal app)", name),
        _ => format!("{} for FlairiumOS", name),
    };
    let icon = if template == "desktop" {
        format!("{}.svg", name)
    } else {
        String::new()
    };
    let value = base_package_json(&name, &description, &icon);
    write_package_json(&target, &value)?;

    let bin_path = target.join("files/bin").join(&name);
    match template {
        "tui" => {
            let script = format!(
                "#!/bin/sh\n# {name} -- terminal app; replace me with the real program.\nprintf '{name}\\n  1) hello\\n  q) quit\\n> '\nread choice\n[ \"$choice\" = q ] || echo \"hello from {name}\"\n"
            );
            make_writable(&bin_path, &script, 0o755)?;
        }
        _ => {
            let script = format!(
                "#!/bin/sh\n# {} -- replace me with the real program.\necho \"hello from {}\"\n",
                name, name
            );
            make_writable(&bin_path, &script, 0o755)?;
        }
    }

    let readme = format!(
        "# {name}\n\nA FlairiumOS .airp package ({template_name} template), created with AirP.\nPayload lives in `files/` and mirrors the install root\n(`files/bin/{name}` -> `/usr/local/bin/{name}`).\n\nCheck it:   `airp doctor {name}`\nBuild it:   `airp make {name}`\nPublish it: `airp push {name}`\nInstall it: `aircake install {name}`\n",
        template_name = template
    );
    make_writable(&target.join("README.md"), &readme, 0o644)?;

    if template == "desktop" {
        make_writable(&target.join(format!("{}.svg", name)), SVG_ICON, 0o644)?;
        make_writable(
            &target
                .join("files/share/icons/hicolor/scalable/apps")
                .join(format!("{}.svg", name)),
            SVG_ICON,
            0o644,
        )?;
        let desktop = format!(
            "[Desktop Entry]\nType=Application\nName={name}\nExec={name}\nIcon={name}\nCategories=Utility;\nTerminal=false\n"
        );
        make_writable(
            &target
                .join("files/share/applications")
                .join(format!("{}.desktop", name)),
            &desktop,
            0o644,
        )?;
    }

    println!("created {} package project {}/", template, name);
    println!("  package.json   format-3 metadata (edit description/license/maintainer/permissions)");
    println!("  files/bin/{}   placeholder program (replace it)", name);
    if template == "desktop" {
        println!(
            "  files/share/applications/{}.desktop + {}.svg icon",
            name, name
        );
    }
    println!("next: airp doctor {} && airp make {}", name, name);
    Ok(())
}

pub fn build_folder(
    dir: &str,
    out: Option<&Path>,
    sign_key: Option<&Path>,
) -> Result<Built, String> {
    let folder = Path::new(dir);
    let meta = read_meta_file(&folder.join("package.json"))?;
    let validated = validate_meta_object(&meta)?;
    let payload = collect_payload(folder, &validated.name)?;
    let out_path = match out {
        Some(path) => path.to_path_buf(),
        None => PathBuf::from(format!("{}-{}.airp", validated.name, validated.version)),
    };
    build_airp(folder, &meta, &validated, &payload, &out_path, sign_key)
}

/// Parse a `--sign-key <path>` option out of an argument list, returning
/// the remaining positional/flag arguments untouched.
fn take_sign_key(args: &[String]) -> Result<(Option<PathBuf>, Vec<String>), String> {
    let mut sign_key: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--sign-key" {
            i += 1;
            if i >= args.len() {
                return Err("--sign-key needs a path to a minisign secret key".to_string());
            }
            sign_key = Some(PathBuf::from(&args[i]));
        } else {
            rest.push(args[i].clone());
        }
        i += 1;
    }
    Ok((sign_key, rest))
}

pub fn print_built(built: &Built) {
    println!(
        "{}  {} bytes  sha256 {}",
        built.out.display(),
        built.size,
        built.file_sha
    );
    println!(
        "  {} {}, {} payload file(s), {} symlink(s), payload tree sha256 {}",
        built.name, built.version, built.payload_count, built.symlink_count, built.payload_sha
    );
    match &built.signed_key_id {
        Some(key_id) => println!(
            "  signed with key {}{}",
            key_id,
            if built.protected { " (protected package)" } else { "" }
        ),
        None => println!("  unsigned (sign with `airp make --sign-key <secret.key>`)"),
    }
    println!("  install with: aircake install ./{}", built.out.display());
}

pub fn make(args: &[String]) -> Result<(), String> {
    let (sign_key, args) = take_sign_key(args)?;
    let mut dir = ".".to_string();
    let mut out: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                if i >= args.len() {
                    return Err("--out needs a path".to_string());
                }
                out = Some(args[i].clone());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {}", other));
            }
            other => dir = other.to_string(),
        }
        i += 1;
    }
    let built = build_folder(&dir, out.as_deref().map(Path::new), sign_key.as_deref())?;
    print_built(&built);
    Ok(())
}

/// Sign a package folder's package.json in place (stamping the payload
/// hash first). Folder-source protected packages ship this signed
/// manifest; `airp make --sign-key` signs the archive instead and does
/// not touch the source folder.
pub fn sign(args: &[String]) -> Result<(), String> {
    let (sign_key, args) = take_sign_key(args)?;
    let key_path = sign_key.ok_or_else(|| {
        "sign needs --sign-key <secret.key> (make a key with `aircake keygen`)".to_string()
    })?;
    let dir = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map(|s| s.as_str())
        .unwrap_or(".");
    let folder = Path::new(dir);
    let mut meta = read_meta_file(&folder.join("package.json"))?;
    let validated = validate_meta_object(&meta)?;
    let payload = collect_payload(folder, &validated.name)?;
    crate::format3::normalize_format3(&mut meta, &validated.version)?;
    meta.insert("format".to_string(), Value::from(3));
    meta.insert(
        "sha256".to_string(),
        Value::String(payload_hash(&payload)),
    );
    let key = crate::format3::load_signing_key(&key_path)?;
    let key_id = crate::format3::sign_meta(&mut meta, &key);
    write_meta_file(&folder.join("package.json"), &meta)?;
    println!(
        "{} {}: package.json signed with key {}",
        validated.name, validated.version, key_id
    );
    Ok(())
}

pub fn info(args: &[String]) -> Result<(), String> {
    let file = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or_else(|| "info needs a .airp file".to_string())?;
    let archive = load_archive(file)?;
    // Info refuses to describe a package whose signature does not verify
    // (or a protected package with no signature), same as verify.
    let signed_key_id = crate::format3::verify_signature(&archive.meta)?;
    if archive.validated.format3.protected && signed_key_id.is_none() {
        return Err(format!(
            "{}: protected (system) package is unsigned; refusing",
            archive.validated.name
        ));
    }
    let v = &archive.validated;
    println!("{} {} (release {})", v.name, v.version, v.release);
    println!("  {}", v.description);
    println!("  license:    {}", v.license);
    println!("  format:     {}", v.format3.format);
    let arch = serde_json::to_string(&v.arch).unwrap_or_else(|_| "[\"any\"]".to_string());
    println!("  arch:       {}", arch);
    println!(
        "  permissions: {}",
        crate::format3::permissions_summary(&v.format3.permissions)
    );
    println!(
        "  permissions detail: {}",
        serde_json::to_string(&v.format3.permissions).unwrap_or_default()
    );
    println!(
        "  protected:  {}",
        if v.format3.protected {
            "yes (system package; removal needs an explicit override)"
        } else {
            "no"
        }
    );
    println!(
        "  compat:     {}",
        serde_json::to_string(&v.format3.compat).unwrap_or_default()
    );
    if let Some(rollback) = &v.format3.rollback {
        println!(
            "  rollback:   {}",
            serde_json::to_string(rollback).unwrap_or_default()
        );
    }
    match &signed_key_id {
        Some(key_id) => println!("  signature:  ed25519 verified (key {})", key_id),
        None => println!("  signature:  unsigned"),
    }
    if !v.maintainer.is_empty() {
        println!("  maintainer: {}", v.maintainer);
    }
    if !v.homepage.is_empty() {
        println!("  homepage:   {}", v.homepage);
    }
    if let Value::Object(map) = &v.requires {
        if !map.is_empty() {
            let requires = serde_json::to_string(&v.requires).unwrap_or_else(|_| "{}".to_string());
            println!("  requires:   {}", requires);
        }
    }
    if let Some(sha) = archive.meta.get("sha256").and_then(|v| v.as_str()) {
        if !sha.is_empty() {
            println!("  payload sha256: {}", sha);
        }
    }
    println!(
        "  artifact:   {} bytes, sha256 {}",
        archive.data.len(),
        sha256_bytes(&archive.data)
    );
    println!("  contents:");
    for entry in &archive.entries {
        println!("    {}", entry.name);
    }
    Ok(())
}

pub fn verify(args: &[String]) -> Result<(), String> {
    let file = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or_else(|| "verify needs a .airp file".to_string())?;
    let outcome = verify_path(file)?;
    println!("{}", outcome.line());
    Ok(())
}

fn bump_version(version: &str, kind: &str) -> Result<String, String> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(format!("{} is not numeric x.y.z; use --set", version));
    }
    let mut nums: Vec<u64> = parts
        .iter()
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect();
    match kind {
        "minor" => {
            nums[1] += 1;
            nums[2] = 0;
        }
        "major" => {
            nums[0] += 1;
            nums[1] = 0;
            nums[2] = 0;
        }
        _ => nums[2] += 1,
    }
    Ok(format!("{}.{}.{}", nums[0], nums[1], nums[2]))
}

pub fn update(args: &[String]) -> Result<(), String> {
    let mut dir = ".".to_string();
    let mut mode = "patch";
    let mut set_value: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--patch" => mode = "patch",
            "--minor" => mode = "minor",
            "--major" => mode = "major",
            "--set" => {
                i += 1;
                if i >= args.len() {
                    return Err("--set needs a version".to_string());
                }
                mode = "set";
                set_value = Some(args[i].clone());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {}", other));
            }
            other => dir = other.to_string(),
        }
        i += 1;
    }
    if mode == "set" {
        let value = set_value.clone().unwrap_or_default();
        if !valid_version(&value) {
            return Err(format!("bad version {:?}", value));
        }
    }

    let folder = Path::new(&dir);
    let mut meta = read_meta_file(&folder.join("package.json"))?;
    let validated = validate_meta_object(&meta)?;
    let payload = collect_payload(folder, &validated.name)?;
    let hash = payload_hash(&payload);
    let old = validated.version.clone();
    let new = if mode == "set" {
        set_value.unwrap_or_default()
    } else {
        bump_version(&old, mode)?
    };
    meta.insert("version".to_string(), Value::String(new.clone()));
    meta.insert("sha256".to_string(), Value::String(hash.clone()));
    // Format-3 bookkeeping: normalize defaults, point rollback at the
    // version being replaced, and drop the now-stale signature (it
    // covered the old version). Re-sign at build time.
    crate::format3::normalize_format3(&mut meta, &new)?;
    meta.insert("format".to_string(), Value::from(3));
    if new != old {
        meta.insert(
            "rollback".to_string(),
            json!({"previous_version": old}),
        );
    }
    let had_signature = meta.remove("signature").is_some();
    write_meta_file(&folder.join("package.json"), &meta)?;

    println!(
        "{}: {} -> {} (payload sha256 {})",
        validated.name, old, new, hash
    );
    if had_signature {
        println!("  stale signature removed; re-sign with `airp make --sign-key <secret.key>`");
    }
    println!("rebuild with: airp make {}", dir);
    Ok(())
}

pub fn doctor(args: &[String]) -> Result<(), String> {
    let dir = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map(|s| s.as_str())
        .unwrap_or(".");
    println!("airp doctor {}", dir);
    let folder = Path::new(dir);
    let meta = match read_meta_file(&folder.join("package.json")) {
        Ok(m) => m,
        Err(e) => {
            println!("  [FAIL] {}", e);
            return Err("doctor: 1 problem(s) found".to_string());
        }
    };
    println!("  [ok]   package.json present and valid JSON");

    let mut problems = 0usize;
    let validated = match validate_meta_object(&meta) {
        Ok(v) => {
            println!("  [ok]   name/version valid ({} {})", v.name, v.version);
            Some(v)
        }
        Err(e) => {
            println!("  [FAIL] {}", e);
            problems += 1;
            None
        }
    };

    let fmt = field_u64(&meta, "format", 1);
    if fmt == 2 || fmt == 3 {
        println!("  [ok]   format is {}", fmt);
    } else {
        println!("  [FAIL] format is {} (want 2 or 3)", fmt);
        problems += 1;
    }
    if let Some(v) = &validated {
        println!(
            "  [ok]   permissions: {}",
            crate::format3::permissions_summary(&v.format3.permissions)
        );
        println!(
            "  [ok]   compat: {}",
            serde_json::to_string(&v.format3.compat).unwrap_or_default()
        );
        if v.format3.protected {
            println!("  [ok]   protected system package (builds must be signed)");
        }
        match crate::format3::verify_signature(&meta) {
            Ok(Some(key_id)) => {
                println!("  [ok]   package.json signature verified (key {})", key_id)
            }
            Ok(None) => {
                if v.format3.protected {
                    println!(
                        "  [warn] protected package is unsigned in the source folder; build with `airp make --sign-key <secret.key>`"
                    );
                } else {
                    println!("  [warn] unsigned (sign with `airp make --sign-key <secret.key>`)");
                }
            }
            Err(e) => {
                println!("  [FAIL] {}", e);
                problems += 1;
            }
        }
    }

    let license = field_str(&meta, "license");
    if license.is_empty() {
        println!("  [warn] license is empty");
    } else {
        println!("  [ok]   license: {}", license);
    }
    let description = field_str(&meta, "description");
    if description.is_empty() {
        println!("  [warn] description is empty");
    } else {
        println!("  [ok]   description: {}", description);
    }

    let name = validated
        .as_ref()
        .map(|v| v.name.clone())
        .unwrap_or_else(|| field_str(&meta, "name").trim().to_lowercase());
    let payload = match collect_payload(folder, &name) {
        Ok(p) => {
            let links = p.iter().filter(|f| f.symlink_target.is_some()).count();
            println!(
                "  [ok]   files/ payload present ({} file(s), {} symlink(s))",
                p.len() - links,
                links
            );
            Some(p)
        }
        Err(e) => {
            println!("  [FAIL] {}", e);
            problems += 1;
            None
        }
    };

    if let Some(payload) = payload {
        let hash = payload_hash(&payload);
        let recorded = meta
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if recorded.is_empty() {
            println!("  [warn] no payload sha256 recorded yet (`airp make` stamps it)");
        } else if recorded != hash {
            println!(
                "  [FAIL] recorded payload sha256 does not match files/ (run `airp update` or `airp make`)"
            );
            problems += 1;
        } else {
            println!("  [ok]   recorded payload sha256 matches files/");
        }

        let icon = field_str(&meta, "icon");
        if !icon.is_empty() {
            if folder.join(&icon).is_file() {
                println!("  [ok]   icon {} exists", icon);
            } else {
                println!("  [FAIL] icon {} exists", icon);
                problems += 1;
            }
        }

        if let Some(v) = &validated {
            let filename = format!("{}-{}.airp", v.name, v.version);
            let dir_candidate = folder.join(&filename);
            let cwd_candidate = PathBuf::from(&filename);
            let candidate = if dir_candidate.exists() {
                Some(dir_candidate)
            } else if cwd_candidate.exists() {
                Some(cwd_candidate)
            } else {
                None
            };
            if let Some(path) = candidate {
                let path_text = path.to_string_lossy().to_string();
                match verify_path(&path_text) {
                    Ok(outcome) => {
                        println!("{}", outcome.line());
                        println!("  [ok]   {} verifies", path.display());
                    }
                    Err(e) => {
                        if e.starts_with(&path_text) {
                            println!("  [FAIL] {}", e);
                        } else {
                            println!("  [FAIL] {}: {}", path.display(), e);
                        }
                        problems += 1;
                    }
                }
            }
        }
    }

    if problems > 0 {
        return Err(format!("doctor: {} problem(s) found", problems));
    }
    println!("doctor: healthy");
    Ok(())
}

pub fn redo(args: &[String]) -> Result<(), String> {
    let (sign_key, args) = take_sign_key(args)?;
    let dir = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map(|s| s.as_str())
        .unwrap_or(".");
    let folder = Path::new(dir);
    let meta = read_meta_file(&folder.join("package.json"))?;
    let validated = validate_meta_object(&meta)?;
    let filename = format!("{}-{}.airp", validated.name, validated.version);

    let cwd_candidate = PathBuf::from(&filename);
    let dir_candidate = folder.join(&filename);
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for candidate in [cwd_candidate, dir_candidate] {
        let key = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
        if candidate.exists() && !seen.contains(&key) {
            fs::remove_file(&candidate).map_err(|e| format!("{}: {}", candidate.display(), e))?;
            println!("removed stale {}", candidate.display());
            seen.insert(key);
        }
    }

    let built = build_folder(dir, None, sign_key.as_deref())?;
    print_built(&built);
    let outcome = verify_path(&built.out.to_string_lossy())?;
    println!("{}", outcome.line());
    println!(
        "redo: {} {} rebuilt clean and verified",
        validated.name, validated.version
    );
    Ok(())
}

#[derive(Serialize)]
struct IndexFile {
    format: u32,
    generated_by: String,
    packages: BTreeMap<String, IndexEntry>,
}

#[derive(Serialize)]
struct IndexEntry {
    format: u32,
    name: String,
    version: String,
    release: u64,
    arch: Value,
    license: String,
    maintainer: String,
    homepage: String,
    description: String,
    icon: String,
    requires: Value,
    conflicts: Value,
    provides: Value,
    permissions: Value,
    protected: bool,
    compat: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    rollback: Option<Value>,
    source: String,
    path: String,
    sha256: String,
}

fn default_json(meta: &Map<String, Value>, key: &str, default: Value) -> Value {
    match meta.get(key) {
        Some(v) if !v.is_null() => v.clone(),
        _ => default,
    }
}

fn rebuild_index(repo: &Path) -> Result<usize, String> {
    let mut base = "bitbucket:openfiddles/flairium-packages".to_string();
    let index_path = repo.join("index.json");
    if let Ok(text) = fs::read_to_string(&index_path) {
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&text) {
            if let Some(Value::Object(packages)) = obj.get("packages") {
                for value in packages.values() {
                    if let Some(source) = value.get("source").and_then(|v| v.as_str()) {
                        if let Some(stem) = source.strip_suffix("@main") {
                            if let Some(pos) = stem.rfind('/') {
                                base = stem[..pos].to_string();
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    let packages_dir = repo.join("packages");
    let mut folders: Vec<_> = fs::read_dir(&packages_dir)
        .map_err(|e| format!("{}: {}", packages_dir.display(), e))?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .collect();
    folders.sort_by_key(|e| e.file_name());

    let mut packages: BTreeMap<String, IndexEntry> = BTreeMap::new();
    for folder in folders {
        let folder_name = folder.file_name().to_string_lossy().to_string();
        let folder_path = folder.path();
        let meta = match read_meta_file(&folder_path.join("package.json")) {
            Ok(m) => m,
            Err(_) => {
                eprintln!("airp: skip {}: no package.json with a name", folder_name);
                continue;
            }
        };
        let validated = match validate_meta_object(&meta) {
            Ok(v) => v,
            Err(_) => {
                eprintln!("airp: skip {}: no package.json with a name", folder_name);
                continue;
            }
        };
        let sha256 = tree_hash_folder(&folder_path)?;
        let entry = IndexEntry {
            format: validated.format3.format as u32,
            name: validated.name.clone(),
            version: validated.version.clone(),
            release: validated.release,
            arch: validated.arch.clone(),
            license: validated.license.clone(),
            maintainer: validated.maintainer.clone(),
            homepage: validated.homepage.clone(),
            description: validated.description.clone(),
            icon: validated.icon.clone(),
            requires: validated.requires.clone(),
            conflicts: default_json(&meta, "conflicts", json!([])),
            provides: default_json(&meta, "provides", json!([])),
            permissions: validated.format3.permissions.clone(),
            protected: validated.format3.protected,
            compat: validated.format3.compat.clone(),
            rollback: validated.format3.rollback.clone(),
            source: format!("{}/{}@main", base, folder_name),
            path: format!("packages/{}", folder_name),
            sha256,
        };
        packages.insert(validated.name, entry);
    }

    let index = IndexFile {
        format: 2,
        generated_by: "airp push".to_string(),
        packages,
    };
    let mut text = serde_json::to_string_pretty(&index).map_err(|e| e.to_string())?;
    text.push('\n');
    fs::write(&index_path, text).map_err(|e| format!("{}: {}", index_path.display(), e))?;
    let count = match serde_json::from_str::<Value>(
        &fs::read_to_string(&index_path).map_err(|e| e.to_string())?,
    ) {
        Ok(Value::Object(obj)) => obj
            .get("packages")
            .and_then(|v| v.as_object())
            .map(|m| m.len())
            .unwrap_or(0),
        _ => 0,
    };
    Ok(count)
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| format!("{}: {}", src.display(), e))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(src).map_err(|e| format!("{}: {}", src.display(), e))?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
        }
        std::os::unix::fs::symlink(&target, dst).map_err(|e| format!("{}: {}", dst.display(), e))?;
    } else if ft.is_dir() {
        fs::create_dir_all(dst).map_err(|e| format!("{}: {}", dst.display(), e))?;
        let mut entries: Vec<_> = fs::read_dir(src)
            .map_err(|e| format!("{}: {}", src.display(), e))?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else if ft.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
        }
        fs::copy(src, dst).map_err(|e| format!("{}: {}", src.display(), e))?;
        set_mode(dst, file_mode(src))?;
    } else {
        return Err(format!(
            "refusing non-regular file in package: {}",
            src.display()
        ));
    }
    Ok(())
}

fn extract_archive_source(archive: &LoadedArchive, dest: &Path) -> Result<(), String> {
    if dest.exists() {
        fs::remove_dir_all(dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
    }
    fs::create_dir_all(dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
    for entry in &archive.entries {
        let bytes = archive.read_entry(entry.index)?;
        let out = dest.join(&entry.norm);
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {}", parent.display(), e))?;
        }
        if entry.is_symlink {
            let target = String::from_utf8(bytes)
                .map_err(|_| format!("{}: symlink has a non-UTF-8 target", entry.name))?;
            std::os::unix::fs::symlink(&target, &out)
                .map_err(|e| format!("{}: {}", out.display(), e))?;
        } else {
            fs::write(&out, bytes).map_err(|e| format!("{}: {}", out.display(), e))?;
            set_mode(&out, 0o644)?;
        }
    }
    Ok(())
}

fn run_git(repo: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| format!("git -C failed: {}", e))
}

fn git_success(repo: &Path, args: &[&str], context: &str) -> Result<std::process::Output, String> {
    let output = run_git(repo, args)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let msg = if stderr.trim().is_empty() {
            stdout
        } else {
            stderr
        };
        return Err(format!("{}: {}", context, msg));
    }
    Ok(output)
}

struct PushInput {
    name: String,
    version: String,
    from_archive: bool,
    source_dir: Option<PathBuf>,
    archive: Option<LoadedArchive>,
}

fn load_push_input(target: &str) -> Result<PushInput, String> {
    if target.ends_with(".airp") {
        let archive = load_archive(target)?;
        Ok(PushInput {
            name: archive.validated.name.clone(),
            version: archive.validated.version.clone(),
            from_archive: true,
            source_dir: None,
            archive: Some(archive),
        })
    } else {
        let folder = PathBuf::from(target);
        let meta = read_meta_file(&folder.join("package.json"))?;
        let validated = validate_meta_object(&meta)?;
        collect_payload(&folder, &validated.name)?;
        Ok(PushInput {
            name: validated.name,
            version: validated.version,
            from_archive: false,
            source_dir: Some(folder),
            archive: None,
        })
    }
}

pub fn push(args: &[String]) -> Result<(), String> {
    let (sign_key, args) = take_sign_key(args)?;
    let args = &args[..];
    let mut target = ".".to_string();
    let mut repo_arg: Option<String> = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry_run = true,
            "--repo" => {
                i += 1;
                if i >= args.len() {
                    return Err("--repo needs a path".to_string());
                }
                repo_arg = Some(args[i].clone());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {}", other));
            }
            other => target = other.to_string(),
        }
        i += 1;
    }

    let input = load_push_input(&target)?;
    let repo = if let Some(r) = repo_arg {
        PathBuf::from(r)
    } else if let Ok(env_repo) = env::var("AIRP_REPO") {
        if env_repo.trim().is_empty() {
            default_repo()
        } else {
            PathBuf::from(env_repo)
        }
    } else {
        default_repo()
    };

    println!(
        "airp push {} {} -> {}",
        input.name,
        input.version,
        repo.display()
    );
    println!("  source:   packages/{}/", input.name);
    println!("  release:  releases/{}-{}.airp", input.name, input.version);
    println!("  index:    index.json (rebuilt, aircake format)");
    println!("  git:      commit + push");

    if dry_run {
        let temp_out = format!("/tmp/airp-dryrun-{}-{}.airp", input.name, input.version);
        let temp_src = env::temp_dir().join(format!("airp-dryrun-src-{}", std::process::id()));
        let build_dir = if input.from_archive {
            extract_archive_source(input.archive.as_ref().unwrap(), &temp_src)?;
            temp_src.clone()
        } else {
            input.source_dir.clone().unwrap()
        };
        let built = build_folder(&build_dir.to_string_lossy(), Some(Path::new(&temp_out)), sign_key.as_deref())?;
        print_built(&built);
        let outcome = verify_path(&temp_out)?;
        println!("{}", outcome.line());
        if input.from_archive {
            let _ = fs::remove_dir_all(&temp_src);
        }
        println!("dry run: repo untouched");
        return Ok(());
    }

    if !repo.join("packages").is_dir() || !repo.join(".git").exists() {
        return Err(format!(
            "{} is not a flairium-packages checkout (needs packages/ and .git); use --repo or AIRP_REPO",
            repo.display()
        ));
    }

    let dest = repo.join("packages").join(&input.name);
    if dest.exists() {
        fs::remove_dir_all(&dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
    }
    if input.from_archive {
        extract_archive_source(input.archive.as_ref().unwrap(), &dest)?;
    } else {
        copy_tree(input.source_dir.as_ref().unwrap(), &dest)?;
    }

    let releases = repo.join("releases");
    fs::create_dir_all(&releases).map_err(|e| format!("{}: {}", releases.display(), e))?;
    let out_path = releases.join(format!("{}-{}.airp", input.name, input.version));
    let meta = read_meta_file(&dest.join("package.json"))?;
    let validated = validate_meta_object(&meta)?;
    let payload = collect_payload(&dest, &validated.name)?;
    let built = build_airp(&dest, &meta, &validated, &payload, &out_path, sign_key.as_deref())?;
    print_built(&built);
    verify_path(&out_path.to_string_lossy())?;

    let count = rebuild_index(&repo)?;
    println!("index rebuilt: {} package(s)", count);

    let add = run_git(&repo, &["add", "--all"])?;
    if !add.status.success() {
        return Err(format!(
            "git add failed: {}",
            String::from_utf8_lossy(&add.stderr)
        ));
    }
    let status = git_success(&repo, &["status", "--porcelain"], "git status failed")?;
    if String::from_utf8_lossy(&status.stdout).trim().is_empty() {
        println!("already up to date in the repo; nothing to commit");
        return Ok(());
    }
    let message = format!("packages: {} {} (airp push)", input.name, input.version);
    git_success(&repo, &["commit", "-m", &message], "git commit failed")?;
    git_success(&repo, &["push"], "git push failed")?;
    Ok(())
}

fn default_repo() -> PathBuf {
    let home = env::var("HOME").unwrap_or_default();
    PathBuf::from(home).join("workspace/repos/flairium-packages")
}

pub fn command_outcome_line(outcome: &VerifyOutcome) -> String {
    outcome.line()
}
