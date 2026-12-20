//! Format-3 manifest tests: permissions/protected/compat/rollback,
//! Ed25519 signing, malformed-field refusal, format-2 compatibility.
//! The signing key here is a fixed-seed test key generated in the test;
//! no real key material is committed.

use base64::Engine;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "airp-fmt3-test-{}-{}-{}",
            std::process::id(),
            tag,
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_airp"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run airp")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn assert_ok(out: &Output) -> String {
    assert!(
        out.status.success(),
        "command failed\nstdout: {}\nstderr: {}",
        stdout(out),
        stderr(out)
    );
    stdout(out)
}

fn assert_fail(out: &Output) -> String {
    assert!(
        !out.status.success(),
        "command unexpectedly succeeded: {}",
        stdout(out)
    );
    stderr(out)
}

/// Write a minisign unencrypted secret key file from a fixed test seed.
fn write_test_key(dir: &Path) -> PathBuf {
    let seed = [7u8; 32];
    let key_id = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    let mut sk = Vec::new();
    sk.extend_from_slice(&seed);
    sk.extend_from_slice(&public);
    let mut h = Blake2b::<U32>::new();
    h.update(b"Ed");
    h.update(key_id);
    h.update(&sk);
    let checksum = h.finalize();
    let mut raw = Vec::new();
    raw.extend_from_slice(b"Ed");
    raw.extend_from_slice(b"\0\0");
    raw.extend_from_slice(b"B2");
    raw.extend_from_slice(&[0u8; 32]);
    raw.extend_from_slice(&0u64.to_le_bytes());
    raw.extend_from_slice(&0u64.to_le_bytes());
    raw.extend_from_slice(&key_id);
    raw.extend_from_slice(&sk);
    raw.extend_from_slice(&checksum);
    assert_eq!(raw.len(), 158);
    let path = dir.join("test.key");
    fs::write(
        &path,
        format!(
            "untrusted comment: minisign unencrypted secret key\n{}\n",
            base64::engine::general_purpose::STANDARD.encode(&raw)
        ),
    )
    .unwrap();
    path
}

fn edit_meta(dir: &Path, pkg: &str, edit: impl FnOnce(&mut Value)) {
    let p = dir.join(pkg).join("package.json");
    let mut meta: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
    edit(&mut meta);
    fs::write(&p, serde_json::to_string_pretty(&meta).unwrap() + "\n").unwrap();
}

fn read_meta(dir: &Path, pkg: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(dir.join(pkg).join("package.json")).unwrap())
        .unwrap()
}

/// Read package.json out of a built .airp.
fn archive_meta(path: &Path) -> Value {
    let file = fs::File::open(path).unwrap();
    let mut zip = zip::ZipArchive::new(file).unwrap();
    let mut text = String::new();
    zip.by_name("package.json")
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Rebuild a .airp with a mutated package.json (payload untouched).
fn rewrite_archive_meta(src: &Path, dst: &Path, mut edit: impl FnMut(&mut Value)) {
    let file = fs::File::open(src).unwrap();
    let mut zip = zip::ZipArchive::new(file).unwrap();
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).unwrap();
        let name = entry.name().to_string();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if name == "package.json" {
            let mut meta: Value = serde_json::from_slice(&data).unwrap();
            edit(&mut meta);
            data = (serde_json::to_string_pretty(&meta).unwrap() + "\n").into_bytes();
        }
        entries.push((name, data));
    }
    let out = fs::File::create(dst).unwrap();
    let mut writer = ZipWriter::new(out);
    let base = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(DateTime::default());
    for (name, data) in entries {
        writer.start_file(&name, base.unix_permissions(0o644)).unwrap();
        writer.write_all(&data).unwrap();
    }
    writer.finish().unwrap();
}

#[test]
fn init_emits_format3_default_deny() {
    let tmp = TempDir::new("init3");
    assert_ok(&run(tmp.path(), &["init", "demo"]));
    let meta = read_meta(tmp.path(), "demo");
    assert_eq!(meta["format"], 3);
    assert_eq!(meta["protected"], false);
    assert_eq!(
        meta["permissions"],
        json!({"devices": [], "filesystem": {"read": [], "write": []}, "network": "none"})
    );
    assert_eq!(meta["compat"]["targets"], json!(["native"]));

    let text = assert_ok(&run(tmp.path(), &["make", "demo"]));
    assert!(text.contains("unsigned"), "{text}");
    let built = tmp.path().join("demo-0.1.0.airp");
    let info = assert_ok(&run(tmp.path(), &["info", "demo-0.1.0.airp"]));
    assert!(info.contains("format:     3"), "{info}");
    assert!(info.contains("default-deny"), "{info}");
    assert!(info.contains("protected:  no"), "{info}");
    assert!(info.contains("signature:  unsigned"), "{info}");
    let verify = assert_ok(&run(tmp.path(), &["verify", "demo-0.1.0.airp"]));
    assert!(verify.contains("unsigned"), "{verify}");
    let _ = built;
}

#[test]
fn format2_package_still_builds_and_verifies() {
    let tmp = TempDir::new("fmt2");
    assert_ok(&run(tmp.path(), &["init", "legacy"]));
    edit_meta(tmp.path(), "legacy", |m| {
        m["format"] = json!(2);
        let obj = m.as_object_mut().unwrap();
        obj.remove("permissions");
        obj.remove("protected");
        obj.remove("compat");
    });
    assert_ok(&run(tmp.path(), &["make", "legacy"]));
    let info = assert_ok(&run(tmp.path(), &["info", "legacy-0.1.0.airp"]));
    assert!(info.contains("format:     2"), "{info}");
    // Absent permissions read as default-deny, not as full access.
    assert!(info.contains("default-deny"), "{info}");
    assert_ok(&run(tmp.path(), &["verify", "legacy-0.1.0.airp"]));
    let doctor = assert_ok(&run(tmp.path(), &["doctor", "legacy"]));
    assert!(doctor.contains("format is 2"), "{doctor}");
}

#[test]
fn protected_package_must_be_signed_and_signature_verifies() {
    let tmp = TempDir::new("protected");
    let key = write_test_key(tmp.path());
    assert_ok(&run(tmp.path(), &["init", "sysapp"]));
    edit_meta(tmp.path(), "sysapp", |m| {
        m["protected"] = json!(true);
        m["permissions"] = json!({
            "filesystem": {"read": ["documents", "~/Pictures"], "write": ["data"]},
            "network": "client",
            "devices": ["audio"]
        });
        m["compat"] = json!({"targets": ["native", "windows"], "runtimes": ["native", "wine"]});
        m["arch"] = json!(["x86_64", "aarch64"]);
        m["rollback"] = json!({"previous_version": "0.0.9"});
    });

    // Unsigned protected build is refused.
    let err = assert_fail(&run(tmp.path(), &["make", "sysapp"]));
    assert!(err.contains("protected"), "{err}");
    assert!(err.contains("--sign-key"), "{err}");

    // Signed build works and is deterministic.
    let key_s = key.to_str().unwrap();
    let text = assert_ok(&run(tmp.path(), &["make", "sysapp", "--sign-key", key_s]));
    assert!(text.contains("signed with key"), "{text}");
    assert!(text.contains("protected package"), "{text}");
    let first = fs::read(tmp.path().join("sysapp-0.1.0.airp")).unwrap();
    assert_ok(&run(tmp.path(), &["make", "sysapp", "--sign-key", key_s]));
    let second = fs::read(tmp.path().join("sysapp-0.1.0.airp")).unwrap();
    assert_eq!(first, second, "signed archive must be deterministic");

    let meta = archive_meta(&tmp.path().join("sysapp-0.1.0.airp"));
    assert_eq!(meta["format"], 3);
    assert_eq!(meta["protected"], true);
    assert_eq!(meta["signature"]["algorithm"], "ed25519");
    assert_eq!(meta["rollback"]["previous_version"], "0.0.9");

    let info = assert_ok(&run(tmp.path(), &["info", "sysapp-0.1.0.airp"]));
    assert!(info.contains("protected:  yes"), "{info}");
    assert!(info.contains("network client"), "{info}");
    assert!(info.contains("signature:  ed25519 verified"), "{info}");
    assert!(info.contains("rollback:"), "{info}");
    let verify = assert_ok(&run(tmp.path(), &["verify", "sysapp-0.1.0.airp"]));
    assert!(verify.contains("signature verified"), "{verify}");
    assert!(verify.contains("protected"), "{verify}");

    // Tampering with permissions after signing breaks the signature.
    rewrite_archive_meta(
        &tmp.path().join("sysapp-0.1.0.airp"),
        &tmp.path().join("tampered.airp"),
        |m| {
            m["permissions"]["network"] = json!("full");
        },
    );
    let err = assert_fail(&run(tmp.path(), &["verify", "tampered.airp"]));
    assert!(err.contains("signature verification failed"), "{err}");
    let err = assert_fail(&run(tmp.path(), &["info", "tampered.airp"]));
    assert!(err.contains("signature verification failed"), "{err}");

    // Stripping the signature from a protected package is refused.
    rewrite_archive_meta(
        &tmp.path().join("sysapp-0.1.0.airp"),
        &tmp.path().join("stripped.airp"),
        |m| {
            m.as_object_mut().unwrap().remove("signature");
        },
    );
    let err = assert_fail(&run(tmp.path(), &["verify", "stripped.airp"]));
    assert!(err.contains("protected"), "{err}");
    assert!(err.contains("unsigned"), "{err}");
}

#[test]
fn sign_command_signs_source_manifest() {
    let tmp = TempDir::new("signcmd");
    let key = write_test_key(tmp.path());
    assert_ok(&run(tmp.path(), &["init", "folderapp"]));
    edit_meta(tmp.path(), "folderapp", |m| {
        m["protected"] = json!(true);
    });
    let err = assert_fail(&run(tmp.path(), &["sign", "folderapp"]));
    assert!(err.contains("--sign-key"), "{err}");
    let text = assert_ok(&run(
        tmp.path(),
        &["sign", "folderapp", "--sign-key", key.to_str().unwrap()],
    ));
    assert!(text.contains("signed with key"), "{text}");
    let meta = read_meta(tmp.path(), "folderapp");
    assert_eq!(meta["signature"]["algorithm"], "ed25519");
    let doctor = assert_ok(&run(tmp.path(), &["doctor", "folderapp"]));
    assert!(doctor.contains("signature verified"), "{doctor}");
    // A source signature is not carried into the archive; make re-signs.
    let err = assert_fail(&run(tmp.path(), &["make", "folderapp"]));
    assert!(err.contains("protected"), "{err}");
}

#[test]
fn malformed_format3_fields_are_refused() {
    let cases: Vec<(&str, Value, &str)> = vec![
        ("format", json!(4), "unsupported package format 4"),
        ("arch", json!(["sparc"]), "unknown architecture"),
        (
            "permissions",
            json!({"network": "everything"}),
            "permissions.network",
        ),
        (
            "permissions",
            json!({"devices": ["telepathy"]}),
            "unknown device",
        ),
        (
            "permissions",
            json!({"filesystem": {"write": ["/etc"]}}),
            "protected system path",
        ),
        (
            "permissions",
            json!({"filesystem": {"read": ["../secrets"]}}),
            "bad scope",
        ),
        (
            "permissions",
            json!({"filesystem": {"read": ["all-my-files"]}}),
            "unknown scope",
        ),
        (
            "permissions",
            json!({"kernel": true}),
            "permissions: unknown key",
        ),
        ("protected", json!("yes"), "protected must be true or false"),
        (
            "compat",
            json!({"targets": ["amiga"]}),
            "unknown target",
        ),
        (
            "compat",
            json!({"runtimes": ["magic"]}),
            "unknown runtime",
        ),
        (
            "rollback",
            json!({"previous_version": "0.1.0"}),
            "must differ",
        ),
        (
            "rollback",
            json!({"previous_sha256": "xyz"}),
            "previous_version is required",
        ),
        (
            "critical",
            json!(["quantum-entanglement"]),
            "critical field",
        ),
        (
            "signature",
            json!({"algorithm": "rsa", "public_key": "AAAA", "signature": "AAAA"}),
            "signature.algorithm",
        ),
    ];
    for (i, (field, value, needle)) in cases.into_iter().enumerate() {
        let tmp = TempDir::new(&format!("bad{i}"));
        assert_ok(&run(tmp.path(), &["init", "demo"]));
        edit_meta(tmp.path(), "demo", |m| {
            m[field] = value;
        });
        let err = assert_fail(&run(tmp.path(), &["make", "demo"]));
        assert!(
            err.contains(needle),
            "case {field}: error {err:?} should contain {needle:?}"
        );
    }
}

#[test]
fn update_sets_rollback_and_drops_stale_signature() {
    let tmp = TempDir::new("update3");
    let key = write_test_key(tmp.path());
    assert_ok(&run(tmp.path(), &["init", "demo"]));
    assert_ok(&run(
        tmp.path(),
        &["sign", "demo", "--sign-key", key.to_str().unwrap()],
    ));
    assert!(read_meta(tmp.path(), "demo").get("signature").is_some());
    let text = assert_ok(&run(tmp.path(), &["update", "demo"]));
    assert!(text.contains("0.1.0 -> 0.1.1"), "{text}");
    assert!(text.contains("stale signature removed"), "{text}");
    let meta = read_meta(tmp.path(), "demo");
    assert_eq!(meta["version"], "0.1.1");
    assert_eq!(meta["rollback"]["previous_version"], "0.1.0");
    assert!(meta.get("signature").is_none());
    assert_ok(&run(tmp.path(), &["make", "demo"]));
    let info = assert_ok(&run(tmp.path(), &["info", "demo-0.1.1.airp"]));
    assert!(info.contains("rollback:"), "{info}");
    assert!(info.contains("0.1.0"), "{info}");
}
