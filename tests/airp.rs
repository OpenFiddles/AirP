use airp::archive::{load_archive, verify_path};
use airp::meta::tree_hash;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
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
            "airp-test-{}-{}-{}",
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

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_airp")
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(bin())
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
    assert!(!out.status.success(), "command unexpectedly succeeded");
    stderr(out)
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}{}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_zip(path: &Path, entries: &[(&str, &[u8], u32)]) {
    let file = fs::File::create(path).unwrap();
    let mut writer = ZipWriter::new(file);
    let base = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(DateTime::default());
    for (name, data, mode) in entries {
        writer
            .start_file(*name, base.unix_permissions(*mode))
            .unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap();
}

/// Patch the external attributes (unix mode) of one central directory entry.
fn patch_central_mode(path: &Path, entry_name: &str, mode: u32) {
    let mut data = fs::read(path).unwrap();
    let needle = entry_name.as_bytes();
    let mut i = 0;
    while i + 46 <= data.len() {
        if &data[i..i + 4] == b"PK\x01\x02" {
            let name_len = u16::from_le_bytes([data[i + 28], data[i + 29]]) as usize;
            if name_len == needle.len() && &data[i + 46..i + 46 + name_len] == needle {
                data[i + 38..i + 42].copy_from_slice(&(mode << 16).to_le_bytes());
                fs::write(path, data).unwrap();
                return;
            }
        }
        i += 1;
    }
    panic!("central entry {} not found", entry_name);
}

/// Patch the uncompressed size field of one central directory entry.
fn patch_central_size(path: &Path, entry_name: &str, size: u32) {
    let mut data = fs::read(path).unwrap();
    let needle = entry_name.as_bytes();
    let mut i = 0;
    while i + 46 <= data.len() {
        if &data[i..i + 4] == b"PK\x01\x02" {
            let name_len = u16::from_le_bytes([data[i + 28], data[i + 29]]) as usize;
            if name_len == needle.len() && &data[i + 46..i + 46 + name_len] == needle {
                data[i + 24..i + 28].copy_from_slice(&size.to_le_bytes());
                fs::write(path, data).unwrap();
                return;
            }
        }
        i += 1;
    }
    panic!("central entry {} not found", entry_name);
}

#[test]
fn help_and_version_match_interface() {
    let tmp = TempDir::new("help");
    let out = run(tmp.path(), &["--version"]);
    let text = assert_ok(&out);
    assert!(text.starts_with("airp 0.2.0"), "version: {text}");
    let out = run(tmp.path(), &["-V"]);
    assert_eq!(assert_ok(&out), text);

    let help = assert_ok(&run(tmp.path(), &["help"]));
    for cmd in [
        "init", "create", "make", "push", "update", "doctor", "redo", "info", "verify", "help",
    ] {
        assert!(help.contains(cmd), "help missing {cmd}");
    }
    assert!(help.contains("airp make [dir] [--out <path>] [--sign-key <secret.key>]"));
    assert!(help.contains("airp push [dir|file.airp] [--repo <path>] [--dry-run] [--sign-key <secret.key>]"));

    let out = run(tmp.path(), &["help", "make"]);
    assert!(assert_ok(&out).contains("Deterministic archive"));
    let out = run(tmp.path(), &["help", "bogus"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("no help for"));

    let out = run(tmp.path(), &["bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unknown command: bogus"));

    let out = run(tmp.path(), &[]);
    assert!(assert_ok(&out).contains("AirP -- the .airp package creator"));
}

#[test]
fn init_and_create_scaffold_templates() {
    let tmp = TempDir::new("scaffold");
    let out = run(tmp.path(), &["init", "demo"]);
    let text = assert_ok(&out);
    assert!(text.contains("scaffolded demo package in demo"));
    assert!(tmp.path().join("demo/package.json").is_file());
    assert!(tmp.path().join("demo/README.md").is_file());
    assert!(tmp.path().join("demo/files/bin/demo").is_file());
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(tmp.path().join("demo/package.json")).unwrap())
            .unwrap();
    assert_eq!(meta["format"], 3);
    assert_eq!(meta["protected"], false);
    assert_eq!(meta["permissions"]["network"], "none");
    assert_eq!(meta["permissions"]["filesystem"]["read"], serde_json::json!([]));
    assert_eq!(meta["compat"]["targets"], serde_json::json!(["native"]));
    assert_eq!(meta["name"], "demo");
    assert_eq!(meta["version"], "0.1.0");
    assert_eq!(meta["release"], 1);
    assert_eq!(meta["arch"], serde_json::json!(["any"]));
    assert_eq!(meta["license"], "MIT");
    assert_eq!(meta["requires"], serde_json::json!({}));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(tmp.path().join("demo/files/bin/demo"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }

    let out = run(tmp.path(), &["init", "demo"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("already has a package.json"));

    let out = run(tmp.path(), &["init", "Bad Name"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("bad package name"));

    let out = run(tmp.path(), &["create", "desk", "--desktop"]);
    assert!(assert_ok(&out).contains("created desktop package project desk/"));
    assert!(tmp.path().join("desk/desk.svg").is_file());
    assert!(tmp
        .path()
        .join("desk/files/share/applications/desk.desktop")
        .is_file());
    assert!(tmp
        .path()
        .join("desk/files/share/icons/hicolor/scalable/apps/desk.svg")
        .is_file());
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(tmp.path().join("desk/package.json")).unwrap())
            .unwrap();
    assert_eq!(meta["icon"], "desk.svg");
    assert_eq!(meta["description"], "desk for FlairiumOS (desktop app)");

    let out = run(tmp.path(), &["create", "tui", "--tui"]);
    assert!(assert_ok(&out).contains("created tui package project tui/"));
    let script = fs::read_to_string(tmp.path().join("tui/files/bin/tui")).unwrap();
    assert!(script.contains("printf 'tui"));
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(tmp.path().join("tui/package.json")).unwrap())
            .unwrap();
    assert_eq!(meta["description"], "tui for FlairiumOS (terminal app)");

    let out = run(tmp.path(), &["create", "desk"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("already exists and is not empty"));
}

#[test]
fn tree_hash_matches_algorithm() {
    let files = vec![
        ("a.txt".to_string(), b"hello".to_vec()),
        ("dir/b".to_string(), b"world".to_vec()),
    ];
    assert_eq!(
        tree_hash(&files),
        "edeb327af0b0dfeee5dae3c440a3d81da2137444efc6fba92e481ba2a9be1a0d"
    );
    // Independent computation of the same algorithm.
    let mut hasher = Sha256::new();
    hasher.update(b"a.txt\0hello");
    hasher.update(b"dir/b\0world");
    let expected = {
        let digest = hasher.finalize();
        digest
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    };
    assert_eq!(tree_hash(&files), expected);
    // Order of input does not matter.
    let mut reversed = files.clone();
    reversed.reverse();
    assert_eq!(tree_hash(&files), tree_hash(&reversed));
}

#[test]
fn make_is_deterministic_and_stamps_payload_hash() {
    let tmp = TempDir::new("make");
    assert_ok(&run(tmp.path(), &["init", "demo"]));
    fs::create_dir_all(tmp.path().join("demo/files/share")).unwrap();
    fs::write(
        tmp.path().join("demo/files/bin/tool"),
        b"#!/bin/sh\necho tool\n",
    )
    .unwrap();
    fs::write(tmp.path().join("demo/files/share/data.txt"), b"abc").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            tmp.path().join("demo/files/bin/tool"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }

    let out = run(tmp.path(), &["make", "demo", "--out", "a.airp"]);
    let text = assert_ok(&out);
    assert!(text.contains("a.airp"));
    assert!(text.contains("payload tree sha256"));
    assert_ok(&run(tmp.path(), &["make", "demo", "--out", "b.airp"]));
    let a = fs::read(tmp.path().join("a.airp")).unwrap();
    let b = fs::read(tmp.path().join("b.airp")).unwrap();
    assert_eq!(
        a, b,
        "same folder must give byte-for-byte identical archives"
    );

    // Local file header: deflate, fixed 1980-01-01 00:00:00 timestamp.
    assert_eq!(&a[0..4], b"PK\x03\x04");
    assert_eq!(u16::from_le_bytes([a[8], a[9]]), 8);
    assert_eq!(u16::from_le_bytes([a[10], a[11]]), 0);
    assert_eq!(u16::from_le_bytes([a[12], a[13]]), 0x0021);

    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(a.clone())).unwrap();
    let names: Vec<String> = (0..zip.len())
        .map(|i| zip.by_index(i).unwrap().name().to_string())
        .collect();
    assert_eq!(
        names,
        vec![
            "package.json",
            "files/bin/demo",
            "files/bin/tool",
            "files/share/data.txt"
        ]
    );
    for i in 0..zip.len() {
        let f = zip.by_index(i).unwrap();
        assert_eq!(f.last_modified().unwrap().year(), 1980);
        assert_eq!(f.compression(), CompressionMethod::Deflated);
    }

    let mut pkg_bytes = Vec::new();
    zip.by_name("package.json")
        .unwrap()
        .read_to_end(&mut pkg_bytes)
        .unwrap();
    let pkg: Value = serde_json::from_slice(&pkg_bytes).unwrap();
    let expected = {
        let files = vec![
            (
                "bin/demo".to_string(),
                fs::read(tmp.path().join("demo/files/bin/demo")).unwrap(),
            ),
            ("bin/tool".to_string(), b"#!/bin/sh\necho tool\n".to_vec()),
            ("share/data.txt".to_string(), b"abc".to_vec()),
        ];
        tree_hash(&files)
    };
    assert_eq!(pkg["sha256"], expected);
    let artifact_sha = {
        let mut hasher = Sha256::new();
        hasher.update(&a);
        hasher
            .finalize()
            .iter()
            .map(|x| format!("{:02x}", x))
            .collect::<String>()
    };
    assert!(text.contains(&artifact_sha));
    assert!(text.contains(&expected));

    // The source package.json is not modified by make.
    let source: Value =
        serde_json::from_str(&fs::read_to_string(tmp.path().join("demo/package.json")).unwrap())
            .unwrap();
    assert!(source.get("sha256").is_none());
}

#[test]
fn desktop_icon_is_included_at_root_last() {
    let tmp = TempDir::new("icon");
    assert_ok(&run(tmp.path(), &["create", "desk", "--desktop"]));
    assert_ok(&run(tmp.path(), &["make", "desk"]));
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(
        fs::read(tmp.path().join("desk-0.1.0.airp")).unwrap(),
    ))
    .unwrap();
    let names: Vec<String> = (0..zip.len())
        .map(|i| zip.by_index(i).unwrap().name().to_string())
        .collect();
    assert_eq!(names.last().unwrap(), "desk.svg");
    assert_eq!(names[0], "package.json");
    let info = assert_ok(&run(tmp.path(), &["info", "desk-0.1.0.airp"]));
    assert!(info.contains("payload sha256:"));
    assert!(info.contains("    desk.svg"));
    let verify = assert_ok(&run(tmp.path(), &["verify", "desk-0.1.0.airp"]));
    assert!(verify.contains("3 payload file(s), 0 symlink(s), payload hash verified"));
}

#[test]
fn verify_rejects_tampering_and_unsafe_archives() {
    let tmp = TempDir::new("verify");
    assert_ok(&run(tmp.path(), &["init", "demo"]));
    assert_ok(&run(tmp.path(), &["make", "demo"]));
    let archive_path = tmp.path().join("demo-0.1.0.airp");
    let verify = assert_ok(&run(tmp.path(), &["verify", "demo-0.1.0.airp"]));
    assert!(verify.contains("demo 0.1.0: ok (1 payload file(s), 0 symlink(s), payload hash verified, unsigned)"));

    let valid_pkg = {
        let mut zip = zip::ZipArchive::new(fs::File::open(&archive_path).unwrap()).unwrap();
        let mut buf = Vec::new();
        zip.by_name("package.json")
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        buf
    };

    // Tampered payload.
    write_zip(
        &tmp.path().join("tampered.airp"),
        &[
            ("package.json", &valid_pkg, 0o644),
            ("files/bin/demo", b"tampered\n", 0o755),
        ],
    );
    let err = assert_fail(&run(tmp.path(), &["verify", "tampered.airp"]));
    assert!(err.contains("payload hash mismatch"), "{err}");

    // Absolute, parent, drive, backslash paths.
    for (name, entries) in [
        ("abs.airp", vec![("/etc/passwd", b"x" as &[u8])]),
        ("dotdot.airp", vec![("../evil", b"x")]),
        ("drive.airp", vec![("C:/evil", b"x")]),
        ("backslash.airp", vec![("\\evil", b"x")]),
    ] {
        let mut all: Vec<(&str, &[u8], u32)> = vec![("package.json", &valid_pkg, 0o644)];
        for (n, d) in entries {
            all.push((n, d, 0o644));
        }
        write_zip(&tmp.path().join(name), &all);
        let err = assert_fail(&run(tmp.path(), &["verify", name]));
        assert!(err.contains("unsafe path in archive"), "{name}: {err}");
    }

    // Device and fifo entries (patched external attributes).
    for (name, mode) in [("device.airp", 0o020644u32), ("fifo.airp", 0o010644)] {
        write_zip(
            &tmp.path().join(name),
            &[
                ("package.json", &valid_pkg, 0o644),
                ("files/special", b"target", 0o644),
            ],
        );
        patch_central_mode(&tmp.path().join(name), "files/special", mode);
        let err = assert_fail(&run(tmp.path(), &["verify", name]));
        assert!(
            err.contains("refusing non-regular file in archive"),
            "{name}: {err}"
        );
    }

    // A symlink whose target escapes the payload root is refused.
    write_zip(
        &tmp.path().join("escape.airp"),
        &[
            ("package.json", &valid_pkg, 0o644),
            ("files/bin/link", b"../../etc/passwd", 0o644),
        ],
    );
    patch_central_mode(&tmp.path().join("escape.airp"), "files/bin/link", 0o120777);
    let err = assert_fail(&run(tmp.path(), &["verify", "escape.airp"]));
    assert!(err.contains("escapes payload root"), "{err}");

    // Duplicate entry (zip writer rejects duplicates, so patch a name).
    let dup_path = tmp.path().join("duplicate.airp");
    write_zip(
        &dup_path,
        &[
            ("package.json", &valid_pkg, 0o644),
            ("files/a", b"one", 0o644),
            ("files/z", b"two", 0o644),
        ],
    );
    let mut dup_bytes = fs::read(&dup_path).unwrap();
    let mut pos = 0;
    while pos + 7 <= dup_bytes.len() {
        if &dup_bytes[pos..pos + 7] == b"files/z" {
            dup_bytes[pos..pos + 7].copy_from_slice(b"files/a");
        }
        pos += 1;
    }
    fs::write(&dup_path, dup_bytes).unwrap();
    let err = assert_fail(&run(tmp.path(), &["verify", "duplicate.airp"]));
    assert!(err.contains("duplicate file in archive"), "{err}");

    // Trailing garbage, too small, no EOCD.
    let mut trail = fs::read(&archive_path).unwrap();
    trail.extend_from_slice(b"JUNK");
    fs::write(tmp.path().join("trail.airp"), trail).unwrap();
    let err = assert_fail(&run(tmp.path(), &["verify", "trail.airp"]));
    assert!(err.contains("trailing garbage"), "{err}");

    fs::write(tmp.path().join("tiny.airp"), b"x").unwrap();
    let err = assert_fail(&run(tmp.path(), &["verify", "tiny.airp"]));
    assert!(err.contains("too small to be a zip archive"), "{err}");

    fs::write(tmp.path().join("notzip.airp"), vec![b'x'; 100]).unwrap();
    let err = assert_fail(&run(tmp.path(), &["verify", "notzip.airp"]));
    assert!(err.contains("no zip end-of-central-directory"), "{err}");

    // Missing files/ payload.
    write_zip(
        &tmp.path().join("nofiles.airp"),
        &[("package.json", &valid_pkg, 0o644)],
    );
    let err = assert_fail(&run(tmp.path(), &["verify", "nofiles.airp"]));
    assert!(err.contains("no files/ payload in archive"), "{err}");

    // Size cap (patch central directory size above 512 MiB).
    write_zip(
        &tmp.path().join("big.airp"),
        &[
            ("package.json", &valid_pkg, 0o644),
            ("files/big", b"x", 0o644),
        ],
    );
    patch_central_size(&tmp.path().join("big.airp"), "files/big", 513 * 1024 * 1024);
    let err = assert_fail(&run(tmp.path(), &["verify", "big.airp"]));
    assert!(err.contains("too large to unpack safely"), "{err}");

    // File-count cap (10,001 entries).
    {
        let file = fs::File::create(tmp.path().join("many.airp")).unwrap();
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(DateTime::default());
        writer
            .start_file("package.json", opts.unix_permissions(0o644))
            .unwrap();
        writer.write_all(&valid_pkg).unwrap();
        for i in 0..10_001 {
            writer
                .start_file(format!("files/f{}", i), opts.unix_permissions(0o644))
                .unwrap();
        }
        writer.finish().unwrap();
    }
    let err = assert_fail(&run(tmp.path(), &["verify", "many.airp"]));
    assert!(err.contains("too large to unpack safely"), "{err}");

    // Missing argument.
    let err = assert_fail(&run(tmp.path(), &["verify"]));
    assert!(err.contains("verify needs a .airp file"));
    let err = assert_fail(&run(tmp.path(), &["info"]));
    assert!(err.contains("info needs a .airp file"));
}

#[test]
fn info_update_doctor_and_redo() {
    let tmp = TempDir::new("workflow");
    assert_ok(&run(tmp.path(), &["init", "demo"]));
    let doctor = assert_ok(&run(tmp.path(), &["doctor", "demo"]));
    assert!(doctor.contains("[warn] no payload sha256 recorded yet"));
    assert!(doctor.contains("doctor: healthy"));

    assert_ok(&run(tmp.path(), &["make", "demo"]));
    let info = assert_ok(&run(tmp.path(), &["info", "demo-0.1.0.airp"]));
    assert!(info.contains("demo 0.1.0 (release 1)"));
    assert!(info.contains("payload sha256:"));
    assert!(info.contains("artifact:"));
    assert!(info.contains("    files/bin/demo"));

    let out = assert_ok(&run(tmp.path(), &["update", "demo", "--minor"]));
    assert!(out.contains("demo: 0.1.0 -> 0.2.0"));
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(tmp.path().join("demo/package.json")).unwrap())
            .unwrap();
    assert_eq!(meta["version"], "0.2.0");
    assert_eq!(meta["sha256"].as_str().unwrap().len(), 64);
    let doctor = assert_ok(&run(tmp.path(), &["doctor", "demo"]));
    assert!(doctor.contains("recorded payload sha256 matches files/"));
    assert!(doctor.contains("doctor: healthy"));

    assert_ok(&run(tmp.path(), &["update", "demo", "--set", "1.2.3"]));
    let out = assert_ok(&run(tmp.path(), &["update", "demo", "--major"]));
    assert!(out.contains("1.2.3 -> 2.0.0"));
    let out = assert_ok(&run(tmp.path(), &["update", "demo", "--patch"]));
    assert!(out.contains("2.0.0 -> 2.0.1"));
    let err = assert_fail(&run(tmp.path(), &["update", "demo", "--set", "bad"]));
    assert!(err.contains("bad version"), "{err}");

    // Change payload, redo removes stale built files and rebuilds cleanly.
    fs::write(
        tmp.path().join("demo/files/bin/demo"),
        b"#!/bin/sh\necho changed\n",
    )
    .unwrap();
    fs::copy(
        tmp.path().join("demo-0.1.0.airp"),
        tmp.path().join("demo-2.0.1.airp"),
    )
    .unwrap();
    let out = assert_ok(&run(tmp.path(), &["redo", "demo"]));
    assert!(out.contains("removed stale demo-2.0.1.airp"));
    assert!(out.contains("redo: demo 2.0.1 rebuilt clean and verified"));

    // Doctor detects hash mismatch.
    fs::write(tmp.path().join("demo/files/bin/demo"), b"changed again\n").unwrap();
    let out = run(tmp.path(), &["doctor", "demo"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("recorded payload sha256 does not match files/"));
    assert!(stderr(&out).contains("problem(s) found"));

    // Symlinks in payload survive make and verify; escaping targets are refused.
    assert_ok(&run(tmp.path(), &["update", "demo", "--patch"]));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("demo", tmp.path().join("demo/files/bin/link")).unwrap();
        let out = assert_ok(&run(tmp.path(), &["make", "demo"]));
        assert!(out.contains("payload file(s), 1 symlink(s)"));
        let verify = assert_ok(&run(tmp.path(), &["verify", "demo-2.0.2.airp"]));
        assert!(verify.contains("1 payload file(s), 1 symlink(s), payload hash verified"));
        let mut zip = zip::ZipArchive::new(fs::File::open(tmp.path().join("demo-2.0.2.airp")).unwrap()).unwrap();
        let mut target = String::new();
        {
            let entry = zip.by_name("files/bin/link").unwrap();
            assert_eq!(entry.unix_mode().unwrap() & 0o170000, 0o120000);
        }
        zip.by_name("files/bin/link").unwrap().read_to_string(&mut target).unwrap();
        assert_eq!(target, "demo");
        std::fs::remove_file(tmp.path().join("demo/files/bin/link")).unwrap();
        std::os::unix::fs::symlink("../../escape", tmp.path().join("demo/files/bin/link")).unwrap();
        let out = run(tmp.path(), &["doctor", "demo"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(stdout(&out).contains("escapes payload root"));
        std::fs::remove_file(tmp.path().join("demo/files/bin/link")).unwrap();
    }

    // Doctor detects missing icon and bad format.
    let tmp2 = TempDir::new("doctor");
    assert_ok(&run(tmp2.path(), &["create", "desk", "--desktop"]));
    fs::remove_file(tmp2.path().join("desk/desk.svg")).unwrap();
    let out = run(tmp2.path(), &["doctor", "desk"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("[FAIL] icon desk.svg exists"));

    let tmp3 = TempDir::new("doctor-format");
    assert_ok(&run(tmp3.path(), &["init", "demo"]));
    let p = tmp3.path().join("demo/package.json");
    let mut meta: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
    meta["format"] = serde_json::json!(1);
    meta["license"] = serde_json::json!("");
    meta["description"] = serde_json::json!("");
    fs::write(&p, serde_json::to_string_pretty(&meta).unwrap() + "\n").unwrap();
    let out = run(tmp3.path(), &["doctor", "demo"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert!(text.contains("[FAIL] format is 1 (want 2 or 3)"));
    assert!(text.contains("[warn] license is empty"));
    assert!(text.contains("[warn] description is empty"));
}

#[test]
fn push_publishes_source_release_index_and_git() {
    let tmp = TempDir::new("push");
    assert_ok(&run(tmp.path(), &["init", "demo"]));

    // Package repo with a bare remote and upstream configured.
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("packages")).unwrap();
    fs::create_dir_all(repo.join("releases")).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    git(&repo, &["config", "user.name", "Test"]);
    fs::write(repo.join("README.md"), "repo\n").unwrap();
    // Existing index entry establishes the source base prefix.
    fs::write(
        repo.join("index.json"),
        r#"{"format":2,"generated_by":"test","packages":{"old":{"format":2,"name":"old","version":"1.0.0","release":1,"arch":["any"],"license":"MIT","maintainer":"","homepage":"","description":"old","icon":"","requires":{},"conflicts":[],"provides":[],"source":"bitbucket:openfiddles/flairium-packages/old@main","path":"packages/old","sha256":"x"}}}"#,
    )
    .unwrap();
    git(&repo, &["add", "--all"]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    let bare = tmp.path().join("bare.git");
    let out = Command::new("git")
        .args(["init", "-q", "--bare"])
        .arg(&bare)
        .output()
        .unwrap();
    assert!(out.status.success());
    git(&repo, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&repo, &["push", "-q", "-u", "origin", "main"]);

    // Dry run leaves the repo untouched.
    let before: Vec<PathBuf> = walk_files(&repo);
    let out = assert_ok(&run(
        tmp.path(),
        &["push", "demo", "--repo", "repo", "--dry-run"],
    ));
    assert!(out.contains("dry run: repo untouched"));
    assert!(out.contains("/tmp/airp-dryrun-demo-0.1.0.airp"));
    assert_eq!(before, walk_files(&repo));

    // Real push.
    let out = assert_ok(&run(tmp.path(), &["push", "demo", "--repo", "repo"]));
    assert!(out.contains("airp push demo 0.1.0 -> repo"));
    assert!(out.contains("index rebuilt: 1 package(s)"));
    assert!(repo.join("packages/demo/package.json").is_file());
    assert!(repo.join("packages/demo/files/bin/demo").is_file());
    assert!(repo.join("releases/demo-0.1.0.airp").is_file());
    let verify = assert_ok(&run(
        tmp.path(),
        &["verify", "repo/releases/demo-0.1.0.airp"],
    ));
    assert!(verify.contains("payload hash verified"));
    let index: Value =
        serde_json::from_str(&fs::read_to_string(repo.join("index.json")).unwrap()).unwrap();
    assert_eq!(index["format"], 2);
    assert_eq!(index["generated_by"], "airp push");
    let entry = &index["packages"]["demo"];
    assert_eq!(entry["name"], "demo");
    assert_eq!(entry["version"], "0.1.0");
    assert_eq!(
        entry["source"],
        "bitbucket:openfiddles/flairium-packages/demo@main"
    );
    assert_eq!(entry["path"], "packages/demo");
    assert_eq!(
        entry["sha256"],
        airp::meta::tree_hash_folder(&repo.join("packages/demo")).unwrap()
    );
    assert!(index["packages"].get("old").is_none());

    let bare_log = Command::new("git")
        .args(["log", "--format=%s", "-1", "main"])
        .current_dir(&bare)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&bare_log.stdout).trim(),
        "packages: demo 0.1.0 (airp push)"
    );

    // Second push has nothing to commit.
    let out = assert_ok(&run(tmp.path(), &["push", "demo", "--repo", "repo"]));
    assert!(out.contains("already up to date in the repo; nothing to commit"));

    // Push from a .airp file extracts source (with stamped package.json, 0644).
    let tmp2 = TempDir::new("push-airp");
    assert_ok(&run(tmp2.path(), &["init", "demo"]));
    assert_ok(&run(tmp2.path(), &["make", "demo"]));
    let repo2 = tmp2.path().join("repo");
    fs::create_dir_all(repo2.join("packages")).unwrap();
    git(&repo2, &["init", "-q", "-b", "main"]);
    git(&repo2, &["config", "user.email", "test@example.com"]);
    git(&repo2, &["config", "user.name", "Test"]);
    fs::write(repo2.join("README.md"), "repo\n").unwrap();
    git(&repo2, &["add", "--all"]);
    git(&repo2, &["commit", "-q", "-m", "init"]);
    let bare2 = tmp2.path().join("bare.git");
    let out = Command::new("git")
        .args(["init", "-q", "--bare"])
        .arg(&bare2)
        .output()
        .unwrap();
    assert!(out.status.success());
    git(
        &repo2,
        &["remote", "add", "origin", bare2.to_str().unwrap()],
    );
    git(&repo2, &["push", "-q", "-u", "origin", "main"]);

    let only = tmp2.path().join("only");
    fs::create_dir_all(&only).unwrap();
    fs::copy(
        tmp2.path().join("demo-0.1.0.airp"),
        only.join("demo-0.1.0.airp"),
    )
    .unwrap();
    let out = assert_ok(&run(
        &only,
        &["push", "demo-0.1.0.airp", "--repo", "../repo"],
    ));
    assert!(out.contains("airp push demo 0.1.0 -> ../repo"));
    let extracted: Value = serde_json::from_str(
        &fs::read_to_string(repo2.join("packages/demo/package.json")).unwrap(),
    )
    .unwrap();
    assert!(extracted["sha256"].is_string());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(repo2.join("packages/demo/files/bin/demo"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);
    }
    assert_ok(&run(&only, &["verify", "../repo/releases/demo-0.1.0.airp"]));

    // Not a package repo checkout.
    let err = assert_fail(&run(tmp.path(), &["push", "demo", "--repo", "nope"]));
    assert!(err.contains("is not a flairium-packages checkout"));
}

fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn rec(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            if path.file_name().map(|n| n == ".git").unwrap_or(false) {
                continue;
            }
            if path.is_dir() {
                rec(root, &path, out);
            } else {
                out.push(path.strip_prefix(root).unwrap().to_path_buf());
            }
        }
    }
    rec(root, root, &mut out);
    out
}

// Silence unused import warnings if the helpers above change.
#[allow(dead_code)]
fn _unused(mut f: fs::File) {
    let _ = f.seek(SeekFrom::Start(0));
}

#[allow(dead_code)]
fn _load_archive_used() {
    let _ = load_archive("missing");
    let _ = verify_path("missing");
}
