# AirP

AirP (`airp`) is the `.airp` package creator for FlairiumOS, written in Rust.
AirCake (`aircake`) is the package manager; the two tools are separate.

AirP scaffolds packages, builds deterministic `.airp` archives, checks them,
and publishes them to the package repository. It never runs package code.

## Commands

```
airp init [name]                                            scaffold a package folder
airp create <name> [--bin|--desktop|--tui]                  create a project from a template
airp make [dir] [--out <path>] [--sign-key <secret.key>]    build <name>-<version>.airp
airp info <file.airp>                                       metadata and contents of a .airp
airp verify <file.airp>                                     structure + payload hash checks
airp push [dir|file.airp] [--repo <path>] [--dry-run] [--sign-key <secret.key>]
                                                            publish source + release + index + git push
airp update [dir] [--patch|--minor|--major|--set x.y.z]     bump version and refresh payload hash
airp doctor [dir]                                           health-check a package
airp redo [dir] [--sign-key <secret.key>]                   clean rebuild + verify
airp sign [dir] --sign-key <secret.key>                     sign package.json in place
airp help [command]                                         overall help or one command
```

## The `.airp` format (format 3, format 2 still supported)

A `.airp` file is a zip archive named `<name>-<version>.airp` with:

- `package.json` at the archive root, with metadata: `format`, `name`,
  `version`, `release`, `arch`, `license`, `maintainer`, `homepage`,
  `description`, `icon`, `requires`, `conflicts`, `provides`, plus the
  format-3 fields below.
- `files/` payload tree. It mirrors the install root: `files/bin/foo` installs
  to `/usr/local/bin/foo`. Regular files and relative symbolic links that stay
  inside the payload tree are allowed; each symlink is stored as a zip entry
  with Unix mode `S_IFLNK | 0777` and its target as the entry content.
- Optional icon at the archive root, named by `icon` in `package.json`.

`airp make` stamps `sha256` into the archived `package.json`. This is the
payload tree hash: SHA-256 over each sorted regular payload relative path, a
NUL byte, and the file bytes, computed over `files/` only. Symlinks are
validated (non-empty relative target, no escape from `files/`) but are not
part of the hash, matching AirCake's tree hash. It is the same tree hash
AirCake uses for index entries. `airp verify` and `aircake install` refuse a
package whose payload does not match.

Archives are deterministic: entries are sorted (`package.json`, sorted payload
files, then the icon), timestamps are fixed at 1980-01-01 00:00:00, and files
are stored with deflate. The same folder (and the same signing key) gives the
same `.airp` bytes.

Archives are checked safely before use. AirP refuses absolute paths, `..`
paths, drive/backslash paths, device and fifo entries, symlink targets that
are absolute or escape the payload tree, duplicate entries, and archives above
512 MiB or 10000 entries.

### Format-3 fields

All optional; format-2 packages without them keep working and read as the
default-deny defaults. `airp init`/`create` scaffold format 3. Malformed
values, unknown `permissions`/`compat`/`rollback`/`signature` keys, unknown
architectures, formats above 3, and unknown fields listed in `critical` are
refused.

- `permissions` — sandbox manifest, **default-deny**:
  `{"filesystem": {"read": [scope...], "write": [scope...]},
    "network": "none"|"client"|"server"|"full",
    "devices": ["audio"|"camera"|"microphone"|"gpu"|"input"|"usb"|
                "bluetooth"|"location"|"sensors"]}`.
  A filesystem scope is a named scope (`home`, `documents`, `downloads`,
  `pictures`, `music`, `videos`, `config`, `cache`, `data`, `tmp`,
  `removable-media`) or a path scope (`~/Pictures`, `/usr/share/fonts`).
  Write scopes into system directories (`/etc`, `/usr`, ...) are refused.
  AirCake records and displays the manifest; the runtime sandbox that
  enforces it at exec time is FlairiumOS-side work.
- `protected` — boolean system-app flag (`system_app` is an accepted
  alias). Protected packages must be signed: `airp make` refuses to build
  one unsigned, `airp verify`/`info` refuse an unsigned or badly signed
  one, and AirCake refuses to remove one without `--force-protected`.
- `arch` — list of known architectures (`any`, `x86_64`, `aarch64`, `arm`,
  `armv6`, `armv7`, `i386`, `i686`, `riscv64`, `loongarch64`).
- `compat` — `{"targets": ["native"|"flairiumos"|"linux"|"windows"|"macos"|
  "android"|"ios"], "runtimes": ["native"|"airpacket"|"wine"|"proton"|
  "darling"|"art"], "min_os": "x.y.z"}`.
- `signature` — `{"algorithm": "ed25519", "key_id": "<16 hex>",
  "public_key": "<base64 32 bytes>", "signature": "<base64 64 bytes>"}`.
  The signature covers `airp-package-signature-v1\n` + the compact,
  key-sorted JSON of the manifest with the `signature` field removed
  (so it binds the payload hash and every permission). Sign with
  `airp make --sign-key <secret.key>` (archive only) or `airp sign`
  (source `package.json` in place, for folder-source packages). The key
  is a minisign unencrypted secret key, the same format AirCake uses for
  index signing — make one with `aircake keygen`, never commit it. The
  embedded public key proves integrity; AirCake anchors trust for
  protected packages against its trusted keys. A signature in the source
  folder is never carried into an archive (it covers the source
  manifest); archives are signed fresh or shipped unsigned.
- `rollback` — `{"previous_version": "x.y.z", "previous_release": n,
  "previous_sha256": "<64 hex>"}` pointer to the previous release.
  `airp update` sets it to the version being replaced and drops the
  now-stale signature.
- `critical` — list of field names a reader must understand; a reader
  that does not know a listed field refuses the package. Unknown
  non-critical fields are preserved for forward compatibility.

## Build

```sh
cargo build --release
```

Static musl builds:

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
cargo build --release --locked --target aarch64-unknown-linux-musl
```

All dependencies are pure Rust, so the binaries are static and need no C
toolchain.

## Push

`airp push` publishes a package to a `flairium-packages` checkout:

- copies the source to `packages/<name>/` (or extracts it from a `.airp`),
- builds `releases/<name>-<version>.airp`,
- rebuilds `index.json` in AirCake format,
- commits and pushes with `git`.

The default repo is `~/workspace/repos/flairium-packages`, or `$AIRP_REPO`,
or `--repo <path>`. `--dry-run` builds a temporary `.airp` and leaves the
repo untouched.

## Tests

```sh
cargo test
```

The test suite exercises scaffolding, deterministic archives, payload tree
hashing, archive safety rules, info/verify/update/doctor/redo, push
against a temporary git repo, and the format-3 fields (permissions,
protected signing, compat, rollback, malformed-field refusal).

## License

MIT. See [LICENSE](LICENSE).
