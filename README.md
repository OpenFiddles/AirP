# AirP

AirP (`airp`) is the `.airp` package creator for FlairiumOS, written in Rust.
AirCake (`aircake`) is the package manager; the two tools are separate.

AirP scaffolds packages, builds deterministic `.airp` archives, checks them,
and publishes them to the package repository. It never runs package code.

## Commands

```
airp init [name]                                            scaffold a package folder
airp create <name> [--bin|--desktop|--tui]                  create a project from a template
airp make [dir] [--out <path>]                              build <name>-<version>.airp
airp info <file.airp>                                       metadata and contents of a .airp
airp verify <file.airp>                                     structure + payload hash checks
airp push [dir|file.airp] [--repo <path>] [--dry-run]       publish source + release + index + git push
airp update [dir] [--patch|--minor|--major|--set x.y.z]     bump version and refresh payload hash
airp doctor [dir]                                           health-check a package
airp redo [dir]                                             clean rebuild + verify
airp help [command]                                         overall help or one command
```

## The `.airp` format (format 2)

A `.airp` file is a zip archive named `<name>-<version>.airp` with:

- `package.json` at the archive root, with format-2 metadata: `format`, `name`,
  `version`, `release`, `arch`, `license`, `maintainer`, `homepage`,
  `description`, `icon`, `requires`, `conflicts`, `provides`.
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
are stored with deflate. The same folder gives the same `.airp` bytes.

Archives are checked safely before use. AirP refuses absolute paths, `..`
paths, drive/backslash paths, device and fifo entries, symlink targets that
are absolute or escape the payload tree, duplicate entries, and archives above
512 MiB or 10000 entries.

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
hashing, archive safety rules, info/verify/update/doctor/redo, and push
against a temporary git repo.

## License

MIT. See [LICENSE](LICENSE).
