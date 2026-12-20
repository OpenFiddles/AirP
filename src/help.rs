pub const HELP: &str = "\
AirP -- the .airp package creator for FlairiumOS
(AirCake is the package manager; separate tools, separate jobs.)

usage: airp init [name]
       airp create <name> [--bin|--desktop|--tui]
       airp make [dir] [--out <path>] [--sign-key <secret.key>]
       airp push [dir|file.airp] [--repo <path>] [--dry-run] [--sign-key <secret.key>]
       airp update [dir] [--patch|--minor|--major|--set x.y.z]
       airp doctor [dir]
       airp redo [dir] [--sign-key <secret.key>]
       airp sign [dir] --sign-key <secret.key>
       airp info <file.airp>
       airp verify <file.airp>
       airp help [command]

  init    scaffold a package folder (package.json + files/ + README)
  create  create a new package project from a template
  make    build <name>-<version>.airp from a package folder
  push    publish to the package repo (source + release + index + git)
  update  bump version and refresh the payload hash
  doctor  health-check a package
  redo    clean rebuild + verify
  sign    sign package.json in place (Ed25519, minisign key)
  info    show a .airp's metadata and contents
  verify  structure + payload hash checks
  help    this help, or `airp help <command>`
";

const HELP_INIT: &str = "\
airp init [name]
  Scaffold a package folder: package.json (format-3 metadata,
  default-deny permissions),
  files/bin/<name> placeholder, README.md. With no name, scaffolds
  the current folder. Refuses if package.json already exists.
";

const HELP_CREATE: &str = "\
airp create <name> [--bin|--desktop|--tui]
  Create a new package project in ./<name> (refuses to overwrite a
  non-empty folder). --bin (default): placeholder program.
  --desktop: program + .desktop launcher + SVG icon. --tui:
  placeholder terminal-menu program.
";

const HELP_MAKE: &str = "\
airp make [dir] [--out <path>] [--sign-key <secret.key>]
  Build <name>-<version>.airp from a package folder: package.json
  with the payload tree hash stamped in, files/ payload, icon.
  Deterministic archive (sorted entries, 1980 timestamps).
";

const HELP_PUSH: &str = "\
airp push [dir|file.airp] [--repo <path>] [--dry-run] [--sign-key <secret.key>]
  Publish to the package repo: source into packages/<name>/,
  built .airp into releases/, index.json rebuilt in aircake format,
  then git commit + push. Default repo:
  ~/workspace/repos/flairium-packages (or $AIRP_REPO).
  --dry-run prints the plan and builds to a temp file only.
";

const HELP_UPDATE: &str = "\
airp update [dir] [--patch|--minor|--major|--set x.y.z]
  Bump the version in package.json (default --patch) and refresh
  the recorded payload sha256. Then `airp make` / `airp push`.
";

const HELP_DOCTOR: &str = "\
airp doctor [dir]
  Health-check a package: metadata valid, format 2 or 3,
  permissions/compat/signature checked, files/ payload
  present with safe in-tree symlinks, recorded hash matches, icon exists,
  built .airp verifies. Exit nonzero when problems are found.
";

const HELP_REDO: &str = "\
airp redo [dir] [--sign-key <secret.key>]
       airp sign [dir] --sign-key <secret.key>
  Clean rebuild: delete the stale <name>-<version>.airp, make it
  again from the folder, and verify the result.
";

const HELP_INFO: &str = "\
airp info <file.airp>
  Show a .airp's metadata, artifact hash and contents.
";

const HELP_VERIFY: &str = "\
airp verify <file.airp>
  Structure + payload hash checks on a .airp file. A signature is
  verified whenever present, and required for protected packages.
";

const HELP_SIGN: &str = "\
airp sign [dir] --sign-key <secret.key>
  Stamp the payload hash and sign package.json in place with an
  Ed25519 minisign secret key. Folder-source protected packages
  ship this signed manifest; `airp make --sign-key` signs the
  archive instead and leaves the source folder untouched.
";

const HELP_HELP: &str = "\
airp help [command]
  Overall help, or help for one command.
";

pub fn command_help(name: &str) -> Option<&'static str> {
    match name {
        "init" => Some(HELP_INIT),
        "create" => Some(HELP_CREATE),
        "make" => Some(HELP_MAKE),
        "push" => Some(HELP_PUSH),
        "update" => Some(HELP_UPDATE),
        "doctor" => Some(HELP_DOCTOR),
        "redo" => Some(HELP_REDO),
        "sign" => Some(HELP_SIGN),
        "info" => Some(HELP_INFO),
        "verify" => Some(HELP_VERIFY),
        "help" => Some(HELP_HELP),
        _ => None,
    }
}
