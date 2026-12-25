//! Command-entry ("shortcut") management: `acheck` / `ac` launchers.
//! Equivalent logic to acheck.py L18260-21764, adapted to the Rust
//! binary: the managed copy is the executable itself (no interpreter,
//! no pyc bootstrap). Compatibility kept where it matters for existing
//! installs:
//! * same dirs: user `~/.local/share/acheck` + `~/.local/bin`
//!   (XDG_DATA_HOME honored when absolute and home not explicit),
//!   system `$ACHECK_SYSROOT|/usr/local` -> `share/acheck` + `bin`;
//! * same state file `shortcut-state.json`, format_version 1, same
//!   keys (managed_script now points at the managed binary);
//! * launcher marker `# acheck-managed: <instance_id>`; the parser
//!   also accepts the two legacy Python formats (plain exec and
//!   pyc-bootstrap) so status/change/remove work on pre-Rust installs
//!   and install can migrate them (fork detection);
//! * name rules, shell-word denylist, full PATH + known-system-dir
//!   scan, `ac` future-risk gate, exclusive publish (hard-link /
//!   O_EXCL, never overwrite unknown objects), ownership re-check
//!   (sha256 + marker + template) immediately before every unlink,
//!   flock-serialized load-modify-save, corrupt state = refuse to
//!   delete/overwrite anything;
//! * CLI rc semantics: 0 ok, 1 partial/business failure, 2 usage /
//!   conflict / Windows; `--json` only for status.
//! - Windows: unsupported, exactly as baseline (rc 2, creates nothing).
//! - Interactive prompts are callbacks; integration wires stdin/i18n.

// M12: json! is only used by the unix implementation; the
// unconditional import failed Windows clippy -D warnings.
#[cfg(unix)]
use serde_json::{json, Value};
#[cfg(unix)]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const STATE_VERSION: u64 = 1;
pub const STATE_FILE: &str = "shortcut-state.json";
pub const MANAGED_NAME: &str = "acheck-bin";
pub const DEFAULT_NAMES: [&str; 2] = ["acheck", "ac"];
pub const KNOWN_SYSTEM_DIRS: [&str; 6] = [
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
];
pub const SHELL_WORDS: &[&str] = &[
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "for",
    "while",
    "until",
    "do",
    "done",
    "case",
    "esac",
    "function",
    "select",
    "time",
    "coproc",
    "in",
    "echo",
    "cd",
    "pwd",
    "export",
    "alias",
    "unalias",
    "set",
    "unset",
    "readonly",
    "shift",
    "test",
    "source",
    "exit",
    "return",
    "break",
    "continue",
    "exec",
    "eval",
    "command",
    "type",
    "hash",
    "umask",
    "trap",
    "jobs",
    "fg",
    "bg",
    "kill",
    "wait",
    "ulimit",
    "getopts",
    "let",
    "declare",
    "local",
    "typeset",
    "read",
    "printf",
    "true",
    "false",
    "logout",
    "history",
    "dirs",
    "pushd",
    "popd",
    "suspend",
    "bind",
    "builtin",
    "caller",
    "compgen",
    "complete",
    "compopt",
    "disown",
    "enable",
    "help",
    "mapfile",
    "readarray",
    "shopt",
    "times",
    "fc",
];
pub const AC_RISK_EN: &str = "ac is provided by the acct/psacct accounting package; \
installing those packages later may shadow this shortcut. In Windows PowerShell, \
ac is also a built-in alias for Add-Content.";
#[cfg(unix)]
const LAUNCHER_MAX: usize = 65536;
#[cfg(unix)]
const STATE_MAX: usize = 262144;

/// Structured shortcut message (Neon4 A1): kind + args, never a
/// pre-formatted English string. `Display` is the canonical English
/// rendering (JSON `error` field, leg-level CLI, tests); the
/// integration layer renders six languages by exhaustive `match`
/// over this enum, so a new variant cannot compile until it is
/// localized. OS errors ride in `Io` verbatim (never swallowed).
/// What already sits at a shortcut target (Neon5 A1: structured,
/// never an English detail string the UI must string-match).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExistingKind {
    Symlink,
    Directory,
    File,
}
impl ExistingKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExistingKind::Symlink => "existing symlink",
            ExistingKind::Directory => "existing directory",
            ExistingKind::File => "existing file",
        }
    }
}

/// Interactive confirmation the leg asks the UI to render (Neon5 A1:
/// typed prompt, no English string the UI prefix-matches / passes
/// through). Exhaustive match in the UI localizes every variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmPrompt {
    AcRisk,
    /// Interactive remove confirmation (baseline L0138): sorted entry
    /// names the user is about to delete.
    RemoveAll {
        entries: Vec<String>,
    },
}

/// Install conflict interaction (baseline `_shortcut_install_impl`
/// interactive branch, inline L0072-L0081): the leg owns the loop
/// (re-check custom names, 5-try cap, degraded/cancel semantics);
/// the UI only renders prompts and returns the user's reply.
/// `None` resolver = non-interactive: any blocked/risk name fails
/// the whole install before anything is written (baseline parity;
/// never silently degrade).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictPrompt {
    /// Present the conflicts once (L0072 header + per-name findings
    /// + L0073 ac-risk lines). Reply is ignored (use Ack).
    Present {
        blocked: Vec<(String, Vec<ShortcutMessage>)>,
        risk: Vec<String>,
    },
    /// Ask [1] custom [2] degraded-only [3] cancel (+[4] accept ac
    /// risk when `risk_unconfirmed`). L0074/L0075/L0076.
    Choose { risk_unconfirmed: bool },
    /// Ask a replacement name for `for_name` (L0078); empty/EOF
    /// reply cancels (L0079).
    CustomName { for_name: String },
    /// One-line notice; reply ignored (use Ack).
    Notice(ConflictNotice),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictNotice {
    /// L0080: custom name already in this install list.
    DuplicateName { name: String },
    /// Custom rename landed on `ac`: the future-risk explanation
    /// (L0073) was only shown in the initial Present, so a rename
    /// into `ac` reached the [4] accept prompt unexplained.
    AcRisk { name: String },
    /// Custom name itself blocked: findings for the new name.
    CustomBlocked {
        name: String,
        findings: Vec<ShortcutMessage>,
    },
    /// Unrecognised menu answer (baseline `invalid_input`).
    InvalidInput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictReply {
    Ack,
    /// Menu answer: 1 custom, 2 degraded-only, 3 cancel,
    /// 4 accept ac risk. Anything else is invalid input.
    Choice(u8),
    /// Custom-name answer; None/empty = cancel.
    Name(Option<String>),
    /// EOF / Ctrl-C at the choice prompt = cancel (L0077).
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortcutMessage {
    // fmt_finding classes
    InvalidName {
        name: String,
    },
    TargetExists {
        kind: ExistingKind,
        path: String,
    },
    PathHit {
        first: bool,
        path: String,
    },
    SystemPathHit {
        path: String,
    },
    AcRiskFinding,
    AlreadyOwned {
        path: String,
    },
    // install / change / remove business errors
    HomeNotAbsolute {
        path: String,
    },
    SystemRootNotAbsolute {
        path: String,
    },
    InvalidInstanceId {
        id: String,
    },
    PermissionDeniedState {
        path: String,
    },
    StateCorruptOverwrite {
        path: String,
    },
    StateCorruptDelete {
        path: String,
    },
    StateCorruptChange,
    StateCorruptStatus {
        path: String,
    },
    NoShortcuts {
        scope: String,
    },
    EmptyNames,
    DuplicateNames {
        names: Vec<String>,
    },
    CancelledByUser,
    NonUtf8ManagedPath {
        path: String,
    },
    EntryNotInstalled {
        name: String,
    },
    EntryAlreadyInstalled {
        name: String,
    },
    NewNameSame {
        name: String,
    },
    ManagedPathMismatch {
        state_path: String,
        current: String,
    },
    CannotReadLegacyLauncher,
    AcRiskNotConfirmedInstall,
    AcRiskNotConfirmedChange,
    Randomness,
    CannotReadSourceBinary {
        path: String,
    },
    ExistingNotOurs {
        name: String,
    },
    LauncherStartupCheck {
        name: String,
    },
    LauncherStartupCheckOldKept {
        name: String,
    },
    ChangedDuringInstall {
        name: String,
    },
    TargetAppeared {
        path: String,
    },
    CannotWriteLauncherTemp {
        err: Box<ShortcutMessage>,
    },
    CannotSaveState {
        err: Box<ShortcutMessage>,
    },
    CannotSaveStateAfterRemove {
        err: Box<ShortcutMessage>,
    },
    CannotSaveTransitionState {
        err: Box<ShortcutMessage>,
        new: String,
        old: String,
        rolled_back: bool,
    },
    CannotSaveFinalState {
        err: Box<ShortcutMessage>,
    },
    OldEntryPreDeleteRecheck {
        old: String,
        path: String,
    },
    OutsideLauncherDir {
        name: String,
        path: String,
    },
    PreDeleteRecheck {
        name: String,
        path: String,
        why: String,
    },
    ManagedHashMismatch {
        path: String,
    },
    CannotRemoveStateFile {
        path: String,
        err: String,
    },
    CacheResidual {
        path: String,
        files: String,
    },
    /// L0184: cache-dir cleanup failed (remove path).
    CacheCleanFailed {
        path: String,
        err: String,
    },
    /// L0081: conflicts remain after the interactive loop.
    ConflictsRemain {
        names: Vec<String>,
    },
    /// L0083: degraded choice left nothing installable.
    NoEntriesLeft,
    /// L0094: dropped old launcher could not be removed.
    CannotRemoveDropped {
        path: String,
        why: String,
    },
    /// L0093: install rollback could not remove the launcher.
    RollbackIncomplete {
        name: String,
        path: String,
        why: String,
    },
    /// L0126: change rollback could not remove the new launcher.
    ChangeRollbackIncomplete {
        path: String,
        why: String,
    },
    CannotCreateLockFile {
        path: String,
        err: String,
    },
    CannotLockState {
        path: String,
    },
    FlockFailed,
    NewManagedStartupCheck,
    CannotBackUpManaged {
        err: String,
    },
    Io {
        err: String,
    },
    Named {
        name: String,
        inner: Box<ShortcutMessage>,
    },
}
impl ShortcutMessage {
    pub fn io(e: &std::io::Error) -> Self {
        ShortcutMessage::Io { err: e.to_string() }
    }
    pub fn named(name: &str, inner: ShortcutMessage) -> Self {
        ShortcutMessage::Named {
            name: name.to_string(),
            inner: Box::new(inner),
        }
    }
}
impl std::fmt::Display for ShortcutMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use ShortcutMessage::*;
        match self {
            InvalidName { name } => write!(f, "invalid name {name:?}"),
            TargetExists { kind, path } => {
                write!(f, "target already exists ({}): {path}", kind.as_str())
            }
            PathHit { first, path } => {
                write!(f, "PATH hit{}: {path}", if *first { " (first)" } else { "" })
            }
            SystemPathHit { path } => write!(f, "system path hit: {path}"),
            AcRiskFinding => write!(f, "known future risk 'ac': {AC_RISK_EN}"),
            AlreadyOwned { path } => write!(f, "already owned: {path}"),
            HomeNotAbsolute { path } => {
                write!(f, "Home directory is not an absolute path: {path}")
            }
            SystemRootNotAbsolute { path } => {
                write!(f, "System root is not an absolute path: {path}")
            }
            InvalidInstanceId { id } => write!(f, "Invalid instance id: {id:?}"),
            PermissionDeniedState { path } => {
                write!(f, "Permission denied reading state file: {path}")
            }
            StateCorruptOverwrite { path } => write!(
                f,
                "State file is corrupt: {path}; refusing to overwrite anything"
            ),
            StateCorruptDelete { path } => write!(
                f,
                "State file is corrupt: {path} (refusing to delete anything)"
            ),
            StateCorruptChange => {
                write!(f, "State file is corrupt; refusing to change anything")
            }
            StateCorruptStatus { path } => write!(f, "State file is corrupt: {path}"),
            NoShortcuts { scope } => {
                write!(f, "No shortcuts installed (scope {scope})")
            }
            EmptyNames => write!(f, "No names given (--names is empty)"),
            DuplicateNames { names } => {
                let repr: Vec<String> = names.iter().map(|n| format!("'{n}'")).collect();
                write!(f, "Duplicate names: [{}]", repr.join(", "))
            }
            CancelledByUser => write!(f, "Cancelled by user"),
            NonUtf8ManagedPath { path } => {
                write!(f, "Managed path is not valid UTF-8: {path}")
            }
            EntryNotInstalled { name } => write!(f, "Entry not installed: {name}"),
            EntryAlreadyInstalled { name } => {
                write!(f, "Entry already installed: {name}")
            }
            NewNameSame { name } => {
                write!(f, "New name is the same as old name: {name}")
            }
            ManagedPathMismatch { state_path, current } => write!(
                f,
                "Managed script path in state ({state_path}) does not match current install ({current}); refusing rename"
            ),
            CannotReadLegacyLauncher => write!(f, "Cannot read legacy launcher"),
            AcRiskNotConfirmedInstall => write!(
                f,
                "ac risk not confirmed ({AC_RISK_EN}); pass --accept-ac-risk"
            ),
            AcRiskNotConfirmedChange => {
                write!(f, "ac risk not confirmed; pass --accept-ac-risk")
            }
            Randomness => {
                write!(f, "Cannot obtain strong randomness for instance id")
            }
            CannotReadSourceBinary { path } => {
                write!(f, "Cannot read source binary {path}")
            }
            ExistingNotOurs { name } => {
                write!(f, "{name}: existing entry is not verifiably ours; kept")
            }
            LauncherStartupCheck { name } => write!(
                f,
                "{name}: launcher failed minimal startup check (--help)"
            ),
            LauncherStartupCheckOldKept { name } => write!(
                f,
                "{name}: launcher failed minimal startup check (--help); old entry kept"
            ),
            ChangedDuringInstall { name } => {
                write!(f, "{name}: existing entry changed during install; kept")
            }
            TargetAppeared { path } => write!(
                f,
                "Target appeared during install: {path} (refusing to overwrite)"
            ),
            CannotWriteLauncherTemp { err } => {
                write!(f, "Cannot write launcher temp file: {err}")
            }
            CannotSaveState { err } => write!(f, "Cannot save state: {err}"),
            CannotSaveStateAfterRemove { err } => {
                write!(f, "Cannot save state after remove: {err}")
            }
            CannotSaveTransitionState { err, rolled_back, .. } => write!(
                f,
                "Cannot save transition state: {err}{}",
                if *rolled_back {
                    "; rename rolled back"
                } else {
                    "; rollback incomplete, new launcher kept"
                }
            ),
            CannotSaveFinalState { err } => write!(
                f,
                "Cannot save final state: {err} (transition state with both entries remains)"
            ),
            OldEntryPreDeleteRecheck { old, .. } => write!(
                f,
                "Old entry {old} failed pre-delete re-check; both entries kept"
            ),
            OutsideLauncherDir { name, .. } => {
                write!(f, "{name} is outside the launcher directory; kept")
            }
            PreDeleteRecheck { name, why, .. } => write!(
                f,
                "{name} failed the pre-delete re-check ({why}); kept, handle manually"
            ),
            ManagedHashMismatch { .. } => write!(
                f,
                "Managed copy does not match state hash; kept with state for manual handling"
            ),
            CannotRemoveStateFile { err, .. } => {
                write!(f, "Cannot remove state file: {err}")
            }
            CacheResidual { path, files } => write!(
                f,
                "Cache directory {path} contains files not ours ({files}); kept, handle manually"
            ),
            CacheCleanFailed { path, err } => {
                write!(f, "Cannot clean cache directory {path}: {err}")
            }
            ConflictsRemain { names } => {
                write!(f, "Conflicts remain after interaction: {}", names.join(", "))
            }
            NoEntriesLeft => write!(f, "No entries left to install"),
            CannotRemoveDropped { path, why } => {
                write!(f, "Cannot remove dropped old launcher {path}: {why}")
            }
            RollbackIncomplete { name, path, why } => write!(
                f,
                "{name}: rollback incomplete: launcher {path} failed the pre-delete re-check ({why}); file kept, handle manually"
            ),
            ChangeRollbackIncomplete { path, why } => write!(
                f,
                "Rollback incomplete: new launcher {path} failed the pre-delete re-check ({why}); file kept, handle manually"
            ),
            CannotCreateLockFile { path, err } => {
                write!(f, "Cannot create state lock file {path}: {err}")
            }
            CannotLockState { path } => write!(f, "Cannot lock state file {path}"),
            FlockFailed => write!(f, "flock failed"),
            NewManagedStartupCheck => write!(
                f,
                "New managed binary failed minimal startup check (--help); old copy kept"
            ),
            CannotBackUpManaged { err } => {
                write!(f, "Cannot back up managed copy: {err}")
            }
            Io { err } => write!(f, "{err}"),
            Named { name, inner } => write!(f, "{name}: {inner}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShortcutError {
    pub message: ShortcutMessage,
    pub rc: i32,
}
impl ShortcutError {
    fn new(message: ShortcutMessage, rc: i32) -> Self {
        Self { message, rc }
    }
}
impl std::fmt::Display for ShortcutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for ShortcutError {}
type SResult<T> = Result<T, ShortcutError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    User,
    System,
}
impl Scope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::System => "system",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub scope: Scope,
    pub data_dir: PathBuf,
    pub bin_dir: PathBuf,
    pub state_path: PathBuf,
    pub managed: PathBuf,
}

/// `home` explicit (tests) ignores XDG_DATA_HOME, as baseline.
pub fn shortcut_paths(scope: Scope, home: Option<&Path>, sysroot: Option<&Path>) -> SResult<Paths> {
    let (data_dir, bin_dir) = match scope {
        Scope::User => {
            let h: PathBuf = match home {
                Some(h) => h.to_path_buf(),
                None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()),
            };
            if !h.is_absolute() {
                return Err(ShortcutError::new(
                    ShortcutMessage::HomeNotAbsolute {
                        path: h.display().to_string(),
                    },
                    2,
                ));
            }
            let base = if home.is_none() {
                match std::env::var_os("XDG_DATA_HOME") {
                    Some(x) if Path::new(&x).is_absolute() => PathBuf::from(x),
                    _ => h.join(".local/share"),
                }
            } else {
                h.join(".local/share")
            };
            (base.join("acheck"), h.join(".local/bin"))
        }
        Scope::System => {
            let prefix: PathBuf = match sysroot {
                Some(s) => s.to_path_buf(),
                None => match std::env::var_os("ACHECK_SYSROOT") {
                    Some(s) if !s.is_empty() => PathBuf::from(s),
                    _ => PathBuf::from("/usr/local"),
                },
            };
            if !prefix.is_absolute() {
                return Err(ShortcutError::new(
                    ShortcutMessage::SystemRootNotAbsolute {
                        path: prefix.display().to_string(),
                    },
                    2,
                ));
            }
            (prefix.join("share/acheck"), prefix.join("bin"))
        }
    };
    Ok(Paths {
        scope,
        state_path: data_dir.join(STATE_FILE),
        managed: data_dir.join(MANAGED_NAME),
        data_dir,
        bin_dir,
    })
}

pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
        && !SHELL_WORDS.contains(&name)
}

pub fn valid_instance_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// POSIX sh single-quote, same result as Python shlex.quote for the
/// paths we emit (quote always; `'` -> `'"'"'`).
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

/// New launcher: thin sh, exec managed binary + "$@". No cd/eval/$*.
pub fn launcher_content(managed: &Path, instance_id: &str) -> SResult<String> {
    if !valid_instance_id(instance_id) {
        return Err(ShortcutError::new(
            ShortcutMessage::InvalidInstanceId {
                id: instance_id.to_string(),
            },
            2,
        ));
    }
    let managed_str = managed.to_str().ok_or_else(|| {
        ShortcutError::new(
            ShortcutMessage::NonUtf8ManagedPath {
                path: managed.display().to_string(),
            },
            2,
        )
    })?;
    Ok(format!(
        "#!/bin/sh\n# acheck-managed: {instance_id}\nexec {} \"$@\"\n",
        sh_quote(managed_str)
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLauncher {
    /// Managed target: binary (new) or acheck.py (legacy formats).
    pub target: String,
    pub old_format: bool,
    /// Legacy pyc-bootstrap (-c code): parseable for migration /
    /// removal, but its -c payload is arbitrary Python, so it must
    /// never be copied-and-executed (change/rename path).
    pub pyc_bootstrap: bool,
}

/// Split one sh command line into words honoring single/double quotes
/// and backslash (subset of shlex.split sufficient for our templates,
/// including quoted paths spanning lines). Shell metacharacters
/// outside single quotes are rejected, not split through: the old
/// splitter treated `;cmd`, `$(cmd)`, backticks, redirections and
/// globs as literal word text, so a launcher the shell would run
/// as multiple commands parsed as one innocent exec.
fn sh_split(s: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    let mut in_word = false;
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            // Unquoted newline/CR terminates the command: a second
            // command line is not our template.
            '\n' | '\r' => return None,
            ';' | '&' | '|' | '<' | '>' | '(' | ')' | '$' | '`' | '*' | '?' | '[' => return None,
            // Comment / tilde expansion only at word start.
            '#' | '~' if !in_word => return None,
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => cur.push(c),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        // Substitution still runs inside double
                        // quotes; only the whole-word "$@" argument
                        // forwarding of our template is allowed.
                        '$' => {
                            // Only the whole-word "$@" forwarding
                            // form: "foo$@" concatenates argument
                            // expansion into the word and must not
                            // parse as a plain target path.
                            if !cur.is_empty()
                                || chars.next() != Some('@')
                                || chars.peek() != Some(&'"')
                            {
                                return None;
                            }
                            cur.push_str("$@");
                        }
                        '`' => return None,
                        '\\' => match chars.next()? {
                            '\n' => return None, // line continuation
                            c @ ('"' | '\\' | '$' | '`') => cur.push(c),
                            c => {
                                cur.push('\\');
                                cur.push(c);
                            }
                        },
                        c => cur.push(c),
                    }
                }
            }
            '\\' => {
                in_word = true;
                match chars.next()? {
                    '\n' => return None, // line continuation
                    c => cur.push(c),
                }
            }
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    Some(words)
}

/// Legacy interpreter must be an absolute python binary path
/// (sys.executable shape): /bin/sh or an arbitrary executable
/// pointing at acheck.py is not a legacy launcher of ours.
fn valid_python_interp(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    let base = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    for stem in ["python", "pypy"] {
        if let Some(rest) = base.strip_prefix(stem) {
            // "", "3", "3.12"
            let ok = rest.is_empty()
                || rest.bytes().all(|b| b.is_ascii_digit())
                || rest.split_once('.').is_some_and(|(a, b)| {
                    !a.is_empty()
                        && !b.is_empty()
                        && a.bytes().all(|c| c.is_ascii_digit())
                        && b.bytes().all(|c| c.is_ascii_digit())
                });
            if ok {
                return true;
            }
        }
    }
    false
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse new format + both legacy Python formats (migration/removal).
pub fn parse_launcher(text: &str, instance_id: &str) -> Option<ParsedLauncher> {
    let rest = text.strip_prefix("#!/bin/sh\n")?;
    let marker = format!("# acheck-managed: {instance_id}\n");
    let exec_text = rest.strip_prefix(&marker)?;
    if !exec_text.ends_with('\n') || exec_text[..exec_text.len() - 1].ends_with('\n') {
        // Quoted paths may contain LF inside quotes; only a trailing
        // blank line is structural garbage. Baseline rejects a final
        // "\n\n" too; keep that.
        if exec_text.ends_with("\n\n") {
            return None;
        }
        if !exec_text.ends_with('\n') {
            return None;
        }
    }
    // sh_split strips quoting: '$@' / \$@ / bare $@ must not pass
    // as argument forwarding. Require literal trailing "$@".
    if !exec_text[..exec_text.len() - 1].ends_with(" \"$@\"") {
        return None;
    }
    let parts = sh_split(&exec_text[..exec_text.len() - 1])?;
    // new: exec <managed> "$@"
    if parts.len() == 3 && parts[0] == "exec" && parts[2] == "$@" {
        return Some(ParsedLauncher {
            target: parts[1].clone(),
            old_format: false,
            pyc_bootstrap: false,
        });
    }
    // legacy plain: exec <interp> <script> "$@"
    if parts.len() == 4 && parts[0] == "exec" && parts[3] == "$@" && valid_python_interp(&parts[1])
    {
        return Some(ParsedLauncher {
            target: parts[2].clone(),
            old_format: true,
            pyc_bootstrap: false,
        });
    }
    // legacy pyc bootstrap (8 or 10 fields, -c / -I -c): script at
    // 4/5, pyc at 5/6, sha256 hash(es) after it. Every field is
    // shape-checked; the -c code itself stays untrusted (see
    // pyc_bootstrap) because no exact template survives to pin.
    // Pyc must sit in the script's own __pycache__, not any
    // directory that happens to end with that shape.
    let pyc_shape = |pyc: &str, script: &str| match script.rsplit_once('/') {
        Some((dir, _)) => pyc == format!("{dir}/__pycache__/acheck.pyc"),
        None => false,
    };
    if parts.len() == 8
        && parts[0] == "exec"
        && parts[2] == "-c"
        && parts[7] == "$@"
        && valid_python_interp(&parts[1])
        && !parts[3].is_empty()
        && pyc_shape(&parts[5], &parts[4])
        && is_sha256_hex(&parts[6])
    {
        return Some(ParsedLauncher {
            target: parts[4].clone(),
            old_format: true,
            pyc_bootstrap: true,
        });
    }
    if parts.len() == 10
        && parts[0] == "exec"
        && parts[2] == "-I"
        && parts[3] == "-c"
        && parts[9] == "$@"
        && valid_python_interp(&parts[1])
        && !parts[4].is_empty()
        && pyc_shape(&parts[6], &parts[5])
        && is_sha256_hex(&parts[7])
        && is_sha256_hex(&parts[8])
    {
        return Some(ParsedLauncher {
            target: parts[5].clone(),
            old_format: true,
            pyc_bootstrap: true,
        });
    }
    None
}

/// Check finding class (Neon5 A1: enum, not a string kind with an
/// English detail; fmt_finding matches exhaustively, so an unknown
/// class cannot leak through as raw text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    Invalid,
    TargetOwn,
    TargetForeign(ExistingKind),
    PathHit,
    SystemHit,
    AcRisk,
}
impl FindingKind {
    /// Stable JSON `kind` string (status warnings shape).
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingKind::Invalid => "invalid",
            FindingKind::TargetOwn => "target_own",
            FindingKind::TargetForeign(_) => "target_foreign",
            FindingKind::PathHit => "path_hit",
            FindingKind::SystemHit => "system_hit",
            FindingKind::AcRisk => "ac_risk",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: FindingKind,
    pub name: String,
    pub path: Option<PathBuf>,
    pub first: bool,
}

pub fn blocked(findings: &[Finding]) -> bool {
    findings.iter().any(|f| {
        matches!(
            f.kind,
            FindingKind::Invalid
                | FindingKind::TargetForeign(_)
                | FindingKind::PathHit
                | FindingKind::SystemHit
        )
    })
}

#[cfg(unix)]
mod imp {
    use super::*;
    use crate::update::{hex_encode, sha256_hex};
    use std::collections::HashSet;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;

    pub fn canon_entry(path: &Path) -> PathBuf {
        let parent = path.parent().unwrap_or(Path::new(""));
        let real = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        match path.file_name() {
            Some(n) => real.join(n),
            None => real,
        }
    }

    fn path_in_bin_dir(path: &Path, bin_dir: &Path) -> bool {
        let parent = path.parent().unwrap_or(Path::new(""));
        let a = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        let b = fs::canonicalize(bin_dir).unwrap_or_else(|_| bin_dir.to_path_buf());
        a == b
    }

    fn is_executable_file(p: &Path) -> bool {
        // M26: access() checks REAL ids, and for root X_OK
        // succeeds on any execute bit -- a system-scope install
        // run as root misjudged shadowing both ways (owner-only
        // 0100 foreign file "executable", and effective-id
        // differences ignored). Root: any execute bit means
        // some user can run it, so it shadows. Non-root:
        // faccessat AT_EACCESS (effective ids) on Linux.
        use std::os::unix::ffi::OsStrExt;
        let md = match fs::metadata(p) {
            Ok(m) if m.is_file() => m,
            _ => return false,
        };
        if unsafe { libc::geteuid() } == 0 {
            return md.permissions().mode() & 0o111 != 0;
        }
        let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
            return false;
        };
        #[cfg(target_os = "linux")]
        unsafe {
            libc::faccessat(libc::AT_FDCWD, c.as_ptr(), libc::X_OK, libc::AT_EACCESS) == 0
        }
        #[cfg(not(target_os = "linux"))]
        unsafe {
            libc::access(c.as_ptr(), libc::X_OK) == 0
        }
    }

    /// M26 umask: create_dir_all under umask 077 made system
    /// dirs 0700, so ordinary users could not traverse to the
    /// 0755 launchers/managed copy. Newly created system dirs
    /// are chmod 0755; the managed data_dir (ours alone) is
    /// fixed even if a prior umask-077 install left it 0700.
    /// Pre-existing shared dirs (bin_dir) are never re-moded.
    fn ensure_dir(dir: &Path, scope: Scope, managed: bool) -> std::io::Result<()> {
        if scope != Scope::System {
            return fs::create_dir_all(dir);
        }
        let mut missing: Vec<PathBuf> = Vec::new();
        let mut cur = Some(dir);
        while let Some(d) = cur {
            if fs::symlink_metadata(d).is_ok() {
                break;
            }
            missing.push(d.to_path_buf());
            cur = d.parent();
        }
        fs::create_dir_all(dir)?;
        for d in &missing {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
        }
        if managed && missing.is_empty() {
            // Only our own data_dir, and only when it is a real
            // directory (never chmod through a symlink).
            if fs::symlink_metadata(dir)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false)
            {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
            }
        }
        Ok(())
    }

    /// Single-name full check; writes nothing. Mirrors baseline order:
    /// validity -> target object (lstat, dangling counts) -> full PATH
    /// scan -> known system dirs -> ac future risk.
    pub fn check_name(
        name: &str,
        bin_dir: &Path,
        own_entry_paths: &[PathBuf],
        path_dirs: Option<&[PathBuf]>,
        system_dirs: Option<&[PathBuf]>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !valid_name(name) {
            findings.push(Finding {
                kind: FindingKind::Invalid,
                name: name.into(),
                path: None,
                first: false,
            });
            return findings;
        }
        let own: HashSet<PathBuf> = own_entry_paths.iter().map(|p| canon_entry(p)).collect();
        let target = bin_dir.join(name);
        if let Ok(target_md) = fs::symlink_metadata(&target) {
            if own.contains(&canon_entry(&target)) {
                findings.push(Finding {
                    kind: FindingKind::TargetOwn,
                    name: name.into(),
                    path: Some(target),
                    first: false,
                });
            } else {
                let what = if target_md.file_type().is_symlink() {
                    ExistingKind::Symlink
                } else if target_md.is_dir() {
                    ExistingKind::Directory
                } else {
                    ExistingKind::File
                };
                findings.push(Finding {
                    kind: FindingKind::TargetForeign(what),
                    name: name.into(),
                    path: Some(target),
                    first: false,
                });
            }
        }
        let env_path;
        let dirs: &[PathBuf] = match path_dirs {
            Some(d) => d,
            None => {
                env_path = std::env::var_os("PATH")
                    .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
                    .unwrap_or_default();
                // leak-free enough: recompute below via owned vec path
                // (handled by caller passing path_dirs in tests; for the
                // env case we scan env_path directly)
                return check_name_scan(name, bin_dir, &own, findings, &env_path, system_dirs);
            }
        };
        check_name_scan(name, bin_dir, &own, findings, dirs, system_dirs)
    }

    fn check_name_scan(
        name: &str,
        _bin_dir: &Path,
        own: &HashSet<PathBuf>,
        mut findings: Vec<Finding>,
        path_dirs: &[PathBuf],
        system_dirs: Option<&[PathBuf]>,
    ) -> Vec<Finding> {
        let mut seen = HashSet::new();
        let mut first = true;
        for d in path_dirs {
            // Empty component = cwd (POSIX), never dropped; candidate
            // built from the raw component (no lexical .. collapse).
            let raw = if d.as_os_str().is_empty() {
                Path::new(".")
            } else {
                d.as_path()
            };
            let rd = fs::canonicalize(raw).unwrap_or_else(|_| raw.to_path_buf());
            if !seen.insert(rd) {
                continue;
            }
            let cand = raw.join(name);
            if own.contains(&canon_entry(&cand)) {
                continue;
            }
            if is_executable_file(&cand) {
                findings.push(Finding {
                    kind: FindingKind::PathHit,
                    name: name.into(),
                    path: Some(cand),
                    first,
                });
                first = false;
            }
        }
        let sys_owned: Vec<PathBuf>;
        let sys: &[PathBuf] = match system_dirs {
            Some(s) => s,
            None => {
                sys_owned = KNOWN_SYSTEM_DIRS.iter().map(PathBuf::from).collect();
                &sys_owned
            }
        };
        let mut seen = HashSet::new();
        for d in sys {
            if d.as_os_str().is_empty() {
                continue;
            }
            let rd = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
            if !seen.insert(rd) {
                continue;
            }
            let cand = d.join(name);
            if own.contains(&canon_entry(&cand)) {
                continue;
            }
            if is_executable_file(&cand) {
                findings.push(Finding {
                    kind: FindingKind::SystemHit,
                    name: name.into(),
                    path: Some(cand),
                    first: false,
                });
            }
        }
        if name == "ac"
            && !findings.iter().any(|f| {
                matches!(
                    f.kind,
                    FindingKind::PathHit
                        | FindingKind::SystemHit
                        | FindingKind::TargetForeign(_)
                        | FindingKind::TargetOwn
                )
            })
        {
            findings.push(Finding {
                kind: FindingKind::AcRisk,
                name: name.into(),
                path: None,
                first: false,
            });
        }
        findings
    }

    // -- state -------------------------------------------------------
    #[derive(Debug, Clone)]
    pub struct State {
        pub raw: Value,
        pub instance_id: String,
        pub entries: BTreeMap<String, Value>,
    }

    fn state_schema_ok(v: &Value) -> bool {
        // Lowercase only: every writer (Rust + legacy Python
        // hashlib hexdigest) emits lowercase, and every comparison
        // is against a lowercase computed hash -- an uppercase
        // recorded hash could never match, yet used to load as
        // valid and then report CHANGED/mismatch forever.
        fn is_sha(x: &Value) -> bool {
            x.as_str()
                .map(|s| {
                    s.len() == 64
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                .unwrap_or(false)
        }
        fn opt_sha(x: Option<&Value>) -> bool {
            // Optional hash fields: absent, null or "" (pyc compile
            // failure) are fine; a present value must be a hash.
            match x {
                None => true,
                Some(v) => v.is_null() || v.as_str() == Some("") || is_sha(v),
            }
        }
        v.get("format_version").and_then(Value::as_u64) == Some(STATE_VERSION)
            && v.get("entries").map(Value::is_object).unwrap_or(false)
            && v.get("instance_id")
                .and_then(Value::as_str)
                .map(valid_instance_id)
                .unwrap_or(false)
            // Required fields (SUPP-03): both the Rust writer and
            // the legacy Python writer always emit scope +
            // managed_sha256; treating them as optional let a
            // truncated/edited state load as valid and then fail
            // later (failed-upgrade path wrote "" and save_state
            // refused it as corrupt-overwrite).
            && matches!(v.get("scope").and_then(Value::as_str), Some("user" | "system"))
            && v.get("managed_sha256").map(is_sha).unwrap_or(false)
            && v.get("legacy_managed_sha256").map(is_sha).unwrap_or(true)
            && opt_sha(v.get("managed_pyc_sha256"))
            && opt_sha(v.get("legacy_managed_pyc_sha256"))
            && [
                "managed_script",
                "managed_pyc",
                "interpreter",
                "bin_dir",
                "install_status",
                "installed_version",
            ]
            .iter()
            .all(|f| v.get(f).map(Value::is_string).unwrap_or(true))
            && v["entries"]
                .as_object()
                .map(|e| {
                    e.iter().all(|(k, val)| {
                        valid_name(k)
                            && val.is_object()
                            // Entry fields are required too: an entry
                            // without path/sha256/marker can never
                            // verify intact, so it is corrupt, not
                            // a permanently-CHANGED entry.
                            && val
                                .get("path")
                                .and_then(Value::as_str)
                                .map(|s| !s.is_empty())
                                .unwrap_or(false)
                            && val.get("sha256").map(is_sha).unwrap_or(false)
                            && val
                                .get("marker")
                                .and_then(Value::as_str)
                                .map(valid_instance_id)
                                .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
    }

    /// (state, corrupt). PermissionError is an error, never "corrupt".
    /// O_NOFOLLOW|O_NONBLOCK + regular-file + 256KiB cap, as baseline.
    pub fn load_state(paths: &Paths) -> SResult<(Option<State>, bool)> {
        let mut opts = fs::OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut f = match opts.open(&paths.state_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((None, false)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(ShortcutError::new(
                    ShortcutMessage::PermissionDeniedState {
                        path: paths.state_path.display().to_string(),
                    },
                    1,
                ))
            }
            Err(_) => return Ok((None, true)),
        };
        let md = match f.metadata() {
            Ok(m) if m.is_file() => m,
            _ => return Ok((None, true)),
        };
        if md.len() as usize > STATE_MAX {
            return Ok((None, true));
        }
        let mut raw = Vec::new();
        if std::io::Read::take(&mut f, STATE_MAX as u64 + 1)
            .read_to_end(&mut raw)
            .is_err()
            || raw.len() > STATE_MAX
        {
            return Ok((None, true));
        }
        let v: Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => return Ok((None, true)),
        };
        // Baseline self-audit2 P-3: field-level garbage is corrupt
        // (path=123 / sha256=null / managed_sha256=123 used to pass
        // and crash or fake-normal later). Hashes must be 64-hex,
        // entry path a non-empty string, string fields strings;
        // managed_pyc_sha256 may be null/"" (pyc compile failure).
        let ok = state_schema_ok(&v);
        if !ok {
            return Ok((None, true));
        }
        let instance_id = v["instance_id"].as_str().unwrap().to_string();
        let entries = v["entries"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect();
        Ok((
            Some(State {
                raw: v,
                instance_id,
                entries,
            }),
            false,
        ))
    }

    fn random_suffix() -> Option<String> {
        let mut buf = [0u8; 12];
        getrandom::getrandom(&mut buf).ok()?;
        Some(hex_encode(&buf))
    }
    /// Create a fresh random-named temp file (O_EXCL, never follows a
    /// pre-planted symlink) in dir; retries on collision.
    fn create_random_temp(
        dir: &Path,
        prefix: &str,
        mode: u32,
    ) -> std::io::Result<(PathBuf, fs::File)> {
        for _ in 0..64 {
            let suffix = random_suffix().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "no strong randomness")
            })?;
            let tmp = dir.join(format!("{prefix}{suffix}.tmp"));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
            {
                Ok(f) => {
                    // DeepSeek DS3: open mode is umask-filtered; a
                    // system install under umask 077 published 0700
                    // launchers ordinary users cannot execute.
                    // fchmod the held fd to the exact mode.
                    if let Err(e) = f.set_permissions(fs::Permissions::from_mode(mode)) {
                        drop(f);
                        let _ = fs::remove_file(&tmp);
                        return Err(e);
                    }
                    return Ok((tmp, f));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "temp name collisions",
        ))
    }

    pub fn save_state(paths: &Paths, state: &Value) -> SResult<()> {
        // Serialize once (OPT-16): the same pretty body is size-
        // checked and written; previously to_string_pretty ran
        // twice per save.
        // F-32: validate the pretty form actually written
        // (+ newline); compact-only validation let a state
        // save fine and then load as corrupt (>STATE_MAX
        // pretty), locking shortcut management.
        let body = serde_json::to_string_pretty(state).map(|b| b + "\n").ok();
        // Full load schema: never write a state that reloads corrupt.
        let shape_ok = state_schema_ok(state)
            && body.as_ref().map(|b| b.len()).unwrap_or(usize::MAX) <= STATE_MAX;
        if !shape_ok {
            return Err(ShortcutError::new(
                ShortcutMessage::StateCorruptOverwrite {
                    path: paths.state_path.display().to_string(),
                },
                1,
            ));
        }
        let body = body.expect("shape_ok implies serialized");
        ensure_dir(&paths.data_dir, paths.scope, true)
            .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))?;
        let (tmp, tmp_file) = create_random_temp(&paths.data_dir, ".shortcut-state-", 0o600)
            .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))?;
        let mut tmp_file = Some(tmp_file);
        let r = (|| -> std::io::Result<()> {
            let mut f = tmp_file.take().expect("tmp file present");
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
            drop(f);
            if paths.scope == Scope::System {
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
            }
            fs::rename(&tmp, &paths.state_path)?;
            // Rename is the commit point (same rule as
            // publish_launcher_replace): a dir-sync failure after
            // it (unreadable 0333 dir, fs without dir fsync) must
            // not report the already-changed state as unsaved --
            // callers would roll back against a state that moved.
            if let Ok(d) = fs::File::open(&paths.data_dir) {
                let _ = d.sync_all();
            }
            Ok(())
        })();
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        r.map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))
    }

    // -- lock --------------------------------------------------------
    pub struct StateLock {
        file: fs::File,
    }
    impl StateLock {
        pub fn acquire(paths: &Paths) -> SResult<Self> {
            let lock_path = {
                let mut os = paths.state_path.as_os_str().to_os_string();
                os.push(".lock");
                PathBuf::from(os)
            };
            for _ in 0..100 {
                ensure_dir(&paths.data_dir, paths.scope, true)
                    .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))?;
                let f = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .mode(0o644)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&lock_path)
                    .map_err(|e| {
                        ShortcutError::new(
                            ShortcutMessage::CannotCreateLockFile {
                                path: lock_path.display().to_string(),
                                err: e.to_string(),
                            },
                            1,
                        )
                    })?;
                flock_bounded(f.as_raw_fd(), &paths.state_path)?;
                // Re-verify path inode == held fd (remove may have
                // unlinked while we waited); retry on mismatch.
                let same = match (fs::symlink_metadata(&lock_path), f.metadata()) {
                    (Ok(a), Ok(b)) => a.ino() == b.ino() && a.dev() == b.dev(),
                    _ => false,
                };
                if same {
                    return Ok(Self { file: f });
                }
                let _ = flock(f.as_raw_fd(), false);
            }
            Err(ShortcutError::new(
                ShortcutMessage::CannotLockState {
                    path: paths.state_path.display().to_string(),
                },
                1,
            ))
        }
    }
    impl Drop for StateLock {
        fn drop(&mut self) {
            let _ = flock(self.file.as_raw_fd(), false);
        }
    }
    fn flock(fd: i32, lock: bool) -> SResult<()> {
        let op = if lock { libc::LOCK_EX } else { libc::LOCK_UN };
        if unsafe { libc::flock(fd, op) } != 0 {
            return Err(ShortcutError::new(ShortcutMessage::FlockFailed, 1));
        }
        Ok(())
    }
    /// Bounded exclusive flock: LOCK_NB poll so EINTR cannot fail the
    /// acquire and a wedged holder cannot block us forever (the
    /// holder's verify_launcher is itself bounded at 20s/name).
    fn flock_bounded(fd: i32, state_path: &Path) -> SResult<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        loop {
            if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::WouldBlock
                && err.raw_os_error() != Some(libc::EINTR)
            {
                return Err(ShortcutError::new(ShortcutMessage::FlockFailed, 1));
            }
            if std::time::Instant::now() >= deadline {
                return Err(ShortcutError::new(
                    ShortcutMessage::CannotLockState {
                        path: state_path.display().to_string(),
                    },
                    1,
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    // -- launcher ownership ------------------------------------------
    fn read_launcher_capped(path: &Path) -> Option<Vec<u8>> {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        if !f.metadata().ok()?.is_file() {
            return None;
        }
        let mut buf = Vec::new();
        let mut chunk = [0u8; 65536];
        loop {
            match f.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > LAUNCHER_MAX {
                        return None;
                    }
                }
                Err(_) => return None,
            }
        }
        Some(buf)
    }

    pub fn entry_intact(path: &Path, entry: &Value, instance_id: &str, paths: &Paths) -> bool {
        let data = match read_launcher_capped(path) {
            Some(d) => d,
            None => return false,
        };
        if entry.get("sha256").and_then(Value::as_str) != Some(sha256_hex(&data).as_str()) {
            return false;
        }
        if let Some(m) = entry.get("marker").and_then(Value::as_str) {
            if m != instance_id {
                return false;
            }
        }
        // Target must be this install's managed binary (new format)
        // or its legacy acheck.py (old formats): a hash+marker match
        // pointing elsewhere is not ours to delete/replace/execute,
        // even if state was edited to bless the tampered bytes.
        match std::str::from_utf8(&data) {
            Ok(text) => match parse_launcher(text, instance_id) {
                Some(parsed) => {
                    let want = if parsed.old_format {
                        paths.data_dir.join("acheck.py")
                    } else {
                        paths.managed.clone()
                    };
                    canon_entry(Path::new(&parsed.target)) == canon_entry(&want)
                }
                None => false,
            },
            Err(_) => false,
        }
    }

    /// Old-format / old-target launcher of this instance that install
    /// may replace (migration). Byte-canonical check for the new
    /// format; legacy formats must point at a managed acheck.py in the
    /// same data dir.
    fn launcher_fork(path: &Path, instance_id: &str, paths: &Paths) -> bool {
        let data = match read_launcher_capped(path) {
            Some(d) => d,
            None => return false,
        };
        let text = match std::str::from_utf8(&data) {
            Ok(t) => t,
            Err(_) => return false,
        };
        let parsed = match parse_launcher(text, instance_id) {
            Some(p) => p,
            None => return false,
        };
        if parsed.old_format {
            let legacy = paths.data_dir.join("acheck.py");
            return canon_entry(Path::new(&parsed.target)) == canon_entry(&legacy);
        }
        // New format pointing at a stale managed path (moved install).
        canon_entry(Path::new(&parsed.target)) != canon_entry(&paths.managed)
            && text == launcher_content(Path::new(&parsed.target), instance_id).unwrap_or_default()
    }

    fn unlink_if_intact(
        path: &Path,
        entry: &Value,
        instance_id: &str,
        paths: &Paths,
    ) -> Result<(), String> {
        if !entry_intact(path, entry, instance_id, paths) {
            return Err("recheck".into());
        }
        // Neon-C TOCTOU: verify-then-unlink by path lets a swap
        // between check and remove_file delete a foreign file.
        // Rename to a random sibling first (atomic, same dir),
        // re-verify the renamed object, and only then unlink it;
        // a swapped-in foreign file fails re-verify and is
        // renamed back untouched. entry_intact reads through
        // O_NOFOLLOW, so a symlink swap also fails closed.
        let dir = path.parent().ok_or("no parent")?;
        let suffix = random_suffix().ok_or("no strong randomness")?;
        let aside = dir.join(format!(".acheck-unlink-{suffix}.tmp"));
        fs::rename(path, &aside).map_err(|e| e.to_string())?;
        if entry_intact(&aside, entry, instance_id, paths) {
            return fs::remove_file(&aside).map_err(|e| e.to_string());
        }
        // Not ours: put it back if the slot is still free.
        if fs::symlink_metadata(path).is_err() {
            let _ = fs::rename(&aside, path);
        }
        Err("recheck".into())
    }

    fn publish_launcher(
        bin_dir: &Path,
        name: &str,
        content: &[u8],
        scope: Scope,
    ) -> SResult<PathBuf> {
        ensure_dir(bin_dir, scope, false)
            .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))?;
        let target = bin_dir.join(name);
        let (tmp, mut tmp_file) =
            match create_random_temp(bin_dir, &format!(".acheck-launcher-{name}-"), 0o755) {
                Ok(v) => v,
                Err(e) => {
                    return Err(ShortcutError::new(
                        ShortcutMessage::CannotWriteLauncherTemp {
                            err: Box::new(ShortcutMessage::io(&e)),
                        },
                        1,
                    ))
                }
            };
        let write_tmp = (|| -> std::io::Result<()> {
            tmp_file.write_all(content)?;
            tmp_file.sync_all()
        })();
        drop(tmp_file);
        if let Err(e) = write_tmp {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                ShortcutMessage::CannotWriteLauncherTemp {
                    err: Box::new(ShortcutMessage::io(&e)),
                },
                1,
            ));
        }
        // M26 TOCTOU: smoke-test the random-named temp BEFORE
        // linking it to the well-known target name. Verifying
        // the target after publish executed whatever a swap in
        // the (possibly shared) bin_dir put there between link
        // and exec. Read-back equality first, so even a temp
        // swap is not executed blindly.
        if read_launcher_capped(&tmp).as_deref() != Some(content) || !verify_launcher(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                ShortcutMessage::LauncherStartupCheck {
                    name: name.to_string(),
                },
                1,
            ));
        }
        let result = match fs::hard_link(&tmp, &target) {
            Ok(()) => {
                // Persist the new directory entry like the direct
                // and replace paths already do.
                if let Ok(d) = fs::File::open(bin_dir) {
                    let _ = d.sync_all();
                }
                Ok(target.clone())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(ShortcutError::new(
                ShortcutMessage::TargetAppeared {
                    path: target.display().to_string(),
                },
                2,
            )),
            Err(_) => {
                // Restricted fs: O_CREAT|O_EXCL direct create.
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o755)
                    // Neon-C: O_NOFOLLOW like every other create
                    // in this module (defense in depth with O_EXCL).
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&target)
                {
                    Ok(mut f) => match f
                        .set_permissions(fs::Permissions::from_mode(0o755))
                        .and_then(|()| f.write_all(content))
                        .and_then(|()| f.sync_all())
                    {
                        Ok(()) => {
                            drop(f);
                            if let Ok(d) = fs::File::open(bin_dir) {
                                let _ = d.sync_all();
                            }
                            Ok(target.clone())
                        }
                        Err(e) => {
                            drop(f);
                            let _ = fs::remove_file(&target);
                            Err(ShortcutError::new(ShortcutMessage::io(&e), 1))
                        }
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        Err(ShortcutError::new(
                            ShortcutMessage::TargetAppeared {
                                path: target.display().to_string(),
                            },
                            2,
                        ))
                    }
                    Err(e) => Err(ShortcutError::new(ShortcutMessage::io(&e), 1)),
                }
            }
        };
        let _ = fs::remove_file(&tmp);
        result
    }

    /// Atomically swap two paths in the same directory.
    /// Linux: renameat2(RENAME_EXCHANGE) via syscall (libc has no
    /// wrapper); macOS: renameatx_np(RENAME_SWAP). Other unix:
    /// ENOSYS so the caller falls back to check-then-rename.
    fn rename_exchange(a: &Path, b: &Path) -> std::io::Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        let ca = std::ffi::CString::new(a.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in path"))?;
        let cb = std::ffi::CString::new(b.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in path"))?;
        #[cfg(target_os = "linux")]
        {
            let r = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    libc::AT_FDCWD,
                    ca.as_ptr(),
                    libc::AT_FDCWD,
                    cb.as_ptr(),
                    2u32, // RENAME_EXCHANGE
                )
            };
            if r == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
        #[cfg(target_os = "macos")]
        {
            let r = unsafe {
                libc::renameatx_np(
                    libc::AT_FDCWD,
                    ca.as_ptr(),
                    libc::AT_FDCWD,
                    cb.as_ptr(),
                    libc::RENAME_SWAP,
                )
            };
            if r == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (ca, cb);
            Err(std::io::Error::from_raw_os_error(libc::ENOSYS))
        }
    }

    /// Atomic replace of a verified-own launcher: write+fsync temp in
    /// the same dir, smoke-test the temp, re-verify the old target is
    /// still ours immediately before rename, then rename over it.
    /// The old entry is never unlinked first, so a failure at any
    /// point leaves the previous launcher in place.
    fn publish_launcher_replace(
        bin_dir: &Path,
        name: &str,
        content: &[u8],
        old_still_ours: &dyn Fn(&Path) -> bool,
        scope: Scope,
    ) -> SResult<PathBuf> {
        ensure_dir(bin_dir, scope, false)
            .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))?;
        let target = bin_dir.join(name);
        let (tmp, mut tmp_file) =
            create_random_temp(bin_dir, &format!(".acheck-launcher-{name}-"), 0o755).map_err(
                |e| {
                    ShortcutError::new(
                        ShortcutMessage::CannotWriteLauncherTemp {
                            err: Box::new(ShortcutMessage::io(&e)),
                        },
                        1,
                    )
                },
            )?;
        let write_tmp = (|| -> std::io::Result<()> {
            tmp_file.write_all(content)?;
            tmp_file.sync_all()
        })();
        drop(tmp_file);
        if let Err(e) = write_tmp {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                ShortcutMessage::CannotWriteLauncherTemp {
                    err: Box::new(ShortcutMessage::io(&e)),
                },
                1,
            ));
        }
        if read_launcher_capped(&tmp).as_deref() != Some(content) || !verify_launcher(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                ShortcutMessage::LauncherStartupCheckOldKept {
                    name: name.to_string(),
                },
                1,
            ));
        }
        // Atomic exchange where the platform offers it
        // (renameat2 RENAME_EXCHANGE / renameatx_np RENAME_SWAP):
        // check-then-rename let a concurrent swap in a writable
        // bin_dir put a foreign file at target between the check
        // and the rename, which then silently overwrote it. Swap
        // first, verify the object now at the temp path is the old
        // launcher we meant to replace, and swap back if not --
        // the foreign file is never deleted.
        match rename_exchange(&tmp, &target) {
            Ok(()) => {
                if old_still_ours(&tmp) {
                    let _ = fs::remove_file(&tmp);
                    if let Ok(d) = fs::File::open(bin_dir) {
                        let _ = d.sync_all();
                    }
                    return Ok(target);
                }
                // Not ours: put it back atomically. Only delete
                // tmp when the swap back succeeded (then tmp holds
                // our own new launcher); if the swap back failed,
                // tmp still holds the foreign file, so keep it
                // under the temp name rather than deleting it.
                if rename_exchange(&tmp, &target).is_ok() {
                    let _ = fs::remove_file(&tmp);
                }
                return Err(ShortcutError::new(
                    ShortcutMessage::ChangedDuringInstall {
                        name: name.to_string(),
                    },
                    1,
                ));
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
                ) =>
            {
                // Filesystem/kernel without exchange: fall through
                // to check-then-rename below.
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                // Target vanished mid-install reads as changed,
                // not as a raw io error.
                if e.kind() == std::io::ErrorKind::NotFound {
                    return Err(ShortcutError::new(
                        ShortcutMessage::ChangedDuringInstall {
                            name: name.to_string(),
                        },
                        1,
                    ));
                }
                return Err(ShortcutError::new(ShortcutMessage::io(&e), 1));
            }
        }
        if !old_still_ours(&target) {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                ShortcutMessage::ChangedDuringInstall {
                    name: name.to_string(),
                },
                1,
            ));
        }
        // Rename is the commit point: a later dir-sync failure
        // must not report the replaced launcher as not installed.
        let r = fs::rename(&tmp, &target).inspect(|_| {
            if let Ok(d) = fs::File::open(bin_dir) {
                let _ = d.sync_all();
            }
        });
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        r.map(|_| target)
            .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))
    }

    /// Sweep-A A3: kill the launcher's whole process group (TERM,
    /// short grace, KILL), mirroring system.rs kill_child_group —
    /// child.kill() alone left grandchildren the launcher spawned.
    fn kill_launcher_group(child: &mut std::process::Child) {
        let pid = i32::try_from(child.id()).unwrap_or(0);
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
        }
        let grace_end = std::time::Instant::now() + std::time::Duration::from_millis(200);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                _ if std::time::Instant::now() >= grace_end => break,
                _ => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    fn verify_launcher(path: &Path) -> bool {
        // Retry spawn errors only (ETXTBSY race when the managed copy
        // was just replaced); a launcher that runs and fails is final.
        // Bounded at 20s (baseline _shortcut_verify_launcher timeout):
        // a hanging --help must not hold the state lock forever.
        for attempt in 0..5 {
            let mut cmd = std::process::Command::new(path);
            cmd.arg("--help")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .env_clear()
                .current_dir(std::env::temp_dir());
            // Own process group so the timeout kill reaches
            // grandchildren (A3).
            unsafe {
                use std::os::unix::process::CommandExt as _;
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let child = cmd.spawn();
            match child {
                Ok(mut child) => {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
                    loop {
                        match child.try_wait() {
                            Ok(Some(s)) => return s.success(),
                            Ok(None) => {
                                if std::time::Instant::now() >= deadline {
                                    kill_launcher_group(&mut child);
                                    return false;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(20));
                            }
                            Err(_) => {
                                kill_launcher_group(&mut child);
                                return false;
                            }
                        }
                    }
                }
                Err(_) if attempt < 4 => std::thread::sleep(std::time::Duration::from_millis(20)),
                Err(_) => return false,
            }
        }
        false
    }

    pub fn bin_in_path(bin_dir: &Path) -> bool {
        let base = fs::canonicalize(bin_dir).unwrap_or_else(|_| bin_dir.to_path_buf());
        match std::env::var_os("PATH") {
            // Empty/relative PATH components resolve against the
            // current cwd, not a fixed bin dir: they must not
            // report bin_dir as in PATH just because the process
            // happens to run from there.
            Some(p) => std::env::split_paths(&p)
                .any(|d| d.is_absolute() && fs::canonicalize(&d).unwrap_or(d) == base),
            None => false,
        }
    }

    // -- operations ----------------------------------------------------
    #[derive(Debug, Default)]
    pub struct OpResult {
        pub ok: bool,
        pub rc: i32,
        pub installed: Vec<String>,
        pub removed: Vec<String>,
        pub failed: Vec<String>,
        pub kept: Vec<String>,
        pub degraded: bool,
        pub errors: Vec<ShortcutMessage>,
    }

    pub struct InstallOpts<'a> {
        pub names: Option<Vec<String>>,
        pub scope: Scope,
        pub accept_ac_risk: bool,
        pub home: Option<&'a Path>,
        pub sysroot: Option<&'a Path>,
        /// Source binary to copy as managed copy; None = current exe.
        pub source_path: Option<&'a Path>,
        pub running_version: &'a str,
        pub path_dirs: Option<Vec<PathBuf>>,
        pub system_dirs: Option<Vec<PathBuf>>,
        /// Install conflict interaction (L0072-L0081). None =
        /// non-interactive: blocked/risk names fail the whole
        /// install, nothing written (baseline parity).
        pub conflict: Option<&'a dyn Fn(ConflictPrompt) -> ConflictReply>,
    }

    pub fn install(opts: &InstallOpts) -> OpResult {
        let mut result = OpResult {
            rc: 2,
            ..Default::default()
        };
        if let Some(names) = &opts.names {
            if names.is_empty() {
                result.errors.push(ShortcutMessage::EmptyNames);
                return result;
            }
            let mut seen = std::collections::HashSet::new();
            if names.iter().any(|n| !seen.insert(n.clone())) {
                result.errors.push(ShortcutMessage::DuplicateNames {
                    names: names.clone(),
                });
                return result;
            }
        }
        let paths = match shortcut_paths(opts.scope, opts.home, opts.sysroot) {
            Ok(p) => p,
            Err(e) => {
                result.errors.push(e.message);
                return result;
            }
        };
        let _lock = match StateLock::acquire(&paths) {
            Ok(l) => l,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return result;
            }
        };
        install_locked(opts, &paths, &mut result);
        result
    }

    fn install_locked(opts: &InstallOpts, paths: &Paths, result: &mut OpResult) {
        let (state, corrupt) = match load_state(paths) {
            Ok(s) => s,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return;
            }
        };
        if corrupt {
            result.errors.push(ShortcutMessage::StateCorruptOverwrite {
                path: paths.state_path.display().to_string(),
            });
            result.rc = 1;
            return;
        }
        let want_raw: Vec<String> = match &opts.names {
            Some(n) => n.clone(),
            None => match &state {
                Some(s) if !s.entries.is_empty() => s.entries.keys().cloned().collect(),
                _ => DEFAULT_NAMES.iter().map(|s| s.to_string()).collect(),
            },
        };
        let want: Vec<String> = want_raw;
        let instance_id = match state.as_ref().map(|s| s.instance_id.clone()) {
            Some(id) => id,
            None => match new_instance_id() {
                Some(id) => id,
                None => {
                    result.errors.push(ShortcutMessage::Randomness);
                    result.rc = 1;
                    return;
                }
            },
        };
        // Pre-check every name before writing anything.
        let own_paths: Vec<PathBuf> = state
            .as_ref()
            .map(|s| {
                s.entries
                    .iter()
                    .filter(|(nm, e)| {
                        let p = paths.bin_dir.join(nm);
                        entry_intact(&p, e, &instance_id, paths)
                            || launcher_fork(&p, &instance_id, paths)
                    })
                    .map(|(nm, _)| paths.bin_dir.join(nm))
                    .collect()
            })
            .unwrap_or_default();
        // Baseline conflict semantics: check every name first;
        // blocked = invalid/foreign/path/system hit, risk = ac
        // future-risk not yet accepted. Interactive: L0072-L0081
        // loop. Non-interactive: any blocked/risk fails the whole
        // install (rc=2, nothing written) -- never silently
        // degrade to the conflict-free subset.
        let mut want = want;
        let mut dropped: Vec<String> = Vec::new();
        let check = |nm: &str| {
            check_name(
                nm,
                &paths.bin_dir,
                &own_paths,
                opts.path_dirs.as_deref(),
                opts.system_dirs.as_deref(),
            )
        };
        let mut checks: Vec<(String, Vec<Finding>)> =
            want.iter().map(|nm| (nm.clone(), check(nm))).collect();
        let blocked_of = |checks: &[(String, Vec<Finding>)]| -> Vec<String> {
            checks
                .iter()
                .filter(|(_, f)| blocked(f))
                .map(|(nm, _)| nm.clone())
                .collect()
        };
        let mut risk_accepted = opts.accept_ac_risk;
        let risk_of = |checks: &[(String, Vec<Finding>)],
                       blocked_names: &[String],
                       accepted: bool|
         -> Vec<String> {
            if accepted {
                return Vec::new();
            }
            checks
                .iter()
                .filter(|(nm, f)| {
                    !blocked_names.contains(nm) && f.iter().any(|x| x.kind == FindingKind::AcRisk)
                })
                .map(|(nm, _)| nm.clone())
                .collect()
        };
        let mut blocked_names = blocked_of(&checks);
        let mut risk_names = risk_of(&checks, &blocked_names, risk_accepted);
        if !blocked_names.is_empty() || !risk_names.is_empty() {
            match opts.conflict {
                None => {
                    for (nm, findings) in &checks {
                        if blocked_names.contains(nm) {
                            for f in findings {
                                if f.kind != FindingKind::TargetOwn && f.kind != FindingKind::AcRisk
                                {
                                    result
                                        .errors
                                        .push(ShortcutMessage::named(nm, fmt_finding(f)));
                                }
                            }
                        }
                    }
                    for _ in &risk_names {
                        result
                            .errors
                            .push(ShortcutMessage::AcRiskNotConfirmedInstall);
                    }
                    result.failed = [blocked_names, risk_names].concat();
                    result.rc = 2;
                    return;
                }
                Some(resolve) => {
                    let present_blocked: Vec<(String, Vec<ShortcutMessage>)> = checks
                        .iter()
                        .filter(|(nm, _)| blocked_names.contains(nm))
                        .map(|(nm, findings)| {
                            (
                                nm.clone(),
                                findings
                                    .iter()
                                    .filter(|f| f.kind != FindingKind::TargetOwn)
                                    .map(fmt_finding)
                                    .collect(),
                            )
                        })
                        .collect();
                    resolve(ConflictPrompt::Present {
                        blocked: present_blocked,
                        risk: risk_names.clone(),
                    });
                    let mut tries = 0;
                    while (!blocked_names.is_empty() || !risk_names.is_empty()) && tries < 5 {
                        tries += 1;
                        match resolve(ConflictPrompt::Choose {
                            risk_unconfirmed: !risk_names.is_empty(),
                        }) {
                            ConflictReply::Eof | ConflictReply::Choice(3) => {
                                result.errors.push(ShortcutMessage::CancelledByUser);
                                result.rc = 1;
                                result.failed = want;
                                return;
                            }
                            ConflictReply::Choice(4) if !risk_names.is_empty() => {
                                risk_accepted = true;
                                risk_names.clear();
                            }
                            ConflictReply::Choice(2) => {
                                result.degraded = true;
                                for nm in &want {
                                    if (blocked_names.contains(nm) || risk_names.contains(nm))
                                        && !dropped.contains(nm)
                                    {
                                        dropped.push(nm.clone());
                                    }
                                }
                                want.retain(|nm| {
                                    !blocked_names.contains(nm) && !risk_names.contains(nm)
                                });
                                checks.retain(|(nm, _)| want.contains(nm));
                                blocked_names.clear();
                                risk_names.clear();
                                break;
                            }
                            ConflictReply::Choice(1) => {
                                let Some(first) = blocked_names
                                    .first()
                                    .cloned()
                                    .or_else(|| risk_names.first().cloned())
                                else {
                                    break;
                                };
                                let reply = resolve(ConflictPrompt::CustomName {
                                    for_name: first.clone(),
                                });
                                let new = match reply {
                                    ConflictReply::Name(Some(n)) if !n.trim().is_empty() => {
                                        n.trim().to_string()
                                    }
                                    _ => {
                                        result.errors.push(ShortcutMessage::CancelledByUser);
                                        result.rc = 1;
                                        result.failed = want;
                                        return;
                                    }
                                };
                                if want.contains(&new) {
                                    resolve(ConflictPrompt::Notice(
                                        ConflictNotice::DuplicateName { name: new },
                                    ));
                                    continue;
                                }
                                let findings = check(&new);
                                if blocked(&findings) {
                                    resolve(ConflictPrompt::Notice(
                                        ConflictNotice::CustomBlocked {
                                            name: new,
                                            findings: findings
                                                .iter()
                                                .filter(|f| f.kind != FindingKind::TargetOwn)
                                                .map(fmt_finding)
                                                .collect(),
                                        },
                                    ));
                                    continue;
                                }
                                // SUPP-08: renaming INTO `ac` must
                                // show the future-risk explanation
                                // before the [4] accept prompt; the
                                // initial Present only covered the
                                // original names.
                                if !risk_accepted
                                    && findings.iter().any(|f| f.kind == FindingKind::AcRisk)
                                {
                                    resolve(ConflictPrompt::Notice(ConflictNotice::AcRisk {
                                        name: new.clone(),
                                    }));
                                }
                                if !dropped.contains(&first) {
                                    dropped.push(first.clone());
                                }
                                for nm in want.iter_mut() {
                                    if *nm == first {
                                        *nm = new.clone();
                                    }
                                }
                                checks.retain(|(nm, _)| nm != &first);
                                checks.push((new, findings));
                                blocked_names = blocked_of(&checks);
                                risk_names = risk_of(&checks, &blocked_names, risk_accepted);
                            }
                            _ => {
                                resolve(ConflictPrompt::Notice(ConflictNotice::InvalidInput));
                            }
                        }
                    }
                    if !blocked_names.is_empty() || !risk_names.is_empty() {
                        let names = [blocked_names, risk_names].concat();
                        result.failed = names.clone();
                        result
                            .errors
                            .push(ShortcutMessage::ConflictsRemain { names });
                        result.rc = 2;
                        return;
                    }
                }
            }
        }
        if want.is_empty() {
            result.errors.push(ShortcutMessage::NoEntriesLeft);
            result.rc = 2;
            return;
        }
        let todo = want;
        // Copy managed binary (source = running exe by default).
        let source: PathBuf = match opts.source_path {
            Some(s) => s.to_path_buf(),
            None => match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => {
                    result.errors.push(ShortcutMessage::io(&e));
                    result.rc = 1;
                    return;
                }
            },
        };
        // Streamed copy+hash (OPT-16): the source binary is never
        // buffered whole (was up to 1 GiB Vec); write_managed
        // hashes exactly the bytes it writes to the temp file.
        let (managed_backup, managed_sha) = match write_managed(paths, &source) {
            Ok(v) => v,
            Err(e) => {
                result.errors.push(e.message);
                result.rc = 1;
                return;
            }
        };
        let content = match launcher_content(&paths.managed, &instance_id) {
            Ok(c) => c,
            Err(e) => {
                restore_managed(paths, &managed_backup);
                result.errors.push(e.message);
                return;
            }
        };
        let mut replaced_old: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut entries: BTreeMap<String, Value> = state
            .as_ref()
            .map(|s| s.entries.clone())
            .unwrap_or_default();
        for nm in &todo {
            let target = paths.bin_dir.join(nm);
            let existing = fs::symlink_metadata(&target).is_ok();
            let entry = json!({
                "path": target.to_string_lossy(),
                "sha256": sha256_hex(content.as_bytes()),
                "marker": instance_id,
            });
            if existing {
                let own_entry = entries.get(nm).cloned();
                let replaceable = own_entry
                    .as_ref()
                    .map(|e| entry_intact(&target, e, &instance_id, paths))
                    .unwrap_or(false)
                    || launcher_fork(&target, &instance_id, paths);
                if !replaceable {
                    result.failed.push(nm.clone());
                    result
                        .errors
                        .push(ShortcutMessage::ExistingNotOurs { name: nm.clone() });
                    continue;
                }
                // Rollback on save-state failure restores
                // replaced_old or unlinks the new launcher; if the
                // old bytes could not be captured (read race /
                // oversize swap between the checks above), replacing
                // would destroy the old install with no way back.
                // Refuse this name instead.
                match read_launcher_capped(&target) {
                    Some(old_bytes) => {
                        replaced_old.insert(nm.clone(), old_bytes);
                    }
                    None => {
                        result.failed.push(nm.clone());
                        result
                            .errors
                            .push(ShortcutMessage::ExistingNotOurs { name: nm.clone() });
                        continue;
                    }
                }
                let check = |t: &Path| {
                    own_entry
                        .as_ref()
                        .map(|e| entry_intact(t, e, &instance_id, paths))
                        .unwrap_or(false)
                        || launcher_fork(t, &instance_id, paths)
                };
                match publish_launcher_replace(
                    &paths.bin_dir,
                    nm,
                    content.as_bytes(),
                    &check,
                    paths.scope,
                ) {
                    Ok(_) => {
                        entries.insert(nm.clone(), entry);
                        result.installed.push(nm.clone());
                    }
                    Err(e) => {
                        result.failed.push(nm.clone());
                        result.errors.push(ShortcutMessage::named(nm, e.message));
                    }
                }
                continue;
            }
            // publish_launcher smoke-tests the temp pre-link
            // (M26); the target is never executed post-publish.
            match publish_launcher(&paths.bin_dir, nm, content.as_bytes(), paths.scope) {
                Ok(_) => {
                    entries.insert(nm.clone(), entry);
                    result.installed.push(nm.clone());
                }
                Err(e) => {
                    result.failed.push(nm.clone());
                    result.errors.push(ShortcutMessage::named(nm, e.message));
                }
            }
        }
        if result.installed.is_empty() {
            restore_managed(paths, &managed_backup);
        }
        // Neon4-1: a failed upgrade restored the old managed copy;
        // state must keep describing THAT copy (old hash/version/
        // path), never the new source that did not take.
        // Neon4-2: partial legacy migration keeps the legacy script
        // hash recorded (legacy_managed_sha256) while any previous
        // entry remains unmigrated, so remove can still retire
        // acheck.py instead of orphaning it.
        // Conflict interaction dropped old names (custom rename /
        // degraded): remove the old launcher only while it is
        // verifiably ours (intact, in bin_dir); foreign/system
        // files are never touched. A failed removal is reported
        // (failed + L0094) and the entry is kept for retry --
        // never silently swallowed (baseline R4-M-01/B-16-4).
        //
        // H8: classification only here; the actual unlink happens
        // AFTER a transition state (new entries + dropped entries
        // both recorded, like change()) is saved. Deleting before
        // save_state meant a save failure rolled back the new
        // launchers but the dropped old ones were already gone
        // while the on-disk state still listed them -- the old
        // install was unrecoverable. When nothing installed this
        // round, dropped launchers are not deleted at all.
        let mut pending_dropped: Vec<(String, Value)> = Vec::new();
        if !result.installed.is_empty() {
            for nm in &dropped {
                if todo.contains(nm) {
                    continue;
                }
                let Some(ent) = entries.get(nm).cloned() else {
                    continue;
                };
                let target = paths.bin_dir.join(nm);
                if entry_intact(&target, &ent, &instance_id, paths) {
                    pending_dropped.push((nm.clone(), ent));
                    entries.remove(nm);
                } else if fs::symlink_metadata(&target).is_ok() {
                    // Neon-C: dropped name now holds a foreign/
                    // tampered file. Never touch it, but do not
                    // silently keep the state entry either: report
                    // like a failed removal so the residue is
                    // visible and retryable.
                    result.failed.push(nm.clone());
                    result.errors.push(ShortcutMessage::CannotRemoveDropped {
                        path: target.display().to_string(),
                        why: "recheck".into(),
                    });
                } else {
                    // Already gone: the dropped entry is retired.
                    entries.remove(nm);
                }
            }
        }
        let failed_upgrade = result.installed.is_empty() && state.is_some();
        let prior = |k: &str| {
            state
                .as_ref()
                .and_then(|st| st.raw.get(k).cloned())
                .unwrap_or(Value::Null)
        };
        let legacy_path = paths.data_dir.join("acheck.py");
        let legacy_hash = state.as_ref().and_then(|st| {
            let recorded = st
                .raw
                .get("legacy_managed_sha256")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    let is_legacy = st
                        .raw
                        .get("managed_script")
                        .and_then(Value::as_str)
                        .map(|ms| canon_entry(Path::new(ms)) == canon_entry(&legacy_path))
                        .unwrap_or(false);
                    if is_legacy {
                        st.raw
                            .get("managed_sha256")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    } else {
                        None
                    }
                })?;
            // Legacy remains while any final entry still references
            // it (old-format launcher on disk), including sequential
            // single-name migrations across runs. An unreadable /
            // tampered prior entry counts as remaining (fail-safe:
            // keep the record so remove can report the tamper).
            let legacy_remaining = entries.keys().any(|nm| {
                if result.installed.contains(nm) {
                    return false;
                }
                match read_launcher_capped(&paths.bin_dir.join(nm))
                    .and_then(|b| String::from_utf8(b).ok())
                    .and_then(|t| parse_launcher(&t, &instance_id))
                {
                    Some(parsed) => parsed.old_format,
                    None => st.entries.contains_key(nm),
                }
            });
            if legacy_remaining {
                return Some(recorded);
            }
            // Fully migrated: cleanup below deletes a hash-matching
            // legacy script; keep the record only if it cannot
            // (tampered/mismatched file must stay tracked).
            match sha256_file_nofollow(&legacy_path) {
                Some(h) if h == recorded => None,
                Some(_) => Some(recorded),
                None => None,
            }
        });
        // SUPP-03: a failed upgrade keeps describing the restored
        // old copy. Prior state now guarantees a valid lowercase
        // managed_sha256; if it somehow lacks one, hash the
        // restored file -- and if that is impossible, fail without
        // saving instead of writing "" for save_state to refuse
        // as corrupt-overwrite.
        let managed_sha_value = if failed_upgrade && prior("managed_sha256").is_string() {
            prior("managed_sha256")
        } else if failed_upgrade {
            match sha256_file_nofollow(&paths.managed) {
                Some(h) => json!(h),
                None => {
                    result.errors.push(ShortcutMessage::io(&std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "cannot hash restored managed copy",
                    )));
                    result.rc = 1;
                    return;
                }
            }
        } else {
            json!(managed_sha)
        };
        let mut new_state = json!({
            "format_version": STATE_VERSION,
            "instance_id": instance_id,
            "scope": paths.scope.as_str(),
            "managed_script": if failed_upgrade && prior("managed_script").is_string() {
                prior("managed_script")
            } else {
                json!(paths.managed.to_string_lossy())
            },
            "managed_sha256": managed_sha_value,
            "managed_pyc_sha256": if failed_upgrade { prior("managed_pyc_sha256") } else { json!("") },
            "managed_pyc": if failed_upgrade && prior("managed_pyc").is_string() { prior("managed_pyc") } else { json!("") },
            "interpreter": if failed_upgrade && prior("interpreter").is_string() { prior("interpreter") } else { json!("") },
            "bin_dir": paths.bin_dir.to_string_lossy(),
            "entries": entries,
            "install_status": if result.installed.is_empty() { "failed" } else { "ok" },
            "installed_version": if failed_upgrade && prior("installed_version").is_string() {
                prior("installed_version")
            } else {
                json!(opts.running_version)
            },
            "source_path": if failed_upgrade && prior("source_path").is_string() {
                prior("source_path")
            } else {
                json!(source.to_string_lossy())
            },
            "updated_at": unix_now(),
        });
        if let Some(h) = &legacy_hash {
            new_state["legacy_managed_sha256"] = json!(h);
            // Supp2: on round 2+ of a sequential migration the pyc
            // hash already lives in legacy_managed_pyc_sha256 and
            // managed_pyc_sha256 is the new state's "" -- reading
            // only the latter overwrote the legacy record with "".
            if let Some(pyc) = state.as_ref().and_then(|st| {
                st.raw
                    .get("legacy_managed_pyc_sha256")
                    .filter(|v| v.as_str().is_some_and(|t| !t.is_empty()))
                    .or_else(|| st.raw.get("managed_pyc_sha256"))
                    .cloned()
            }) {
                new_state["legacy_managed_pyc_sha256"] = pyc;
            }
        }
        // H8 transition save: with pending dropped deletions,
        // first persist new+dropped entries (and any legacy
        // record the final state would drop) so a crash or save
        // failure never leaves a deleted launcher still listed
        // as the only record, nor an untracked new one.
        let first_save = if pending_dropped.is_empty() {
            save_state(paths, &new_state)
        } else {
            let mut transitional = new_state.clone();
            if let Some(obj) = transitional["entries"].as_object_mut() {
                for (nm, ent) in &pending_dropped {
                    obj.insert(nm.clone(), ent.clone());
                }
            }
            if transitional.get("legacy_managed_sha256").is_none() {
                if let Some(rec) = state.as_ref().and_then(|st| {
                    st.raw
                        .get("legacy_managed_sha256")
                        .filter(|v| v.as_str().is_some_and(|t| !t.is_empty()))
                        .or_else(|| {
                            let is_legacy = st
                                .raw
                                .get("managed_script")
                                .and_then(Value::as_str)
                                .map(|ms| {
                                    canon_entry(Path::new(ms))
                                        == canon_entry(&paths.data_dir.join("acheck.py"))
                                })
                                .unwrap_or(false);
                            if is_legacy {
                                st.raw.get("managed_sha256")
                            } else {
                                None
                            }
                        })
                        .cloned()
                }) {
                    transitional["legacy_managed_sha256"] = rec;
                    if let Some(pyc) = state.as_ref().and_then(|st| {
                        st.raw
                            .get("legacy_managed_pyc_sha256")
                            .filter(|v| v.as_str().is_some_and(|t| !t.is_empty()))
                            .or_else(|| st.raw.get("managed_pyc_sha256"))
                            .cloned()
                    }) {
                        transitional["legacy_managed_pyc_sha256"] = pyc;
                    }
                }
            }
            save_state(paths, &transitional)
        };
        if let Err(e) = first_save {
            // Roll back launchers written this round: restore replaced
            // old content atomically, unlink brand-new ones intact-only.
            for nm in result.installed.clone() {
                if let Some(old_bytes) = replaced_old.get(&nm) {
                    let cur = new_state["entries"].get(&nm).cloned();
                    let check = |t: &Path| {
                        cur.as_ref()
                            .map(|e| entry_intact(t, e, &instance_id, paths))
                            .unwrap_or(false)
                    };
                    if let Err(e) = publish_launcher_replace(
                        &paths.bin_dir,
                        &nm,
                        old_bytes,
                        &check,
                        paths.scope,
                    ) {
                        result.errors.push(ShortcutMessage::RollbackIncomplete {
                            name: nm.clone(),
                            path: paths.bin_dir.join(&nm).display().to_string(),
                            why: e.message.to_string(),
                        });
                    }
                } else if let Some(e) = new_state["entries"].get(&nm) {
                    if let Err(why) =
                        unlink_if_intact(&paths.bin_dir.join(&nm), e, &instance_id, paths)
                    {
                        result.errors.push(ShortcutMessage::RollbackIncomplete {
                            name: nm.clone(),
                            path: paths.bin_dir.join(&nm).display().to_string(),
                            why,
                        });
                    }
                }
            }
            restore_managed(paths, &managed_backup);
            result.errors.push(ShortcutMessage::CannotSaveState {
                err: Box::new(e.message),
            });
            result.rc = 1;
            return;
        }
        if !pending_dropped.is_empty() {
            // H8: transition state is on disk; now delete the
            // dropped launchers (re-verified by unlink_if_intact)
            // and persist the final entries. A final-save failure
            // leaves the transition state listing already-deleted
            // names, which the next install retires as gone --
            // recoverable, unlike the old delete-first order.
            let mut any_failed = false;
            for (nm, ent) in &pending_dropped {
                let target = paths.bin_dir.join(nm);
                match unlink_if_intact(&target, ent, &instance_id, paths) {
                    Ok(()) => {}
                    Err(_) if fs::symlink_metadata(&target).is_err() => {
                        // Vanished between classification and
                        // unlink: retired, not a failure.
                    }
                    Err(why) => {
                        any_failed = true;
                        result.failed.push(nm.clone());
                        result.errors.push(ShortcutMessage::CannotRemoveDropped {
                            path: target.display().to_string(),
                            why,
                        });
                        if let Some(obj) = new_state["entries"].as_object_mut() {
                            obj.insert(nm.clone(), ent.clone());
                        }
                    }
                }
            }
            if any_failed && new_state.get("legacy_managed_sha256").is_none() {
                // A kept dropped entry may still reference the
                // legacy script; keep its record tracked.
                if let Some(rec) = state.as_ref().and_then(|st| {
                    st.raw
                        .get("legacy_managed_sha256")
                        .filter(|v| v.as_str().is_some_and(|t| !t.is_empty()))
                        .cloned()
                }) {
                    new_state["legacy_managed_sha256"] = rec;
                }
            }
            if let Err(e) = save_state(paths, &new_state) {
                result.errors.push(ShortcutMessage::CannotSaveState {
                    err: Box::new(e.message),
                });
                result.rc = 1;
                if let Some(bp) = &managed_backup {
                    let _ = fs::remove_file(bp);
                }
                return;
            }
        }
        if let Some(bp) = &managed_backup {
            let _ = fs::remove_file(bp);
        }
        // Legacy takeover: once every previous entry has been migrated
        // to the binary format, retire the verified legacy script/pyc
        // instead of orphaning it under a state that no longer hashes it.
        if let Some(old) = &state {
            // Same remaining-legacy definition as legacy_hash above:
            // no final entry references the legacy script.
            let all_migrated = legacy_hash.is_none()
                && (old.raw.get("legacy_managed_sha256").is_some()
                    || old
                        .raw
                        .get("managed_script")
                        .and_then(Value::as_str)
                        .map(|ms| {
                            canon_entry(Path::new(ms))
                                == canon_entry(&paths.data_dir.join("acheck.py"))
                        })
                        .unwrap_or(false));
            if all_migrated {
                let legacy = paths.data_dir.join("acheck.py");
                // After a partial migration the legacy hash lives in
                // legacy_managed_sha256; managed_sha256 is the binary's.
                let recorded = old
                    .raw
                    .get("legacy_managed_sha256")
                    .and_then(Value::as_str)
                    .or_else(|| old.raw.get("managed_sha256").and_then(Value::as_str));
                if sha256_file_nofollow(&legacy)
                    .map(|h| Some(h.as_str()) == recorded)
                    .unwrap_or(false)
                {
                    // A failed retire must not orphan the legacy
                    // script under a state that no longer hashes it:
                    // restore the record and report the real IO
                    // error (SUPP-03: the hash matched, so reporting
                    // ManagedHashMismatch was a misdiagnosis).
                    // symlink_metadata, not exists(): a dangling
                    // symlink must not read as "already gone".
                    let remove_r = fs::remove_file(&legacy);
                    let removed = remove_r.is_ok()
                        || matches!(&remove_r, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                        || fs::symlink_metadata(&legacy).is_err();
                    if removed {
                        let cache = paths.data_dir.join("__pycache__");
                        if fs::symlink_metadata(&cache)
                            .map(|md| md.file_type().is_dir())
                            .unwrap_or(false)
                        {
                            if let Ok(rd) = fs::read_dir(&cache) {
                                for ent in rd.flatten() {
                                    let name = ent.file_name().to_string_lossy().into_owned();
                                    if name == "acheck.pyc"
                                        || (name.starts_with("acheck.") && name.ends_with(".pyc"))
                                    {
                                        let _ = fs::remove_file(ent.path());
                                    }
                                }
                            }
                            let _ = fs::remove_dir(&cache);
                        }
                    } else {
                        if let Some(h) = recorded {
                            new_state["legacy_managed_sha256"] = json!(h);
                            if let Err(e) = save_state(paths, &new_state) {
                                result.errors.push(ShortcutMessage::CannotSaveState {
                                    err: Box::new(e.message),
                                });
                            }
                        }
                        if let Err(e) = &remove_r {
                            result.errors.push(ShortcutMessage::io(e));
                        }
                        result.failed.push("legacy".into());
                    }
                } else if fs::symlink_metadata(&legacy).is_ok() {
                    // Hash mismatch / no record / dangling symlink
                    // (exists() followed the link and silently
                    // dropped the record): keep tracked + report.
                    if let Some(h) = recorded {
                        new_state["legacy_managed_sha256"] = json!(h);
                        if let Err(e) = save_state(paths, &new_state) {
                            result.errors.push(ShortcutMessage::CannotSaveState {
                                err: Box::new(e.message),
                            });
                        }
                    }
                    result.errors.push(ShortcutMessage::ManagedHashMismatch {
                        path: legacy.display().to_string(),
                    });
                    result.failed.push("legacy".into());
                }
            }
        }
        result.ok = !result.installed.is_empty() && result.failed.is_empty();
        result.rc = if result.ok { 0 } else { 1 };
    }

    /// Hard-link `src` to `dst` (dst must not exist), falling back
    /// to a streamed copy when the filesystem refuses hard links
    /// (EPERM/ENOTSUP/EXDEV: some FUSE/overlay/exFAT homes).
    /// AlreadyExists propagates so the caller retries a fresh
    /// random name instead of overwriting.
    fn link_or_copy_backup(src: &Path, dst: &Path) -> std::io::Result<()> {
        link_or_copy_backup_with(src, dst, &|a, b| fs::hard_link(a, b))
    }
    fn link_or_copy_backup_with(
        src: &Path,
        dst: &Path,
        link: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        match link(src, dst) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
            Err(_) => {
                let mut input = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(src)?;
                let src_md = input.metadata()?;
                if !src_md.is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "managed copy is not a regular file",
                    ));
                }
                let mut output = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o755)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(dst)?;
                // Preserve the source mode (create mode is
                // umask-filtered); a restored backup must stay
                // executable exactly like the hard-linked original.
                let r = std::io::copy(&mut input, &mut output)
                    .and_then(|_| output.set_permissions(src_md.permissions()))
                    .and_then(|_| output.sync_all());
                if r.is_err() {
                    drop(output);
                    let _ = fs::remove_file(dst);
                }
                r.map(|_| ())
            }
        }
    }

    /// Backup of the previous managed copy at a fresh random path:
    /// hard-link directly to the random name (SUPP-04: the old
    /// create-temp-then-delete-then-link dance had a TOCTOU window
    /// and no fallback when hard links are unsupported).
    fn backup_managed(paths: &Paths) -> SResult<Option<PathBuf>> {
        if fs::symlink_metadata(&paths.managed).is_err() {
            return Ok(None);
        }
        for _ in 0..64 {
            let suffix = random_suffix().ok_or_else(|| {
                ShortcutError::new(
                    ShortcutMessage::CannotBackUpManaged {
                        err: "no strong randomness".into(),
                    },
                    1,
                )
            })?;
            let bp = paths
                .data_dir
                .join(format!(".acheck-bin-backup-{suffix}.tmp"));
            match link_or_copy_backup(&paths.managed, &bp) {
                Ok(()) => return Ok(Some(bp)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(ShortcutError::new(
                        ShortcutMessage::CannotBackUpManaged { err: e.to_string() },
                        1,
                    ))
                }
            }
        }
        Err(ShortcutError::new(
            ShortcutMessage::CannotBackUpManaged {
                err: "backup name collisions".into(),
            },
            1,
        ))
    }

    /// Stream the source binary to a temp file while hashing it
    /// (OPT-16: no whole-file heap buffer), smoke-test it
    /// (--help) before the atomic rename, so a broken binary never
    /// replaces a good one. Returns (backup of previous managed
    /// copy for rollback, sha256 of the bytes written).
    fn write_managed(paths: &Paths, source: &Path) -> SResult<(Option<PathBuf>, String)> {
        let cannot_read = || {
            ShortcutError::new(
                ShortcutMessage::CannotReadSourceBinary {
                    path: source.display().to_string(),
                },
                1,
            )
        };
        // H9: resolve the source symlink first (Homebrew:
        // /opt/homebrew/bin/acheck -> ../Cellar/.../acheck).
        // O_NOFOLLOW on the link itself always ELOOPs, so a
        // Homebrew install could never create a shortcut. The
        // canonical target is then opened O_NOFOLLOW as before.
        let real_source = fs::canonicalize(source).map_err(|_| cannot_read())?;
        let mut input = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&real_source)
            .map_err(|_| cannot_read())?;
        match input.metadata() {
            Ok(m) if m.is_file() && m.len() > 0 && m.len() <= 1024 * 1024 * 1024 => {}
            _ => return Err(cannot_read()),
        }
        ensure_dir(&paths.data_dir, paths.scope, true)
            .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))?;
        let (tmp, mut tmp_file) = create_random_temp(&paths.data_dir, ".acheck-bin-", 0o755)
            .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))?;
        let stream_r = (|| -> Result<String, ShortcutError> {
            let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
            let mut chunk = [0u8; 65536];
            let mut total: u64 = 0;
            loop {
                let n = input.read(&mut chunk).map_err(|_| cannot_read())?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                if total > 1024 * 1024 * 1024 {
                    return Err(cannot_read());
                }
                ctx.update(&chunk[..n]);
                tmp_file
                    .write_all(&chunk[..n])
                    .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))?;
            }
            if total == 0 {
                return Err(cannot_read());
            }
            tmp_file
                .sync_all()
                .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))?;
            Ok(hex_encode(ctx.finish().as_ref()))
        })();
        drop(tmp_file);
        let sha = match stream_r {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        if sha256_file_nofollow(&tmp).as_deref() != Some(sha.as_str()) || !verify_launcher(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(ShortcutError::new(
                ShortcutMessage::NewManagedStartupCheck,
                1,
            ));
        }
        let backup = match backup_managed(paths) {
            Ok(b) => b,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        let r = fs::rename(&tmp, &paths.managed).inspect(|_| {
            if let Ok(d) = fs::File::open(&paths.data_dir) {
                let _ = d.sync_all();
            }
        });
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
            if let Some(bp) = &backup {
                let _ = fs::remove_file(bp);
            }
        }
        r.map(|_| (backup, sha))
            .map_err(|e| ShortcutError::new(ShortcutMessage::io(&e), 1))
    }

    fn restore_managed(paths: &Paths, backup: &Option<PathBuf>) {
        if backup.is_none() {
            // Fresh install: no prior copy, remove the new one so
            // a failed install leaves nothing untracked.
            let _ = fs::remove_file(&paths.managed);
            return;
        }
        if let Some(bp) = backup {
            let _ = fs::rename(bp, &paths.managed);
            if let Ok(d) = fs::File::open(&paths.data_dir) {
                let _ = d.sync_all();
            }
        }
    }
    fn new_instance_id() -> Option<String> {
        // Strong randomness only; no time/pid fallback (predictable ids
        // would let another user forge launcher ownership markers).
        let mut buf = [0u8; 16];
        getrandom::getrandom(&mut buf).ok()?;
        Some(hex_encode(&buf))
    }

    fn unix_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    pub fn fmt_finding(f: &Finding) -> ShortcutMessage {
        let path = f
            .path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        match f.kind {
            FindingKind::Invalid => ShortcutMessage::InvalidName {
                name: f.name.clone(),
            },
            FindingKind::TargetForeign(kind) => ShortcutMessage::TargetExists { kind, path },
            FindingKind::PathHit => ShortcutMessage::PathHit {
                first: f.first,
                path,
            },
            FindingKind::SystemHit => ShortcutMessage::SystemPathHit { path },
            FindingKind::AcRisk => ShortcutMessage::AcRiskFinding,
            FindingKind::TargetOwn => ShortcutMessage::AlreadyOwned { path },
        }
    }

    /// Status document (JSON shape = baseline `_status_doc`) + rc.
    pub fn status_doc(
        scope: Scope,
        home: Option<&Path>,
        sysroot: Option<&Path>,
        running_version: &str,
        path_dirs: Option<&[PathBuf]>,
        system_dirs: Option<&[PathBuf]>,
    ) -> (Value, i32) {
        let (doc, rc, _) = status_doc_with_error(
            scope,
            home,
            sysroot,
            running_version,
            path_dirs,
            system_dirs,
        );
        (doc, rc)
    }

    /// status_doc + structured error (text UI localizes it; the JSON
    /// `error` field stays canonical English for shape stability).
    pub fn status_doc_with_error(
        scope: Scope,
        home: Option<&Path>,
        sysroot: Option<&Path>,
        running_version: &str,
        path_dirs: Option<&[PathBuf]>,
        system_dirs: Option<&[PathBuf]>,
    ) -> (Value, i32, Option<ShortcutMessage>) {
        let paths = match shortcut_paths(scope, home, sysroot) {
            Ok(p) => p,
            Err(e) => {
                return (
                    json!({"scope": scope.as_str(), "error": e.message.to_string()}),
                    2,
                    Some(e.message),
                )
            }
        };
        let (state, corrupt) = match load_state(&paths) {
            Ok(s) => s,
            Err(e) => {
                let rc = e.rc;
                return (
                    json!({"scope": scope.as_str(), "error": e.message.to_string()}),
                    rc,
                    Some(e.message),
                );
            }
        };
        if corrupt {
            return (
                json!({
                    "scope": scope.as_str(), "corrupt": true,
                    "managed_dir": paths.data_dir.to_string_lossy(),
                    "launcher_dir": paths.bin_dir.to_string_lossy(),
                    "bin_in_path": bin_in_path(&paths.bin_dir),
                    "installed": false, "entries": [],
                    "error": ShortcutMessage::StateCorruptStatus { path: paths.state_path.display().to_string() }.to_string(),
                }),
                1,
                Some(ShortcutMessage::StateCorruptStatus {
                    path: paths.state_path.display().to_string(),
                }),
            );
        }
        let mut doc = json!({
            "scope": scope.as_str(),
            "managed_dir": paths.data_dir.to_string_lossy(),
            "launcher_dir": paths.bin_dir.to_string_lossy(),
            "bin_in_path": bin_in_path(&paths.bin_dir),
        });
        let state = match state {
            None => {
                doc["installed"] = json!(false);
                doc["entries"] = json!([]);
                return (doc, 0, None);
            }
            Some(s) => s,
        };
        if let Some(s) = state.raw.get("install_status") {
            doc["install_status"] = s.clone();
        }
        doc["installed_version"] = state
            .raw
            .get("installed_version")
            .cloned()
            .unwrap_or(Value::Null);
        doc["running_version"] = json!(running_version);
        doc["version_mismatch"] = json!(
            state.raw.get("installed_version").and_then(Value::as_str) != Some(running_version)
        );
        if state.raw.get("managed_script").is_some() {
            // Neon4-2: hash the managed copy the state actually
            // names -- legacy Python installs name acheck.py, Rust
            // installs name acheck-bin. Only those two fixed paths
            // in data_dir are trusted; anything else is CHANGED.
            let legacy = paths.data_dir.join("acheck.py");
            let named = state
                .raw
                .get("managed_script")
                .and_then(Value::as_str)
                .map(Path::new);
            let (report_path, hash_path) = match named {
                Some(ms) if canon_entry(ms) == canon_entry(&legacy) => {
                    (legacy.clone(), Some(legacy.clone()))
                }
                Some(ms) if canon_entry(ms) == canon_entry(&paths.managed) => {
                    (paths.managed.clone(), Some(paths.managed.clone()))
                }
                _ => (paths.managed.clone(), None),
            };
            let ok_m = hash_path
                .as_deref()
                .and_then(sha256_file_nofollow)
                .map(|h| {
                    Some(h.as_str()) == state.raw.get("managed_sha256").and_then(Value::as_str)
                })
                .unwrap_or(false);
            let pyc_status = match state
                .raw
                .get("managed_pyc_sha256")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
            {
                Some(want) => {
                    let pyc = paths.data_dir.join("__pycache__/acheck.pyc");
                    if sha256_file_nofollow(&pyc).as_deref() == Some(want) {
                        "OK"
                    } else {
                        "CHANGED"
                    }
                }
                None => "NONE",
            };
            doc["managed_script"] = json!({
                "path": report_path.to_string_lossy(),
                "status": if ok_m { "OK" } else { "CHANGED" },
                "pyc_status": pyc_status,
            });
        }
        let mut entries = Vec::new();
        for (nm, entry) in &state.entries {
            let p = paths.bin_dir.join(nm);
            let intact = entry_intact(&p, entry, &state.instance_id, &paths);
            let own = if intact { vec![p.clone()] } else { Vec::new() };
            let findings = check_name(nm, &paths.bin_dir, &own, path_dirs, system_dirs);
            let warnings: Vec<Value> = findings
                .iter()
                .filter(|f| {
                    matches!(
                        f.kind,
                        FindingKind::PathHit
                            | FindingKind::SystemHit
                            | FindingKind::TargetForeign(_)
                    )
                })
                .map(|f| json!({"kind": f.kind.as_str(), "path": f.path.as_ref().map(|p| p.to_string_lossy().into_owned())}))
                .collect();
            entries.push(json!({
                "name": nm,
                "path": entry.get("path").cloned().unwrap_or(json!(p.to_string_lossy())),
                "status": if intact { "OK" } else { "CHANGED" },
                "warnings": warnings,
            }));
        }
        doc["installed"] = json!(entries.iter().any(|e| e["status"] == "OK"));
        doc["entries"] = json!(entries);
        let any_changed = doc["entries"]
            .as_array()
            .map(|es| es.iter().any(|e| e["status"] == "CHANGED"))
            .unwrap_or(false)
            || doc
                .get("managed_script")
                .map(|ms| ms["status"] == "CHANGED" || ms["pyc_status"] == "CHANGED")
                .unwrap_or(false);
        let rc = if any_changed
            || (state.raw.get("install_status").and_then(Value::as_str) == Some("failed")
                && doc["installed"] != json!(true))
        {
            1
        } else {
            0
        };
        (doc, rc, None)
    }

    fn sha256_file_nofollow(path: &Path) -> Option<String> {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        if !f.metadata().ok()?.is_file() {
            return None;
        }
        // Streamed: a replaced/huge managed copy must not be buffered
        // whole just to hash it.
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        let mut chunk = [0u8; 65536];
        let mut total: u64 = 0;
        loop {
            match f.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    total += n as u64;
                    if total > 1024 * 1024 * 1024 {
                        return None;
                    }
                    ctx.update(&chunk[..n]);
                }
                Err(_) => return None,
            }
        }
        Some(hex_encode(ctx.finish().as_ref()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn change(
        old: &str,
        new: &str,
        scope: Scope,
        accept_ac_risk: bool,
        home: Option<&Path>,
        sysroot: Option<&Path>,
        path_dirs: Option<&[PathBuf]>,
        system_dirs: Option<&[PathBuf]>,
        confirm: Option<&dyn Fn(ConfirmPrompt) -> bool>,
    ) -> OpResult {
        let mut result = OpResult {
            rc: 2,
            ..Default::default()
        };
        let paths = match shortcut_paths(scope, home, sysroot) {
            Ok(p) => p,
            Err(e) => {
                result.errors.push(e.message);
                return result;
            }
        };
        let _lock = match StateLock::acquire(&paths) {
            Ok(l) => l,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return result;
            }
        };
        let (state, corrupt) = match load_state(&paths) {
            Ok(s) => s,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return result;
            }
        };
        if corrupt || state.is_none() {
            result.errors.push(if corrupt {
                ShortcutMessage::StateCorruptChange
            } else {
                ShortcutMessage::NoShortcuts {
                    scope: scope.as_str().to_string(),
                }
            });
            result.rc = 2;
            return result;
        }
        let mut state = state.unwrap();
        let old_entry = match state.entries.get(old) {
            Some(e) => e.clone(),
            None => {
                result.errors.push(ShortcutMessage::EntryNotInstalled {
                    name: old.to_string(),
                });
                result.rc = 2;
                return result;
            }
        };
        if old == new {
            result.errors.push(ShortcutMessage::NewNameSame {
                name: old.to_string(),
            });
            result.rc = 2;
            return result;
        }
        let own: Vec<PathBuf> = state
            .entries
            .keys()
            .map(|nm| paths.bin_dir.join(nm))
            .collect();
        let findings = check_name(new, &paths.bin_dir, &own, path_dirs, system_dirs);
        // target_own only acceptable if it is the old entry itself
        // (handled above); any other own name is a collision.
        let collision = state.entries.contains_key(new);
        if blocked(&findings) || collision {
            for f in &findings {
                if f.kind != FindingKind::TargetOwn {
                    result
                        .errors
                        .push(ShortcutMessage::named(new, fmt_finding(f)));
                }
            }
            if collision {
                result.errors.push(ShortcutMessage::EntryAlreadyInstalled {
                    name: new.to_string(),
                });
            }
            result.rc = 2;
            return result;
        }
        if findings.iter().any(|f| f.kind == FindingKind::AcRisk) && !accept_ac_risk {
            match confirm {
                Some(c) if c(ConfirmPrompt::AcRisk) => {}
                Some(_) => {
                    result.errors.push(ShortcutMessage::CancelledByUser);
                    result.rc = 1;
                    return result;
                }
                None => {
                    result
                        .errors
                        .push(ShortcutMessage::AcRiskNotConfirmedChange);
                    result.rc = 2;
                    return result;
                }
            }
        }
        let legacy = paths.data_dir.join("acheck.py");
        let is_legacy = state
            .raw
            .get("managed_script")
            .and_then(Value::as_str)
            .map(|ms| canon_entry(Path::new(ms)) == canon_entry(&legacy))
            .unwrap_or(false);
        if let Some(ms) = state.raw.get("managed_script").and_then(Value::as_str) {
            if canon_entry(Path::new(ms)) != canon_entry(&paths.managed) && !is_legacy {
                result.errors.push(ShortcutMessage::ManagedPathMismatch {
                    state_path: ms.to_string(),
                    current: paths.managed.display().to_string(),
                });
                result.rc = 2;
                return result;
            }
        }
        // Legacy install: rename preserves the exact old launcher bytes
        // (interpreter + script target) instead of pointing at a
        // managed binary that does not exist yet.
        let content = if is_legacy && fs::symlink_metadata(&paths.managed).is_err() {
            // Never copy+execute a tampered legacy launcher: the old
            // entry must verify intact (hash+marker+legacy target)
            // before its bytes are trusted as the new launcher.
            // A pyc-bootstrap launcher's -c code is arbitrary
            // Python: intact-for-migration is not trusted to
            // copy-and-execute. Migrate via install first.
            let pyc_bootstrap = read_launcher_capped(&paths.bin_dir.join(old))
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|t| parse_launcher(&t, &state.instance_id))
                .is_some_and(|p| p.pyc_bootstrap);
            if pyc_bootstrap
                || !entry_intact(
                    &paths.bin_dir.join(old),
                    &old_entry,
                    &state.instance_id,
                    &paths,
                )
            {
                result.errors.push(ShortcutMessage::ExistingNotOurs {
                    name: old.to_string(),
                });
                result.rc = 1;
                return result;
            }
            match read_launcher_capped(&paths.bin_dir.join(old))
                .and_then(|b| String::from_utf8(b).ok())
            {
                Some(c) => c,
                None => {
                    result
                        .errors
                        .push(ShortcutMessage::CannotReadLegacyLauncher);
                    result.rc = 1;
                    return result;
                }
            }
        } else {
            match launcher_content(&paths.managed, &state.instance_id) {
                Ok(c) => c,
                Err(e) => {
                    result.errors.push(e.message);
                    return result;
                }
            }
        };
        let new_target = paths.bin_dir.join(new);
        // publish_launcher smoke-tests the temp pre-link (M26
        // TOCTOU: never exec the well-known target path).
        if let Err(e) = publish_launcher(&paths.bin_dir, new, content.as_bytes(), paths.scope) {
            result.errors.push(e.message);
            result.rc = e.rc;
            return result;
        }
        // Transition state first (new+old both recorded) so a crash
        // never leaves an untracked launcher; only then remove old.
        let new_entry = json!({"path": new_target.to_string_lossy(),
            "sha256": sha256_hex(content.as_bytes()), "marker": state.instance_id});
        {
            let mut entries = state.entries.clone();
            entries.insert(new.into(), new_entry.clone());
            let mut raw = state.raw.clone();
            raw["entries"] = json!(entries);
            if let Err(e) = save_state(&paths, &raw) {
                let rolled = unlink_if_intact(&new_target, &new_entry, &state.instance_id, &paths);
                result
                    .errors
                    .push(ShortcutMessage::CannotSaveTransitionState {
                        err: Box::new(e.message),
                        new: new.to_string(),
                        old: old.to_string(),
                        rolled_back: rolled.is_ok(),
                    });
                result.rc = 1;
                return result;
            }
        }
        let old_path = paths.bin_dir.join(old);
        let old_removed = path_in_bin_dir(&old_path, &paths.bin_dir)
            && unlink_if_intact(&old_path, &old_entry, &state.instance_id, &paths).is_ok();
        if old_removed {
            state.entries.remove(old);
        }
        state.entries.insert(new.into(), new_entry);
        let mut raw = state.raw.clone();
        raw["entries"] = json!(state.entries);
        if let Err(e) = save_state(&paths, &raw) {
            result.errors.push(ShortcutMessage::CannotSaveFinalState {
                err: Box::new(e.message),
            });
            result.rc = 1;
            return result;
        }
        if old_removed {
            result.ok = true;
            result.rc = 0;
            result.installed = vec![new.into()];
            result.removed = vec![old.into()];
        } else {
            result
                .errors
                .push(ShortcutMessage::OldEntryPreDeleteRecheck {
                    old: old.to_string(),
                    path: old_path.display().to_string(),
                });
            result.rc = 1;
            result.installed = vec![new.into()];
            result.kept = vec![old.into()];
        }
        result
    }

    pub fn remove(
        scope: Scope,
        home: Option<&Path>,
        sysroot: Option<&Path>,
        confirm: Option<&dyn Fn(ConfirmPrompt) -> bool>,
    ) -> OpResult {
        let mut result = OpResult {
            rc: 2,
            ..Default::default()
        };
        let paths = match shortcut_paths(scope, home, sysroot) {
            Ok(p) => p,
            Err(e) => {
                result.errors.push(e.message);
                return result;
            }
        };
        // Record which managed dirs pre-exist the lock (which
        // creates data_dir): state-none remove may only recycle
        // dirs this call created, never user pre-created dirs.
        let mut pre_dirs: Vec<PathBuf> = Vec::new();
        {
            let mut d = paths.data_dir.as_path();
            for _ in 0..3 {
                if d.is_dir() {
                    pre_dirs.push(d.to_path_buf());
                }
                match d.parent() {
                    Some(parent) => d = parent,
                    None => break,
                }
            }
        }
        let _lock = match StateLock::acquire(&paths) {
            Ok(l) => l,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return result;
            }
        };
        let (state, corrupt) = match load_state(&paths) {
            Ok(s) => s,
            Err(e) => {
                result.rc = e.rc;
                result.errors.push(e.message);
                return result;
            }
        };
        if corrupt {
            result.errors.push(ShortcutMessage::StateCorruptDelete {
                path: paths.state_path.display().to_string(),
            });
            result.rc = 1;
            return result;
        }
        let state = match state {
            None => {
                // Never installed: leave no lock file or managed
                // dirs behind (only recycle dirs this call created;
                // the lock inode re-check in acquire covers a
                // concurrent creator racing our unlink).
                let lock_path = {
                    let mut os = paths.state_path.as_os_str().to_os_string();
                    os.push(".lock");
                    PathBuf::from(os)
                };
                let held = _lock.file.metadata().ok();
                if let Ok(md) = fs::symlink_metadata(&lock_path) {
                    if md.file_type().is_symlink()
                        || held
                            .map(|h| h.ino() == md.ino() && h.dev() == md.dev())
                            .unwrap_or(false)
                    {
                        let _ = fs::remove_file(&lock_path);
                    }
                }
                let mut d = paths.data_dir.clone();
                for _ in 0..3 {
                    if pre_dirs.contains(&d) {
                        break;
                    }
                    if fs::remove_dir(&d).is_err() {
                        break;
                    }
                    match d.parent() {
                        Some(parent) => d = parent.to_path_buf(),
                        None => break,
                    }
                }
                result.ok = true;
                result.rc = 0;
                result.errors.push(ShortcutMessage::NoShortcuts {
                    scope: scope.as_str().to_string(),
                });
                return result;
            }
            Some(s) => s,
        };
        // Interactive remove confirms first (baseline): declining
        // deletes nothing and reports CancelledByUser rc=1.
        if let Some(confirm) = confirm {
            let mut entries: Vec<String> = state.entries.keys().cloned().collect();
            entries.sort();
            if !confirm(ConfirmPrompt::RemoveAll { entries }) {
                result.errors.push(ShortcutMessage::CancelledByUser);
                result.rc = 1;
                return result;
            }
        }
        for (nm, entry) in &state.entries {
            let p = paths.bin_dir.join(nm);
            match fs::symlink_metadata(&p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    result.removed.push(nm.clone()); // already gone
                    continue;
                }
                Err(e) => {
                    result.kept.push(nm.clone());
                    result.errors.push(ShortcutMessage::io(&e));
                    continue;
                }
                Ok(_) => {}
            }
            if !path_in_bin_dir(&p, &paths.bin_dir) {
                result.kept.push(nm.clone());
                result.errors.push(ShortcutMessage::OutsideLauncherDir {
                    name: nm.clone(),
                    path: p.display().to_string(),
                });
                continue;
            }
            match unlink_if_intact(&p, entry, &state.instance_id, &paths) {
                Ok(()) => result.removed.push(nm.clone()),
                Err(why) => {
                    result.kept.push(nm.clone());
                    result.errors.push(ShortcutMessage::PreDeleteRecheck {
                        name: nm.clone(),
                        path: p.display().to_string(),
                        why,
                    });
                }
            }
        }
        // F-17: launchers are already unlinked at this point.
        // Every early return below must persist entries={} first,
        // or the stale state resurrects removed launchers (and
        // re-reports them) on the next run.
        let persist_empty_entries = |result: &mut OpResult| {
            let mut raw = state.raw.clone();
            raw["entries"] = json!({});
            if let Err(e) = save_state(&paths, &raw) {
                result
                    .errors
                    .push(ShortcutMessage::CannotSaveStateAfterRemove {
                        err: Box::new(e.message),
                    });
            }
        };
        if result.kept.is_empty() {
            // Managed copy only if hash matches state (nofollow);
            // never trust a state-written path outside data_dir.
            let managed_exists = fs::symlink_metadata(&paths.managed).is_ok();
            let managed_ok = sha256_file_nofollow(&paths.managed)
                .map(|h| {
                    Some(h.as_str()) == state.raw.get("managed_sha256").and_then(Value::as_str)
                })
                .unwrap_or(false);
            let legacy_path = paths.data_dir.join("acheck.py");
            let legacy_exists = fs::symlink_metadata(&legacy_path).is_ok();
            // Neon4-2: after a partial migration the legacy hash
            // lives in legacy_managed_sha256 (managed_sha256 now
            // describes the Rust binary).
            let legacy_recorded = state
                .raw
                .get("legacy_managed_sha256")
                .and_then(Value::as_str)
                .or_else(|| {
                    let is_legacy = state
                        .raw
                        .get("managed_script")
                        .and_then(Value::as_str)
                        .map(|ms| canon_entry(Path::new(ms)) == canon_entry(&legacy_path))
                        .unwrap_or(false);
                    if is_legacy {
                        state.raw.get("managed_sha256").and_then(Value::as_str)
                    } else {
                        None
                    }
                });
            let legacy_ok = sha256_file_nofollow(&legacy_path)
                .map(|h| Some(h.as_str()) == legacy_recorded)
                .unwrap_or(false);
            // Tampered managed/legacy copy: keep state (entries now
            // empty) so the object stays tracked; rc=1.
            if (managed_exists && !managed_ok)
                || (legacy_exists && !legacy_ok && legacy_recorded.is_some())
            {
                persist_empty_entries(&mut result);
                // Report each mismatched copy by its own path: a
                // legacy-only mismatch must name acheck.py, not
                // blame the (matching) managed binary.
                if managed_exists && !managed_ok {
                    result.errors.push(ShortcutMessage::ManagedHashMismatch {
                        path: paths.managed.display().to_string(),
                    });
                }
                if legacy_exists && !legacy_ok && legacy_recorded.is_some() {
                    result.errors.push(ShortcutMessage::ManagedHashMismatch {
                        path: legacy_path.display().to_string(),
                    });
                }
                result.kept.push("managed".into());
                result.ok = false;
                result.rc = 1;
                return result;
            }
            // Removal failures are not success: if a tracked copy
            // cannot be removed, keep state (entries empty) so it
            // stays tracked and report rc=1 instead of orphaning it
            // under a deleted state file.
            let mut remove_failed = false;
            let mut try_remove = |p: &Path, result: &mut OpResult| {
                if let Err(e) = fs::remove_file(p) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        remove_failed = true;
                        result.errors.push(ShortcutMessage::io(&e));
                    }
                }
            };
            if managed_ok {
                try_remove(&paths.managed.clone(), &mut result);
            }
            // Legacy managed script/pyc from Python installs. The pyc
            // is retired when the script verifies, or when the script
            // is already gone but the pyc itself hash-matches its
            // recorded hash (else it orphans under deleted state).
            let legacy = paths.data_dir.join("acheck.py");
            let pyc = paths.data_dir.join("__pycache__/acheck.pyc");
            let pyc_recorded = state
                .raw
                .get("legacy_managed_pyc_sha256")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    state
                        .raw
                        .get("managed_pyc_sha256")
                        .and_then(Value::as_str)
                        .filter(|v| !v.is_empty())
                });
            // M26: __pycache__ must be a real directory, never a
            // symlink -- sha256_file_nofollow only refuses the
            // final component, so a symlinked cache dir let the
            // hash check and the delete reach files outside the
            // managed dir.
            let cache_real_dir = fs::symlink_metadata(paths.data_dir.join("__pycache__"))
                .map(|md| md.file_type().is_dir())
                .unwrap_or(false);
            let pyc_ok = cache_real_dir
                && sha256_file_nofollow(&pyc)
                    .map(|h| Some(h.as_str()) == pyc_recorded)
                    .unwrap_or(false);
            if legacy_ok {
                try_remove(&legacy.clone(), &mut result);
            }
            if (legacy_ok || pyc_ok) && cache_real_dir {
                try_remove(&pyc.clone(), &mut result);
                let _ = fs::remove_dir(paths.data_dir.join("__pycache__"));
            }
            // Baseline self-audit2 P-10: foreign files left in
            // __pycache__ are not ours to delete, but reporting
            // success while residue stays on disk is a false
            // success. Keep the state file so remove can be re-run
            // after manual cleanup. A missing cache dir is clean;
            // a symlinked one is never followed (read_dir on the
            // link target is avoided via symlink_metadata check).
            let cache_dir = paths.data_dir.join("__pycache__");
            let mut cache_residual: Vec<String> = Vec::new();
            let mut cache_clean_err: Option<String> = None;
            if fs::symlink_metadata(&cache_dir).is_ok() && !cache_real_dir {
                // M26: symlinked/file __pycache__ is foreign
                // residue; never follow it, keep state for retry.
                cache_clean_err = Some("not a directory".into());
            }
            if cache_real_dir {
                match fs::read_dir(&cache_dir) {
                    Ok(rd) => {
                        for ent in rd.flatten() {
                            let name = ent.file_name().to_string_lossy().into_owned();
                            let ours = name == "acheck.pyc"
                                || (name.starts_with("acheck.") && name.ends_with(".pyc"));
                            // M26 pyc_ok bypass: this loop deleted
                            // every acheck*.pyc unconditionally,
                            // defeating the hash gate above (a
                            // tampered pyc was deleted and success
                            // reported). Only a verified legacy
                            // script or hash-matched pyc authorizes
                            // cache cleanup; otherwise residue.
                            // Exact acheck.pyc is the hash-gated
                            // file; version variants have no
                            // recorded hash and baseline retires
                            // them from the managed cache dir.
                            if ours && (name != "acheck.pyc" || legacy_ok || pyc_ok) {
                                // Baseline deletes every registered
                                // acheck*.pyc; a failure is L0184,
                                // never swallowed false success.
                                if let Err(e) = fs::remove_file(ent.path()) {
                                    if e.kind() != std::io::ErrorKind::NotFound {
                                        cache_clean_err = Some(e.to_string());
                                    }
                                }
                            } else {
                                cache_residual.push(name);
                            }
                        }
                    }
                    Err(e) => {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            cache_clean_err = Some(e.to_string());
                        }
                    }
                }
                if cache_residual.is_empty() && cache_clean_err.is_none() {
                    if let Err(e) = fs::remove_dir(&cache_dir) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            cache_clean_err = Some(e.to_string());
                        }
                    }
                }
            }
            if let Some(err) = cache_clean_err {
                persist_empty_entries(&mut result);
                result.errors.push(ShortcutMessage::CacheCleanFailed {
                    path: cache_dir.display().to_string(),
                    err,
                });
                result.kept.push("managed".into());
                result.ok = false;
                result.rc = 1;
                return result;
            }
            if !cache_residual.is_empty() {
                persist_empty_entries(&mut result);
                cache_residual.sort();
                let shown = cache_residual
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                result.errors.push(ShortcutMessage::CacheResidual {
                    path: cache_dir.display().to_string(),
                    files: shown,
                });
                result.kept.push("managed".into());
                result.ok = false;
                result.rc = 1;
                return result;
            }
            if remove_failed {
                persist_empty_entries(&mut result);
                result.kept.push("managed".into());
                result.ok = false;
                result.rc = 1;
                return result;
            }
            let mut state_remove_failed = false;
            if let Err(e) = fs::remove_file(&paths.state_path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    state_remove_failed = true;
                    result.errors.push(ShortcutMessage::CannotRemoveStateFile {
                        path: paths.state_path.display().to_string(),
                        err: e.to_string(),
                    });
                }
            }
            if state_remove_failed {
                persist_empty_entries(&mut result);
                result.ok = false;
                result.rc = 1;
                return result;
            }
            let _ = fs::remove_dir(&paths.data_dir);
            // Unlink the lock last, only if it is the inode we hold
            // (or a symlink): unlinking earlier would let a new
            // process create+lock a fresh inode and run concurrent
            // with our tail; acquire's inode re-check covers the
            // remaining race.
            let lock_path = {
                let mut os = paths.state_path.as_os_str().to_os_string();
                os.push(".lock");
                PathBuf::from(os)
            };
            let held = _lock.file.metadata().ok();
            if let Ok(md) = fs::symlink_metadata(&lock_path) {
                if md.file_type().is_symlink()
                    || held
                        .map(|h| h.ino() == md.ino() && h.dev() == md.dev())
                        .unwrap_or(false)
                {
                    let _ = fs::remove_file(&lock_path);
                }
            }
            // audit3 E-7: the remove_dir above runs while the lock
            // file still sits in data_dir and silently fails; retry
            // now that the lock is unlinked so no empty managed dir
            // is left behind (baseline cleans it). A concurrent
            // install recreating contents makes this fail harmlessly.
            let _ = fs::remove_dir(&paths.data_dir);
        } else {
            // Persist only kept entries so removed launchers do not
            // resurrect in state on the next run.
            let entries: BTreeMap<String, Value> = state
                .entries
                .iter()
                .filter(|(nm, _)| result.kept.contains(nm))
                .map(|(nm, e)| (nm.clone(), e.clone()))
                .collect();
            let mut raw = state.raw.clone();
            raw["entries"] = json!(entries);
            if let Err(e) = save_state(&paths, &raw) {
                result
                    .errors
                    .push(ShortcutMessage::CannotSaveStateAfterRemove {
                        err: Box::new(e.message),
                    });
            }
        }
        // A save-state failure after removal leaves stale entries
        // on disk: kept==[] alone reported rc=0 success.
        result.ok = result.kept.is_empty() && result.errors.is_empty();
        result.rc = if result.ok { 0 } else { 1 };
        result
    }
    #[cfg(test)]
    mod supp_tests {
        use super::*;

        fn valid_state() -> Value {
            json!({
                "format_version": STATE_VERSION,
                "instance_id": "0123456789abcdef",
                "scope": "user",
                "managed_script": "/home/u/.local/share/acheck/acheck-bin",
                "managed_sha256": "a".repeat(64),
                "bin_dir": "/home/u/.local/bin",
                "entries": {"acheck": {
                    "path": "/home/u/.local/bin/acheck",
                    "sha256": "b".repeat(64),
                    "marker": "0123456789abcdef"
                }},
                "install_status": "ok",
                "installed_version": "4.17.10"
            })
        }

        #[test]
        fn supp03_state_schema_required_fields_lowercase_hex() {
            assert!(state_schema_ok(&valid_state()));
            // Legacy Python shape: no pyc/interpreter/source fields.
            let mut legacy = valid_state();
            legacy["managed_script"] = json!("/home/u/.local/share/acheck/acheck.py");
            assert!(state_schema_ok(&legacy));
            for field in ["managed_sha256", "scope"] {
                let mut v = valid_state();
                v.as_object_mut().unwrap().remove(field);
                assert!(!state_schema_ok(&v), "missing {field} must be corrupt");
            }
            let mut v = valid_state();
            v["scope"] = json!("bogus");
            assert!(!state_schema_ok(&v));
            // Uppercase hex can never match a computed lowercase hash.
            let mut v = valid_state();
            v["managed_sha256"] = json!("A".repeat(64));
            assert!(!state_schema_ok(&v));
            let mut v = valid_state();
            v["legacy_managed_sha256"] = json!("C".repeat(64));
            assert!(!state_schema_ok(&v));
            let mut v = valid_state();
            v["managed_pyc_sha256"] = json!("");
            assert!(state_schema_ok(&v), "empty pyc hash stays allowed");
            // Entry fields required.
            for field in ["path", "sha256", "marker"] {
                let mut v = valid_state();
                v["entries"]["acheck"]
                    .as_object_mut()
                    .unwrap()
                    .remove(field);
                assert!(!state_schema_ok(&v), "entry missing {field}");
            }
            let mut v = valid_state();
            v["entries"]["acheck"]["sha256"] = json!("B".repeat(64));
            assert!(!state_schema_ok(&v));
        }

        #[test]
        fn supp04_backup_falls_back_to_copy_without_hard_links() {
            let dir = std::env::temp_dir().join(format!("supp04-backup-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let src = dir.join("acheck-bin");
            fs::write(&src, b"managed-bytes").unwrap();
            fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
            // EPERM linker (FUSE/overlay/exFAT home): copy fallback.
            let dst = dir.join("backup.tmp");
            let eperm = |_: &Path, _: &Path| Err(std::io::Error::from_raw_os_error(libc::EPERM));
            link_or_copy_backup_with(&src, &dst, &eperm).unwrap();
            assert_eq!(fs::read(&dst).unwrap(), b"managed-bytes");
            assert_eq!(
                fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
                0o755
            );
            // AlreadyExists propagates (caller retries a fresh name)
            // and never overwrites the existing object.
            let exists = |_: &Path, _: &Path| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "exists",
                ))
            };
            let err = link_or_copy_backup_with(&src, &dst, &exists).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
            assert_eq!(fs::read(&dst).unwrap(), b"managed-bytes");
            // Real hard link path still links.
            let dst2 = dir.join("backup2.tmp");
            link_or_copy_backup(&src, &dst2).unwrap();
            assert_eq!(
                fs::metadata(&src).unwrap().ino(),
                fs::metadata(&dst2).unwrap().ino()
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(unix)]
pub use imp::{
    bin_in_path, change, check_name, entry_intact, fmt_finding, install, load_state, remove,
    save_state, status_doc, status_doc_with_error, InstallOpts, OpResult, State, StateLock,
};
