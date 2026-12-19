//! Broken-pipe-safe print macros (shadow std println!/eprintln!/
//! print!/eprint! crate-wide). Piping into `head` is normal CLI use:
//! std's macros panic on EPIPE ("failed printing to stdout"), and
//! with panic="abort" that is a SIGABRT. These write through the
//! locked handle and ignore BrokenPipe, matching the Python
//! baseline (rc=0, no stderr, when the reader closes early).
//! S12-04: other stdout write errors (ENOSPC etc.) are recorded so
//! main() can turn an otherwise-successful exit into rc=1 instead
//! of silently reporting success on truncated output.

use std::sync::atomic::{AtomicBool, Ordering};

static STDOUT_FAILED: AtomicBool = AtomicBool::new(false);

pub(crate) fn stdout_failed() -> bool {
    STDOUT_FAILED.load(Ordering::SeqCst)
}

pub(crate) fn record_stdout_result(r: std::io::Result<()>) {
    if let Err(e) = r {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            STDOUT_FAILED.store(true, Ordering::SeqCst);
        }
    }
}

/// Final flush check for main(): buffered stdout that fails here
/// (non-BrokenPipe) also counts as an output failure.
pub(crate) fn flush_stdout() {
    use std::io::Write as _;
    record_stdout_result(std::io::stdout().lock().flush());
}

#[macro_export]
macro_rules! println {
    () => {{
        use std::io::Write as _;
        $crate::out::record_stdout_result(writeln!(std::io::stdout().lock()));
    }};
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        $crate::out::record_stdout_result(writeln!(std::io::stdout().lock(), $($arg)*));
    }};
}

#[macro_export]
macro_rules! eprintln {
    () => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock());
    }};
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        $crate::out::record_stdout_result(write!(std::io::stdout().lock(), $($arg)*));
    }};
}

#[macro_export]
macro_rules! eprint {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stderr().lock(), $($arg)*);
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn s12_04_broken_pipe_ignored_other_errors_recorded() {
        assert!(!stdout_failed());
        record_stdout_result(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)));
        assert!(!stdout_failed());
        record_stdout_result(Err(std::io::Error::from(std::io::ErrorKind::StorageFull)));
        assert!(stdout_failed());
    }
}
