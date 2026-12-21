//! A small append-only log. The helper is a GUI-subsystem process with no
//! console, so this is where its errors go: `%ProgramData%\Detent\helper.log`
//! (or the test directory in `--fake` mode). Lines may contain device names,
//! which are third-party text; they are written as `{:?}` where it matters.

use std::{
    fs::File,
    io::Write,
    path::Path,
    sync::{Mutex, OnceLock},
};

static LOG: OnceLock<Mutex<Option<File>>> = OnceLock::new();

/// Largest log kept; a bigger one is started afresh at open.
const MAX_LOG_BYTES: u64 = 1 << 20;

/// Opens (appends to) the log at `path`. Without it, lines go to stderr.
/// Refuses symlinks and Windows reparse points so an elevated helper never
/// writes through a planted link.
pub fn open(path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        #[cfg(windows)]
        let reparse = {
            use std::os::windows::fs::MetadataExt;
            use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        };
        #[cfg(not(windows))]
        let reparse = false;
        if !meta.is_file() || reparse {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing non-regular log file {}", path.display()),
            ));
        }
        if meta.len() > MAX_LOG_BYTES {
            std::fs::remove_file(path)?;
        }
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    let slot = LOG.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = slot.lock() {
        *g = Some(f);
    }
    Ok(())
}

/// Writes one line, prefixed with the time (seconds since the epoch).
pub fn line(msg: impl std::fmt::Display) {
    let now = detent_core::journal::Timestamp::now().0;
    let text = format!("{now} [{}] {msg}\n", std::process::id());
    if let Some(Ok(mut g)) = LOG.get().map(Mutex::lock)
        && let Some(f) = g.as_mut()
    {
        let _ = f.write_all(text.as_bytes());
        return;
    }
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// Sends panic messages to the log as well: the helper has no console, so
/// a panic would otherwise leave no trace. Call once, at start-up.
pub fn log_panics() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        line(format!(
            "panic in thread {}: {info}",
            thread.name().unwrap_or("unnamed")
        ));
        default(info);
    }));
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn refuses_symlink_log_file() {
        let dir = std::env::temp_dir().join(format!("detent-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.txt");
        let link = dir.join("helper.log");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = open(&link).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
