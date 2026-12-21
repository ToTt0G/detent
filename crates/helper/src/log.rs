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
pub fn open(path: &Path) -> std::io::Result<()> {
    if std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        std::fs::remove_file(path)?;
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
