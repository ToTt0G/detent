//! **Never in a shipped binary**: the `update-test` feature, for CI's test
//! of a real update (scripts/win-tests/self-update.ps1).
//!
//! It makes GitHub's hosts a folder on the disposable test machine, so a
//! release that doesn't exist can be offered, and it can stop a swap in the
//! middle ([`replaced`]). Everything else is the shipped code.
//!
//! Two things keep it out of releases: it does not compile without debug
//! assertions, and the release workflow looks for [`DIR`] in the binaries
//! it built.

#[cfg(not(debug_assertions))]
compile_error!("the update-test feature is for CI's update test, never for a release build");

use std::path::{Path, PathBuf};

use crate::UpdateError;

/// Everything the test build reads. The release workflow looks for this
/// text, so it must stay a plain string in the binary.
const DIR: &str = r"C:\detent-update-test";

/// The file that stands in for `url`, if it is on one of GitHub's hosts we
/// use: `<DIR>\github.com\<path>`, `<DIR>\api.github.com\<path>.json`.
fn file_for(url: &str) -> Option<PathBuf> {
    let rest = url.strip_prefix("https://")?;
    let path = rest.split(['?', '#']).next()?;
    if path.split('/').any(|p| p.is_empty() || p == "..") {
        return None;
    }
    let dir = Path::new(DIR);
    if path.starts_with("api.github.com/") {
        Some(dir.join(format!("{path}.json")))
    } else if path.starts_with("github.com/") {
        Some(dir.join(path))
    } else {
        None
    }
}

/// The answer to a GET of `url`; `None` when it goes to the network. A
/// missing file is a network error.
pub(crate) fn get(url: &str) -> Option<Result<Vec<u8>, UpdateError>> {
    let file = file_for(url)?;
    Some(std::fs::read(&file).map_err(|e| {
        UpdateError::Network(format!("{url}: no {} in the test: {e}", file.display()))
    }))
}

/// Called after each file a swap has put in place: if `<DIR>\pause-in-swap`
/// names this one (`current/detent.exe`), says so in `<DIR>\paused` and
/// waits until the name is gone, so the test can stop the helper there.
pub(crate) fn replaced(path: &Path) {
    let request = Path::new(DIR).join("pause-in-swap");
    let here = |r: &str| !r.is_empty() && path.ends_with(r);
    if std::fs::read_to_string(&request).is_ok_and(|r| here(r.trim())) {
        let _ = std::fs::write(Path::new(DIR).join("paused"), "");
        for _ in 0..1200 {
            if !request.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}
