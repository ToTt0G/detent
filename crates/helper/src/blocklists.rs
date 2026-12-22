//! The helper's driver blocklists (docs/BLOCKLIST.md, THREAT_MODEL T3).
//!
//! The helper keeps its own [`Store`] in `%ProgramData%\Detent\blocklist`
//! and refreshes it itself over HTTPS; nothing the app says about either
//! list is used.
//!
//! - **Detent's list** is part of `detent_core::policy`: a request's
//!   candidates are resolved against it (`server.rs`), and every item is
//!   checked again right before its install (`checked.rs`, `packages.rs`).
//! - **Microsoft's list** is checked against a staged package's files
//!   ([`screen`]) after its signature is verified and before it is
//!   installed (`packages.rs`). Windows Update installs go through
//!   Windows' own agent, which Detent hands no files to check.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use detent_blocklist::{Fetch, Store};
use detent_core::source::{Failure, FailureKind};
use futures::{FutureExt, channel::oneshot, future::BoxFuture};

/// Each list download gives up after this long.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Where the lists come from: Detent's list on GitHub, Microsoft's behind
/// its `aka.ms` link (which redirects to its download server). Every
/// redirect hop must stay on these.
const HOSTS: &[&str] = &[
    "raw.githubusercontent.com",
    "aka.ms",
    "download.microsoft.com",
];

struct Http(detent_update::fetch::Http);

impl Fetch for Http {
    fn get(&self, url: &str, limit: u64) -> Result<Vec<u8>, String> {
        use detent_update::fetch::Fetch as _;
        self.0.get_bytes(url, limit).map_err(|e| e.to_string())
    }
}

/// The real lists, cached in `data_dir`'s blocklist folder.
#[must_use]
pub fn open(data_dir: &Path) -> Arc<Store> {
    let keys = detent_blocklist::compiled_keys().unwrap_or_else(|e| {
        crate::log::line(format!("blocklist: {e}"));
        Vec::new()
    });
    if keys.is_empty() {
        crate::log::line("blocklist: no key is compiled in, so Detent's own list is off");
    }
    Arc::new(Store::open(
        data_dir.join(detent_blocklist::DIR),
        keys,
        // The elevated agent: no proxy and no root certificate that the
        // unelevated user could have added (detent_update::fetch docs).
        Some(Arc::new(Http(
            detent_update::fetch::Http::elevated(TIMEOUT).with_hosts(HOSTS),
        ))),
        Box::new(crate::log::line),
        SystemTime::now(),
    ))
}

/// Checks a staged package's `files` against Microsoft's list, on a thread
/// of its own (it hashes every file). Without a list yet (first run
/// offline) the package passes, and the log says so.
///
/// # Errors
/// [`FailureKind::Policy`] for a blocked file; [`FailureKind::Verification`]
/// for a file that can't be checked.
pub fn screen(store: Arc<Store>, files: Vec<PathBuf>) -> BoxFuture<'static, Result<(), Failure>> {
    let (tx, rx) = oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name("detent-blocklist".into())
        .spawn(move || {
            let _ = tx.send(screen_now(&store, &files));
        });
    if let Err(e) = spawned {
        return futures::future::ready(Err(Failure::new(
            FailureKind::Other,
            format!("could not start a worker thread: {e}"),
            true,
        )))
        .boxed();
    }
    async move {
        rx.await.unwrap_or_else(|_| {
            Err(Failure::new(
                FailureKind::Other,
                "The blocklist check stopped unexpectedly.",
                true,
            ))
        })
    }
    .boxed()
}

fn screen_now(store: &Store, files: &[PathBuf]) -> Result<(), Failure> {
    let Some(policy) = store.current(SystemTime::now()).microsoft.clone() else {
        crate::log::line("blocklist: Microsoft's list is not available yet; package not checked");
        return Ok(());
    };
    match policy.screen(files) {
        Ok(None) => Ok(()),
        Ok(Some(hit)) => {
            crate::log::line(format!(
                "blocklist: {} matches Microsoft's rule {}",
                hit.file.display(),
                hit.rule
            ));
            Err(Failure::new(
                FailureKind::Policy,
                format!("Detent's helper refused this driver: {}.", hit.reason()),
                false,
            ))
        }
        Err(e) => {
            crate::log::line(format!("blocklist: {e}"));
            Err(Failure::new(
                FailureKind::Verification,
                "Detent's helper could not check this driver's files against Microsoft's vulnerable driver blocklist.",
                false,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = r#"<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy"><FileRules>
<Deny ID="ID_DENY_X" Hash="0102030405060708090A0B0C0D0E0F1011121314"/></FileRules></SiPolicy>"#;

    fn dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("detent-helper-bl-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Both lists' URLs pass the pinned hosts (before this list existed,
    /// the updater's GitHub-only pin refused every list download).
    #[test]
    fn list_urls_are_on_the_pinned_hosts() {
        use detent_update::fetch::check_url_in;
        for url in [
            detent_blocklist::store::DETENT_URL,
            detent_blocklist::store::MICROSOFT_URL,
            "https://download.microsoft.com/download/x/VulnerableDriverBlockList.zip",
        ] {
            assert!(check_url_in(url, HOSTS).is_ok(), "{url}");
        }
        assert!(check_url_in("https://evil.test/list", HOSTS).is_err());
    }

    /// Microsoft's real link, through the helper's own agent (redirect
    /// included). `cargo test -p detent-helper -- --ignored live`.
    #[test]
    #[ignore = "network"]
    fn live_microsoft_list_downloads() {
        let http = Http(detent_update::fetch::Http::elevated(TIMEOUT).with_hosts(HOSTS));
        let zip = http
            .get(detent_blocklist::store::MICROSOFT_URL, 16 << 20)
            .unwrap();
        assert!(zip.starts_with(b"PK"), "not a zip");
    }

    #[test]
    fn screen_passes_without_a_list_and_refuses_unreadable_files() {
        let d = dir("screen");
        let inf = d.join("a.inf");
        std::fs::write(&inf, "[Version]").unwrap();
        let broken = d.join("a.sys");
        std::fs::write(&broken, b"MZ broken").unwrap();

        let none = Arc::new(Store::fixed(Default::default(), None));
        assert!(futures::executor::block_on(screen(none, vec![broken.clone()])).is_ok());

        let policy = detent_blocklist::MsPolicy::parse(POLICY.as_bytes()).unwrap();
        let ms = Arc::new(Store::fixed(Default::default(), Some(policy)));
        assert!(futures::executor::block_on(screen(ms.clone(), vec![inf])).is_ok());
        let e = futures::executor::block_on(screen(ms, vec![broken])).unwrap_err();
        assert_eq!(e.kind, FailureKind::Verification);
        let _ = std::fs::remove_dir_all(&d);
    }
}
