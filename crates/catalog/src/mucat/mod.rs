// SPDX-License-Identifier: GPL-3.0-or-later

//! [`CatalogSource`]: the Microsoft Update Catalog as a driver source.
//!
//! The catalog (catalog.update.microsoft.com) is the public web front end
//! of the packages Windows Update distributes. It has no API; this is the
//! same three-request flow its web page, the MSCatalog PowerShell module and
//! UpdateCatalogParser use:
//!
//! 1. **Search** (`Search.aspx?q=<hardware id>`, GET): up to 25 updates per
//!    page, newest first. We search the device's ids, most specific first
//!    ([`queries`]), and stop at the first search that yields a driver.
//! 2. **Details** (`ScopedViewInline.aspx?updateid=<guid>`, GET): the update's
//!    architecture, products, `DriverVer` version and date, provider and the
//!    exact hardware ids it is published for. Search matches loosely (an
//!    NVIDIA device id finds hundreds of OEM-specific packages), so a result
//!    counts only if its details list one of the device's own ids, for this
//!    architecture and a Windows 10/11 product covering this build
//!    ([`products`]).
//! 3. **Download links** (`DownloadDialog.aspx`, POST `updateIDs=[…]`): the
//!    `.cab` URL on a Microsoft download host and its SHA-256. Asked fresh at
//!    download time, never cached and never taken from the caller: the
//!    helper resolves `CandidateSource::Catalog { update_id }` itself.
//!
//! One candidate per device: the newest applicable driver. Policy (core)
//! decides whether it beats the installed one; this source only makes sure
//! the version, date, provider and match rank it reports are accurate.
//! Searches are cached for a day and details for a month ([`crate::cache`]).
//!
//! Now and then, under load, the catalog answers a search with its page
//! frame and nothing else ([`parse::UNANSWERED`]). A scan asks once more
//! after a short wait, then counts that search as no result (logged, not
//! reported); only a catalog that answers none of a scan's searches is a
//! failure the person sees.

pub mod parse;
pub mod products;

use std::{
    collections::HashSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use detent_core::{
    Candidate, CandidateSource, Device, SignerClass, UntrustedText, UpdateId,
    device::SourceKind,
    ids::HardwareId,
    source::{Failure, ProgressFn, Source, Staged},
    version::DriverVersion,
};
use detent_sdio::matcher::{Arch, Target};
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::BoxStream};
use sha2::{Digest, Sha256};

use crate::{
    blocking,
    cache::{self, Cache, Ttl},
    error::SourceError,
    extract,
    net::{AllowList, Limiter, Method, Net, Request, percent_encode},
    package::{self, DateRule, Expect, VerifiedDriver, VersionRule},
};
use parse::{Details, DownloadFile, SearchPage, SearchRow};

const SERVICE: &str = "the Microsoft Update Catalog";
const BASE: &str = "https://www.catalog.update.microsoft.com";

/// Where catalog pages may come from.
pub const PAGE_HOSTS: AllowList = AllowList {
    service: SERVICE,
    hosts: &[
        "www.catalog.update.microsoft.com",
        "catalog.update.microsoft.com",
    ],
    suffixes: &[],
    upgrade_http: false,
};

/// Where catalog packages may be downloaded from: Microsoft's Windows
/// Update download hosts only.
pub const DOWNLOAD_HOSTS: AllowList = AllowList {
    service: "Microsoft's download servers",
    hosts: &["download.windowsupdate.com"],
    suffixes: &["download.windowsupdate.com", "dl.delivery.mp.microsoft.com"],
    upgrade_http: true,
};

/// Largest package we download (the biggest GPU driver cabs are ~1.2 GB).
pub const MAX_PACKAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Settings.
#[derive(Debug, Clone)]
pub struct CatalogConfig {
    /// The PC: Windows build and architecture. Only x64 is supported.
    pub target: Target,
    /// Cache folder ([`cache::default_dir`]); `None` in the helper.
    pub cache: Option<PathBuf>,
    /// Where `download` puts packages (the helper's admin-only staging
    /// folder). Without one, `download` fails.
    pub staging: Option<PathBuf>,
    /// Searches per device (most specific ids first).
    pub max_searches_per_device: usize,
    /// Details pages per device.
    pub max_details_per_device: usize,
    /// Requests per scan, all devices together; past it the scan stops with
    /// a soft failure.
    pub max_requests_per_scan: usize,
    /// How long a scan waits before asking again for a search the catalog
    /// left unanswered ([`parse::UNANSWERED`]).
    pub unanswered_retry_after: Duration,
}

impl CatalogConfig {
    /// Defaults for `target`, caching in the user's profile.
    #[must_use]
    pub fn new(target: Target) -> Self {
        Self {
            target,
            cache: cache::default_dir().map(|d| d.join("catalog")),
            staging: None,
            max_searches_per_device: 3,
            max_details_per_device: 8,
            max_requests_per_scan: 800,
            unanswered_retry_after: Duration::from_millis(1500),
        }
    }
}

/// The Microsoft Update Catalog.
#[derive(Debug, Clone)]
pub struct CatalogSource {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: CatalogConfig,
    net: Net,
    cache: Cache,
    limiter: Limiter,
}

/// Bus prefixes whose ids name a vendor's device (not a class or a bus).
const QUERY_PREFIXES: [&str; 6] = [
    "PCI\\VEN_",
    "USB\\VID_",
    "HDAUDIO\\FUNC_",
    "HID\\VID_",
    "ACPI\\",
    "INTELAUDIO\\",
];

/// Whether `id` is worth a catalog search: a vendor-specific device id,
/// not a class code or a generic id.
#[must_use]
pub fn queryable(id: &HardwareId) -> bool {
    let s = id.as_str();
    // The catalog cannot search for text with braces (it answers with an
    // empty page frame), and ids with a GUID in them are not in its index.
    if !QUERY_PREFIXES.iter().any(|p| s.starts_with(p))
        || s.contains("CC_")
        || s.contains(['{', '}'])
    {
        return false;
    }
    if s.starts_with("ACPI\\") {
        // ACPI\PNP0A08 etc. are generic Windows devices.
        return !(s.starts_with("ACPI\\PNP") || s.starts_with("ACPI\\VEN_PNP"));
    }
    s.contains("DEV_") || s.contains("PID_") || s.starts_with("INTELAUDIO\\")
}

/// `id` without its `&REV_xx` part, for PCI and HD Audio ids.
///
/// The catalog finds nothing for these with a revision
/// (`PCI\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A`, and the same for HD
/// Audio codecs), while the id without it finds the updates that list it,
/// with or without a revision: its search matches the start of an id. USB
/// ids with a revision are found.
fn without_revision(id: &HardwareId) -> HardwareId {
    let s = id.as_str();
    let bus = s.split('\\').next().unwrap_or("");
    if !matches!(bus, "PCI" | "HDAUDIO" | "INTELAUDIO") {
        return id.clone();
    }
    let kept: Vec<&str> = s.split('&').filter(|p| !p.starts_with("REV_")).collect();
    HardwareId::new(kept.join("&")).unwrap_or_else(|_| id.clone())
}

/// The ids to search for `d`, most specific first: its hardware ids, then
/// its compatible ids, the queryable ones only, PCI and HD Audio ids without
/// their revision ([`without_revision`]), at most `max`.
#[must_use]
pub fn queries(d: &Device, max: usize) -> Vec<HardwareId> {
    let mut out: Vec<HardwareId> = Vec::new();
    for id in d.hardware_ids.iter().chain(&d.compatible_ids) {
        let id = without_revision(id);
        if queryable(&id) && !out.contains(&id) {
            out.push(id);
        }
        if out.len() >= max {
            break;
        }
    }
    out
}

/// The architecture name the catalog uses for `arch`.
fn catalog_arch(arch: Arch) -> &'static str {
    match arch {
        Arch::Amd64 => "AMD64",
        Arch::X86 => "X86",
    }
}

/// Per-scan state shared by the worker threads.
#[derive(Debug, Default)]
struct ScanState {
    requests: AtomicUsize,
    /// The catalog is unreachable or unreadable: stop asking.
    down: AtomicBool,
    /// The request budget ran out (reported once).
    exhausted: AtomicBool,
    /// Searches the catalog left unanswered twice (see
    /// [`parse::UNANSWERED`]); each was skipped.
    unanswered: AtomicUsize,
    /// Searches the catalog answered (from the cache too).
    answered: AtomicUsize,
    /// Searches this scan would make at most (0: not known).
    planned: usize,
}

/// Searches left unanswered (each after one retry), with none answered,
/// before the catalog counts as failing for the rest of the scan.
const MAX_UNANSWERED: usize = 4;

impl CatalogSource {
    /// A source over the real network.
    #[must_use]
    pub fn new(config: CatalogConfig) -> Self {
        Self::with_net(config, Net::real())
    }

    /// A source over `net` (tests use canned responses).
    #[must_use]
    pub fn with_net(config: CatalogConfig, net: Net) -> Self {
        Self::with_net_and_limiter(config, net, Limiter::polite())
    }

    /// A source over `net` whose page requests wait for `limiter` (a
    /// server indexing for many PCs asks more slowly than one PC's scan).
    #[must_use]
    pub fn with_net_and_limiter(config: CatalogConfig, net: Net, limiter: Limiter) -> Self {
        let cache = Cache::new(config.cache.clone());
        Self {
            inner: Arc::new(Inner {
                config,
                net,
                cache,
                limiter,
            }),
        }
    }

    /// The settings.
    #[must_use]
    pub fn config(&self) -> &CatalogConfig {
        &self.inner.config
    }

    /// Searches the catalog for `query` (cached for a day).
    pub fn search(&self, query: &str) -> Result<SearchPage, SourceError> {
        self.inner.search(query, None)
    }

    /// An update's details (cached for a month).
    pub fn details(&self, update: &UpdateId) -> Result<Details, SourceError> {
        self.inner.details(update, None)
    }

    /// Asks the catalog (never the cache) for an update's files.
    pub fn download_files(&self, update: &UpdateId) -> Result<Vec<DownloadFile>, SourceError> {
        self.inner.download_files(update)
    }

    /// Scans one device (blocking): the newest applicable catalog driver.
    pub fn scan_device(&self, device: &Device) -> Result<Option<Candidate>, SourceError> {
        self.inner
            .scan_device(device, &ScanState::default(), &AtomicBool::new(false))
    }

    /// The candidates `update` is for among `devices`, from its details
    /// page alone (blocking; one request, or none when cached). How the
    /// elevated helper re-resolves an install request by id instead of
    /// searching again for every device: the details must still be a
    /// driver for this architecture and a Windows product that covers this
    /// build, and list one of the device's ids.
    pub fn resolve_update(
        &self,
        update: &UpdateId,
        devices: &[Device],
    ) -> Result<Vec<Candidate>, SourceError> {
        let target = &self.inner.config.target;
        let det = self.inner.details(update, None)?;
        let arch = catalog_arch(target.arch);
        let build = u32::try_from(target.build).unwrap_or(0);
        if !det.classification.starts_with("Drivers")
            || !det
                .architectures
                .iter()
                .any(|a| a.eq_ignore_ascii_case(arch))
            || products::best_for_build(&det.products, build).is_none()
        {
            return Ok(Vec::new());
        }
        Ok(devices
            .iter()
            .filter_map(|d| {
                d.hardware_ids
                    .iter()
                    .chain(&d.compatible_ids)
                    .filter(|id| det.hardware_ids.contains(id))
                    .min_by_key(|id| d.match_rank_of(id))
                    .map(|hit| candidate(d, update, &det.title, None, None, &det, hit))
            })
            .collect())
    }

    fn staging(&self) -> Result<&Path, SourceError> {
        self.inner
            .config
            .staging
            .as_deref()
            .ok_or_else(|| SourceError::Unavailable("no staging folder configured".into()))
    }

    fn claim(candidate: &Candidate) -> Result<(&UpdateId, &HardwareId), SourceError> {
        match &candidate.source {
            CandidateSource::Catalog {
                update_id,
                hardware_id,
            } => Ok((update_id, hardware_id)),
            _ => Err(SourceError::Mismatch(format!(
                "{} is not a Microsoft Update Catalog candidate",
                candidate.id
            ))),
        }
    }

    /// The staging name of `candidate`'s package: the update id, plus the
    /// device hash when several identical devices are offered it.
    fn token(update: &UpdateId, candidate: &Candidate) -> String {
        format!("catalog-{update}{}", crate::device_suffix(&candidate.id))
    }

    /// Downloads and extracts a candidate (blocking).
    pub fn download_blocking(
        &self,
        candidate: &Candidate,
        progress: &dyn Fn(u64, u64),
        cancel: &AtomicBool,
    ) -> Result<Staged, SourceError> {
        let (update, _) = Self::claim(candidate)?;
        let staging = self.staging()?;
        let token = Self::token(update, candidate);
        let files = self.inner.download_files(update)?;
        let cabs: Vec<&DownloadFile> = files
            .iter()
            .filter(|f| {
                let path = f.url.split(['?', '#']).next().unwrap_or("");
                path.to_ascii_lowercase().ends_with(".cab")
            })
            .collect();
        let [file] = cabs[..] else {
            return Err(SourceError::Unexpected {
                service: SERVICE,
                message: format!("update {update} has {} cab files, expected one", cabs.len()),
            });
        };
        let url = DOWNLOAD_HOSTS
            .check(&file.url)
            .ok_or_else(|| SourceError::NotAllowed(file.url.clone()))?;
        fs::create_dir_all(staging).map_err(|e| SourceError::io(staging, e))?;
        let cab = staging.join(format!("{token}.cab"));
        self.inner.net.download(
            &url,
            &DOWNLOAD_HOSTS,
            &cab,
            MAX_PACKAGE_BYTES,
            progress,
            cancel,
        )?;
        // The catalog's published hash is the only thing tying the bytes to
        // the update the person was shown: no hash, no install.
        let Some(want) = file.sha256 else {
            let _ = fs::remove_file(&cab);
            return Err(SourceError::Verification(format!(
                "the catalog published no SHA-256 for update {update}'s package"
            )));
        };
        if sha256_file(&cab)? != want {
            let _ = fs::remove_file(&cab);
            return Err(SourceError::HashMismatch);
        }
        let result = extract::extract_cab(&cab, &staging.join(&token), &|_, _| {}, cancel);
        let _ = fs::remove_file(&cab);
        result?;
        Ok(Staged {
            candidate: candidate.id.clone(),
            token,
        })
    }

    /// Verifies a staged candidate and returns what the helper needs for the
    /// signature check and install (blocking).
    pub fn verify_package(
        &self,
        candidate: &Candidate,
        staged: &Staged,
    ) -> Result<VerifiedDriver, SourceError> {
        let (update, hwid) = Self::claim(candidate)?;
        let token = Self::token(update, candidate);
        if staged.candidate != candidate.id || staged.token != token {
            return Err(SourceError::Mismatch(
                "staged token does not belong to this candidate".into(),
            ));
        }
        let dir = self.staging()?.join(&token);
        let expect = Expect {
            hardware_id: hwid.clone(),
            version: VersionRule::Exact(candidate.version),
            date: DateRule::About(candidate.date),
            provider: candidate.provider.clone(),
            signer: candidate.signer,
            folder: None,
        };
        package::verify_dir(&dir, &expect, &self.inner.config.target)
    }
}

/// SHA-256 of a file.
pub(crate) fn sha256_file(path: &Path) -> Result<[u8; 32], SourceError> {
    let mut f = fs::File::open(path).map_err(|e| SourceError::io(path, e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| SourceError::io(path, e))?;
        if n == 0 {
            return Ok(h.finalize().into());
        }
        h.update(&buf[..n]);
    }
}

impl Inner {
    fn budget(&self, state: Option<&ScanState>) -> Result<(), SourceError> {
        let Some(s) = state else { return Ok(()) };
        if s.down.load(Ordering::Relaxed) {
            return Err(SourceError::Cancelled);
        }
        if s.requests.fetch_add(1, Ordering::Relaxed) >= self.config.max_requests_per_scan {
            return Err(SourceError::Unavailable(format!(
                "stopped asking {SERVICE} after {} requests in one scan",
                self.config.max_requests_per_scan
            )));
        }
        Ok(())
    }

    /// A cached page, or a fresh one that `parse` accepts (then cached).
    fn page<T>(
        &self,
        key: &str,
        ttl: Ttl,
        req: impl FnOnce() -> Request,
        parse: impl Fn(&str) -> Result<T, parse::ParseError>,
        state: Option<&ScanState>,
    ) -> Result<T, SourceError> {
        if let Some(body) = self.cache.get(key, ttl)
            && let Ok(v) = parse(&body)
        {
            return Ok(v);
        }
        self.budget(state)?;
        let body = self.net.text(req(), &PAGE_HOSTS, &self.limiter)?;
        let v = parse(&body).map_err(|e| SourceError::Unexpected {
            service: SERVICE,
            message: e.0,
        })?;
        self.cache.put(key, &body);
        Ok(v)
    }

    fn search(&self, query: &str, state: Option<&ScanState>) -> Result<SearchPage, SourceError> {
        self.page(
            &format!("mucat-search:{query}"),
            Ttl::Day,
            || Request::get(format!("{BASE}/Search.aspx?q={}", percent_encode(query))),
            parse::parse_search,
            state,
        )
        .map_err(|e| match e {
            SourceError::Unexpected { service, message } => SourceError::Unexpected {
                service,
                message: format!("{message} (search for {query})"),
            },
            e => e,
        })
    }

    /// A scan's search: an unanswered page is asked for once more after
    /// [`CatalogConfig::unanswered_retry_after`], then skipped (`None`): no
    /// result for this scan, logged but not reported. The catalog serves
    /// that page now and then under load, so it is not a failure unless it
    /// is all the catalog serves: [`MAX_UNANSWERED`] of them (or every
    /// search the scan has) with none answered stop the scan with one
    /// failure. A page that is not the catalog's at all stops it at once.
    fn scan_search(
        &self,
        query: &str,
        state: &ScanState,
    ) -> Result<Option<SearchPage>, SourceError> {
        for attempt in 0..2 {
            if attempt > 0 {
                std::thread::sleep(self.config.unanswered_retry_after);
            }
            match self.search(query, Some(state)) {
                Ok(page) => {
                    state.answered.fetch_add(1, Ordering::Relaxed);
                    return Ok(Some(page));
                }
                Err(SourceError::Unexpected { message, .. })
                    if message.starts_with(parse::UNANSWERED) => {}
                Err(e) => return Err(e),
            }
        }
        let n = state.unanswered.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::info!(
            "{SERVICE}: {} for {query}, twice; skipped",
            parse::UNANSWERED
        );
        let all = n >= MAX_UNANSWERED || (state.planned > 0 && n >= state.planned);
        if all && state.answered.load(Ordering::Relaxed) == 0 {
            return Err(SourceError::Unexpected {
                service: SERVICE,
                message: format!(
                    "{} for every search in this scan ({n}, the last for {query})",
                    parse::UNANSWERED
                ),
            });
        }
        Ok(None)
    }

    fn details(
        &self,
        update: &UpdateId,
        state: Option<&ScanState>,
    ) -> Result<Details, SourceError> {
        self.page(
            &format!("mucat-details:{update}"),
            Ttl::Month,
            || Request::get(format!("{BASE}/ScopedViewInline.aspx?updateid={update}")),
            parse::parse_details,
            state,
        )
    }

    fn download_files(&self, update: &UpdateId) -> Result<Vec<DownloadFile>, SourceError> {
        let ids =
            format!(r#"[{{"size":0,"languages":"","uidInfo":"{update}","updateID":"{update}"}}]"#);
        let req = Request {
            method: Method::Post,
            form: Some(format!("updateIDs={}", percent_encode(&ids))),
            ..Request::get(format!("{BASE}/DownloadDialog.aspx"))
        };
        let body = self.net.text(req, &PAGE_HOSTS, &self.limiter)?;
        parse::parse_download_dialog(&body).map_err(|e| SourceError::Unexpected {
            service: SERVICE,
            message: e.0,
        })
    }

    fn scan_device(
        &self,
        d: &Device,
        state: &ScanState,
        cancel: &AtomicBool,
    ) -> Result<Option<Candidate>, SourceError> {
        let target = &self.config.target;
        let build = u32::try_from(target.build).unwrap_or(0);
        let arch = catalog_arch(target.arch);
        let mut device_ids: Vec<&HardwareId> = d.hardware_ids.iter().collect();
        device_ids.extend(&d.compatible_ids);
        // An installed vendor driver's version bounds the search: nothing
        // older is worth a details request. (Inbox drivers have Windows'
        // own version numbers, which say nothing about vendor versions.)
        let floor = d
            .installed
            .as_ref()
            .filter(|i| {
                i.signer != SignerClass::Inbox && !i.provider.eq_ignore_ascii_case("Microsoft")
            })
            .and_then(|i| i.version);
        let mut seen = HashSet::new();
        let mut details_left = self.config.max_details_per_device;
        for q in queries(d, self.config.max_searches_per_device) {
            if cancel.load(Ordering::Relaxed) {
                return Err(SourceError::Cancelled);
            }
            let Some(page) = self.scan_search(q.as_str(), state)? else {
                continue;
            };
            let mut rows: Vec<(&SearchRow, u32)> = page
                .rows
                .iter()
                .filter(|r| r.classification.starts_with("Drivers"))
                .filter_map(|r| products::best_for_build(&r.products, build).map(|b| (r, b)))
                .collect();
            // Newest version first (unknown last), then the most specific
            // product, then the newest upload.
            rows.sort_by(|(a, ab), (b, bb)| {
                (b.version.is_some(), b.version, bb, b.last_updated).cmp(&(
                    a.version.is_some(),
                    a.version,
                    ab,
                    a.last_updated,
                ))
            });
            for (row, _) in rows {
                if !seen.insert(row.update_id.clone()) {
                    continue;
                }
                if let (Some(v), Some(f)) = (row.version, floor)
                    && v < f
                {
                    break;
                }
                if details_left == 0 {
                    return Ok(None);
                }
                details_left -= 1;
                if cancel.load(Ordering::Relaxed) {
                    return Err(SourceError::Cancelled);
                }
                // One update whose details page is missing or broken (404,
                // 500) is skipped; it does not take the source down for every
                // other device. Network failures still do.
                let det = match self.details(&row.update_id, Some(state)) {
                    Ok(det) => det,
                    Err(SourceError::Http { status, .. }) if status != 429 && status != 503 => {
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                if !det
                    .architectures
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(arch))
                {
                    continue;
                }
                let hit = device_ids
                    .iter()
                    .copied()
                    .filter(|id| det.hardware_ids.contains(id))
                    .min_by_key(|id| d.match_rank_of(id));
                if let Some(hit) = hit {
                    return Ok(Some(candidate(
                        d,
                        &row.update_id,
                        &row.title,
                        row.version,
                        row.size_bytes,
                        &det,
                        hit,
                    )));
                }
            }
        }
        Ok(None)
    }
}

/// The candidate for a matching update.
fn candidate(
    d: &Device,
    update: &UpdateId,
    row_title: &str,
    row_version: Option<DriverVersion>,
    size: Option<u64>,
    det: &Details,
    hit: &HardwareId,
) -> Candidate {
    let source = CandidateSource::Catalog {
        update_id: update.clone(),
        hardware_id: hit.clone(),
    };
    let version: Option<DriverVersion> = det.version.or(row_version);
    let restart = det.restart.as_deref().unwrap_or("").to_ascii_lowercase();
    Candidate {
        id: source.candidate_id(),
        device: d.instance_id.clone(),
        source,
        version,
        date: det.version_date,
        provider: det.provider.clone(),
        // Unknown (0) when resolved from the details page alone: the
        // download learns it.
        size_bytes: size.unwrap_or(0),
        // The catalog serves Windows Update's packages: Microsoft-signed
        // through the Hardware Dev Center. Claimed as WHQL like the WU
        // source does; `verify` requires the catalog file's certificate to
        // say so, and the helper's WinVerifyTrust has the last word.
        signer: SignerClass::Whql,
        match_rank: d.match_rank_of(hit),
        // The catalog names a class ("Video"), not a GUID; `verify` reads
        // the INF's. The one exception is `Extension` (as in the WU
        // source): the update adds an extension INF instead of replacing
        // the function driver. The helper refuses a package whose INF
        // class disagrees with this claim.
        class_guid: det
            .driver_class
            .as_deref()
            .filter(|c| c.trim().eq_ignore_ascii_case("Extension"))
            .and_then(|_| {
                detent_core::ids::ClassGuid::new(detent_core::device::EXTENSION_CLASS_GUID).ok()
            }),
        title: UntrustedText::new(if det.title.is_empty() {
            row_title
        } else {
            &det.title
        }),
        reboot_likely: restart.contains("restart") && !restart.contains("never"),
        effect: detent_core::PackageEffect::Unknown,
    }
}

impl Source for CatalogSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Catalog
    }

    fn scan<'a>(&'a self, devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        if self.inner.config.target.arch != Arch::Amd64 {
            return futures::stream::once(async {
                Err(SourceError::Unavailable(
                    "the Microsoft Update Catalog source supports x64 Windows only".into(),
                )
                .into_failure())
            })
            .boxed();
        }
        let items: Vec<Device> = devices
            .iter()
            .filter(|d| !queries(d, 1).is_empty())
            .cloned()
            .collect();
        let inner = self.inner.clone();
        let state = Arc::new(ScanState {
            planned: items
                .iter()
                .map(|d| queries(d, inner.config.max_searches_per_device).len())
                .sum(),
            ..ScanState::default()
        });
        blocking::stream(
            "detent-catalog",
            items,
            2,
            move |d: Device, emit, cancel| {
                if state.down.load(Ordering::Relaxed) {
                    return;
                }
                match inner.scan_device(&d, &state, cancel) {
                    Ok(Some(c)) => emit(Ok(c)),
                    Ok(None) | Err(SourceError::Cancelled) => {}
                    Err(e @ SourceError::Unavailable(_)) => {
                        if !state.exhausted.swap(true, Ordering::Relaxed) {
                            emit(Err(e.into_failure()));
                        }
                    }
                    Err(e) => {
                        // Unreachable or unreadable: one soft failure, then stop.
                        if !state.down.swap(true, Ordering::Relaxed) {
                            emit(Err(e.into_failure()));
                        }
                    }
                }
            },
        )
        .boxed()
    }

    fn download<'a>(
        &'a self,
        candidate: &'a Candidate,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        let this = self.clone();
        let c = candidate.clone();
        blocking::run("detent-catalog-dl", move |cancel| {
            this.download_blocking(&c, &*progress, cancel)
        })
        .map(|r| r.map_err(SourceError::into_failure))
        .boxed()
    }

    fn verify<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let this = self.clone();
        let (c, s) = (candidate.clone(), staged.clone());
        blocking::run("detent-catalog-verify", move |_| {
            this.verify_package(&c, &s).map(|_| ())
        })
        .map(|r| r.map_err(SourceError::into_failure))
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use detent_core::{DeviceInstanceId, InstalledDriver, device::MatchRank};
    use futures::executor::block_on;

    use super::*;
    use crate::{
        extract::tests::temp_dir,
        net::tests::MapTransport,
        package::tests::{INF, cat_bytes},
    };

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    pub(crate) fn device(hw: &[&str], compat: &[&str], installed: Option<(&str, &str)>) -> Device {
        Device {
            instance_id: DeviceInstanceId::new(format!("{}\\1&2&3", hw[0])).unwrap(),
            hardware_ids: hw.iter().map(|h| HardwareId::new(*h).unwrap()).collect(),
            compatible_ids: compat
                .iter()
                .map(|h| HardwareId::new(*h).unwrap())
                .collect(),
            class_guid: None,
            class_name: Some("MEDIA".into()),
            name: UntrustedText::new("Test device"),
            manufacturer: None,
            installed: installed.map(|(p, v)| InstalledDriver {
                inf_name: "oem1.inf".into(),
                provider: p.into(),
                version: Some(v.parse().unwrap()),
                date: None,
                signer: SignerClass::Whql,
                match_rank: None,
            }),
            problem_code: None,
            extensions: Vec::new(),
        }
    }

    fn source(t: &Arc<MapTransport>, staging: Option<PathBuf>) -> CatalogSource {
        let mut cfg = CatalogConfig::new(Target::windows_x64(26100));
        cfg.cache = None;
        cfg.staging = staging;
        cfg.unanswered_retry_after = Duration::ZERO;
        CatalogSource::with_net(cfg, Net::new(t.clone()))
    }

    fn search_url(q: &str) -> String {
        format!("{BASE}/Search.aspx?q={}", percent_encode(q))
    }

    /// Routes every row of `page` to the `details` fixture.
    fn route_details(t: &MapTransport, page: &str, details: &str) {
        for r in parse::parse_search(&fixture(page)).unwrap().rows {
            t.route(
                "GET",
                &format!("{BASE}/ScopedViewInline.aspx?updateid={}", r.update_id),
                200,
                fixture(details),
            );
        }
    }

    #[test]
    fn queries_skip_class_and_generic_ids() {
        let d = device(
            &[
                r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043&REV_A1",
                r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043",
                r"PCI\VEN_10DE&DEV_1C03&CC_030000",
            ],
            &[
                r"PCI\VEN_10DE&DEV_1C03&REV_A1",
                r"PCI\VEN_10DE&DEV_1C03",
                r"PCI\VEN_10DE",
                r"PCI\CC_0300",
            ],
            None,
        );
        let q: Vec<String> = queries(&d, 9).into_iter().map(String::from).collect();
        // Revisions dropped: the catalog finds nothing with them.
        assert_eq!(
            q,
            [
                r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043",
                r"PCI\VEN_10DE&DEV_1C03"
            ]
        );
        let codec = device(
            &[r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10431603&REV_1000"],
            &[r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&REV_1000"],
            None,
        );
        let q: Vec<String> = queries(&codec, 9).into_iter().map(String::from).collect();
        assert_eq!(
            q,
            [
                r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10431603",
                r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897"
            ]
        );
        // USB ids keep theirs.
        let usb = device(&[r"USB\VID_8087&PID_0029&REV_0001"], &[], None);
        assert_eq!(
            queries(&usb, 9)[0].as_str(),
            r"USB\VID_8087&PID_0029&REV_0001"
        );
        assert!(!queryable(&HardwareId::new(r"ACPI\PNP0A08").unwrap()));
        assert!(!queryable(&HardwareId::new(r"USB\ROOT_HUB30").unwrap()));
        assert!(queryable(
            &HardwareId::new(r"USB\VID_046D&PID_C08B").unwrap()
        ));
        // Braces: the catalog can't search for them.
        assert!(!queryable(
            &HardwareId::new(r"HID\VID_046D&PID_B023&{00001812-0000-1000-8000-00805f9b34fb}")
                .unwrap()
        ));
    }

    #[test]
    fn scan_finds_the_newest_listed_driver() {
        let t = Arc::new(MapTransport::default());
        let id = r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0900&SUBSYS_1458A0B4";
        t.route(
            "GET",
            &search_url(id),
            200,
            fixture("mucat/search-realtek-alc1220-gigabyte.html"),
        );
        route_details(
            &t,
            "mucat/search-realtek-alc1220-gigabyte.html",
            "mucat/details-realtek.html",
        );
        let src = source(&t, None);
        let d = device(
            &[id],
            &[],
            Some(("Realtek Semiconductor Corp.", "6.0.8000.1")),
        );
        let found: Vec<_> = block_on(src.scan(std::slice::from_ref(&d)).collect());
        assert_eq!(found.len(), 1, "{found:?}");
        let c = found[0].as_ref().unwrap();
        let CandidateSource::Catalog { hardware_id, .. } = &c.source else {
            panic!()
        };
        assert_eq!(hardware_id.as_str(), id);
        assert_eq!(c.version.unwrap().to_string(), "6.0.9126.1");
        assert_eq!(c.date.unwrap().to_string(), "2021-03-02");
        assert_eq!(c.provider.as_deref(), Some("Realtek Semiconductor Corp."));
        assert_eq!(c.match_rank, Some(MatchRank::HardwareId(0)));
        assert!(c.reboot_likely);
        assert!(c.id.as_str().starts_with("catalog:"));
        // One search, one details page: the first row's details matched.
        assert_eq!(t.requests().len(), 2);
    }

    #[test]
    fn an_unanswered_search_is_retried_once_then_skipped() {
        let t = Arc::new(MapTransport::default());
        let first = r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0900&SUBSYS_1458A0B4";
        let second = r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0900";
        t.route(
            "GET",
            &search_url(first),
            200,
            fixture("mucat/search-unanswered-braces.html"),
        );
        t.route(
            "GET",
            &search_url(second),
            200,
            fixture("mucat/search-realtek-alc1220-gigabyte.html"),
        );
        route_details(
            &t,
            "mucat/search-realtek-alc1220-gigabyte.html",
            "mucat/details-realtek.html",
        );
        let src = source(&t, None);
        let d = device(&[first, second], &[], None);
        let found: Vec<_> = block_on(src.scan(std::slice::from_ref(&d)).collect());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].as_ref().unwrap().version.unwrap().to_string(),
            "6.0.9126.1"
        );
        let asked = t.requests();
        assert_eq!(
            asked.iter().filter(|r| r.url == search_url(first)).count(),
            2
        );
    }

    #[test]
    fn unanswered_searches_are_no_result_when_others_are_answered() {
        let t = Arc::new(MapTransport::default());
        // The id the Realtek details list.
        let answered = r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0900&SUBSYS_1458A0B4";
        t.route(
            "GET",
            &search_url(answered),
            200,
            fixture("mucat/search-realtek-alc1220-gigabyte.html"),
        );
        route_details(
            &t,
            "mucat/search-realtek-alc1220-gigabyte.html",
            "mucat/details-realtek.html",
        );
        let mut devices = vec![device(&[answered], &[], None)];
        for i in 0..6 {
            let id = format!(r"PCI\VEN_1234&DEV_000{i}");
            t.route(
                "GET",
                &search_url(&id),
                200,
                fixture("mucat/search-unanswered-braces.html"),
            );
            let mut d = device(&[id.as_str()], &[], None);
            d.instance_id = DeviceInstanceId::new(format!(r"{id}\{i}")).unwrap();
            devices.push(d);
        }
        let mut cfg = CatalogConfig::new(Target::windows_x64(26100));
        cfg.cache = None;
        cfg.unanswered_retry_after = Duration::from_millis(30);
        let src = CatalogSource::with_net(cfg, Net::new(t.clone()));
        let started = std::time::Instant::now();
        // The Realtek search is answered at once; the others only after
        // their waits.
        let found: Vec<_> = block_on(src.scan(&devices).collect());
        // The Realtek driver, and no warning for the six skipped searches.
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].is_ok(), "{found:?}");
        // Each was asked twice, after a wait.
        let asked = t.requests();
        assert_eq!(
            asked.iter().filter(|r| r.url.contains("VEN_1234")).count(),
            12
        );
        assert!(started.elapsed() >= Duration::from_millis(30 * 6 / 2));
    }

    #[test]
    fn a_scan_whose_only_search_is_unanswered_reports_it() {
        let t = Arc::new(MapTransport::default());
        let id = r"PCI\VEN_1234&DEV_0001";
        t.route(
            "GET",
            &search_url(id),
            200,
            fixture("mucat/search-unanswered-braces.html"),
        );
        let src = source(&t, None);
        let found: Vec<_> = block_on(src.scan(&[device(&[id], &[], None)]).collect());
        assert_eq!(found.len(), 1, "{found:?}");
        let e = format!("{:?}", found[0].as_ref().unwrap_err());
        assert!(e.contains("every search in this scan (1,"), "{e}");
    }

    #[test]
    fn many_unanswered_searches_stop_the_scan_with_one_honest_failure() {
        let t = Arc::new(MapTransport::default());
        let mut devices = Vec::new();
        for i in 0..6 {
            let id = format!(r"PCI\VEN_1234&DEV_000{i}");
            t.route(
                "GET",
                &search_url(&id),
                200,
                fixture("mucat/search-unanswered-braces.html"),
            );
            let mut d = device(&[id.as_str()], &[], None);
            d.instance_id = DeviceInstanceId::new(format!(r"{id}\{i}")).unwrap();
            devices.push(d);
        }
        let src = source(&t, None);
        let found: Vec<_> = block_on(src.scan(&devices).collect());
        assert_eq!(found.len(), 1, "{found:?}");
        let e = format!("{:?}", found[0].as_ref().unwrap_err());
        assert!(e.contains("without results"), "{e}");
        assert!(e.contains("every search in this scan (4,"), "{e}");
    }

    #[test]
    fn resolve_update_uses_the_details_page_alone() {
        let t = Arc::new(MapTransport::default());
        route_details(
            &t,
            "mucat/search-realtek-alc1220-gigabyte.html",
            "mucat/details-realtek.html",
        );
        let update = parse::parse_search(&fixture("mucat/search-realtek-alc1220-gigabyte.html"))
            .unwrap()
            .rows[0]
            .update_id
            .clone();
        let src = source(&t, None);
        let id = r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0900&SUBSYS_1458A0B4";
        let mut other = device(&[r"PCI\VEN_8086&DEV_0001"], &[], None);
        other.instance_id = DeviceInstanceId::new(r"PCI\VEN_8086&DEV_0001\9").unwrap();
        let d = device(&[id], &[], None);
        let found = src.resolve_update(&update, &[other, d.clone()]).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].device, d.instance_id);
        assert_eq!(found[0].version.unwrap().to_string(), "6.0.9126.1");
        assert_eq!(found[0].size_bytes, 0, "unknown until downloaded");
        assert_eq!(t.requests().len(), 1);
        // A normal scan finds the same update under the same id.
        t.route(
            "GET",
            &search_url(id),
            200,
            fixture("mucat/search-realtek-alc1220-gigabyte.html"),
        );
        assert_eq!(src.scan_device(&d).unwrap().unwrap().id, found[0].id);
    }

    #[test]
    fn oem_only_updates_do_not_match_a_retail_card() {
        let t = Arc::new(MapTransport::default());
        let page = "mucat/search-nvidia-1c03.html";
        for q in [
            r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043&REV_A1",
            r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043",
            r"PCI\VEN_10DE&DEV_1C03",
        ] {
            t.route("GET", &search_url(q), 200, fixture(page));
        }
        route_details(&t, page, "mucat/details-nvidia-hp.html");
        let src = source(&t, None);
        let d = device(
            &[
                r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043&REV_A1",
                r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043",
            ],
            &[r"PCI\VEN_10DE&DEV_1C03"],
            None,
        );
        assert_eq!(src.scan_device(&d).unwrap(), None);
        // Bounded: 3 searches + at most 8 details.
        assert!(t.requests().len() <= 11, "{}", t.requests().len());
    }

    #[test]
    fn unreachable_catalog_is_one_soft_failure() {
        let t = Arc::new(MapTransport::default());
        let src = source(&t, None);
        let devices: Vec<Device> = (0..5)
            .map(|i| device(&[&format!(r"USB\VID_1234&PID_000{i}")], &[], None))
            .collect();
        let found: Vec<_> = block_on(src.scan(&devices).collect());
        assert_eq!(found.len(), 1, "{found:?}");
        let f = found[0].as_ref().unwrap_err();
        assert_eq!(f.kind, detent_core::source::FailureKind::Network);
        // Concurrency is 2, and each non-download GET retries up to 3 times on
        // transport errors, so stopping after the in-flight devices fails means
        // at most 2 unique URLs and at most 6 total attempts (not 5 * 3 = 15).
        let reqs = t.requests();
        let unique_urls: HashSet<&str> = reqs.iter().map(|r| r.url.as_str()).collect();
        assert!(
            unique_urls.len() <= 2 && reqs.len() <= 6,
            "stops asking: {} requests across {} urls",
            reqs.len(),
            unique_urls.len(),
        );
    }

    #[test]
    fn an_extension_update_is_offered_as_an_extension() {
        let d = device(&[r"PCI\VEN_8086&DEV_A780"], &[], None);
        let hit = HardwareId::new(r"PCI\VEN_8086&DEV_A780").unwrap();
        let u = UpdateId::new("764a9445-cb87-4b73-9d7d-c23b4654d2e9").unwrap();
        let mut det = Details {
            driver_class: Some("Extension".into()),
            hardware_ids: vec![hit.clone()],
            ..Details::default()
        };
        let c = candidate(
            &d,
            &u,
            "Intel - Extension - 31.0.101.5590",
            None,
            None,
            &det,
            &hit,
        );
        assert!(c.is_extension());
        det.driver_class = Some("Display".into());
        let c = candidate(
            &d,
            &u,
            "Intel - Display - 31.0.101.5590",
            None,
            None,
            &det,
            &hit,
        );
        assert!(!c.is_extension());
        assert_eq!(c.class_guid, None);
    }

    fn candidate_for(update: &str, hwid: &str) -> Candidate {
        let source = CandidateSource::Catalog {
            update_id: UpdateId::new(update).unwrap(),
            hardware_id: HardwareId::new(hwid).unwrap(),
        };
        Candidate {
            id: source.candidate_id(),
            device: DeviceInstanceId::new(format!("{hwid}\\1")).unwrap(),
            source,
            version: Some("6.0.9126.1".parse().unwrap()),
            date: Some(detent_core::version::DriverDate::new(2021, 3, 2).unwrap()),
            provider: Some("Acme Corp.".into()),
            size_bytes: 0,
            signer: SignerClass::Whql,
            match_rank: None,
            class_guid: None,
            title: UntrustedText::new("t"),
            reboot_likely: false,
            effect: detent_core::PackageEffect::Unknown,
        }
    }

    fn make_cab(path: &Path) {
        let mut b = cab::CabinetBuilder::new();
        {
            let f = b.add_folder(cab::CompressionType::MsZip);
            f.add_file("net.inf");
            f.add_file("x.cat");
        }
        let mut w = b.build(fs::File::create(path).unwrap()).unwrap();
        while let Some(mut fw) = w.next_file().unwrap() {
            if fw.file_name() == "net.inf" {
                fw.write_all(INF.as_bytes()).unwrap();
            } else {
                fw.write_all(&cat_bytes(true)).unwrap();
            }
        }
        w.finish().unwrap();
    }

    #[test]
    fn download_checks_hash_then_verify_reads_the_inf() {
        use base64::Engine as _;
        let dir = temp_dir("mucat-dl");
        let cab = dir.join("pkg.cab");
        make_cab(&cab);
        let bytes = fs::read(&cab).unwrap();
        let sha = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&bytes));
        let url = "http://download.windowsupdate.com/d/msdownload/update/driver/drvs/x.cab";
        let dialog = |sha: &str| {
            format!(
                "<html><script>var downloadInformation = new Array();\n\
                 downloadInformation[0] = new Object();\n\
                 downloadInformation[0].files[0].url = '{url}';\n\
                 downloadInformation[0].files[0].sha256 = '{sha}';\n</script></html>"
            )
        };
        let t = Arc::new(MapTransport::default());
        t.route(
            "POST",
            &format!("{BASE}/DownloadDialog.aspx"),
            200,
            dialog(&sha),
        );
        // http:// on a Microsoft host is fetched over https.
        t.route("GET", &url.replace("http://", "https://"), 200, bytes);
        let staging = dir.join("staging");
        let src = source(&t, Some(staging.clone()));
        let c = candidate_for(
            "33c416fa-d0f9-4fe1-be19-f218922508e3",
            r"PCI\VEN_1&DEV_2&SUBSYS_3",
        );
        let staged = block_on(src.download(&c, Arc::new(|_, _| {}))).unwrap();
        assert_eq!(staged.token, "catalog-33c416fa-d0f9-4fe1-be19-f218922508e3");
        assert!(
            !staging.join(format!("{}.cab", staged.token)).exists(),
            "cab removed after extraction"
        );
        let v = src.verify_package(&c, &staged).unwrap();
        assert!(v.package.inf.ends_with("net.inf"));
        assert!(block_on(src.verify(&c, &staged)).is_ok());

        // A forged token is refused.
        let forged = Staged {
            token: "catalog-00000000-0000-0000-0000-000000000000".into(),
            ..staged.clone()
        };
        assert!(src.verify_package(&c, &forged).is_err());
        // A candidate claiming a newer version than the INF fails verify.
        let mut newer = c.clone();
        newer.version = Some("7.0.0.0".parse().unwrap());
        assert!(src.verify_package(&newer, &staged).is_err());

        // The published hash must match.
        t.route(
            "POST",
            &format!("{BASE}/DownloadDialog.aspx"),
            200,
            dialog("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        );
        let err = src
            .download_blocking(&c, &|_, _| {}, &AtomicBool::new(false))
            .unwrap_err();
        assert!(matches!(err, SourceError::HashMismatch), "{err}");

        // A link to anywhere else is refused.
        t.route(
            "POST",
            &format!("{BASE}/DownloadDialog.aspx"),
            200,
            "<script>downloadInformation[0].files[0].url = 'https://evil.example/x.cab';</script>",
        );
        let err = src
            .download_blocking(&c, &|_, _| {}, &AtomicBool::new(false))
            .unwrap_err();
        assert!(matches!(err, SourceError::NotAllowed(_)), "{err}");
        let _ = fs::remove_dir_all(dir);
    }
}
