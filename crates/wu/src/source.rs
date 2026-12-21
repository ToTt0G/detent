//! [`DeviceInventory`] and [`WindowsUpdateSource`]: the core seams.

use detent_core::{
    device::{Candidate, CandidateSource, Device, SourceKind},
    source::{Failure, FailureKind, Inventory, ProgressFn, Source, Staged},
};
use futures::{FutureExt, future::BoxFuture, stream::BoxStream};

/// Present devices and their bound drivers, from SetupAPI/CfgMgr32.
/// Fast (no network), no admin rights. Devices whose instance id fails
/// Detent's validation are left out (the helper could not act on them).
#[derive(Debug, Default)]
pub struct DeviceInventory;

impl Inventory for DeviceInventory {
    fn devices(&self) -> BoxFuture<'_, Result<Vec<Device>, Failure>> {
        crate::diag::raw_devices()
            .map(|r| {
                r.map(|raws| {
                    raws.iter()
                        .filter_map(|raw| crate::parse::device_from_raw(raw).ok())
                        .collect()
                })
            })
            .boxed()
    }
}

/// Driver updates from Windows Update (WUA).
///
/// - `scan` searches `Type='Driver' and IsInstalled=0 and IsHidden=0` and
///   matches each update's `DriverHardwareID` to the given devices.
/// - `download` (admin only) batches concurrent calls into one WUA download
///   job; each call resolves when its own update is in Windows' cache.
///   Dropping the future stops reporting to it, and aborts the job once no
///   caller is left waiting on it.
/// - `verify` re-reads the update from WUA and checks it is a downloaded
///   driver for the candidate's device, with the version, date and provider
///   the candidate claims.
#[derive(Debug, Default)]
pub struct WindowsUpdateSource {
    #[cfg(windows)]
    downloader: std::sync::Mutex<Option<crate::wua::Downloader>>,
}

fn not_wu() -> Failure {
    Failure::new(FailureKind::Policy, "not a Windows Update candidate", false)
}

impl Source for WindowsUpdateSource {
    fn kind(&self) -> SourceKind {
        SourceKind::WindowsUpdate
    }

    fn scan<'a>(&'a self, devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        #[cfg(windows)]
        return windows_impl::scan(devices.to_vec());
        #[cfg(not(windows))]
        {
            use futures::StreamExt;
            let _ = devices;
            crate::needs_windows::<Candidate>().into_stream().boxed()
        }
    }

    fn download<'a>(
        &'a self,
        candidate: &'a Candidate,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        let CandidateSource::WindowsUpdate {
            update_id,
            revision,
        } = &candidate.source
        else {
            return futures::future::ready(Err(not_wu())).boxed();
        };
        #[cfg(windows)]
        return windows_impl::download(
            &self.downloader,
            candidate,
            (update_id.clone(), *revision),
            progress,
        );
        #[cfg(not(windows))]
        {
            let _ = (update_id, revision, progress);
            crate::needs_windows().boxed()
        }
    }

    fn verify<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        if staged.candidate != candidate.id || staged.token != candidate.id.as_str() {
            return futures::future::ready(Err(Failure::new(
                FailureKind::Verification,
                "the staged download belongs to another candidate",
                false,
            )))
            .boxed();
        }
        if !matches!(candidate.source, CandidateSource::WindowsUpdate { .. }) {
            return futures::future::ready(Err(not_wu())).boxed();
        }
        #[cfg(windows)]
        return windows_impl::verify(candidate.clone());
        #[cfg(not(windows))]
        crate::needs_windows().boxed()
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::sync::{Mutex, PoisonError};

    use detent_core::{
        device::{Candidate, CandidateSource, Device},
        source::{Failure, FailureKind, ProgressFn, Staged},
    };
    use futures::{FutureExt, StreamExt, channel::oneshot, future::BoxFuture, stream::BoxStream};

    use crate::{
        com::{on_mta_thread, with_mta},
        parse::{candidates_for, check_candidate_against},
        privileged::read_device,
        wua::{self, DownloadRequest, Downloader, Key},
    };

    pub(super) fn scan(devices: Vec<Device>) -> BoxStream<'static, Result<Candidate, Failure>> {
        let (tx, rx) = futures::channel::mpsc::unbounded();
        let spawned = std::thread::Builder::new()
            .name("detent-wu-scan".into())
            .spawn(move || {
                // Dropping the stream closes the channel, which aborts the search.
                match with_mta(|| wua::search_driver_updates(&|| tx.is_closed())) {
                    Ok(updates) => {
                        for u in &updates {
                            // Updates for no present device are dropped: nothing to offer.
                            for c in candidates_for(u, &devices).unwrap_or_default() {
                                let _ = tx.unbounded_send(Ok(c));
                            }
                        }
                    }
                    Err(f) if f.kind == FailureKind::Cancelled => {}
                    Err(f) => {
                        let _ = tx.unbounded_send(Err(f));
                    }
                }
            });
        match spawned {
            Ok(_) => rx.boxed(),
            Err(e) => futures::stream::once(futures::future::ready(Err(Failure::new(
                FailureKind::Other,
                format!("could not start the scan thread: {e}"),
                true,
            ))))
            .boxed(),
        }
    }

    pub(super) fn download<'a>(
        slot: &Mutex<Option<Downloader>>,
        candidate: &'a Candidate,
        key: Key,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        let (reply, rx) = oneshot::channel();
        let mut req = DownloadRequest {
            key,
            progress,
            reply,
        };
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        // Start the worker on first use; restart it once if it has died.
        for _ in 0..2 {
            if guard.is_none() {
                match Downloader::spawn() {
                    Ok(d) => *guard = Some(d),
                    Err(f) => return futures::future::ready(Err(f)).boxed(),
                }
            }
            match guard.as_ref().map(|d| d.send(req)) {
                Some(Ok(())) => break,
                Some(Err(back)) => {
                    req = back;
                    *guard = None;
                }
                None => unreachable!("set above"),
            }
        }
        drop(guard);
        let id = candidate.id.clone();
        async move {
            match rx.await {
                Ok(Ok(())) => Ok(Staged {
                    token: id.to_string(),
                    candidate: id,
                }),
                Ok(Err(f)) => Err(f),
                Err(oneshot::Canceled) => Err(Failure::new(
                    FailureKind::Other,
                    "the Windows Update download worker stopped",
                    true,
                )),
            }
        }
        .boxed()
    }

    pub(super) fn verify(candidate: Candidate) -> BoxFuture<'static, Result<(), Failure>> {
        on_mta_thread("verify", move || {
            let fail = |m: &str, retry| Failure::new(FailureKind::Verification, m, retry);
            let CandidateSource::WindowsUpdate {
                update_id,
                revision,
            } = &candidate.source
            else {
                return Err(fail("not a Windows Update candidate", false));
            };
            let session = wua::session()?;
            let update = wua::lookup_one(&session, &(update_id.clone(), *revision))?;
            let rec = wua::record(&update)?
                .ok_or_else(|| fail("this Windows Update entry is not a driver", false))?;
            if !rec.is_downloaded {
                return Err(fail("Windows Update has not downloaded it", true));
            }
            check_candidate_against(&candidate, &rec).map_err(|m| fail(&m, false))?;
            let device = read_device(&candidate.device)?
                .ok_or_else(|| fail("the device is no longer present", false))?;
            if candidates_for(&rec, std::slice::from_ref(&device)).is_err() {
                return Err(fail("this update is not for the candidate's device", false));
            }
            Ok(())
        })
    }
}
