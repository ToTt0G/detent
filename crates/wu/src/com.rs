//! Running Windows work on private threads.
//!
//! WUA and WMI objects are COM objects that are not `Send`, and SetupAPI
//! calls block. Every operation in this crate therefore runs on a short-lived
//! thread of its own that joins the multithreaded apartment (MTA), and the
//! caller gets a `Send` future of the result. Callers never need to
//! initialize COM themselves, and their own apartment is never touched.

use detent_core::source::{Failure, FailureKind};
use futures::{FutureExt, channel::oneshot, future::BoxFuture};
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};

/// Runs `f` on a new thread inside the MTA and resolves to its result.
/// Dropping the future does not stop `f`; long operations take their own
/// cancellation signal (see `wua`).
pub(crate) fn on_mta_thread<T, F>(name: &str, f: F) -> BoxFuture<'static, Result<T, Failure>>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, Failure> + Send + 'static,
{
    let (tx, rx) = oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name(format!("detent-wu-{name}"))
        .spawn(move || {
            let result = with_mta(f);
            // The receiver may be gone (caller dropped the future): fine.
            let _ = tx.send(result);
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
                "a Windows worker thread stopped unexpectedly",
                true,
            ))
        })
    }
    .boxed()
}

/// Runs `f` with this thread in the MTA, then leaves it.
pub(crate) fn with_mta<T>(f: impl FnOnce() -> Result<T, Failure>) -> Result<T, Failure> {
    // SAFETY: called on a thread this crate owns; balanced by CoUninitialize
    // below only when initialization succeeded (S_OK or S_FALSE).
    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if hr.is_err() {
        return Err(hresult_failure("starting COM", hr.0));
    }
    let result = f();
    // SAFETY: matches the successful CoInitializeEx above, on the same thread,
    // after every COM object created by `f` has been dropped (they are local to `f`).
    unsafe { CoUninitialize() };
    result
}

/// Maps an HRESULT to a [`Failure`] (see [`crate::parse::classify_hresult`]).
pub(crate) fn hresult_failure(what: &str, hr: i32) -> Failure {
    crate::parse::classify_hresult(what, u32::from_ne_bytes(hr.to_ne_bytes()))
}

/// Maps a `windows::core::Error` to a [`Failure`].
pub(crate) fn failure(what: &str) -> impl Fn(windows::core::Error) -> Failure + '_ {
    move |e| hresult_failure(what, e.code().0)
}
