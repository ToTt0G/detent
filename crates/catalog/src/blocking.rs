// SPDX-License-Identifier: GPL-3.0-or-later

//! Network and file work is blocking; the `Source` seam is futures. These
//! run the work on threads of their own and hand results back, and dropping
//! the future or stream raises a flag the work checks between steps.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use futures::{
    Stream, StreamExt,
    channel::{mpsc, oneshot},
};

use crate::error::SourceError;

/// Sets the flag when dropped.
#[derive(Debug)]
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Runs `f` on its own thread; dropping the returned future sets the flag
/// `f` gets.
pub fn run<T, F>(name: &str, f: F) -> impl Future<Output = Result<T, SourceError>> + use<T, F>
where
    T: Send + 'static,
    F: FnOnce(&AtomicBool) -> Result<T, SourceError> + Send + 'static,
{
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = oneshot::channel();
    let flag = cancel.clone();
    let spawned = thread::Builder::new().name(name.to_owned()).spawn(move || {
        let _ = tx.send(f(&flag));
    });
    let guard = CancelOnDrop(cancel);
    async move {
        let _guard = guard;
        spawned.map_err(|e| SourceError::io("<thread>", e))?;
        rx.await.unwrap_or(Err(SourceError::Cancelled))
    }
}

/// Runs `work(item, emit, cancel)` for every item on `workers` threads and
/// streams what they emit. Dropping the stream stops the work (each worker
/// finishes its current item's current request).
pub fn stream<I, T, F>(
    name: &str,
    items: Vec<I>,
    workers: usize,
    work: F,
) -> impl Stream<Item = T> + Send + use<I, T, F>
where
    I: Send + 'static,
    T: Send + 'static,
    F: Fn(I, &dyn Fn(T), &AtomicBool) + Send + Sync + 'static,
{
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::unbounded();
    let queue = Arc::new(std::sync::Mutex::new(items.into_iter()));
    let work = Arc::new(work);
    for n in 0..workers.max(1) {
        let (queue, work, tx, flag) = (queue.clone(), work.clone(), tx.clone(), cancel.clone());
        let spawned = thread::Builder::new()
            .name(format!("{name}-{n}"))
            .spawn(move || {
                loop {
                    if flag.load(Ordering::Relaxed) {
                        return;
                    }
                    let next = queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .next();
                    let Some(item) = next else { return };
                    let emit = |t: T| {
                        let _ = tx.unbounded_send(t);
                    };
                    work(item, &emit, &flag);
                }
            });
        if spawned.is_err() {
            // No thread: nothing will be emitted for its share; the others
            // still drain the queue. With none at all the stream just ends.
            continue;
        }
    }
    drop(tx);
    let guard = CancelOnDrop(cancel);
    rx.map(move |t| {
        let _ = &guard;
        t
    })
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;

    use super::*;

    #[test]
    fn stream_runs_every_item() {
        let mut got: Vec<u32> = block_on(
            stream("t", (0..20).collect(), 2, |i: u32, emit, _| {
                emit(i * 2);
            })
            .collect(),
        );
        got.sort_unstable();
        assert_eq!(got, (0..20).map(|i| i * 2).collect::<Vec<_>>());
    }

    #[test]
    fn run_returns_result() {
        assert_eq!(block_on(run("t", |_| Ok(7))).unwrap(), 7);
    }
}
