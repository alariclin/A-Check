//! Shared bounded thread pool (convergence): streaming (18) + DNSBL
//! (29) previously spawned 47 threads per active round, plus passive
//! 14 / batch 8 elsewhere. One process-wide pool caps leg-network
//! fan-out at POOL_WORKERS. Jobs still queued at the caller's
//! deadline are skipped without running (no late outbound requests,
//! no worker starvation of the next round); jobs already running
//! finish their bounded work and the result is discarded.
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::Instant;

pub const POOL_WORKERS: usize = 32;
type Job = Box<dyn FnOnce() + Send + 'static>;

static POOL_ALIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn sender() -> &'static mpsc::Sender<Job> {
    static TX: OnceLock<mpsc::Sender<Job>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Job>();
        let rx = Arc::new(Mutex::new(rx));
        for i in 0..POOL_WORKERS {
            let rx = rx.clone();
            if std::thread::Builder::new()
                .name(format!("acheck-pool-{i}"))
                .spawn(move || {
                    loop {
                        let job = {
                            let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                            guard.recv()
                        };
                        match job {
                            Ok(j) => {
                                // A panicking job must not kill the worker.
                                // (Requires panic=unwind; the workspace
                                // release profile no longer sets abort.)
                                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(j));
                            }
                            Err(_) => break,
                        }
                    }
                })
                .is_ok()
            {
                POOL_ALIVE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        tx
    })
}

/// Map items on the shared pool, preserving order. Items not finished
/// by `deadline` (if any) come back None. A job that has not started
/// by the deadline is skipped entirely — it never runs, so expired
/// queued work cannot fire late requests or occupy workers into the
/// next round. Panicking jobs also yield None.
pub fn map_deadline<T, R, F>(items: Vec<T>, deadline: Option<Instant>, f: F) -> Vec<Option<R>>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> R + Send + Sync + 'static,
{
    let n = items.len();
    // H1: if every worker spawn failed, queued jobs would never
    // run and a deadline-less collect would hang forever.
    let _ = sender();
    if POOL_ALIVE.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return (0..n).map(|_| None).collect();
    }
    let f = Arc::new(f);
    let (tx, rx) = mpsc::channel::<(usize, R)>();
    for (i, item) in items.into_iter().enumerate() {
        let (f, tx) = (f.clone(), tx.clone());
        let job: Job = Box::new(move || {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return; // expired while queued: never run
            }
            let r = f(item);
            let _ = tx.send((i, r));
        });
        if sender().send(job).is_err() {
            break;
        }
    }
    drop(tx);
    let mut out: Vec<Option<R>> = (0..n).map(|_| None).collect();
    let mut done = 0usize;
    while done < n {
        let got = match deadline {
            Some(d) => {
                let Some(remain) = d.checked_duration_since(Instant::now()) else {
                    break;
                };
                rx.recv_timeout(remain)
            }
            None => rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected),
        };
        match got {
            Ok((i, r)) => {
                out[i] = Some(r);
                done += 1;
            }
            Err(_) => break,
        }
    }
    out
}

/// Scoped bounded map for borrowed state (DNSBL resolver): at most
/// `workers` threads, order preserved, panics yield None.
pub fn map_scoped<T, R, F>(items: Vec<T>, workers: usize, f: F) -> Vec<Option<R>>
where
    T: Send,
    R: Send,
    F: Fn(T) -> R + Sync,
{
    map_scoped_deadline(items, workers, None, f)
}

/// Like `map_scoped`, but items not started by `deadline` are skipped
/// (None) and collection stops at the deadline instead of joining
/// every worker's full queue. Workers already running an item finish
/// it (bounded by the item's own timeouts) before the scope joins.
pub fn map_scoped_deadline<T, R, F>(
    items: Vec<T>,
    workers: usize,
    deadline: Option<Instant>,
    f: F,
) -> Vec<Option<R>>
where
    T: Send,
    R: Send,
    F: Fn(T) -> R + Sync,
{
    let n = items.len();
    if n == 0 {
        return Vec::new();
    }
    let queue = Mutex::new(
        items
            .into_iter()
            .enumerate()
            .collect::<std::collections::VecDeque<_>>(),
    );
    let (tx, rx) = mpsc::channel::<(usize, R)>();
    std::thread::scope(|s| {
        for _ in 0..workers.max(1).min(n) {
            let (queue, tx, f) = (&queue, tx.clone(), &f);
            s.spawn(move || {
                loop {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        break;
                    }
                    let item = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
                    let Some((i, item)) = item else { break };
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        break; // expired before start: skip, do not run
                    }
                    if let Ok(r) =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(item)))
                    {
                        let _ = tx.send((i, r));
                    }
                }
            });
        }
        drop(tx);
        let mut out: Vec<Option<R>> = (0..n).map(|_| None).collect();
        match deadline {
            None => {
                for (i, r) in rx {
                    out[i] = Some(r);
                }
            }
            Some(d) => {
                while let Some(remain) = d.checked_duration_since(Instant::now()) {
                    match rx.recv_timeout(remain) {
                        Ok((i, r)) => out[i] = Some(r),
                        Err(_) => break,
                    }
                }
            }
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn expired_queued_jobs_never_run() {
        // Saturate all workers, then queue a second round whose
        // jobs expire while queued: skipped, not executed late.
        // Synchronize on blockers actually starting — the pool is
        // process-wide, so parallel tests may hold workers and a
        // fixed-sleep version of this test raced (2026-12-13).
        let ran = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let started2 = started.clone();
        let blockers: Vec<usize> = (0..POOL_WORKERS).collect();
        let d1 = Instant::now() + Duration::from_secs(10);
        let handle = std::thread::spawn(move || {
            map_deadline(blockers, Some(d1), move |_| {
                started2.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(800));
                1usize
            })
        });
        let wait_until = Instant::now() + Duration::from_secs(10);
        while started.load(Ordering::SeqCst) < POOL_WORKERS {
            assert!(Instant::now() < wait_until, "blockers never saturated pool");
            std::thread::sleep(Duration::from_millis(5));
        }
        let ran2 = ran.clone();
        let d2 = Instant::now() + Duration::from_millis(50);
        let out2 = map_deadline(vec![1usize, 2, 3], Some(d2), move |x| {
            ran2.fetch_add(1, Ordering::SeqCst);
            x
        });
        assert!(out2.iter().all(|o| o.is_none()));
        let out = handle.join().unwrap();
        assert!(out.iter().all(|o| o.is_some()));
        // Workers drain the queue after blockers; skipped jobs
        // must not run.
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(ran.load(Ordering::SeqCst), 0, "expired queued job ran");
    }

    #[test]
    fn panicking_job_yields_none_and_pool_survives() {
        let out = map_deadline(vec![1usize, 2], None, |x| {
            if x == 1 {
                panic!("boom");
            }
            x * 10
        });
        assert_eq!(out, vec![None, Some(20)]);
        let out = map_deadline(vec![3usize], None, |x| x + 1);
        assert_eq!(out, vec![Some(4)]);
    }
}
