//! Shared bounded thread pool (convergence): streaming (18) + DNSBL
//! (29) previously spawned 47 threads per active round, plus passive
//! 14 / batch 8 elsewhere. One process-wide pool caps leg-network
//! fan-out at POOL_WORKERS; jobs past the caller's deadline are
//! discarded (workers finish the bounded job, result dropped).
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Instant;

pub const POOL_WORKERS: usize = 32;
type Job = Box<dyn FnOnce() + Send + 'static>;

fn sender() -> &'static mpsc::Sender<Job> {
    static TX: OnceLock<mpsc::Sender<Job>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Job>();
        let rx = Arc::new(Mutex::new(rx));
        for i in 0..POOL_WORKERS {
            let rx = rx.clone();
            let _ = std::thread::Builder::new()
                .name(format!("acheck-pool-{i}"))
                .spawn(move || loop {
                    let job = {
                        let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    match job {
                        Ok(j) => {
                            // A panicking job must not kill the worker.
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(j));
                        }
                        Err(_) => break,
                    }
                });
        }
        tx
    })
}

/// Map items on the shared pool, preserving order. Items not finished
/// by `deadline` (if any) come back None; their jobs still run to
/// completion in the background (bounded by job timeouts) but the
/// result is dropped. Panicking jobs also yield None.
pub fn map_deadline<T, R, F>(items: Vec<T>, deadline: Option<Instant>, f: F) -> Vec<Option<R>>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> R + Send + Sync + 'static,
{
    let n = items.len();
    let f = Arc::new(f);
    let (tx, rx) = mpsc::channel::<(usize, R)>();
    for (i, item) in items.into_iter().enumerate() {
        let (f, tx) = (f.clone(), tx.clone());
        let job: Job = Box::new(move || {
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
            s.spawn(move || loop {
                let item = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
                let Some((i, item)) = item else { break };
                if let Ok(r) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(item))) {
                    let _ = tx.send((i, r));
                }
            });
        }
        drop(tx);
        let mut out: Vec<Option<R>> = (0..n).map(|_| None).collect();
        for (i, r) in rx {
            out[i] = Some(r);
        }
        out
    })
}
