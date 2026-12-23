use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

pub fn side_by_side<Item: Sync, Done: Send, Failure: Send>(
    at_once: NonZeroUsize,
    items: &[Item],
    work: impl Fn(usize, &Item) -> Result<Done, Failure> + Sync,
) -> Result<Vec<Done>, Failure> {
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let take_turns = || {
        let mut done = Vec::new();
        while !failed.load(Ordering::Relaxed) {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                break;
            };
            let result = work(index, item);
            if result.is_err() {
                failed.store(true, Ordering::Relaxed);
            }
            done.push((index, result));
        }
        done
    };
    let mut done: Vec<(usize, Result<Done, Failure>)> = thread::scope(|scope| {
        let others: Vec<_> = (1..at_once.get().min(items.len()))
            .map(|_| scope.spawn(take_turns))
            .collect();
        let mut done = take_turns();
        for other in others {
            match other.join() {
                Ok(results) => done.extend(results),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        done
    });
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}
