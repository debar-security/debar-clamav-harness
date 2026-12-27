use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use harness::side_by_side::side_by_side;

fn at_once(count: usize) -> NonZeroUsize {
    NonZeroUsize::new(count).unwrap_or(NonZeroUsize::MIN)
}

fn numbers(count: usize) -> Vec<usize> {
    (0..count).collect()
}

fn later_for_earlier(index: usize) {
    thread::sleep(Duration::from_millis(
        u64::try_from(8_usize.saturating_sub(index)).unwrap_or(0),
    ));
}

#[test]
fn results_come_in_the_order_of_their_inputs_whatever_order_they_finish_in() {
    let results: Result<Vec<usize>, ()> = side_by_side(at_once(4), &numbers(100), |index, item| {
        assert_eq!(index, *item);
        later_for_earlier(index);
        Ok(index)
    });

    assert_eq!(results, Ok((0..100).collect()));
}

#[test]
fn every_input_is_worked_on_exactly_once() {
    let seen = Mutex::new(vec![0_usize; 1000]);

    let results: Result<Vec<()>, ()> = side_by_side(at_once(4), &numbers(1000), |index, _| {
        if let Some(times) = seen.lock().map_err(|_| ())?.get_mut(index) {
            *times = times.saturating_add(1);
        }
        Ok(())
    });

    assert_eq!(results.map(|done| done.len()), Ok(1000));
    assert_eq!(seen.into_inner().ok(), Some(vec![1; 1000]));
}

#[test]
fn the_failure_reported_is_the_first_input_s_that_fails_and_the_work_stops_there() {
    let started = AtomicUsize::new(0);

    let results: Result<Vec<()>, usize> =
        side_by_side(at_once(4), &numbers(100_000), |index, _| {
            started.fetch_add(1, Ordering::Relaxed);
            later_for_earlier(index);
            if index < 3 { Ok(()) } else { Err(index) }
        });

    assert_eq!(results, Err(3));
    assert!(started.load(Ordering::Relaxed) < 100_000);
}

#[test]
fn no_input_is_no_work() {
    let results: Result<Vec<()>, ()> = side_by_side(at_once(4), &numbers(0), |_, _| Err(()));

    assert_eq!(results, Ok(Vec::new()));
}

#[test]
fn no_more_run_at_once_than_were_asked_for() {
    for asked in [1, 3] {
        let running = AtomicUsize::new(0);
        let most = AtomicUsize::new(0);

        let results: Result<Vec<()>, ()> = side_by_side(at_once(asked), &numbers(50), |_, _| {
            let now = running.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            most.fetch_max(now, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(2));
            running.fetch_sub(1, Ordering::SeqCst);
            Ok(())
        });

        assert!(results.is_ok());
        assert!((1..=asked).contains(&most.load(Ordering::SeqCst)));
    }
}

#[test]
#[should_panic(expected = "a fault in the work")]
fn a_panic_in_a_thread_of_its_own_is_not_taken_for_a_result() {
    let caller = thread::current().id();
    let _: Result<Vec<()>, ()> = side_by_side(at_once(4), &numbers(500), |_, _| {
        assert_eq!(thread::current().id(), caller, "a fault in the work");
        thread::sleep(Duration::from_millis(1));
        Ok(())
    });
}
