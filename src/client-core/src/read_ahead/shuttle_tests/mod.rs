//! Shuttle scenarios for the readahead cache. The cache, its entries, the memory pool, the LRU
//! and eviction run for real; S3 is `test_utils::CountingS3DataReader`, for which a scenario
//! chooses each GET's outcome and can hold a GET to keep a load in flight.
//!
//! Every read must end with exactly the file's bytes, `DataEvicted`, or the S3 error of a GET it
//! needed. Once every read has finished, `Fixture::check_quiescent` checks the cache's ranges, their
//! bytes, the LRU and the pool. Each scenario also asserts which races it reached (`Coverage`).
//!
//! Shuttle does not model time, so timeouts never fire here: a lost wakeup shows up as a deadlock.

mod entry;
mod file;
mod harness;

use std::collections::BTreeSet;

/// Schedules per scheduler: enough for every scenario to reach the races it asserts, while the
/// suite runs in seconds. `SHUTTLE_ITERATIONS` overrides it for longer local runs.
const ITERATIONS: usize = 1000;

fn iterations() -> usize {
    std::env::var("SHUTTLE_ITERATIONS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(ITERATIONS)
}

/// The seed of every scenario's schedules. The value has no meaning: it is fixed so that every
/// build explores the same schedules. `SHUTTLE_SEED` replaces it, to explore others locally.
const SEED: u64 = 1;

/// Seeded random scheduling, then PCT from the same seed: random covers the broad mix, PCT the
/// orderings that need a few specific preemptions. Both are deterministic, so a failure replays.
fn explore(scenario: impl Fn() + Send + Sync + 'static) {
    let seed = std::env::var("SHUTTLE_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(SEED);
    let scenario = crate::sync::Arc::new(scenario);
    let config = || {
        let mut config = shuttle::Config::new();
        // A read through the cache nests futures deeper than shuttle's default stack.
        config.stack_size = 1024 * 1024;
        config
    };
    {
        let scenario = crate::sync::Arc::clone(&scenario);
        let random = shuttle::scheduler::RandomScheduler::new_from_seed(seed, iterations());
        shuttle::Runner::new(random, config()).run(move || scenario());
    }
    let pct = shuttle::scheduler::PctScheduler::new_from_seed(seed, 3, iterations());
    shuttle::Runner::new(pct, config()).run(move || scenario());
}

/// The interleavings an exploration reached, over all of its executions.
#[allow(
    clippy::disallowed_types,
    reason = "test bookkeeping shared across executions: a std lock is invisible to the scheduler \
              and outlives each execution, and it is never held across a scheduling point"
)]
#[derive(Clone, Default)]
struct Coverage(std::sync::Arc<std::sync::Mutex<BTreeSet<&'static str>>>);

impl Coverage {
    fn hit(&self, what: &'static str) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(what);
    }

    fn assert_reached(&self, expected: &[&'static str]) {
        let seen = self.0.lock().unwrap_or_else(|p| p.into_inner());
        for what in expected {
            assert!(
                seen.contains(what),
                "no execution reached: {what} (reached: {seen:?})"
            );
        }
    }
}

// What a scenario can show it reached. The harness records each where it sees it happen.

const HELD_WHILE_READ: &str = "a GET was held while a read that needed it was in flight";
const LOAD_EVICTED: &str = "a load evicted another file's range to make room";
const POOL_FULL: &str =
    "a load found the pool full: its data was returned uncached and readahead was suppressed";
const NOTHING_EVICTABLE_WHILE_HELD: &str =
    "eviction found nothing it could evict while a GET was held";
const EVICTED_DURING_READ: &str = "an eviction began and ended while one read was in flight";
const READ_EVICTED: &str = "a read ended with DataEvicted";
const REQUIRED_FAILED: &str = "a GET a read needed failed";
const READAHEAD_FAILED: &str = "a GET that no read in flight needed failed";
const SPECULATIVE: &str = "a GET started while no read was in flight";
const READ_FAILED: &str = "a read ended with the S3 error of a GET it needed";
const EVICTED_LOADED: &str = "eviction cleared an entry while a read of it was in flight";
