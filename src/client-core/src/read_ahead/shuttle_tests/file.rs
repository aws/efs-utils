//! Scenarios for reads of files through the cache: one reader at a time, racing eviction, the
//! loads it starts, a pool too small for what it reads, and failed GETs.

use super::harness::{all_data, policy, Fixture, Read, Setup, MIB};
use super::{
    explore, Coverage, EVICTED_DURING_READ, HELD_WHILE_READ, LOAD_EVICTED,
    NOTHING_EVICTABLE_WHILE_HELD, POOL_FULL, READAHEAD_FAILED, READ_EVICTED, READ_FAILED,
    REQUIRED_FAILED, SPECULATIVE,
};
use crate::aws::s3_client::S3ClientError;
use crate::sync::atomic::{AtomicBool, Ordering};
use crate::sync::Arc;
use crate::test_utils::{Get, Plan};

/// A read needs a range the cache holds in part, and eviction takes the held part at any point
/// of the read. The read is served, or ends with `DataEvicted`.
#[test]
fn shuttle_a_read_races_eviction_of_a_range_it_partly_holds() {
    let cov = Coverage::default();
    let c = cov.clone();
    explore(move || {
        let fixture = Fixture::new(&c, Setup::small(1), all_data());
        assert_eq!(
            fixture.read(0, 0..300),
            Read::Served,
            "with nothing racing it, a read is served"
        );
        let read = fixture.spawn_read(0, 200..500);
        let evictions = fixture.spawn_evictions(2);
        let ended = read.join().expect("the read");
        assert!(matches!(ended, Read::Served | Read::Evicted));
        evictions.join().expect("the evictions");
        fixture.finish();
    });
    cov.assert_reached(&[EVICTED_DURING_READ, READ_EVICTED]);
}

/// A reader reads across the chunk boundaries of two files, each four times the size of a
/// three-chunk pool, so its loads evict to make room and sometimes find none, while eviction
/// also runs. Every read is served or ends with `DataEvicted`.
#[test]
fn shuttle_reads_across_chunks_race_eviction_under_memory_pressure() {
    let cov = Coverage::default();
    let c = cov.clone();
    explore(move || {
        let setup = Setup {
            initial_window: MIB,
            max_window: 2 * MIB,
            pool_chunks: 3,
            files: vec![12 * MIB, 12 * MIB],
        };
        let fixture = Fixture::new(&c, setup, all_data());
        let ranges = vec![
            MIB / 2..MIB / 2 + MIB,
            MIB + MIB / 2..3 * MIB,
            5 * MIB - 100..6 * MIB + 100,
            0..MIB + 1,
        ];
        let first = fixture.spawn_reads(0, ranges.clone());
        let evictions = fixture.spawn_evictions(3);
        let ended = first.join().expect("the reads of file 0");
        evictions.join().expect("the evictions");
        fixture.check_quiescent();
        // Nothing but the other file's loads evicts from here on.
        let cached = fixture.cached_ranges(0);
        let second = fixture.spawn_reads(1, ranges);
        let ended: Vec<Read> = ended
            .into_iter()
            .chain(second.join().expect("the reads of file 1"))
            .collect();
        for read in ended {
            assert!(matches!(read, Read::Served | Read::Evicted));
        }
        let left = fixture.cached_ranges(0);
        if cached.iter().any(|range| !left.contains(range)) {
            c.hit(LOAD_EVICTED);
        }
        fixture.finish();
    });
    cov.assert_reached(&[LOAD_EVICTED, POOL_FULL, EVICTED_DURING_READ]);
}

/// A way S3 fails.
#[derive(Clone, Copy, PartialEq, Eq)]
enum S3Fails {
    /// The first GET of each range is throttled; a retry succeeds.
    Throttled,
    /// The first GET of each range times out; a retry succeeds.
    TimesOut,
    /// As `TimesOut`, for ranges that start at or past this offset only.
    TimesOutFrom(u64),
}

impl S3Fails {
    fn plan(self, get: &Get) -> Plan {
        let error: fn() -> S3ClientError = match self {
            Self::Throttled => || S3ClientError::Throttled,
            Self::TimesOut => || S3ClientError::Timeout,
            Self::TimesOutFrom(start) if get.range.start >= start => || S3ClientError::Timeout,
            Self::TimesOutFrom(_) => return Plan::data(),
        };
        if get.attempt == 0 {
            Plan::fail(error)
        } else {
            Plan::data()
        }
    }
}

/// A reader walks a file while its GETs fail, as the execution picks: the first GET of every
/// range is throttled, or times out; or only GETs past what the reader reads time out once.
/// Every read is served or ends with the error of a GET it needed. GETs then stop failing, and
/// the reader walks the file again: every read is served.
#[test]
fn shuttle_reads_race_failed_gets() {
    let cov = Coverage::default();
    let c = cov.clone();
    explore(move || {
        let walk = vec![0..300, 300..600, 600..1000, 1000..1300];
        // Only the walk's last read needs bytes from here on, so for the reads before it a GET
        // that starts here is readahead.
        let readahead_from = 1200;
        let outcome = [
            S3Fails::Throttled,
            S3Fails::TimesOut,
            S3Fails::TimesOutFrom(readahead_from),
        ][shuttle::rand::Rng::gen_range(&mut shuttle::rand::thread_rng(), 0..3)];
        let failing = Arc::new(AtomicBool::new(true));
        let still_failing = Arc::clone(&failing);
        let fails = policy(move |get| {
            if still_failing.load(Ordering::SeqCst) {
                outcome.plan(get)
            } else {
                Plan::data()
            }
        });
        let fixture = Fixture::new(&c, Setup::small(1), fails);
        let ended = fixture
            .spawn_reads(0, walk.clone())
            .join()
            .expect("the reads");
        for read in &ended {
            assert!(matches!(read, Read::Served | Read::Failed(_)));
        }
        if outcome == S3Fails::TimesOutFrom(readahead_from) {
            assert!(
                ended[..3].iter().all(|read| *read == Read::Served),
                "a read is not failed by a GET it did not need"
            );
        }
        fixture.check_quiescent();
        failing.store(false, Ordering::SeqCst);
        for range in walk {
            assert_eq!(
                fixture.read(0, range),
                Read::Served,
                "once no GET fails, a read is served"
            );
        }
        fixture.finish();
    });
    cov.assert_reached(&[REQUIRED_FAILED, READAHEAD_FAILED, READ_FAILED, SPECULATIVE]);
}

/// A read whose GET is held races eviction, which runs before the read plans its load, while
/// the GET is held, or both; the GET is then let go. Eviction never takes the load in flight,
/// and the read is served.
#[test]
fn shuttle_eviction_races_a_held_load() {
    let cov = Coverage::default();
    let c = cov.clone();
    explore(move || {
        let held = policy(|get| Plan::data().held_if(get.attempt == 0 && get.range.start == 2048));
        let fixture = Fixture::new(&c, Setup::small(1), held);
        assert_eq!(fixture.read(0, 0..300), Read::Served);
        fixture.check_quiescent();
        let read = fixture.spawn_read(0, 2048..2300);
        let evictions = fixture.spawn_evictions(4);
        assert!(fixture.until_held(), "the read's GET is held");
        evictions.join().expect("the evictions");
        fixture.release_held();
        assert_eq!(
            read.join().expect("the read"),
            Read::Served,
            "eviction leaves a load in flight alone"
        );
        fixture.finish();
    });
    cov.assert_reached(&[HELD_WHILE_READ, NOTHING_EVICTABLE_WHILE_HELD]);
}
