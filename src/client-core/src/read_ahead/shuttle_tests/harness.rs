//! The fixture a scenario runs on: the files and their contents, the cache, what the fixture
//! records about a run, and the operations a scenario's threads perform, each checked against
//! the files' contents.

use std::ops::Range;

use bytes::Bytes;

use super::{
    Coverage, EVICTED_DURING_READ, HELD_WHILE_READ, NOTHING_EVICTABLE_WHILE_HELD, POOL_FULL,
    READAHEAD_FAILED, READ_EVICTED, READ_FAILED, REQUIRED_FAILED, SPECULATIVE,
};
use crate::aws::s3_client::S3ClientError;
use crate::config_parser::ReadBypassConfig;
use crate::memory::memory_pool::CHUNK_SIZE;
use crate::nfs::nfs4_1_xdr::{awsfile_bypass_data_locator, nfs_fh4};
use crate::read_ahead::cached_data::CacheEntryState;
use crate::read_ahead::error::{ReadAheadCacheError, ReadAheadError};
use crate::read_ahead::readahead_cache::FileReadAheadCache;
use crate::sync::atomic::{AtomicU64, Ordering};
use crate::sync::thread::{self, JoinHandle};
use crate::sync::{Arc, Mutex};
use crate::test_utils::{create_test_read_bypass_context, CountingS3DataReader, Get, Plan};
use crate::util::read_bypass_context::ReadBypassContext;
use crate::util::read_bypass_request_context::ReadBypassRequestContext;

pub(super) const MIB: u64 = 1024 * 1024;
const CHUNK: u64 = CHUNK_SIZE as u64;

// ===== The files =====

/// Two, so that loads of one file can evict the other's ranges.
const FILES: usize = 2;

/// Four times the largest pool a scenario uses (3 chunks), so loads must evict to make room.
const MAX_FILE_SIZE: u64 = 12 * MIB;

/// The byte at offset `pos` of file `file`: the top byte of a multiplicative hash of the two, so
/// a file's bytes hold no short period and two files' bytes differ.
fn byte(file: usize, pos: u64) -> u8 {
    let key = pos ^ ((file as u64 + 1) << 48);
    (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
}

/// Computed once per process: computing the bytes on every read made the 1 MiB scenarios run
/// for minutes.
static CONTENTS: crate::sync::LazyLock<Vec<Bytes>> = crate::sync::LazyLock::new(|| {
    (0..FILES)
        .map(|file| {
            Bytes::from(
                (0..MAX_FILE_SIZE)
                    .map(|pos| byte(file, pos))
                    .collect::<Vec<u8>>(),
            )
        })
        .collect()
});

pub(super) fn content(file: usize, range: Range<u64>) -> Bytes {
    CONTENTS[file].slice(range.start as usize..range.end as usize)
}

fn key(file: usize) -> Vec<u8> {
    format!("file-{file}").into_bytes()
}

fn file_of_key(key: &[u8]) -> usize {
    std::str::from_utf8(key)
        .ok()
        .and_then(|k| k.strip_prefix("file-"))
        .and_then(|n| n.parse().ok())
        .expect("a key the fixture made")
}

fn overlaps(a: &Range<u64>, b: &Range<u64>) -> bool {
    a.start < b.end && b.start < a.end
}

// ===== S3 =====

pub(super) type Policy = Arc<dyn Fn(&Get) -> Plan + Send + Sync>;

pub(super) fn policy(f: impl Fn(&Get) -> Plan + Send + Sync + 'static) -> Policy {
    Arc::new(f)
}

/// Every GET answers with the file's bytes, at once.
pub(super) fn all_data() -> Policy {
    policy(|_| Plan::data())
}

/// What the fixture records about a run, for the checks and coverage.
struct Tracker {
    cov: Coverage,
    /// The caller reads in flight: (id, file, range).
    reads: Mutex<Vec<(u64, usize, Range<u64>)>>,
    next_read: AtomicU64,
    /// The GETs that failed: (file, range, error).
    failed: Mutex<Vec<(usize, Range<u64>, S3ClientError)>>,
}

impl Tracker {
    fn needed(&self, file: usize, range: &Range<u64>) -> bool {
        self.reads
            .lock()
            .unwrap()
            .iter()
            .any(|(_, f, r)| *f == file && overlaps(r, range))
    }

    fn reads_in_flight(&self) -> bool {
        !self.reads.lock().unwrap().is_empty()
    }

    fn begin_read(&self, file: usize, range: &Range<u64>) -> u64 {
        let id = self.next_read.fetch_add(1, Ordering::SeqCst);
        self.reads.lock().unwrap().push((id, file, range.clone()));
        id
    }

    fn end_read(&self, id: u64) {
        self.reads.lock().unwrap().retain(|(i, _, _)| *i != id);
    }

    fn reads_in_flight_ids(&self) -> Vec<u64> {
        self.reads
            .lock()
            .unwrap()
            .iter()
            .map(|(id, _, _)| *id)
            .collect()
    }

    /// Whether one of `ids` is still in flight.
    fn still_in_flight(&self, ids: &[u64]) -> bool {
        self.reads
            .lock()
            .unwrap()
            .iter()
            .any(|(id, _, _)| ids.contains(id))
    }

    /// Record what a GET the scenario planned means for coverage and for the read checks.
    fn record(&self, get: &Get, plan: &Plan) {
        let file = file_of_key(&get.s3_key);
        if !self.reads_in_flight() {
            self.cov.hit(SPECULATIVE);
        }
        if plan.held && self.needed(file, &get.range) {
            self.cov.hit(HELD_WHILE_READ);
        }
        if let Some(error) = plan.error {
            self.cov.hit(if self.needed(file, &get.range) {
                REQUIRED_FAILED
            } else {
                READAHEAD_FAILED
            });
            self.failed
                .lock()
                .unwrap()
                .push((file, get.range.clone(), error()));
        }
    }
}

// ===== The fixture =====

/// How a read ended.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Read {
    /// With exactly the file's bytes for its range.
    Served,
    /// With `DataEvicted`.
    Evicted,
    /// With the S3 error of a GET it needed.
    Failed(S3ClientError),
}

/// The cache's shape in a scenario.
pub(super) struct Setup {
    pub initial_window: u64,
    pub max_window: u64,
    /// The pool never grows past this, so a scenario can fill it.
    pub pool_chunks: usize,
    pub files: Vec<u64>,
}

impl Setup {
    /// Files of a few KiB with windows of a few hundred bytes: every cached range fits one chunk
    /// and the pool has room for all of it.
    pub(super) fn small(files: usize) -> Self {
        Self {
            initial_window: 256,
            max_window: 1024,
            pool_chunks: 16,
            files: vec![4096; files],
        }
    }
}

/// One execution's cache, the files it reads, and the S3 reader behind it.
pub(super) struct Fixture {
    pub(super) cache: Arc<FileReadAheadCache>,
    context: Arc<ReadBypassContext>,
    tracker: Arc<Tracker>,
    reader: CountingS3DataReader,
    sizes: Vec<u64>,
}

impl Fixture {
    pub(super) fn new(cov: &Coverage, setup: Setup, policy: Policy) -> Arc<Self> {
        assert!(setup.files.len() <= FILES, "the fixture has {FILES} files");
        assert!(
            setup.files.iter().all(|&size| size <= MAX_FILE_SIZE),
            "every file fits the fixture's contents"
        );
        let tracker = Arc::new(Tracker {
            cov: cov.clone(),
            reads: Mutex::new(Vec::new()),
            next_read: AtomicU64::new(0),
            failed: Mutex::new(Vec::new()),
        });
        let reader = {
            let tracker = Arc::clone(&tracker);
            CountingS3DataReader::new()
                .with_content(|key, range| content(file_of_key(key), range))
                .with_plan(move |get| {
                    let plan = policy(get);
                    tracker.record(get, &plan);
                    plan
                })
        };
        // The pool's capacity settings count MiB, one chunk each. The initial and the maximum
        // capacity are the same, so the pool never resizes.
        let config = ReadBypassConfig {
            readahead_cache_init_memory_size_mb: setup.pool_chunks,
            readahead_cache_max_memory_size_mb: setup.pool_chunks,
            ..Default::default()
        };
        let cache = Arc::new(FileReadAheadCache::new(
            setup.max_window,
            setup.initial_window,
            Arc::new(reader.clone()),
            &config,
        ));
        cache.set_self_weak(Arc::downgrade(&cache));
        // A context whose S3 client is built from a static mock config, so no execution reads
        // the environment for AWS config or credentials.
        let context = shuttle::future::block_on(create_test_read_bypass_context());
        Arc::new(Self {
            cache,
            context,
            tracker,
            reader,
            sizes: setup.files,
        })
    }

    fn cov(&self) -> &Coverage {
        &self.tracker.cov
    }

    /// Read `range` of `file` and check how the read ended.
    pub(super) fn read(&self, file: usize, range: Range<u64>) -> Read {
        let size = self.sizes[file];
        assert!(range.end <= size, "a scenario reads within the file");
        let locator = awsfile_bypass_data_locator {
            bucket_name: Vec::new(),
            s3_key: key(file),
            etag: format!("etag-{file}").into_bytes(),
            version_id: Vec::new(),
            offset: range.start,
            count: (range.end - range.start) as u32,
        };
        let request = Arc::new(ReadBypassRequestContext::new(Arc::clone(&self.context), 0));
        let id = self.tracker.begin_read(file, &range);
        // A read's S3 error comes from a GET the read itself issued.
        let failed_before = self.tracker.failed.lock().unwrap().len();
        let result = shuttle::future::block_on(self.cache.process_read_request(
            request,
            nfs_fh4(vec![file as u8]),
            size,
            locator,
        ));
        self.tracker.end_read(id);
        if self.cache.is_readahead_suppressed() {
            self.cov().hit(POOL_FULL);
        }
        match result {
            Ok(Some(data)) => {
                let expected = content(file, range.clone());
                if data != expected {
                    assert_eq!(
                        data.len(),
                        expected.len(),
                        "a read of file {file} {range:?} returns the length it asked for"
                    );
                    let at = data.iter().zip(expected.iter()).position(|(a, b)| a != b);
                    panic!(
                        "a read of file {file} {range:?} returns the file's bytes, but byte {} \
                         is wrong",
                        range.start + at.unwrap_or_default() as u64
                    );
                }
                Read::Served
            }
            Ok(None) => panic!("a read of file {file} {range:?} ends with bytes or an error"),
            Err(ReadAheadError {
                cache_error: Some(ReadAheadCacheError::DataEvicted),
                ..
            }) => {
                self.cov().hit(READ_EVICTED);
                Read::Evicted
            }
            Err(ReadAheadError {
                s3_error: Some(error),
                ..
            }) => {
                let failed = self.tracker.failed.lock().unwrap();
                assert!(
                    failed[failed_before..]
                        .iter()
                        .any(|(f, r, e)| *f == file && overlaps(r, &range) && *e == error),
                    "a read of file {file} {range:?} ends with {error:?} only if a GET it \
                     needed failed with it"
                );
                self.cov().hit(READ_FAILED);
                Read::Failed(error)
            }
            Err(other) => panic!(
                "a read of file {file} {range:?} ends with the file's bytes, DataEvicted or the \
                 S3 error of a GET it needed, got: {other}"
            ),
        }
    }

    /// Read `reads` of `file` in order on a thread of their own.
    pub(super) fn spawn_reads(
        self: &Arc<Self>,
        file: usize,
        reads: Vec<Range<u64>>,
    ) -> JoinHandle<Vec<Read>> {
        let fixture = Arc::clone(self);
        thread::spawn(move || {
            reads
                .into_iter()
                .map(|range| fixture.read(file, range))
                .collect()
        })
    }

    /// Read `range` of `file` on a thread of its own.
    pub(super) fn spawn_read(self: &Arc<Self>, file: usize, range: Range<u64>) -> JoinHandle<Read> {
        let fixture = Arc::clone(self);
        thread::spawn(move || fixture.read(file, range))
    }

    /// Evict the least recently used range, `times` over, on a thread of its own, as the
    /// eviction task does.
    pub(super) fn spawn_evictions(self: &Arc<Self>, times: usize) -> JoinHandle<()> {
        let fixture = Arc::clone(self);
        thread::spawn(move || {
            for _ in 0..times {
                let reading = fixture.tracker.reads_in_flight_ids();
                if shuttle::future::block_on(fixture.cache.evict_lru_entry()) {
                    if fixture.tracker.still_in_flight(&reading) {
                        fixture.cov().hit(EVICTED_DURING_READ);
                    }
                } else if fixture.reader.gates().holding() && fixture.lru_holds_an_entry() {
                    fixture.cov().hit(NOTHING_EVICTABLE_WHILE_HELD);
                }
            }
        })
    }

    /// Wait until a GET is held; false if the gates opened first.
    pub(super) fn until_held(&self) -> bool {
        shuttle::future::block_on(self.reader.gates().until_held())
    }

    /// Let every GET held now go.
    pub(super) fn release_held(&self) {
        self.reader.gates().release_held();
    }

    /// Let every GET go, now and from here on.
    pub(super) fn open_gates(&self) {
        self.reader.gates().open();
    }

    /// Wait until no read is under way, a caller's or a speculative readahead's. Every read
    /// holds the context for as long as it runs, and a task still running when an execution
    /// ends is dropped mid-step, which no task is in production. The gates must be open, or a
    /// held GET never ends.
    pub(super) fn settle(&self) {
        // Far more yields than any scenario needs, so that a context held for another reason
        // fails with this message and not as a scheduler step limit.
        const YIELDS: usize = 100_000;
        for _ in 0..YIELDS {
            if Arc::strong_count(&self.context) == 1 {
                return;
            }
            thread::yield_now();
        }
        panic!(
            "a read still holds the request context after {YIELDS} yields: a GET is held, or \
             something other than a read now keeps the context"
        );
    }

    fn lru_holds_an_entry(&self) -> bool {
        self.cache
            .file_states_for_test()
            .iter()
            .any(|state| !state.lru_offsets_for_test().is_empty())
    }

    /// Settle, then return the ranges of `file` the cache holds.
    pub(super) fn cached_ranges(&self, file: usize) -> Vec<Range<u64>> {
        self.settle();
        self.cache
            .file_states_for_test()
            .iter()
            .filter(|state| file_of_key(&state.s3_key) == file)
            .flat_map(|state| state.ranges_for_test())
            .map(|(range, _)| range)
            .collect()
    }

    /// Settle, then check that each file's cached ranges lie within it, do not overlap, are
    /// loaded, hold the file's bytes and have an LRU entry; and that the pool is within its
    /// maximum, with exactly the cached entries' chunks in use.
    pub(super) fn check_quiescent(&self) {
        self.settle();
        let mut chunks_held = 0;
        for state in self.cache.file_states_for_test() {
            let file = file_of_key(&state.s3_key);
            let ranges = state.ranges_for_test();
            let mut end = 0;
            for (range, entry) in &ranges {
                assert!(
                    range.start >= end && range.start < range.end,
                    "file {file}'s cached ranges are ordered and do not overlap: {range:?} \
                     after {end}"
                );
                assert!(
                    range.end <= self.sizes[file],
                    "file {file}'s cached range {range:?} lies within the file"
                );
                end = range.end;
                assert_eq!(
                    entry.get_state(),
                    CacheEntryState::Loaded,
                    "file {file}'s cached range {range:?} is loaded"
                );
                let held =
                    shuttle::future::block_on(entry.get_data_range(0..range.end - range.start))
                        .expect("a loaded entry reads");
                assert!(
                    held == content(file, range.clone()),
                    "file {file}'s cached range {range:?} holds the file's bytes"
                );
                chunks_held += (range.end - range.start).div_ceil(CHUNK) as usize;
            }
            let lru = state.lru_offsets_for_test();
            for (range, _) in &ranges {
                assert!(
                    lru.binary_search(&range.start).is_ok(),
                    "file {file}'s cached range {range:?} has an LRU entry, so it can be evicted"
                );
            }
        }
        let pool = &self.cache.memory_pool;
        assert!(
            pool.capacity() <= pool.max_capacity(),
            "the pool holds {} chunks, past its maximum of {}",
            pool.capacity(),
            pool.max_capacity()
        );
        assert_eq!(
            pool.capacity() - pool.available_chunks(),
            chunks_held,
            "the pool's chunks in use are the chunks the cached entries hold"
        );
    }

    /// Evict every cached range, then check the cache holds nothing and the pool has every chunk
    /// back.
    pub(super) fn drain(&self) {
        self.check_quiescent();
        while shuttle::future::block_on(self.cache.evict_lru_entry()) {}
        for state in self.cache.file_states_for_test() {
            assert!(
                state.ranges_for_test().is_empty(),
                "eviction takes every cached range"
            );
        }
        let pool = &self.cache.memory_pool;
        assert_eq!(
            pool.available_chunks(),
            pool.capacity(),
            "the pool has every chunk back"
        );
    }

    /// Let every GET go, wait for every read to end, and drain the cache: how every scenario
    /// ends.
    pub(super) fn finish(&self) {
        self.open_gates();
        self.drain();
    }
}
