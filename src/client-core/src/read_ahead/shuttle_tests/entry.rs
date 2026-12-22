//! Scenarios for one cache entry (`CachedData`) on its own: a read of a loaded entry racing the
//! eviction that clears it.
//!
//! A chunk is 1 MiB and is handed out uninitialized, so a scenario writes and reads only the
//! windows it checks.

use std::ops::Range;

use bytes::Bytes;

use super::harness::{content, MIB};
use super::{explore, Coverage, EVICTED_LOADED};
use crate::memory::memory_pool::{MemoryChunk, MemoryPool, MemoryPoolConfig, CHUNK_SIZE};
use crate::read_ahead::cached_data::CachedData;
use crate::read_ahead::error::ReadAheadCacheError;
use crate::sync::atomic::{AtomicBool, Ordering};
use crate::sync::thread;
use crate::sync::Arc;

/// A range inside the entry's first chunk, which a read serves without copying.
const WITHIN_A_CHUNK: Range<u64> = 0..64;

/// A range across the entry's chunk boundary, which a read serves by copying.
const ACROSS_CHUNKS: Range<u64> = MIB - 32..MIB + 32;

fn pool() -> Arc<MemoryPool> {
    MemoryPool::new(MemoryPoolConfig {
        initial_capacity: 2,
        min_capacity: 2,
        max_capacity: 2,
        ..Default::default()
    })
}

/// The entry's two chunks, holding file 0's bytes over both windows.
fn chunks(pool: &Arc<MemoryPool>) -> Vec<MemoryChunk> {
    let mut chunks = pool.consume(2);
    assert_eq!(chunks.len(), 2, "the pool has two chunks to hand out");
    for window in [WITHIN_A_CHUNK, ACROSS_CHUNKS] {
        let bytes = content(0, window.clone());
        for (pos, b) in window.zip(bytes.iter()) {
            chunks[pos as usize / CHUNK_SIZE][pos as usize % CHUNK_SIZE] = *b;
        }
    }
    chunks
}

/// Whether a read of `range` was served. A served read holds exactly the entry's bytes for the
/// range; an unserved one lost the entry to eviction.
fn served(range: Range<u64>, result: Result<Bytes, ReadAheadCacheError>) -> bool {
    match result {
        Ok(data) => {
            assert!(
                data == content(0, range.clone()),
                "a read of {range:?} returns the entry's bytes"
            );
            true
        }
        Err(ReadAheadCacheError::DataEvicted) => false,
        Err(other) => panic!("a read ends with the entry's bytes or DataEvicted, got: {other}"),
    }
}

/// A read of a loaded entry races the eviction that clears it. The read is served or ends with
/// `DataEvicted`, and afterwards the pool has the entry's chunks back.
fn read_races_eviction_of_a_loaded_entry(cov: &Coverage, range: Range<u64>) {
    let pool = pool();
    let entry = Arc::new(CachedData::new());
    shuttle::future::block_on(entry.load(chunks(&pool))).expect("the load");
    let reading = Arc::new(AtomicBool::new(true));
    let read = {
        let (entry, reading) = (Arc::clone(&entry), Arc::clone(&reading));
        thread::spawn(move || {
            // The bytes are checked and dropped before the read ends: a read that does not
            // copy holds the entry's read lock for as long as its bytes live, and eviction
            // waits for that lock.
            let result = shuttle::future::block_on(entry.get_data_range(range.clone()));
            let served = served(range, result);
            reading.store(false, Ordering::SeqCst);
            served
        })
    };
    shuttle::future::block_on(entry.clear(&pool)).expect("the eviction");
    if reading.load(Ordering::SeqCst) {
        cov.hit(EVICTED_LOADED);
    }
    read.join().expect("the read");
    assert_eq!(
        pool.available_chunks(),
        pool.capacity(),
        "eviction returns the entry's chunks to the pool"
    );
}

#[test]
fn shuttle_read_within_a_chunk_races_eviction_of_a_loaded_entry() {
    let cov = Coverage::default();
    let c = cov.clone();
    explore(move || read_races_eviction_of_a_loaded_entry(&c, WITHIN_A_CHUNK));
    cov.assert_reached(&[EVICTED_LOADED]);
}

#[test]
fn shuttle_read_across_chunks_races_eviction_of_a_loaded_entry() {
    let cov = Coverage::default();
    let c = cov.clone();
    explore(move || read_races_eviction_of_a_loaded_entry(&c, ACROSS_CHUNKS));
    cov.assert_reached(&[EVICTED_LOADED]);
}
