//! Read-bypass test helpers, re-exported from `crate::test_utils`.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::ops::Range;

use bytes::Bytes;

use crate::aws::s3_client::S3ClientError;
use crate::nfs::nfs4_1_xdr::awsfile_bypass_data_locator;
use crate::sync::{Arc, Mutex};
use crate::util::read_bypass_context::ReadBypassContext;
use crate::util::s3_data_reader::S3DataReader;

/// One GET, as a plan sees it.
pub struct Get {
    pub s3_key: Vec<u8>,
    pub range: Range<u64>,
    /// GETs of the same range of the same key before this one.
    pub attempt: usize,
}

/// What one GET does: answer with data or an error, and whether it waits at the gates first.
pub struct Plan {
    pub(crate) error: Option<fn() -> S3ClientError>,
    pub(crate) held: bool,
}

impl Plan {
    pub fn data() -> Self {
        Self {
            error: None,
            held: false,
        }
    }

    pub fn fail(error: fn() -> S3ClientError) -> Self {
        Self {
            error: Some(error),
            held: false,
        }
    }

    pub fn held_if(mut self, held: bool) -> Self {
        self.held = held;
        self
    }
}

type Content = dyn Fn(&[u8], Range<u64>) -> Bytes + Send + Sync;
type Planner = dyn Fn(&Get) -> Plan + Send + Sync;
/// GETs issued so far, per (key, start, end).
type Attempts = BTreeMap<(Vec<u8>, u64, u64), usize>;

/// Mock S3DataReader that returns position-encoded data and tracks call count.
/// Used by readahead cache and file readahead state tests.
///
/// By default every GET answers at once with `(offset + i) % 256`. `with_content` and
/// `with_plan` change what a GET returns and let a test fail or hold chosen GETs; a held GET
/// waits until `gates()` lets it go.
#[derive(Clone)]
pub struct CountingS3DataReader {
    pub call_count: Arc<crate::sync::atomic::AtomicU64>,
    content: Arc<Content>,
    /// Unset by default, so a GET of a reader without a plan takes no lock.
    plan: Option<Arc<Planner>>,
    attempts: Arc<Mutex<Attempts>>,
    gates: Arc<Gates>,
}

impl Default for CountingS3DataReader {
    fn default() -> Self {
        Self::new()
    }
}

impl CountingS3DataReader {
    pub fn new() -> Self {
        Self {
            call_count: Arc::new(crate::sync::atomic::AtomicU64::new(0)),
            content: Arc::new(|_, range: Range<u64>| {
                range
                    .map(|pos| (pos % 256) as u8)
                    .collect::<Vec<u8>>()
                    .into()
            }),
            plan: None,
            attempts: Arc::new(Mutex::new(BTreeMap::new())),
            gates: Arc::new(Gates::default()),
        }
    }

    /// Answer a GET of `range` of `key` with `content(key, range)`.
    pub fn with_content(
        mut self,
        content: impl Fn(&[u8], Range<u64>) -> Bytes + Send + Sync + 'static,
    ) -> Self {
        self.content = Arc::new(content);
        self
    }

    /// Decide each GET's outcome with `plan`, called when the GET is issued.
    pub fn with_plan(mut self, plan: impl Fn(&Get) -> Plan + Send + Sync + 'static) -> Self {
        self.plan = Some(Arc::new(plan));
        self
    }

    pub fn calls(&self) -> u64 {
        self.call_count.load(crate::sync::atomic::Ordering::SeqCst)
    }

    /// Where held GETs wait.
    pub fn gates(&self) -> &Gates {
        &self.gates
    }
}

#[async_trait::async_trait]
impl S3DataReader for CountingS3DataReader {
    async fn spawn_read_task(
        &self,
        s3_data_locator: awsfile_bypass_data_locator,
        _read_bypass_context: Arc<ReadBypassContext>,
    ) -> tokio::task::JoinHandle<Result<Bytes, S3ClientError>> {
        self.call_count
            .fetch_add(1, crate::sync::atomic::Ordering::SeqCst);
        let s3_key = s3_data_locator.s3_key;
        let range =
            s3_data_locator.offset..s3_data_locator.offset + u64::from(s3_data_locator.count);
        let content = Arc::clone(&self.content);
        let Some(plan) = &self.plan else {
            return tokio::spawn(async move { Ok(content(&s3_key, range)) });
        };
        let attempt = {
            let mut attempts = self.attempts.lock().unwrap();
            let n = attempts
                .entry((s3_key.clone(), range.start, range.end))
                .or_default();
            *n += 1;
            *n - 1
        };
        let plan = plan(&Get {
            s3_key: s3_key.clone(),
            range: range.clone(),
            attempt,
        });
        let gates = Arc::clone(&self.gates);
        tokio::spawn(async move {
            if plan.held {
                gates.hold().await;
            }
            match plan.error {
                Some(error) => Err(error()),
                None => Ok(content(&s3_key, range)),
            }
        })
    }
}

#[derive(Default)]
struct GateState {
    /// Every hold is let go, now and from here on.
    open: bool,
    next_ticket: usize,
    /// Holds with a lower ticket may go.
    released: usize,
}

/// Where held GETs wait until the test lets them go.
#[derive(Default)]
pub struct Gates {
    state: Mutex<GateState>,
    changed: tokio::sync::Notify,
}

impl Gates {
    async fn hold(&self) {
        let ticket = {
            let mut s = self.state.lock().unwrap();
            if s.open {
                return;
            }
            s.next_ticket += 1;
            s.next_ticket - 1
        };
        self.changed.notify_waiters();
        loop {
            // Registered before the check, so a release between the two is not missed.
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let s = self.state.lock().unwrap();
                if s.open || ticket < s.released {
                    return;
                }
            }
            notified.await;
        }
    }

    /// Wait until a GET is held and not yet let go; false once the gates are open.
    pub async fn until_held(&self) -> bool {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let s = self.state.lock().unwrap();
                if s.open {
                    return false;
                }
                if s.released < s.next_ticket {
                    return true;
                }
            }
            notified.await;
        }
    }

    /// Whether a GET is held and not yet let go.
    pub fn holding(&self) -> bool {
        let s = self.state.lock().unwrap();
        !s.open && s.released < s.next_ticket
    }

    /// Let every GET held now go.
    pub fn release_held(&self) {
        {
            let mut s = self.state.lock().unwrap();
            s.released = s.next_ticket;
        }
        self.changed.notify_waiters();
    }

    /// Let every GET go, now and from here on.
    pub fn open(&self) {
        self.state.lock().unwrap().open = true;
        self.changed.notify_waiters();
    }
}

/// Mock S3DataReader whose reads always fail with a fixed error class. Used to verify
/// the class survives the readahead cache's error plumbing instead of being flattened
/// into an opaque cache-error message.
#[derive(Clone)]
pub struct FailingS3DataReader {
    pub make_error: fn() -> crate::aws::s3_client::S3ClientError,
}

#[async_trait::async_trait]
impl S3DataReader for FailingS3DataReader {
    async fn spawn_read_task(
        &self,
        _s3_data_locator: awsfile_bypass_data_locator,
        _read_bypass_context: crate::sync::Arc<ReadBypassContext>,
    ) -> tokio::task::JoinHandle<Result<bytes::Bytes, crate::aws::s3_client::S3ClientError>> {
        let make_error = self.make_error;
        tokio::spawn(async move { Err(make_error()) })
    }
}

pub fn create_test_s3_data_locator(offset: u64, count: u32) -> awsfile_bypass_data_locator {
    awsfile_bypass_data_locator {
        bucket_name: b"test-bucket".to_vec(),
        s3_key: b"test-key".to_vec(),
        etag: b"test-etag".to_vec(),
        version_id: b"test-version-id".to_vec(),
        offset,
        count,
    }
}

/// Builds a ReadBypassContext backed by a mocked S3 client. `#[cfg(test)]`-only
/// (not `test-util`) because `aws_smithy_mocks` is a dev-dependency; external
/// consumers construct their own contexts via `ReadBypassContext::default()`.
#[cfg(test)]
pub async fn create_test_read_bypass_context() -> crate::sync::Arc<ReadBypassContext> {
    use aws_sdk_s3::operation::get_object::GetObjectOutput;
    use aws_sdk_s3::primitives::ByteStream;
    use aws_smithy_mocks::{mock, mock_client};

    let get_object_rule = mock!(aws_sdk_s3::Client::get_object)
        .match_requests(|_req| true)
        .then_output(|| {
            GetObjectOutput::builder()
                .content_length(100)
                .body(ByteStream::from(vec![0u8; 100]))
                .e_tag("test-etag")
                .build()
        });

    let mock_client = crate::sync::Arc::new(mock_client!(aws_sdk_s3, [&get_object_rule]));
    let s3_client =
        crate::aws::s3_client::S3Client::new_with_client("test-bucket", "test-prefix", mock_client)
            .await;

    let proxy_config = crate::config_parser::ProxyConfig::default();
    crate::sync::Arc::new(ReadBypassContext::new(
        &proxy_config,
        "test-bucket".to_string(),
        "test-prefix".to_string(),
        s3_client,
        false,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{create_test_s3_data_locator, CountingS3DataReader, Plan};

    async fn get(
        reader: &CountingS3DataReader,
        offset: u64,
        count: u32,
    ) -> tokio::task::JoinHandle<Result<Bytes, S3ClientError>> {
        let context = create_test_read_bypass_context().await;
        reader
            .spawn_read_task(create_test_s3_data_locator(offset, count), context)
            .await
    }

    #[tokio::test]
    async fn test_default_reader_answers_with_the_position_pattern() {
        let reader = CountingS3DataReader::new();
        let data = get(&reader, 300, 10).await.await.unwrap().unwrap();
        let expected: Vec<u8> = (300..310u64).map(|pos| (pos % 256) as u8).collect();
        assert_eq!(&data[..], &expected[..]);
        assert_eq!(reader.calls(), 1);
    }

    #[tokio::test]
    async fn test_content_and_plan_choose_what_each_get_returns() {
        let reader = CountingS3DataReader::new()
            .with_content(|key, range| {
                assert_eq!(key, b"test-key");
                vec![7u8; (range.end - range.start) as usize].into()
            })
            .with_plan(|get| {
                if get.attempt == 0 {
                    Plan::fail(|| S3ClientError::Throttled)
                } else {
                    Plan::data()
                }
            });
        // The first GET of a range fails; the next GET of it, and the first of another, follow
        // their own attempt counts.
        assert_eq!(
            get(&reader, 0, 4).await.await.unwrap(),
            Err(S3ClientError::Throttled)
        );
        assert_eq!(
            get(&reader, 0, 4).await.await.unwrap().unwrap(),
            Bytes::from(vec![7u8; 4])
        );
        assert_eq!(
            get(&reader, 4, 4).await.await.unwrap(),
            Err(S3ClientError::Throttled)
        );
    }

    #[tokio::test]
    async fn test_held_get_waits_until_released() {
        let reader = CountingS3DataReader::new().with_plan(|_| Plan::data().held_if(true));
        assert!(!reader.gates().holding());
        let held = get(&reader, 0, 4).await;
        assert!(reader.gates().until_held().await);
        assert!(reader.gates().holding());
        reader.gates().release_held();
        assert!(held.await.unwrap().is_ok());
        assert!(!reader.gates().holding());
    }

    #[tokio::test]
    async fn test_open_gates_let_every_get_go() {
        let reader = CountingS3DataReader::new().with_plan(|_| Plan::data().held_if(true));
        reader.gates().open();
        assert!(get(&reader, 0, 4).await.await.unwrap().is_ok());
        assert!(!reader.gates().until_held().await);
    }
}
