//! Hand this proxy's listening socket to the mount watchdog.
//!
//! The kernel NFS client trusts whatever listens on the proxy's loopback port. The watchdog
//! keeps its own reference to the proxy's listening socket, so the port stays bound while the
//! proxy is down, and passes that socket to the proxy it restarts (`--listen-fd`). The mount
//! helper hands the socket to the watchdog once, at mount time, so a watchdog that restarts
//! later (an RPM upgrade, a crash) no longer has it. The watchdog creates its handoff socket
//! file anew every time it starts, so the proxy checks that file periodically and sends its
//! socket again whenever the file is a new one.
//!
//! The protocol is the one the mount helper uses: one connection per socket, a peer that must
//! be root, and a single `sendmsg` whose data is the mount's state file name and whose
//! ancillary data is the listening socket as one `SCM_RIGHTS` descriptor. Linux only, like the
//! watchdog side.

use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::{
    collections::HashSet,
    fmt, io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    time::Duration,
};

use log::debug;
#[cfg(target_os = "linux")]
use log::{info, warn};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Name of the watchdog's handoff socket file in the state file directory.
pub const HANDOFF_SOCKET_NAME: &str = "watchdog-listen-sockets.sock";

/// The mount helper names the proxy's config file `stunnel-config.<state file name>`.
const CONFIG_FILE_PREFIX: &str = "stunnel-config.";

/// Every state file name starts with the file system id. The watchdog ignores other names.
const STATE_FILE_PREFIX: &str = "fs-";

/// The watchdog reads the name with a single 255-byte `recvmsg`, and state file names are
/// bounded by NAME_MAX anyway. A longer name would arrive truncated.
pub const MAX_STATE_FILE_NAME_BYTES: usize = 255;

/// How often the handoff socket file is checked for a new watchdog.
#[cfg(target_os = "linux")]
pub const CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// Bound on connecting and sending, so a watchdog that is stuck cannot hold up later checks.
#[cfg(target_os = "linux")]
pub const SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// The watchdog runs as root; the socket is only handed to a root peer.
#[cfg(target_os = "linux")]
pub const WATCHDOG_UID: u32 = 0;

/// The mount's state file name, derived from the proxy's config file path, or `None` when the
/// config file is not named the way the mount helper names it. In that case the proxy was not
/// started by the mount helper and there is no watchdog-held socket to keep current.
pub fn state_file_name(config_path: &Path) -> Option<String> {
    let base = config_path.file_name()?.to_str()?;
    let name = base.strip_prefix(CONFIG_FILE_PREFIX)?;
    if !name.starts_with(STATE_FILE_PREFIX)
        || name.contains('/')
        || name.len() > MAX_STATE_FILE_NAME_BYTES
    {
        return None;
    }
    Some(name.to_owned())
}

/// The handoff socket path: the config file sits in the state file directory.
pub fn handoff_socket_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(HANDOFF_SOCKET_NAME)
}

/// Start the background task that hands `listener` to the watchdog, if this proxy's config
/// file names a mount. The task stops when `cancel` is cancelled. Returns `None` when there is
/// nothing to do.
#[cfg(target_os = "linux")]
pub fn spawn(
    config_path: &Path,
    listener: &TcpListener,
    cancel: CancellationToken,
) -> Option<JoinHandle<()>> {
    let Some(name) = state_file_name(config_path) else {
        debug!(
            "Not handing the listening socket to the watchdog: {} is not named {}{}*",
            config_path.display(),
            CONFIG_FILE_PREFIX,
            STATE_FILE_PREFIX
        );
        return None;
    };
    // A separate descriptor for the same kernel socket, so the task does not depend on the
    // listener's lifetime. try_clone_to_owned duplicates with F_DUPFD_CLOEXEC, so no process
    // this one starts inherits it.
    let listen_fd = match listener.as_fd().try_clone_to_owned() {
        Ok(fd) => fd,
        Err(e) => {
            warn!("Cannot hand the listening socket of {name} to the watchdog: {e}");
            return None;
        }
    };
    let mut handoff = ListenSocketHandoff::new(
        handoff_socket_path(config_path),
        name,
        listen_fd,
        WATCHDOG_UID,
    );
    Some(tokio::spawn(async move {
        tokio::select! {
            _ = cancel.cancelled() => {},
            _ = handoff.run(CHECK_INTERVAL) => {},
        }
    }))
}

/// No watchdog handoff outside Linux.
#[cfg(not(target_os = "linux"))]
pub fn spawn(
    config_path: &Path,
    _listener: &TcpListener,
    _cancel: CancellationToken,
) -> Option<JoinHandle<()>> {
    debug!(
        "Not handing the listening socket of {} to the watchdog on this platform",
        config_path.display()
    );
    None
}

/// Why a handoff did not happen, as far as deciding whether it was already logged.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureKind {
    Stat(io::ErrorKind),
    Connect(io::ErrorKind),
    PeerCredentials(io::ErrorKind),
    PeerNotTrusted,
    Send(io::ErrorKind),
    Timeout,
}

/// A failed handoff.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub enum SendError {
    Connect(io::Error),
    PeerCredentials(io::Error),
    PeerNotTrusted { uid: u32, required_uid: u32 },
    Send(io::Error),
    Timeout,
}

#[cfg(target_os = "linux")]
impl SendError {
    pub fn kind(&self) -> FailureKind {
        match self {
            SendError::Connect(e) => FailureKind::Connect(e.kind()),
            SendError::PeerCredentials(e) => FailureKind::PeerCredentials(e.kind()),
            SendError::PeerNotTrusted { .. } => FailureKind::PeerNotTrusted,
            SendError::Send(e) => FailureKind::Send(e.kind()),
            SendError::Timeout => FailureKind::Timeout,
        }
    }
}

#[cfg(target_os = "linux")]
impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendError::Connect(e) => write!(f, "cannot connect: {e}"),
            SendError::PeerCredentials(e) => write!(f, "cannot read the peer's credentials: {e}"),
            SendError::PeerNotTrusted { uid, required_uid } => write!(
                f,
                "the process listening on it runs as uid {uid}, not uid {required_uid}"
            ),
            SendError::Send(e) => write!(f, "cannot send: {e}"),
            SendError::Timeout => write!(f, "timed out after {SEND_TIMEOUT:?}"),
        }
    }
}

/// Send `listen_fd` and `state_file_name` to the handoff socket at `socket_path`, if the
/// process listening there runs as `required_uid`. Never takes longer than `SEND_TIMEOUT`.
#[cfg(target_os = "linux")]
pub async fn send_listen_socket(
    socket_path: &Path,
    state_file_name: &str,
    listen_fd: BorrowedFd<'_>,
    required_uid: u32,
) -> Result<(), SendError> {
    match tokio::time::timeout(
        SEND_TIMEOUT,
        send_listen_socket_unbounded(socket_path, state_file_name, listen_fd, required_uid),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(SendError::Timeout),
    }
}

#[cfg(target_os = "linux")]
async fn send_listen_socket_unbounded(
    socket_path: &Path,
    state_file_name: &str,
    listen_fd: BorrowedFd<'_>,
    required_uid: u32,
) -> Result<(), SendError> {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    use std::io::IoSlice;
    use tokio::io::Interest;
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(socket_path)
        .await
        .map_err(SendError::Connect)?;
    // Anyone who can create the socket file could otherwise collect a socket that the kernel
    // NFS client trusts.
    let uid = stream
        .peer_cred()
        .map_err(SendError::PeerCredentials)?
        .uid();
    if uid != required_uid {
        return Err(SendError::PeerNotTrusted { uid, required_uid });
    }

    let name = state_file_name.as_bytes();
    let fds = [listen_fd.as_raw_fd()];
    // Through Tokio's readiness, so a full socket buffer waits instead of blocking a worker.
    let sent = stream
        .async_io(Interest::WRITABLE, || {
            sendmsg::<()>(
                stream.as_raw_fd(),
                &[IoSlice::new(name)],
                &[ControlMessage::ScmRights(&fds)],
                MsgFlags::MSG_NOSIGNAL,
                None,
            )
            .map_err(io::Error::from)
        })
        .await
        .map_err(SendError::Send)?;
    // The watchdog reads the name with one recvmsg, so the rest of it cannot follow later.
    if sent != name.len() {
        return Err(SendError::Send(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("sent {sent} of {} bytes of the state file name", name.len()),
        )));
    }
    Ok(())
}

/// What one check of the handoff socket file did.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckOutcome {
    /// There is no handoff socket file: no watchdog is receiving sockets.
    NoSocketFile,
    /// The watchdog behind the current socket file already has the socket.
    AlreadySent,
    /// The socket was handed over.
    Sent,
    /// The handoff failed; the next check tries again.
    Failed(FailureKind),
}

/// Identifies a socket file. The inode number alone does not: when a restarted watchdog
/// replaces the file, the new file can get the inode number of the old one, and a check every
/// CHECK_INTERVAL can miss the moment no file exists. The change time is set when the new file
/// is created, so it tells the two apart. It also changes when the watchdog sets the file's
/// mode just after creating it, which at most sends the socket to that watchdog twice.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SocketFileId {
    dev: u64,
    ino: u64,
    ctime: i64,
    ctime_nsec: i64,
}

/// Keeps the watchdog's copy of the listening socket current.
#[cfg(target_os = "linux")]
pub struct ListenSocketHandoff {
    socket_path: PathBuf,
    state_file_name: String,
    listen_fd: OwnedFd,
    required_uid: u32,
    /// The socket file the socket was last handed over on. The watchdog binds a new socket
    /// file every time it starts, so a different one means a watchdog that does not have the
    /// socket.
    sent_to: Option<SocketFileId>,
    /// Failures already logged above debug since the last successful handoff, so a watchdog
    /// that keeps failing does not log every check.
    reported: HashSet<FailureKind>,
}

#[cfg(target_os = "linux")]
impl ListenSocketHandoff {
    /// `required_uid` is the uid the receiving process must run as: `WATCHDOG_UID`, except in
    /// tests, which do not run as root.
    pub fn new(
        socket_path: PathBuf,
        state_file_name: String,
        listen_fd: OwnedFd,
        required_uid: u32,
    ) -> Self {
        Self {
            socket_path,
            state_file_name,
            listen_fd,
            required_uid,
            sent_to: None,
            reported: HashSet::new(),
        }
    }

    /// Check every `interval`, starting now. Runs until dropped.
    pub async fn run(&mut self, interval: Duration) {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            self.check().await;
        }
    }

    /// Hand the socket over if the handoff socket file is one it was not handed over on yet.
    pub async fn check(&mut self) -> CheckOutcome {
        use std::os::unix::fs::MetadataExt;

        // Do not use tokio::fs here: it runs each call on the blocking pool, whose threads stay
        // alive for 10 s after their last call, so a call every CHECK_INTERVAL would keep one
        // pool thread alive beside the worker threads for the proxy's whole life.
        let id = match std::fs::metadata(&self.socket_path) {
            Ok(metadata) => SocketFileId {
                dev: metadata.dev(),
                ino: metadata.ino(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec(),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // A file created later may reuse the inode number of the one that is gone, and
                // it is still a new watchdog.
                self.sent_to = None;
                return CheckOutcome::NoSocketFile;
            }
            Err(e) => {
                let kind = FailureKind::Stat(e.kind());
                self.log_failure(kind, &format!("cannot read the socket file: {e}"));
                return CheckOutcome::Failed(kind);
            }
        };
        if self.sent_to == Some(id) {
            return CheckOutcome::AlreadySent;
        }

        // If the file is replaced between the stat above and the connect, the socket reaches
        // the newer watchdog and is sent to it once more at the next check. A duplicate is
        // harmless: the watchdog replaces the copy it holds.
        match send_listen_socket(
            &self.socket_path,
            &self.state_file_name,
            self.listen_fd.as_fd(),
            self.required_uid,
        )
        .await
        {
            Ok(()) => {
                info!(
                    "Handed the listening socket of {} to the watchdog at {}",
                    self.state_file_name,
                    self.socket_path.display()
                );
                self.sent_to = Some(id);
                self.reported.clear();
                CheckOutcome::Sent
            }
            Err(e) => {
                let kind = e.kind();
                self.log_failure(kind, &e.to_string());
                CheckOutcome::Failed(kind)
            }
        }
    }

    fn log_failure(&mut self, kind: FailureKind, reason: &str) {
        let first = self.reported.insert(kind);
        let (name, path) = (&self.state_file_name, self.socket_path.display());
        if !first {
            debug!(
                "Cannot hand the listening socket of {name} to the watchdog at {path}: {reason}"
            );
        } else if kind == FailureKind::PeerNotTrusted {
            warn!("Not handing the listening socket of {name} to {path}: {reason}");
        } else {
            // Expected while the watchdog is stopped and its socket file is left behind.
            info!(
                "Cannot hand the listening socket of {name} to the watchdog at {path}: {reason}. \
                 Trying again every {CHECK_INTERVAL:?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_file_name_from_mount_helper_config_name() {
        assert_eq!(
            Some("fs-abc.mnt.20049".to_owned()),
            state_file_name(Path::new("stunnel-config.fs-abc.mnt.20049"))
        );
        assert_eq!(
            Some("fs-deadbeef.home.ec2-user.efs.20049".to_owned()),
            state_file_name(Path::new(
                "/var/run/efs/stunnel-config.fs-deadbeef.home.ec2-user.efs.20049"
            ))
        );
    }

    #[test]
    fn state_file_name_rejects_other_config_names() {
        for path in [
            "",
            "/",
            "/var/run/efs/",
            "efs-proxy.conf",
            "/var/run/efs/fs-abc.mnt.20049",
            "stunnel-config.",
            "stunnel-config.abc.mnt.20049",
            "stunnel-config.fs",
            "Stunnel-config.fs-abc.mnt.20049",
            "xstunnel-config.fs-abc.mnt.20049",
        ] {
            assert_eq!(None, state_file_name(Path::new(path)), "{path:?}");
        }
    }

    #[test]
    fn state_file_name_rejects_name_longer_than_watchdog_reads() {
        let longest = format!("fs-{}", "a".repeat(MAX_STATE_FILE_NAME_BYTES - 3));
        assert_eq!(
            Some(longest.clone()),
            state_file_name(Path::new(&format!("stunnel-config.{longest}")))
        );
        let too_long = format!("{longest}a");
        assert_eq!(
            None,
            state_file_name(Path::new(&format!("stunnel-config.{too_long}")))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn state_file_name_rejects_non_utf8() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(OsStr::from_bytes(b"stunnel-config.fs-\xff.mnt.20049"));
        assert_eq!(None, state_file_name(path));
    }

    #[test]
    fn handoff_socket_is_next_to_config_file() {
        assert_eq!(
            PathBuf::from("/var/run/efs/watchdog-listen-sockets.sock"),
            handoff_socket_path(Path::new("/var/run/efs/stunnel-config.fs-abc.mnt.20049"))
        );
        assert_eq!(
            PathBuf::from("watchdog-listen-sockets.sock"),
            handoff_socket_path(Path::new("stunnel-config.fs-abc.mnt.20049"))
        );
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::super::*;
        use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
        use std::io::IoSliceMut;
        use std::os::fd::{FromRawFd, RawFd};
        use std::os::unix::net::UnixListener;
        use tempfile::TempDir;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const NAME: &str = "fs-abc.mnt.20049";

        fn current_uid() -> u32 {
            // SAFETY: geteuid has no preconditions and cannot fail.
            unsafe { libc::geteuid() }
        }

        /// A watchdog stand-in: the handoff socket bound in `dir`, non-blocking so a test can
        /// tell that nothing was sent.
        fn bind_receiver(dir: &TempDir) -> UnixListener {
            let receiver = UnixListener::bind(dir.path().join(HANDOFF_SOCKET_NAME)).unwrap();
            receiver.set_nonblocking(true).unwrap();
            receiver
        }

        /// Accept one queued handoff and return the name and descriptors it carried. The
        /// sender has already finished, so the blocking reads return at once.
        fn receive(receiver: &UnixListener) -> (String, Vec<OwnedFd>) {
            let (conn, _) = receiver.accept().unwrap();
            conn.set_nonblocking(false).unwrap();
            let mut buf = [0u8; MAX_STATE_FILE_NAME_BYTES];
            let mut cmsg = nix::cmsg_space!([RawFd; 2]);
            let mut iov = [IoSliceMut::new(&mut buf)];
            let msg = recvmsg::<()>(
                conn.as_raw_fd(),
                &mut iov,
                Some(&mut cmsg),
                MsgFlags::MSG_CMSG_CLOEXEC,
            )
            .unwrap();
            assert!(!msg
                .flags
                .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC));
            let len = msg.bytes;
            let mut fds = Vec::new();
            for c in msg.cmsgs() {
                if let ControlMessageOwned::ScmRights(raw) = c {
                    for fd in raw {
                        // SAFETY: the descriptor was just received and nothing else owns it.
                        fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
                    }
                }
            }
            (String::from_utf8(buf[..len].to_vec()).unwrap(), fds)
        }

        fn nothing_queued(receiver: &UnixListener) -> bool {
            matches!(receiver.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        }

        async fn proxy_listener() -> TcpListener {
            TcpListener::bind("127.0.0.1:0").await.unwrap()
        }

        fn handoff_for(dir: &TempDir, listener: &TcpListener, uid: u32) -> ListenSocketHandoff {
            ListenSocketHandoff::new(
                dir.path().join(HANDOFF_SOCKET_NAME),
                NAME.to_owned(),
                listener.as_fd().try_clone_to_owned().unwrap(),
                uid,
            )
        }

        async fn assert_accepts(listener: &TcpListener) {
            let addr = listener.local_addr().unwrap();
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            client.write_all(b"x").await.unwrap();
            let mut buf = [0u8; 1];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(b"x", &buf);
        }

        #[test]
        fn check_starts_no_blocking_pool_thread() {
            let started_threads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = started_threads.clone();
            // A current-thread runtime has no worker threads, so every thread it starts is a
            // blocking pool thread.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .on_thread_start(move || {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                })
                .build()
                .unwrap();

            runtime.block_on(async {
                let dir = TempDir::new().unwrap();
                let listener = proxy_listener().await;
                let mut handoff = handoff_for(&dir, &listener, current_uid());
                assert_eq!(CheckOutcome::NoSocketFile, handoff.check().await);
                let receiver = bind_receiver(&dir);
                assert_eq!(CheckOutcome::Sent, handoff.check().await);
                assert_eq!(NAME, receive(&receiver).0);
                assert_eq!(CheckOutcome::AlreadySent, handoff.check().await);
            });

            assert_eq!(0, started_threads.load(std::sync::atomic::Ordering::SeqCst));
        }

        #[tokio::test]
        async fn sends_state_file_name_and_listening_socket() {
            let dir = TempDir::new().unwrap();
            let receiver = bind_receiver(&dir);
            let listener = proxy_listener().await;
            let mut handoff = handoff_for(&dir, &listener, current_uid());

            assert_eq!(CheckOutcome::Sent, handoff.check().await);

            let (name, mut fds) = receive(&receiver);
            assert_eq!(NAME, name);
            assert_eq!(1, fds.len());
            let received = std::net::TcpListener::from(fds.pop().unwrap());
            assert_eq!(
                listener.local_addr().unwrap(),
                received.local_addr().unwrap()
            );
            // The watchdog's copy is the same kernel socket, so closing it leaves the proxy
            // serving.
            drop(received);
            assert_accepts(&listener).await;
        }

        #[tokio::test]
        async fn sends_again_only_to_a_new_socket_file() {
            let dir = TempDir::new().unwrap();
            let receiver = bind_receiver(&dir);
            let listener = proxy_listener().await;
            let mut handoff = handoff_for(&dir, &listener, current_uid());

            assert_eq!(CheckOutcome::Sent, handoff.check().await);
            assert_eq!(NAME, receive(&receiver).0);
            assert_eq!(CheckOutcome::AlreadySent, handoff.check().await);
            assert_eq!(CheckOutcome::AlreadySent, handoff.check().await);
            assert!(nothing_queued(&receiver));

            // A restarted watchdog binds a new socket file. Keep the old receiver open, as the
            // replaced file's inode is then not free for the new one to reuse.
            std::fs::remove_file(dir.path().join(HANDOFF_SOCKET_NAME)).unwrap();
            let restarted = bind_receiver(&dir);
            assert_eq!(CheckOutcome::Sent, handoff.check().await);
            let (name, fds) = receive(&restarted);
            assert_eq!(NAME, name);
            assert_eq!(1, fds.len());
            assert_eq!(CheckOutcome::AlreadySent, handoff.check().await);
            assert!(nothing_queued(&restarted));
            assert!(nothing_queued(&receiver));
        }

        #[tokio::test]
        async fn sends_again_to_a_watchdog_restarted_between_two_checks() {
            let dir = TempDir::new().unwrap();
            let receiver = bind_receiver(&dir);
            let listener = proxy_listener().await;
            let mut handoff = handoff_for(&dir, &listener, current_uid());
            assert_eq!(CheckOutcome::Sent, handoff.check().await);
            assert_eq!(NAME, receive(&receiver).0);

            // The watchdog exits and a new one replaces the socket file between two checks,
            // so no check sees the file missing. The new file may get the old inode number;
            // a test cannot make the file system reuse it, so that case rests on SocketFileId
            // including the change time.
            drop(receiver);
            std::fs::remove_file(dir.path().join(HANDOFF_SOCKET_NAME)).unwrap();
            // Longer than the coarse clock tick that file times are taken from.
            std::thread::sleep(std::time::Duration::from_millis(50));
            let restarted = bind_receiver(&dir);

            assert_eq!(CheckOutcome::Sent, handoff.check().await);
            assert_eq!(NAME, receive(&restarted).0);
        }

        #[tokio::test]
        async fn does_nothing_without_socket_file() {
            let dir = TempDir::new().unwrap();
            let listener = proxy_listener().await;
            let mut handoff = handoff_for(&dir, &listener, current_uid());
            assert_eq!(CheckOutcome::NoSocketFile, handoff.check().await);
            assert!(!dir.path().join(HANDOFF_SOCKET_NAME).exists());
        }

        #[tokio::test]
        async fn retries_when_watchdog_is_not_listening() {
            let dir = TempDir::new().unwrap();
            // A watchdog that stopped leaves its socket file behind.
            drop(bind_receiver(&dir));
            let listener = proxy_listener().await;
            let mut handoff = handoff_for(&dir, &listener, current_uid());
            let refused =
                CheckOutcome::Failed(FailureKind::Connect(io::ErrorKind::ConnectionRefused));
            assert_eq!(refused, handoff.check().await);
            assert_eq!(refused, handoff.check().await);

            std::fs::remove_file(dir.path().join(HANDOFF_SOCKET_NAME)).unwrap();
            let receiver = bind_receiver(&dir);
            assert_eq!(CheckOutcome::Sent, handoff.check().await);
            assert_eq!(NAME, receive(&receiver).0);
        }

        #[tokio::test]
        async fn does_not_send_to_untrusted_peer() {
            let dir = TempDir::new().unwrap();
            let receiver = bind_receiver(&dir);
            let listener = proxy_listener().await;
            let mut handoff = handoff_for(&dir, &listener, current_uid().wrapping_add(1));

            assert_eq!(
                CheckOutcome::Failed(FailureKind::PeerNotTrusted),
                handoff.check().await
            );
            let (name, fds) = receive(&receiver);
            assert_eq!("", name);
            assert!(fds.is_empty());
        }

        #[tokio::test]
        async fn spawned_task_sends_and_stops_on_cancel() {
            let dir = TempDir::new().unwrap();
            let receiver = bind_receiver(&dir);
            let listener = proxy_listener().await;
            let config_path = dir.path().join(format!("stunnel-config.{NAME}"));
            let cancel = CancellationToken::new();

            let task = spawn(&config_path, &listener, cancel.clone()).unwrap();
            // The first check runs at once and connects. It sends only when the test runs as
            // root, since the real task requires a root peer.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let (conn, _) = loop {
                match receiver.accept() {
                    Ok(accepted) => break accepted,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(tokio::time::Instant::now() < deadline, "no handoff");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            drop(conn);

            cancel.cancel();
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("task did not stop")
                .unwrap();
        }

        #[tokio::test]
        async fn spawn_does_nothing_for_other_config_names() {
            let dir = TempDir::new().unwrap();
            let _receiver = bind_receiver(&dir);
            let listener = proxy_listener().await;
            let config_path = dir.path().join("efs-proxy.conf");
            assert!(spawn(&config_path, &listener, CancellationToken::new()).is_none());
        }
    }
}
