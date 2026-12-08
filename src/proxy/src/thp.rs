//! Opting efs-proxy out of transparent huge pages (THP).

use std::io;

/// Turns transparent huge pages off for this process with
/// `prctl(PR_SET_THP_DISABLE)`.
///
/// On a host with THP set to `always`, each jemalloc arena faults in whole
/// 2 MiB pages, so an idle proxy with one worker per CPU holds several MiB per
/// worker that it never uses. efs-proxy gains nothing from huge pages.
///
/// The flag covers the whole process but only faults that happen after it is
/// set, so call this before the Tokio runtime and its workers exist. It needs
/// no privilege.
#[cfg(target_os = "linux")]
pub fn disable_transparent_huge_pages() -> io::Result<()> {
    // SAFETY: PR_SET_THP_DISABLE only sets a flag on the calling process's mm;
    // the kernel rejects any non-zero arg3..arg5 with EINVAL.
    let rc = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Transparent huge pages are a Linux feature; elsewhere there is nothing to
/// turn off.
#[cfg(not(target_os = "linux"))]
pub fn disable_transparent_huge_pages() -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn thp_disabled() -> bool {
        // SAFETY: PR_GET_THP_DISABLE takes no pointers and only reads a flag.
        let rc = unsafe { libc::prctl(libc::PR_GET_THP_DISABLE, 0, 0, 0, 0) };
        assert!(
            rc >= 0,
            "PR_GET_THP_DISABLE failed: {}",
            io::Error::last_os_error()
        );
        rc == 1
    }

    #[test]
    fn test_disable_transparent_huge_pages_sets_process_flag() {
        disable_transparent_huge_pages().expect("PR_SET_THP_DISABLE failed");
        assert!(thp_disabled());
    }

    #[test]
    fn test_disable_transparent_huge_pages_covers_other_threads() {
        disable_transparent_huge_pages().expect("PR_SET_THP_DISABLE failed");
        let seen_by_new_thread = std::thread::spawn(thp_disabled).join().unwrap();
        assert!(seen_by_new_thread);
    }
}
