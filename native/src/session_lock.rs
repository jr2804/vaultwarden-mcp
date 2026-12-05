//! Cross-process single-flight lock around Vaultwarden token acquisition.
//!
//! Vaultwarden rate-limits `/identity/connect/token` per client IP — a
//! governor limiter with a burst of 10 requests per 60 seconds by default
//! (`LOGIN_RATELIMIT_MAX_BURST` / `LOGIN_RATELIMIT_SECONDS`). Agent runtimes
//! that start one MCP server per profile or session therefore produce a login
//! stampede: the burst is exhausted, the server answers `429 Too many login
//! requests`, and the MCP server fails to start at all.
//!
//! This module provides an advisory file lock so that only one process
//! performs the login while the others wait for it and then reuse the session
//! cache the winner wrote. The lock is held for the cheap critical section
//! only (login + first sync); the per-process vault sync stays outside.
//!
//! `flock(2)` is used directly through a local `extern "C"` declaration to
//! avoid adding a dependency. The kernel releases the lock when the file
//! descriptor closes, so a crashed process cannot leave a stale lock behind.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};

/// Default time to wait for the lock before giving up.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Poll interval while waiting for the lock.
const POLL_INTERVAL: Duration = Duration::from_millis(25);

#[cfg(unix)]
const LOCK_EX: i32 = 2;
#[cfg(unix)]
const LOCK_NB: i32 = 4;
#[cfg(unix)]
const LOCK_UN: i32 = 8;

#[cfg(unix)]
unsafe extern "C" {
    /// `flock(2)` — advisory whole-file lock. Returns 0 on success, -1 on
    /// failure with `errno` set (`EWOULDBLOCK` when `LOCK_NB` is used).
    fn flock(fd: i32, operation: i32) -> i32;
}

/// An advisory lock over a lock file.
///
/// The lock is *not* re-entrant: never acquire it twice for the same account
/// within one call path. Two sessions for the same account inside a single
/// process serialize on it (separate descriptors conflict), which is
/// intentional — only one of them should hold a login at a time.
#[derive(Debug, Clone)]
pub struct SessionLock {
    path: Option<PathBuf>,
    timeout: Duration,
}

impl SessionLock {
    /// Create a lock named `name` inside `directory`.
    ///
    /// A `None` directory disables locking: there is no shared state to
    /// guard, so callers proceed without cross-process coordination.
    pub fn new(directory: Option<&Path>, name: &str, timeout: Duration) -> Self {
        let path = directory.map(|directory| directory.join(format!("{name}.lock")));
        Self { path, timeout }
    }

    /// Acquire the lock, waiting up to the configured timeout.
    ///
    /// Returns `Ok(None)` when locking is disabled or unsupported on this
    /// platform; callers then proceed uncoordinated.
    pub async fn acquire(&self) -> Result<Option<SessionLockGuard>> {
        let Some(path) = self.path.clone() else {
            return Ok(None);
        };
        let timeout = self.timeout;
        // `flock` blocks the thread: keep it off the async worker threads.
        tokio::task::spawn_blocking(move || acquire_blocking(&path, timeout))
            .await
            .context("session lock task failed")?
    }

    /// Path of the lock file, if locking is enabled.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

/// Holds the lock for as long as it lives; released on drop.
#[derive(Debug)]
pub struct SessionLockGuard {
    #[cfg(unix)]
    file: std::fs::File,
}

#[cfg(unix)]
impl Drop for SessionLockGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: the descriptor is open and owned by this guard; the lock is
        // released again when the descriptor closes either way.
        unsafe { flock(self.file.as_raw_fd(), LOCK_UN) };
    }
}

#[cfg(unix)]
fn acquire_blocking(path: &Path, timeout: Duration) -> Result<Option<SessionLockGuard>> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create lock directory {}", parent.display()))?;
    }
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("failed to open session lock file {}", path.display()))?;

    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: `file` owns a valid descriptor for the whole call and the
        // descriptor is not used concurrently.
        let locked = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } == 0;
        if locked {
            return Ok(Some(SessionLockGuard { file }));
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "timed out after {}s waiting for the session lock at {}",
                timeout.as_secs(),
                path.display()
            ));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(not(unix))]
fn acquire_blocking(path: &Path, _timeout: Duration) -> Result<Option<SessionLockGuard>> {
    tracing::warn!(
        "session locking is not supported on this platform; concurrent processes will log in independently ({})",
        path.display()
    );
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_without_directory_is_disabled() {
        let lock = SessionLock::new(None, "account", Duration::from_secs(1));
        assert!(lock.path().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn second_acquire_blocks_until_the_first_releases() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("account.lock");
        let guard = acquire_blocking(&path, Duration::from_secs(1)).expect("first acquire");
        assert!(guard.is_some());
        // The same process, a second descriptor: `flock` conflicts.
        let second = acquire_blocking(&path, Duration::from_millis(50));
        assert!(second.is_err(), "second acquire must time out while held");
        drop(guard);
        // Released: the next acquire succeeds.
        let third = acquire_blocking(&path, Duration::from_millis(500));
        assert!(third.is_ok());
    }
}
