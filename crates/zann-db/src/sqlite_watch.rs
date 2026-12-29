//! One-shot kernel notifications, independent per reader. No background poll,
//! timestamps, SQLite file parsing or application-specific writer hooks.
use super::*;
use sqlx_core::{connection::Connection, pool::PoolConnection};
use std::io;

// SQLx awaits the SQLite handle after BEGIN IMMEDIATE succeeds and before
// returning a Transaction. Cancelling the worker in that gap leaves no RAII
// transaction to roll back. Never recycle a connection with that reservation.
struct WatchConnection(PoolConnection<Sqlite>);
impl Drop for WatchConnection {
    fn drop(&mut self) {
        if self.0.is_in_transaction() {
            self.0.close_on_drop();
        }
    }
}

/// A notification means "recheck the transactional journal", never "committed".
/// Discard this watch after any event or error, including queue overflow.
pub struct SqliteChangeWatch(platform::Watch);

impl SqliteChangeWatch {
    pub async fn arm(db: &ExistingSqliteDatabase) -> Result<Self, sqlx_core::Error> {
        verify_file_identity(&db.location, &db.file_identity)?;
        let watch = platform::Watch::new(db)?;
        // A WAL write can signal before COMMIT. Wait out any such writer,
        // then release the reservation before reading or decrypting a page.
        // Subsequent writes are covered by the newly armed watch.
        let mut connection = WatchConnection(db.pool.acquire().await?);
        connection
            .0
            .begin_with("BEGIN IMMEDIATE")
            .await?
            .rollback()
            .await?;
        verify_file_identity(&db.location, &db.file_identity)?;
        Ok(Self(watch))
    }

    /// Wait for a kernel signal without consuming it. A foreground reader
    /// can independently test readiness before trusting its cached snapshot.
    #[cfg(unix)]
    pub async fn wait(&self) -> io::Result<()> {
        use tokio::io::{unix::AsyncFd, Interest};
        // SAFETY: the borrowed descriptor belongs to this watch and remains
        // open and unchanged until the registration drops, including on abort.
        let fd = unsafe { AsyncFd::register_with_interest(self.0.signal(), Interest::READABLE)? };
        let _ready = fd.readable().await?;
        Ok(())
    }

    #[cfg(windows)]
    pub async fn wait(&self) -> io::Result<()> {
        self.0.wait().await
    }

    pub fn changed(&self) -> io::Result<bool> {
        self.0.changed()
    }
}

#[cfg(unix)]
fn wal_path(db: &ExistingSqliteDatabase) -> PathBuf {
    let mut path = db.location.path().as_os_str().to_owned();
    path.push("-wal");
    path.into()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform {
    use super::*;
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use rustix::fd::OwnedFd;
    use rustix::fs::inotify::{add_watch, init, CreateFlags, WatchFlags as F};

    pub(super) struct Watch(OwnedFd);

    impl Watch {
        pub(super) fn new(db: &ExistingSqliteDatabase) -> io::Result<Self> {
            let fd = init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
            let path = db.location.path();
            let moved = F::MOVE_SELF | F::DELETE_SELF | F::DONT_FOLLOW;
            let writes = moved | F::ATTRIB | F::MODIFY;
            add_watch(&fd, path, writes)?;
            add_watch(&fd, wal_path(db), writes)?;
            let dir = path.parent().expect("validated file");
            let flags = moved | F::ATTRIB | F::CREATE | F::DELETE | F::MOVED_FROM | F::MOVED_TO;
            add_watch(&fd, dir, flags)?;
            #[cfg(target_os = "linux")]
            for dir in dir.ancestors().skip(1) {
                add_watch(&fd, dir, moved)?;
            }
            Ok(Self(fd))
        }

        pub(super) fn signal(&self) -> rustix::fd::BorrowedFd<'_> {
            rustix::fd::AsFd::as_fd(&self.0)
        }

        pub(super) fn changed(&self) -> io::Result<bool> {
            let mut fds = [PollFd::new(&self.0, PollFlags::IN)];
            Ok(poll(&mut fds, Some(&Timespec::default()))? != 0)
        }
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
mod platform {
    use super::*;
    use rustix::event::{kqueue::*, Timespec};
    use rustix::fd::{AsRawFd, OwnedFd};
    use rustix::io::{fcntl_setfd, FdFlags};
    use std::fs::File;
    use std::sync::Arc;

    pub(super) struct Watch {
        // Drop the queue before any descriptor registered with it.
        queue: OwnedFd,
        _database: Arc<FileIdentity>,
        _files: Vec<File>,
    }

    impl Watch {
        pub(super) fn new(db: &ExistingSqliteDatabase) -> io::Result<Self> {
            use VnodeEvents as V;
            let moved = V::DELETE | V::RENAME | V::REVOKE;
            let writes = moved | V::WRITE | V::EXTEND | V::ATTRIBUTES | V::LINK;
            let register = |file: &File, flags| {
                Event::new(
                    EventFilter::Vnode {
                        vnode: file.as_raw_fd(),
                        flags,
                    },
                    EventFlags::ADD,
                    std::ptr::null_mut(),
                )
            };
            use rustix::fs::{open, Mode, OFlags};
            let wal = open(
                wal_path(db),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let mut files = vec![File::from(wal)];
            let mut changes = vec![
                register(db.file_identity.as_file(), writes),
                register(&files[0], writes),
            ];
            for (i, dir) in db.location.path().ancestors().skip(1).enumerate() {
                let file = File::open(dir)?;
                changes.push(register(&file, if i == 0 { writes } else { moved }));
                files.push(file);
            }
            let queue = kqueue()?;
            fcntl_setfd(&queue, FdFlags::CLOEXEC)?;
            // SAFETY: all descriptors are owned by Watch for the queue's
            // entire lifetime. No udata pointers or returned events are used.
            unsafe { kevent_timespec(&queue, &changes, &mut [] as &mut [Event], None)? };
            Ok(Self {
                queue,
                _database: db.file_identity.clone(),
                _files: files,
            })
        }

        pub(super) fn signal(&self) -> rustix::fd::BorrowedFd<'_> {
            rustix::fd::AsFd::as_fd(&self.queue)
        }

        pub(super) fn changed(&self) -> io::Result<bool> {
            let mut events = [std::mem::MaybeUninit::<Event>::uninit()];
            // SAFETY: no registration changes. All watched descriptors are live.
            let (ready, _) = unsafe {
                kevent_timespec(
                    &self.queue,
                    &[],
                    &mut events[..],
                    Some(&Timespec::default()),
                )?
            };
            Ok(!ready.is_empty())
        }
    }
}

#[cfg(windows)]
#[path = "sqlite_watch/windows.rs"]
mod platform;

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx_core::transaction::TransactionManager;

    #[tokio::test]
    async fn interrupted_watch_reservation_cannot_reenter_pool() -> Result<(), sqlx_core::Error> {
        let dir = tempfile::tempdir()?;
        let pool = connect_sqlite_path_with_max(&dir.path().join("watch.sqlite"), 1).await?;
        {
            let mut connection = WatchConnection(pool.acquire().await?);
            // Reproduce the state after BEGIN, before a Transaction owns it.
            sqlx_sqlite::SqliteTransactionManager::begin(
                &mut connection.0,
                Some("BEGIN IMMEDIATE".into()),
            )
            .await?;
            assert!(connection.0.is_in_transaction());
        }
        pool.begin_with("BEGIN IMMEDIATE").await?.rollback().await?;
        Ok(())
    }
}
