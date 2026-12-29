use super::*;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::{
    Foundation::*, Storage::FileSystem::*, System::Threading::WaitForSingleObject,
};

pub(super) struct Watch(usize);

impl Watch {
    pub(super) fn new(db: &ExistingSqliteDatabase) -> io::Result<Self> {
        let dir = db.location.path().parent().expect("validated file");
        let path: Vec<_> = dir.as_os_str().encode_wide().chain([0]).collect();
        let flags = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_LAST_WRITE
            | FILE_NOTIFY_CHANGE_SIZE
            | FILE_NOTIFY_CHANGE_ATTRIBUTES;
        // SAFETY: path is terminated and lives through the call.
        let handle = unsafe { FindFirstChangeNotificationW(path.as_ptr(), 0, flags) };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle as usize))
    }

    pub(super) fn changed(&self) -> io::Result<bool> {
        // SAFETY: this watch owns the handle until drop.
        match unsafe { WaitForSingleObject(self.0 as HANDLE, 0) } {
            WAIT_FAILED => Err(io::Error::last_os_error()),
            WAIT_TIMEOUT => Ok(false),
            _ => Ok(true),
        }
    }
}

impl Watch {
    pub(super) async fn wait(&self) -> io::Result<()> {
        use windows_sys::Win32::System::Threading::{
            RegisterWaitForSingleObject, INFINITE, WT_EXECUTEONLYONCE,
        };
        let signal = Box::new(tokio::sync::Notify::new());
        let mut handle = std::ptr::null_mut();
        // SAFETY: the watch outlives the registration and the boxed
        // notification stays at a stable address until callbacks drain.
        let ok = unsafe {
            RegisterWaitForSingleObject(
                &mut handle,
                self.0 as HANDLE,
                Some(notify),
                std::ptr::from_ref(&*signal).cast(),
                INFINITE,
                WT_EXECUTEONLYONCE,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let registration = Registration(handle as usize, std::mem::ManuallyDrop::new(signal));
        registration.1.notified().await;
        Ok(())
    }
}

unsafe extern "system" fn notify(context: *mut std::ffi::c_void, _: bool) {
    // SAFETY: the registration owns this allocation until unregister returns.
    unsafe { &*context.cast::<tokio::sync::Notify>() }.notify_one();
}

struct Registration(usize, std::mem::ManuallyDrop<Box<tokio::sync::Notify>>);

impl Drop for Registration {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Threading::UnregisterWaitEx;
        // SAFETY: INVALID_HANDLE_VALUE waits for any callback in progress.
        // Never free callback state if the OS failed to drain callbacks.
        unsafe {
            if UnregisterWaitEx(self.0 as HANDLE, INVALID_HANDLE_VALUE) != 0 {
                std::mem::ManuallyDrop::drop(&mut self.1);
            }
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: close the owned handle once.
        unsafe {
            FindCloseChangeNotification(self.0 as HANDLE);
        }
    }
}
