//! Lower priority for the threads that work for a backup.
//!
//! A backup reads and compresses gigabytes on a computer somebody is working
//! on. A thread lowered here uses the whole processor while nobody else wants
//! it, and gives way as soon as somebody does. engram-module forbids unsafe
//! code, so the platform calls live here.
//!
//! Each system also has a stronger step (`BACKGROUND` on macOS, background mode
//! on Windows, the idle classes on Linux). None is used: they also hold back
//! the disk or stop the thread altogether, and a backup could take hours.
//!
//! On Linux an unprivileged thread can't raise its priority again. So only lower
//! a thread that ends with the backup, never one that goes back to a pool. The
//! same goes for threads it starts: they inherit its priority on Linux, and must
//! end with the backup too.

use std::cell::Cell;
use std::io;
use std::marker::PhantomData;

thread_local! {
    static WORKS_FOR_BACKUP: Cell<bool> = const { Cell::new(false) };
}

/// Lower the calling thread for the rest of its life. After an error it still
/// counts as a backup's thread, and runs at whatever priority it has.
pub fn lower_current_thread() -> io::Result<()> {
    WORKS_FOR_BACKUP.set(true);
    system::lower()
}

/// Whether the calling thread was lowered. A thread it starts to share its work
/// needs lowering too: only Linux passes the priority on.
pub fn works_for_backup() -> bool {
    WORKS_FOR_BACKUP.get()
}

/// Gives the calling thread its normal priority back while it holds a lock that
/// more urgent threads wait for, because they then wait for this thread. On
/// Windows a lowered thread can go without the processor for seconds while a
/// program keeps every core busy.
///
/// Take it before the lock and drop it after. It does nothing on a thread that
/// was never lowered. It does nothing on Linux either, which has no way back;
/// there a lowered thread keeps a small share of a busy core.
#[must_use]
pub struct NormalWhileLocked {
    raised: bool,
    /// The priority belongs to this thread, so the guard must stay on it.
    _thread: PhantomData<*const ()>,
}

pub fn normal_while_locked() -> NormalWhileLocked {
    // While raised, the thread doesn't count as lowered, so a second guard
    // inside the first leaves the priority alone.
    let raised = system::CAN_RAISE && WORKS_FOR_BACKUP.replace(false);
    if raised {
        // It only waits longer if this fails.
        let _ = system::raise();
    }
    NormalWhileLocked {
        raised,
        _thread: PhantomData,
    }
}

impl Drop for NormalWhileLocked {
    fn drop(&mut self) {
        if self.raised {
            // This worked before on this thread.
            let _ = lower_current_thread();
        }
    }
}

/// Whether the system itself runs the calling thread at the lower priority.
#[cfg(any(test, feature = "test-support"))]
pub fn system_says_lowered() -> bool {
    system::is_lowered()
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod system {
    use std::ffi::{c_int, c_uint};
    use std::io;

    // From <sys/qos.h>.
    const QOS_CLASS_UTILITY: c_uint = 0x11;
    const QOS_CLASS_DEFAULT: c_uint = 0x15;

    unsafe extern "C" {
        fn pthread_set_qos_class_self_np(class: c_uint, relative_priority: c_int) -> c_int;
        #[cfg(any(test, feature = "test-support"))]
        fn qos_class_self() -> c_uint;
    }

    pub(super) const CAN_RAISE: bool = true;

    fn set(class: c_uint) -> io::Result<()> {
        // SAFETY: The call takes plain numbers and changes only this thread.
        match unsafe { pthread_set_qos_class_self_np(class, 0) } {
            0 => Ok(()),
            code => Err(io::Error::from_raw_os_error(code)),
        }
    }

    pub(super) fn lower() -> io::Result<()> {
        set(QOS_CLASS_UTILITY)
    }

    pub(super) fn raise() -> io::Result<()> {
        set(QOS_CLASS_DEFAULT)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn is_lowered() -> bool {
        // SAFETY: The call only reads this thread's class.
        unsafe { qos_class_self() == QOS_CLASS_UTILITY }
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod system {
    use std::io;

    /// Beside a busy program, a thread at nice 10 gets about a tenth of what a
    /// normal thread gets. Nearer to 19 it would barely run at all, and a thread
    /// that waits for a lock it holds would wait as long.
    const NICE: libc::c_int = 10;
    // From <linux/ioprio.h>: the last level of the best-effort class.
    const IOPRIO_WHO_PROCESS: libc::c_long = 1;
    const THIS_THREAD: libc::c_long = 0;
    const IOPRIO_CLASS_BEST_EFFORT: libc::c_long = 2;
    const IOPRIO: libc::c_long = (IOPRIO_CLASS_BEST_EFFORT << 13) | 7;

    pub(super) const CAN_RAISE: bool = false;

    fn nice() -> libc::c_int {
        // SAFETY: The call only reads. Zero names the calling thread, not its
        // process: Linux keeps a nice value for each thread.
        unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) }
    }

    pub(super) fn lower() -> io::Result<()> {
        // Whoever started the daemon may have set a higher nice value, and going
        // back down from it isn't allowed.
        if nice() < NICE {
            // SAFETY: The call takes plain numbers. Zero names this thread.
            if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, NICE) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: The call takes plain numbers.
        let set = unsafe {
            libc::syscall(
                libc::SYS_ioprio_set,
                IOPRIO_WHO_PROCESS,
                THIS_THREAD,
                IOPRIO,
            )
        };
        if set != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn raise() -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn is_lowered() -> bool {
        // SAFETY: The call only reads.
        let ioprio =
            unsafe { libc::syscall(libc::SYS_ioprio_get, IOPRIO_WHO_PROCESS, THIS_THREAD) };
        nice() == NICE && ioprio == IOPRIO
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod system {
    use std::io;
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY, THREAD_PRIORITY_BELOW_NORMAL,
        THREAD_PRIORITY_NORMAL,
    };

    pub(super) const CAN_RAISE: bool = true;

    fn set(priority: THREAD_PRIORITY) -> io::Result<()> {
        // SAFETY: GetCurrentThread returns a constant that always names the
        // calling thread and needs no closing.
        if unsafe { SetThreadPriority(GetCurrentThread(), priority) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn lower() -> io::Result<()> {
        set(THREAD_PRIORITY_BELOW_NORMAL)
    }

    pub(super) fn raise() -> io::Result<()> {
        set(THREAD_PRIORITY_NORMAL)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn is_lowered() -> bool {
        use windows_sys::Win32::System::Threading::GetThreadPriority;
        // SAFETY: As above; the call only reads.
        unsafe { GetThreadPriority(GetCurrentThread()) == THREAD_PRIORITY_BELOW_NORMAL }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod system {
    use std::io;

    pub(super) const CAN_RAISE: bool = false;

    pub(super) fn lower() -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn raise() -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn is_lowered() -> bool {
        false
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux", windows)))]
mod tests {
    use super::*;

    fn on_a_new_thread<T: Send>(work: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| scope.spawn(work).join().unwrap())
    }

    #[test]
    fn a_lowered_thread_has_the_lower_priority_and_no_other_thread_has() {
        on_a_new_thread(|| {
            assert!(!works_for_backup() && !system_says_lowered());
            lower_current_thread().unwrap();
            assert!(works_for_backup() && system_says_lowered());
            // Upload lanes lower themselves although Linux has already done it.
            lower_current_thread().unwrap();
            assert!(system_says_lowered());
        });
        assert!(!works_for_backup() && !system_says_lowered());
        on_a_new_thread(|| assert!(!works_for_backup() && !system_says_lowered()));
    }

    #[test]
    fn a_lowered_thread_is_normal_while_it_holds_a_lock_where_the_system_allows() {
        on_a_new_thread(|| {
            lower_current_thread().unwrap();
            let guard = normal_while_locked();
            assert_eq!(system_says_lowered(), cfg!(target_os = "linux"));
            drop(normal_while_locked());
            assert_eq!(system_says_lowered(), cfg!(target_os = "linux"));
            drop(guard);
            assert!(works_for_backup() && system_says_lowered());
        });
    }

    #[test]
    fn a_thread_that_was_never_lowered_keeps_its_priority_through_a_lock() {
        on_a_new_thread(|| {
            drop(normal_while_locked());
            assert!(!works_for_backup() && !system_says_lowered());
        });
    }
}
