use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

// XNU's socket_private.h defines the system-initiated background class.
// Thread background policy is not the same socket traffic class.
const SO_TRAFFIC_CLASS: libc::c_int = 0x1086;
const SO_TC_BK_SYS: libc::c_int = 100;

pub fn set_background(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: fd is live and the option expects a pointer to a C int.
    let result = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_TRAFFIC_CLASS,
            std::ptr::from_ref(&SO_TC_BK_SYS).cast(),
            std::mem::size_of_val(&SO_TC_BK_SYS) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn traffic_class(fd: BorrowedFd<'_>) -> io::Result<i32> {
    let mut class = 0;
    let mut len = std::mem::size_of_val(&class) as libc::socklen_t;
    // SAFETY: fd is live, and len is the capacity of the writable buffer.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_TRAFFIC_CLASS,
            std::ptr::from_mut(&mut class).cast(),
            &mut len,
        )
    };
    if result == 0 {
        Ok(class)
    } else {
        Err(io::Error::last_os_error())
    }
}
