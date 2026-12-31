use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

pub fn set_pacing_rate(fd: BorrowedFd<'_>, bytes_per_second: u32) -> io::Result<()> {
    // SAFETY: fd is borrowed from a live socket, and the Linux option takes a u32.
    let result = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MAX_PACING_RATE,
            std::ptr::from_ref(&bytes_per_second).cast(),
            std::mem::size_of_val(&bytes_per_second) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn pacing_rate(fd: BorrowedFd<'_>) -> io::Result<libc::c_ulong> {
    let mut rate: libc::c_ulong = 0;
    let mut len = std::mem::size_of_val(&rate) as libc::socklen_t;
    // SAFETY: fd is live, and len is the capacity of the writable buffer.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MAX_PACING_RATE,
            std::ptr::from_mut(&mut rate).cast(),
            &mut len,
        )
    };
    if result == 0 {
        Ok(rate)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub struct TcpInfo {
    pub established: bool,
    pub rtt_us: u32,
    pub unacked: u32,
    pub not_sent: Option<u32>,
    pub bytes_sent: Option<u64>,
    pub bytes_acked: Option<u64>,
    pub delivery_rate: Option<u64>,
}

pub fn tcp_info(fd: BorrowedFd<'_>) -> io::Result<TcpInfo> {
    // Glibc exposes only the older prefix of Linux's TCP_INFO structure.
    // The offsets come from the kernel's userspace API header linux/tcp.h.
    // Ask up through tcpi_bytes_sent; kernels returning a prefix still work.
    const BYTES_ACKED: usize = 120;
    const NOT_SENT_BYTES: usize = 144;
    const DELIVERY_RATE: usize = 160;
    const BYTES_SENT: usize = 200;
    let mut info = [0u8; BYTES_SENT + size_of::<u64>()];
    let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
    // SAFETY: fd is live, and len is the capacity of the writable buffer.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    let info = &info[..(len as usize).min(info.len())];
    let u32_at = |at| {
        info.get(at..at + 4)?
            .try_into()
            .ok()
            .map(u32::from_ne_bytes)
    };
    let u64_at = |at| {
        info.get(at..at + 8)?
            .try_into()
            .ok()
            .map(u64::from_ne_bytes)
    };
    let unsupported = || io::Error::from(io::ErrorKind::Unsupported);
    Ok(TcpInfo {
        // The TCP_ESTABLISHED state from Linux's tcp_states.h.
        established: info.get(std::mem::offset_of!(libc::tcp_info, tcpi_state)) == Some(&1),
        rtt_us: u32_at(std::mem::offset_of!(libc::tcp_info, tcpi_rtt)).ok_or_else(unsupported)?,
        unacked: u32_at(std::mem::offset_of!(libc::tcp_info, tcpi_unacked))
            .ok_or_else(unsupported)?,
        not_sent: u32_at(NOT_SENT_BYTES),
        bytes_sent: u64_at(BYTES_SENT),
        bytes_acked: u64_at(BYTES_ACKED),
        delivery_rate: u64_at(DELIVERY_RATE).filter(|rate| *rate > 0),
    })
}
