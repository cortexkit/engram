use std::io;
use std::os::windows::io::{AsRawSocket, BorrowedSocket};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Networking::WinSock::{
    SocketPriorityHintVeryLow, WSAGetLastError, WSAIoctl, PRIORITY_STATUS, SIO_PRIORITY_HINT,
};

pub fn set_background(socket: BorrowedSocket<'_>) -> io::Result<()> {
    let mut bytes = 0;
    // This IOCTL selects outbound LEDBAT when issued before connect. It has no
    // output in setter mode. SAFETY: a live socket, valid input and byte count,
    // and no overlapped operation can outlive these arguments.
    let result = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as _,
            SIO_PRIORITY_HINT,
            std::ptr::from_ref(&SocketPriorityHintVeryLow).cast(),
            std::mem::size_of_val(&SocketPriorityHintVeryLow) as u32,
            null_mut(),
            0,
            &mut bytes,
            null_mut(),
            None,
        )
    };
    check(result)
}

pub fn sender_priority(socket: BorrowedSocket<'_>) -> io::Result<i32> {
    const UNTOUCHED: i32 = -1;
    let mut status = PRIORITY_STATUS {
        Sender: UNTOUCHED,
        Receiver: UNTOUCHED,
    };
    let mut bytes = 0;
    // The same IOCTL queries sender/receiver status after connect when given
    // no input. SAFETY: live socket, output buffers of the indicated size,
    // and no overlapped operation can outlive them.
    let result = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as _,
            SIO_PRIORITY_HINT,
            null(),
            0,
            std::ptr::from_mut(&mut status).cast(),
            std::mem::size_of_val(&status) as u32,
            &mut bytes,
            null_mut(),
            None,
        )
    };
    check(result)?;
    // Windows Server 2022 writes both fields but reports zero bytes. Detect
    // a reply by whether it replaced the sentinels, not by the byte count.
    if status.Sender != UNTOUCHED && status.Receiver != UNTOUCHED {
        Ok(status.Sender)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the Winsock priority query returned {bytes} bytes, expected {}; sender {}, receiver {}",
                std::mem::size_of_val(&status),
                status.Sender,
                status.Receiver,
            ),
        ))
    }
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        // SAFETY: the error is read on the same thread as WSAIoctl.
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    }
}
