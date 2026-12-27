use std::io;
use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::{ChildExt, CommandExt};
use std::process::{Child, Command};
use std::time::{Duration, Instant};
use std::{ptr, slice, thread};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR, WAIT_TIMEOUT};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
    JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, ResumeThread, WaitForSingleObject, CREATE_SUSPENDED,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

#[cfg(test)]
mod tests;

pub(crate) struct Job(OwnedHandle);

impl Job {
    pub(crate) fn spawn(command: &mut Command) -> io::Result<(Self, Child)> {
        // An unnamed, non-inheritable job stays private to this harness. Closing
        // it also cleans up descendants if the test process is killed.
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(unsafe { OwnedHandle::from_raw_handle(job) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                ptr::from_ref(&limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }

        // Even a launcher such as the Wrangler cmd shim must join the job
        // before it can create any processes of its own.
        let mut child = command.creation_flags(CREATE_SUSPENDED).spawn()?;
        let setup =
            if unsafe { AssignProcessToJobObject(job.0.as_raw_handle(), child.as_raw_handle()) }
                == 0
            {
                Err(io::Error::last_os_error())
            } else {
                match unsafe { ResumeThread(child.main_thread_handle().as_raw_handle()) } {
                    1 => Ok(()),
                    u32::MAX => Err(io::Error::last_os_error()),
                    _ => Err(io::Error::other("unexpected suspended thread count")),
                }
            };
        if let Err(error) = setup {
            drop(job);
            // Assignment may have failed, in which case closing the job did
            // not terminate the still-suspended child.
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok((job, child))
    }

    pub(crate) fn shutdown(&self) {
        // Only this spawn and its descendants are in the job. The kill-on-close
        // limit still applies if explicit termination fails.
        if unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) } != 0 {
            // Wait for descendants too, so a restart doesn't race the previous
            // listener or leave the persistence directory open during cleanup.
            let deadline = Instant::now() + Duration::from_secs(3);
            while !self.is_empty() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    fn is_empty(&self) -> bool {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let ok = unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                ptr::from_mut(&mut accounting).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        };
        ok != 0 && accounting.ActiveProcesses == 0
    }

    pub(crate) fn listener(&self, port: u16) -> Option<Listener> {
        let pid = listener_pid(port)?;
        // Query only the PID attributed to the endpoint, with no rights to
        // modify it. The handle binds the checks to one process instance.
        let process = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if process.is_null() {
            return None;
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        let mut member = 0;
        if unsafe { IsProcessInJob(process.as_raw_handle(), self.0.as_raw_handle(), &mut member) }
            == 0
            || member == 0
        {
            return None;
        }
        let listener = Listener { process, pid, port };
        listener.still_listening().then_some(listener)
    }
}

pub(crate) struct Listener {
    process: OwnedHandle,
    pid: u32,
    port: u16,
}

impl Listener {
    pub(crate) fn still_listening(&self) -> bool {
        // Read the table again with the process handle held: a stale first
        // snapshot (or a PID reused before OpenProcess) isn't enough evidence.
        listener_pid(self.port) == Some(self.pid)
            && unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } == WAIT_TIMEOUT
    }
}

fn listener_pid(port: u16) -> Option<u32> {
    let v4 = TcpTable::read(AF_INET)?;
    // Both Win32 row types are C structs of integers/byte arrays aligned to u32.
    let rows =
        unsafe { v4.rows::<MIB_TCPROW_OWNER_PID>(offset_of!(MIB_TCPTABLE_OWNER_PID, table)) }?;
    let mut pid = None;
    for row in rows
        .iter()
        .filter(|row| u16::from_be(row.dwLocalPort as u16) == port)
    {
        let address = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
        if address.is_unspecified() {
            return None;
        }
        if address == Ipv4Addr::LOCALHOST
            && (row.dwOwningPid == 0 || pid.replace(row.dwOwningPid).is_some())
        {
            return None;
        }
    }
    let pid = pid?;

    // A dual-stack wildcard or mapped IPv6 listener can also answer IPv4.
    // The table doesn't report IPV6_V6ONLY, so reject ambiguous matches.
    let v6 = TcpTable::read(AF_INET6)?;
    let rows =
        unsafe { v6.rows::<MIB_TCP6ROW_OWNER_PID>(offset_of!(MIB_TCP6TABLE_OWNER_PID, table)) }?;
    if rows.iter().any(|row| {
        let address = Ipv6Addr::from(row.ucLocalAddr);
        u16::from_be(row.dwLocalPort as u16) == port
            && (address.is_unspecified() || address.to_ipv4_mapped() == Some(Ipv4Addr::LOCALHOST))
    }) {
        return None;
    }
    Some(pid)
}

struct TcpTable {
    words: Vec<u32>,
    bytes: usize,
}

impl TcpTable {
    fn read(family: u16) -> Option<Self> {
        let mut words = Vec::<u32>::new();
        let mut bytes = 0;
        // The size can grow between queries as other sockets open. Retry a
        // bounded number of times, never treating a partial table as evidence.
        for _ in 0..4 {
            words.resize((bytes as usize).div_ceil(size_of::<u32>()), 0);
            let buffer = if words.is_empty() {
                ptr::null_mut()
            } else {
                words.as_mut_ptr().cast()
            };
            match unsafe {
                GetExtendedTcpTable(
                    buffer,
                    &mut bytes,
                    0,
                    u32::from(family),
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            } {
                NO_ERROR if bytes as usize <= words.len() * size_of::<u32>() => {
                    return Some(Self {
                        words,
                        bytes: bytes as usize,
                    });
                }
                ERROR_INSUFFICIENT_BUFFER => {}
                _ => return None,
            }
        }
        None
    }

    // The caller must select the Win32 row type and offset for this table's
    // family. Rows must be aligned to at most u32 and valid for all bit patterns.
    unsafe fn rows<T>(&self, offset: usize) -> Option<&[T]> {
        let available = self.bytes.checked_sub(offset)?;
        let count = *self.words.first()? as usize;
        if count > available / size_of::<T>() {
            return None;
        }
        let first = unsafe { self.words.as_ptr().cast::<u8>().add(offset).cast::<T>() };
        Some(unsafe { slice::from_raw_parts(first, count) })
    }
}
