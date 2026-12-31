use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::net::TcpSocket;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub(super) type Registration = Option<linux::Registration>;
#[cfg(not(target_os = "linux"))]
pub(super) struct Registration;

pub(in crate::cloud) const FALLBACK_LANES: usize = 2;

pub(super) struct Priority {
    unavailable: AtomicBool,
    #[cfg(target_os = "linux")]
    linux: linux::Pacing,
}

impl Priority {
    pub(super) fn start() -> Arc<Self> {
        let priority = Arc::new(Self {
            unavailable: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            linux: linux::Pacing::shared(),
        });
        // Check before the coordinator admits its first batch, not after all
        // the lanes have already started sending on a system without support.
        let mut tested = false;
        for socket in [TcpSocket::new_v4(), TcpSocket::new_v6()]
            .into_iter()
            .flatten()
        {
            tested = true;
            if let Err(error) = socket.set_zero_linger().and_then(|()| set(&socket)) {
                priority.refused(&error);
                break;
            }
        }
        if !tested {
            priority.refused(&io::Error::other("could not open a TCP socket"));
        }
        #[cfg(target_os = "linux")]
        linux::Pacing::sample_while_running(&priority);
        priority
    }

    pub(super) fn unavailable(&self) -> bool {
        self.unavailable.load(Ordering::Acquire)
    }

    pub(super) fn refused(&self, error: &io::Error) {
        if !self.unavailable.swap(true, Ordering::AcqRel) {
            tracing::warn!(error = %error, "the system did not let uploads give way to other traffic; using fewer parallel uploads");
        }
    }

    pub(super) fn prepare(self: &Arc<Self>, socket: &TcpSocket) -> Registration {
        #[cfg(target_os = "linux")]
        {
            if self.unavailable() {
                return None;
            }
            match self.linux.register(socket, self) {
                Ok(registration) => Some(registration),
                Err(error) => {
                    self.refused(&error);
                    None
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            if !self.unavailable() {
                if let Err(error) = set(socket) {
                    self.refused(&error);
                }
            }
            Registration
        }
    }
}

#[cfg(target_os = "linux")]
use linux::probe as set;

#[cfg(target_os = "macos")]
fn set(socket: &TcpSocket) -> io::Result<()> {
    use std::os::fd::AsFd;
    engram_module::upload_socket::set_background(socket.as_fd())
}

#[cfg(windows)]
fn set(socket: &TcpSocket) -> io::Result<()> {
    use std::os::windows::io::AsSocket;
    engram_module::upload_socket::set_background(socket.as_socket())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn set(_: &TcpSocket) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
