//! Safe wrappers for the socket options used by the upload transport.
#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "the pacing socket options have no safe bindings"
)]
mod linux;
#[cfg(target_os = "macos")]
#[allow(
    unsafe_code,
    reason = "the system background class has no safe binding"
)]
mod macos;
#[cfg(windows)]
#[allow(unsafe_code, reason = "the Winsock priority IOCTL has no safe binding")]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(windows)]
pub use windows::*;
