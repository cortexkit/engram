//! Shared cause registry and startup helpers for the daemon and standalone clients.

#![cfg_attr(not(test), deny(clippy::print_stderr, clippy::print_stdout))]

pub mod causes;
pub mod upload_socket;

/// Select the daemon's TLS provider when a client is built outside `main`.
pub fn install_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
