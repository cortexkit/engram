//! Shared startup helpers for the daemon and standalone clients.

/// Select the daemon's TLS provider when a client is built outside `main`.
pub fn install_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
