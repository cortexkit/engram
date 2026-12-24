use rustls::{crypto::aws_lc_rs, ClientConfig};

pub(crate) const CERTIFICATE_UNVERIFIED_CODE: &str = "cloud_certificate_unverified";
pub(crate) const CERTIFICATE_UNVERIFIED_MESSAGE: &str =
    "Backup and Restore can't verify the server's certificate. A company network or an antivirus \
     program may be inspecting the connection.";

pub(crate) fn certificate_refusal() -> (String, String) {
    (
        CERTIFICATE_UNVERIFIED_CODE.into(),
        CERTIFICATE_UNVERIFIED_MESSAGE.into(),
    )
}

pub(crate) fn client_config() -> ClientConfig {
    let mut config = cortexkit_tls::client_config(aws_lc_rs::default_provider().into())
        .expect("AWS-LC and the built-in roots must support TLS");
    // Reqwest normally sets the TLS application protocol (ALPN) itself, but
    // takes preconfigured TLS as-is. Its HTTP/2 feature is not enabled here.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}
