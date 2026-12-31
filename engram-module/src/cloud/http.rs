use std::time::Duration;

use reqwest::blocking::{Client, ClientBuilder};

use super::{
    read_reply, AttemptError, CloudError, CloudTarget, HttpReply, CLOUD_REQUEST_TIMEOUT_MS,
};
use crate::https::LocalFault;

mod upload;
mod upload_priority;
pub(super) use upload::UploadClient;

pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

pub(super) fn client_builder() -> ClientBuilder {
    Client::builder()
        .use_preconfigured_tls(crate::https::client_config())
        .proxy(crate::https::proxy())
}

pub(super) fn gateway_retry_detail(error: &CloudError) -> String {
    // A gateway body can echo credentials or other request data. Only its
    // status belongs in a transport retry log.
    error.http_status().map_or_else(
        || "gateway unavailable".into(),
        |status| format!("HTTP {status}"),
    )
}

/// A bad certificate or malformed request will fail the same way on each
/// attempt. A connection loss is different: the server may have received
/// the request, so let the caller use its retry or readback policy.
///
/// A fault of this computer's proxy or clock is a connection loss too, although the
/// server can't have received anything: the network may be another one soon, and
/// somebody may set the clock.
pub(super) fn classify_send_error_with_fault(
    error: reqwest::Error,
    observed_fault: &mut Option<LocalFault>,
) -> AttemptError {
    classify_error(&error, error.url(), error.is_builder(), observed_fault)
}

fn classify_error(
    error: &(dyn std::error::Error + 'static),
    url: Option<&reqwest::Url>,
    invalid_request: bool,
    observed_fault: &mut Option<LocalFault>,
) -> AttemptError {
    let mut chain = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        chain.push_str(": ");
        chain.push_str(&cause.to_string());
        source = cause.source();
    }
    // First, because the certificate of an `https://` proxy isn't the server's.
    if let Some(fault) = LocalFault::of(error) {
        *observed_fault = Some(fault);
        fault.log(url);
        AttemptError::Transport(fault.mark(&chain))
    } else if chain.contains("invalid peer certificate")
        || chain.contains("certificate verify failed")
    {
        AttemptError::Answered(CloudError::CertificateUnverified)
    } else if invalid_request {
        AttemptError::Answered(CloudError::Http(chain))
    } else {
        AttemptError::Transport(chain)
    }
}

pub(super) fn send_and_read_with_fault(
    request: reqwest::blocking::RequestBuilder,
    observed_fault: &mut Option<LocalFault>,
) -> Result<HttpReply, AttemptError> {
    *observed_fault = None;
    let response = request
        .send()
        .map_err(|error| classify_send_error_with_fault(error, observed_fault))?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response.bytes().map(|body| body.to_vec());
    read_reply(status, headers, body)
}

/// A separate pool for the requests that carry an upload's data.
pub(super) fn upload_client(cut: &tokio_util::sync::CancellationToken) -> UploadClient {
    UploadClient::new(cut)
}

impl CloudTarget {
    pub(super) fn client(&self) -> Client {
        self.client
            .get_or_init(|| {
                let builder = client_builder();
                // A 307 could forward the signed reset body even if the HTTP
                // client removed the restore bearer at a different origin.
                let builder = if engram_core::restore_preview::has_restore_type(&self.jwt) {
                    builder.redirect(reqwest::redirect::Policy::none())
                } else {
                    builder
                };
                builder
                    // Bound connection and pool checkout independently of the
                    // request timeout so a stalled connection cannot block publish.
                    .connect_timeout(CONNECT_TIMEOUT)
                    .timeout(Duration::from_millis(CLOUD_REQUEST_TIMEOUT_MS))
                    // A connection that disappears without a TCP close or reset
                    // (e.g. during host sleep) only fails at timeout. Reqwest
                    // drops it instead of letting the retry reuse it.
                    .pool_max_idle_per_host(crate::restore_runtime::source::CLOUD_OBJECT_READS)
                    .build()
                    .expect("TLS backend init")
            })
            .clone()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod line_measurement;
#[cfg(test)]
mod proxy_tests;
#[cfg(test)]
mod tls_tests;

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use rustls::{server::Acceptor, NamedGroup};

    use super::*;

    #[test]
    fn cloud_client_prefers_hybrid_tls_with_x25519_fallback() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut socket = super::super::accept_test_connection(&listener);
            let mut acceptor = Acceptor::default();
            loop {
                assert_ne!(acceptor.read_tls(&mut socket).unwrap(), 0);
                if let Some(accepted) = acceptor.accept().unwrap() {
                    return accepted.client_hello().named_groups().unwrap().to_vec();
                }
            }
        });

        // Inspect the production builder's ClientHello without trusting a test
        // certificate or depending on any external TLS endpoint.
        let client = client_builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        assert!(client.get(format!("https://{address}")).send().is_err());

        let groups = server.join().unwrap();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
        assert!(groups.contains(&NamedGroup::X25519));
    }
}
