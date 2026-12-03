use std::time::Duration;

use reqwest::blocking::{Client, ClientBuilder};

use super::{CloudTarget, CLOUD_REQUEST_TIMEOUT_MS};

pub(super) fn client_builder() -> ClientBuilder {
    engram_module::install_tls_provider();
    Client::builder()
}

impl CloudTarget {
    pub(super) fn client(&self) -> Client {
        self.client
            .get_or_init(|| {
                client_builder()
                    // Bound connection and pool checkout independently of the
                    // request timeout so a stalled connection cannot block publish.
                    .connect_timeout(Duration::from_secs(20))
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
