//! The account service's client behind a proxy, in a child process with the proxy in
//! its environment.

use super::super::{flow::account_failure, vault};
use super::*;
use crate::https::test_proxy::*;

const CHILDREN: &str = "backup_enable::account::proxy_tests";

#[test]
fn the_account_service_is_asked_through_the_proxy() {
    let server = server();
    let proxy = proxy_to(server.address);
    let url = proxy.proxy_url("http");
    let test = format!("{CHILDREN}::asks_the_account_service");
    run_child(&test, server.address, &[("HTTPS_PROXY", &url)]);
    let connect = format!("CONNECT {SERVER}:{} HTTP/1.1\r\n", server.address.port());
    let [asked] = &proxy.requests()[..] else {
        panic!("{:?}", proxy.requests());
    };
    assert!(asked.starts_with(&connect), "{asked}");
    let [got] = &server.requests()[..] else {
        panic!("{:?}", server.requests());
    };
    assert!(got.starts_with(&format!("GET {ENABLE_PATH} HTTP/1.1\r\n")));
}

#[tokio::test]
#[ignore = "runs in a child process with a proxy"]
async fn asks_the_account_service() {
    let client = Client::new(server_url()).unwrap();
    let eligibility = client.eligibility(&vault::test_token()).await.unwrap();
    assert!(eligibility.refusal.is_none());
}

#[test]
fn turning_backup_on_names_the_proxys_fault() {
    let test = format!("{CHILDREN}::says_whose_fault_it_was");
    let server = server();
    let run = |url: &str, fault: ProxyFault| {
        let variables = [("HTTPS_PROXY", url), (EXPECTED_CODE, fault.code())];
        run_child(&test, server.address, &variables);
    };
    let away = format!("http://{NAME}:{PASSWORD}@{}", nobody());
    run(&away, ProxyFault::Unreachable);
    for (status, fault) in [
        ("403 Forbidden", ProxyFault::Refused),
        ("407 Proxy Authentication Required", ProxyFault::SignIn),
    ] {
        run(&refusing_proxy(status).proxy_url("http"), fault);
    }
    assert_eq!(server.requests(), [""; 0]);
}

#[test]
#[ignore = "runs in a child process with a proxy"]
fn says_whose_fault_it_was() {
    let code = std::env::var(EXPECTED_CODE).unwrap();
    let log = crate::test_support::captured_log(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let error = runtime.block_on(async {
            let client = Client::new(server_url()).unwrap();
            client.eligibility(&vault::test_token()).await.err()
        });
        let fault = ProxyFault::from_code(&code).unwrap();
        assert_eq!(error, Some(Error::Proxy(fault)));
        assert_eq!(account_failure(error.unwrap()).reason, Some(fault.code()));
    });
    assert!(log.iter().any(|line| line.contains(&code)), "{log:?}");
    log.iter().for_each(|line| assert_no_sign_in(line));
}
