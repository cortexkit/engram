use super::*;
use std::time::Duration;
use tokio::time::{sleep, Instant};

const START_LOG: &str = "the module is starting";
const OLD_WORKER_LOG: &str = "the cloud does not support computer names yet";

#[test]
fn older_worker_name_put_404_is_logged_without_failing_start() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(runtime) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [0xD5; 16];
    let client = worker.client_for_account(account).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    proxy.set_fault(Some(Box::new(|request| {
        (request.method == "PUT" && request.path.ends_with("/device-name"))
            .then_some(ProxyFault::Status(404))
    })));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (daemon, module, mut consumer, route) = open_engram_route_with_storage().await;
            enroll_and_publish_for_recovery(
                &mut consumer,
                route,
                &daemon.temp_dir,
                &proxy.url(),
                client.account_jwt(),
            )
            .await;
            proxy.take_requests();
            daemon.use_dev_cloud(&proxy.url().replace("127.0.0.1", "localhost"));

            // Both starts should retry because the 404 did not leave a success marker.
            let mut module = module;
            let mut consumer = consumer;
            for _ in 0..2 {
                drop(consumer);
                let log = support::ModuleLog::new(&daemon.temp_dir);
                // Both runs of the module write to the same log, and the last
                // lines of a killed one can reach it after the kill.
                let starts = || {
                    let lines = log.lines();
                    let starts = lines.iter().filter(|line| line.contains(START_LOG)).count();
                    let last = lines.iter().rposition(|line| line.contains(START_LOG));
                    (starts, lines[last.map_or(0, |at| at + 1)..].to_vec())
                };
                let (before_restart, _) = starts();
                let route;
                (module, consumer, route) =
                    support::crash_and_restart_engram_route(&daemon, module).await;
                let matching_logs = || match starts() {
                    (count, lines) if count > before_restart => lines
                        .iter()
                        .filter(|line| line.contains(OLD_WORKER_LOG))
                        .count(),
                    _ => 0,
                };
                let deadline = Instant::now() + Duration::from_secs(10);
                while matching_logs() == 0 {
                    assert!(
                        Instant::now() < deadline,
                        "404 not logged: {:?}",
                        log.lines()
                    );
                    sleep(Duration::from_millis(20)).await;
                }
                let computers = rpc(&mut consumer, route, 60, "backup.computers", json!({})).await;
                assert_eq!(computers["result"]["items"].as_array().unwrap().len(), 1);
                // The first check of the recovery key sends the name as well, so
                // a start can try twice.
                assert!((1..=2).contains(&matching_logs()));
                let sent = proxy
                    .take_requests()
                    .iter()
                    .filter(|request| {
                        request.method == "PUT" && request.path.ends_with("/device-name")
                    })
                    .count();
                assert!((1..=2).contains(&sent), "{sent}");
            }
        });
}
