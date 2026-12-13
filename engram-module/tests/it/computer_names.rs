use super::*;
use std::time::Duration;
use tokio::time::{sleep, Instant};

const OLD_WORKER_LOG: &str = "PUT /device-name returned 404";

#[test]
fn older_worker_name_put_404_logs_once_without_failing_start() {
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
            daemon.write_startup_settings(
                json!({"workerUrl": proxy.url().replace("127.0.0.1", "localhost")}),
            );

            // Both starts should retry because the 404 did not leave a success marker.
            let mut module = module;
            let mut consumer = consumer;
            for _ in 0..2 {
                drop(consumer);
                // The supervisor appends to the same stderr capture on restart.
                let before_restart =
                    std::fs::read_to_string(daemon.temp_dir.join("module-logs/engram.stderr.log"))
                        .unwrap()
                        .matches(OLD_WORKER_LOG)
                        .count();
                let log = support::ModuleLog::default();
                let route;
                (module, consumer, route) =
                    support::crash_and_restart_engram_route_with_log(&daemon, module, Some(&log))
                        .await;
                let matching_logs = || {
                    log.lines()
                        .into_iter()
                        .filter(|line| line.contains(OLD_WORKER_LOG))
                        .count()
                        .saturating_sub(before_restart)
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
                assert_eq!(matching_logs(), 1);
                assert_eq!(
                    proxy
                        .take_requests()
                        .iter()
                        .filter(|request| request.method == "PUT"
                            && request.path.ends_with("/device-name"))
                        .count(),
                    1
                );
            }
        });
}
