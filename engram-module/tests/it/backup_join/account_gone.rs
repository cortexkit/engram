//! The person deletes their account or their backups, and starts again.

use super::family::{hex, join, start, Computer, ACCOUNT};
use super::*;
use crate::backup_enable::backup_account::AccountService;
use engram_worker_harness::V2Credential;

const NEW_ACCOUNT: [u8; 16] = [0x6c; 16];
const GONE: &str = "The backup account of this computer was deleted, and its cloud backups with it. Turn on backup to start again.";
const CONVERSATION: &str = "7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c";

/// Forwards to a Worker that the test can exchange for another one. An account
/// that is deleted and cleaned up looks like one on a Worker that never saw it,
/// without waiting two days for the cleanup.
pub(super) async fn switchable(upstream: Arc<Mutex<String>>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let address = upstream
                .lock()
                .unwrap()
                .trim_start_matches("http://")
                .to_owned();
            tokio::spawn(async move {
                if let Ok(mut server) = TcpStream::connect(&address).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                }
            });
        }
    });
    url
}

/// Write to the conversation. Returns how many records it has now.
async fn say(computer: &mut Computer, text: &str) -> Value {
    let record = json!({"sessionRef":CONVERSATION, "walBytes":hex(text.as_bytes())});
    let start = Instant::now();
    loop {
        let (ty, reply) = computer.try_call("session.admit", record.clone()).await;
        if ty == FrameType::Response {
            return reply["result"]["admittedWalSeq"].clone();
        }
        assert!(
            // The second one if this is how the computer learns about its account.
            ["lease_acquiring", "gateway_refused"].contains(&reply["code"].as_str().unwrap())
                && start.elapsed() < Duration::from_secs(30),
            "{} can't write its conversation: {reply}",
            computer.name
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[test]
fn every_computer_starts_again_after_the_account_was_deleted_on_the_real_local_worker() {
    if !support::run_as_ckdev_test() {
        start_again_in(NEW_ACCOUNT);
    }
}

#[test]
fn every_computer_gets_into_a_new_backup_of_the_same_account_on_the_real_local_worker() {
    if !support::run_as_ckdev_test() {
        start_again_in(ACCOUNT);
    }
}

/// Laptop finds out only after Desk has started again if the account is the same
/// one, and before that if it is another one.
fn start_again_in(new_account: [u8; 16]) {
    let same = new_account == ACCOUNT;
    let _kdf = support::kdf();
    let _worker = cloud_v2::serial();
    let Some(wrangler) = cloud_v2::required_runtime() else {
        return;
    };
    let old_cloud = WorkerHarness::start(wrangler.clone(), &[]).expect("the old cloud");
    let new_cloud = WorkerHarness::start_with_credit(wrangler, &[]).expect("the new cloud");
    let jwt = old_cloud
        .client_for_account(ACCOUNT)
        .unwrap()
        .account_jwt()
        .to_owned();
    let new_id = engram_core::ulid::encode(new_account);
    let credit =
        json!({"mode":"prepaid","state":"ok","since_ms":null,"delete_after_ms":null,"version":1});
    let rules = new_cloud
        .client_for_account(new_account)
        .unwrap()
        .post_v2(
            new_account,
            "test-usage",
            &json!({"op":"stub","path":"/__stub/rules","body":{"account":new_id,"credit":credit}}),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(rules.status, 200, "{rules:?}");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();
    runtime.block_on(async {
        let upstream = Arc::new(Mutex::new(old_cloud.base_url()));
        let url = switchable(Arc::clone(&upstream)).await;
        let [mut a, mut b, _c] = start(&url, &jwt).await;
        join(&mut b, &mut a, "laptop").await;
        let old = [a.pseudonym(), b.pseudonym()];
        b.call("session.register", json!({"sessionRef":CONVERSATION}))
            .await;
        say(&mut b, "before").await;

        // The person deletes the account and signs up again, or deletes only the
        // backups in it.
        *upstream.lock().unwrap() = new_cloud.base_url();
        let service = AccountService::start(new_id, "read".into(), vec!["enable".into()]).await;
        for computer in [&mut a, &mut b] {
            let before = computer.keystore();
            computer.sign_in(new_account);
            {
                let mut vault = computer.daemon.vault.state();
                let tokens = vault.backup_tokens.as_mut().unwrap();
                tokens.read = "read".into();
                tokens.enable = "enable".into();
            }
            computer.daemon.use_dev_account(&service.url);
            if same && computer.name == "Laptop" {
                continue;
            }
            computer.restart().await;
            let view = computer
                .overview_until(|view| {
                    view["code"] == "account_gone" && view["setup"].get("checking").is_none()
                })
                .await;
            assert_eq!(view["state"], "failing", "{view}");
            assert_eq!(view["sentence"], GONE);
            assert_eq!(view["setup"]["state"], "off", "{view}");
            assert!(view["setup"].get("reason").is_none(), "{view}");
            let refused = computer.refused("backup.list", json!({})).await;
            assert_eq!(refused["code"], "cloud_purged", "{refused}");
            assert_eq!(computer.keystore(), before, "only remembered");
        }
        say(&mut b, "while the account is gone").await;

        // Desk starts the backup of the new account.
        let enable = json!({"requestKey":"again", "quotaBytes":5_000_000_000_u64});
        let (ty, started) = a.app("engram.backup_enable", enable).await;
        assert_eq!(ty, FrameType::Response, "{started}");
        assert_eq!(
            started["result"]["setup"]["state"], "setting_up",
            "{started}"
        );
        let on = a
            .overview_until(|view| {
                assert_ne!(view["setup"]["state"], "failed", "{view}");
                view["setup"]["state"] == "on" && view["lastBackupAt"].is_u64()
            })
            .await;
        assert_eq!(on["state"], "up_to_date", "{on}");
        assert_eq!(service.exchanges(), 1, "one yes is enough");

        // Laptop uses it.
        service.has_a_backup();
        b.restart().await;
        let (code, state) = if same {
            ("publish_device_not_enrolled", "removed")
        } else {
            ("account_gone", "needs_approval")
        };
        b.overview_until(|view| {
            view["code"] == code
                && view["setup"]["state"] == state
                && view["setup"]["computers"][0]["state"] == "ready"
        })
        .await;
        join(&mut b, &mut a, "back").await;

        for (computer, old) in [(&mut a, old[0]), (&mut b, old[1])] {
            let keystore = computer.keystore();
            let account: [u8; 16] = cloud_v2::bytes(&keystore, "account_id");
            assert_eq!(account, new_account);
            assert_ne!(computer.pseudonym(), old);
            {
                let vault = computer.daemon.vault.state();
                assert!(vault.items.contains_key("earlier-keys"));
                assert!(!vault.items.contains_key("backup-setup"));
            }
            let text = format!("{}, again", computer.name);
            let run = computer.write_and_back_up(&text).await;
            assert_eq!(run["published"], true, "{run}");
            let own = computer.pseudonym();
            let generation = run["generation"].as_u64().unwrap();
            assert_eq!(computer.restored_notes(own, generation).await, text);
        }
        assert_eq!(say(&mut b, "after").await, 3, "nothing is lost");
    });
}
