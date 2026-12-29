//! Two computers that run with the same entry in the account, because one of
//! them started from a copy of the other one's disk.

use super::*;
use crate::{
    cloud_v2::{rpc, rpc_error},
    launch_nonce_e2e::start_stub_entorhinal,
    project_files::{enumeration, Daemon, HARNESS},
};
use std::path::PathBuf;

const JOIN: &str = "engram.backup_join";
const QUESTION: &str = "Give this computer an entry of its own in your backups? Another computer uses the same one, after a copied disk or a restored copy. Uploaded backups stay; 1 backup not yet uploaded is deleted.";
/// A conversation that was on the disk when it was copied.
const COMMON: &str = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a";
/// One that somebody began on a copy, before that had an entry of its own.
const BEGUN_ON_COPY: &str = "7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b";

struct Twin {
    daemon: Daemon,
    /// It answers which folder to back up, as long as it lives.
    _projects: Box<dyn std::any::Any + Send>,
    app: (TcpStream, (u16, u32)),
    corr: u64,
}

fn data(home: &Path) -> PathBuf {
    home.join("data/cortexkit/engram")
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

impl Twin {
    async fn new(daemon: Daemon) -> Self {
        let project = daemon.home.join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join(".engram"), "notes.txt\n").unwrap();
        std::fs::write(project.join("notes.txt"), "nothing yet").unwrap();
        let projects = start_stub_entorhinal(&daemon.connection, enumeration(&project)).await;
        let app = daemon.desktop().await;
        Self {
            daemon,
            _projects: Box::new(projects),
            app,
            corr: 5_000,
        }
    }

    async fn restart(&mut self) {
        self.stop().await;
        self.daemon.set_enabled(true).await;
        self.app = self.daemon.desktop().await;
    }

    async fn stop(&self) {
        let mut consumer = support::connect_consumer(&self.daemon.connection).await;
        let deadline = Instant::now() + Duration::from_secs(60);
        self.daemon.stop().await;
        // The catalog keeps installed modules even after shutdown. The supervisor
        // reports disabled and not live once it has reaped the child.
        for corr in 1.. {
            let reply =
                support::control_rpc(&mut consumer, corr, json!({"op":"supervisor.list"})).await;
            assert_eq!(
                reply.header.ty,
                FrameType::Response,
                "supervisor.list: {}",
                String::from_utf8_lossy(&reply.body)
            );
            let body: Value = serde_json::from_slice(&reply.body).unwrap();
            let status = body["modules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|module| module["module_id"] == "engram")
                .unwrap_or_else(|| panic!("engram not in supervisor.list: {body}"));
            assert!(Instant::now() < deadline, "Engram did not stop: {status}");
            if status["state"].as_str() == Some("disabled")
                && status["live"].as_bool() == Some(false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.corr += 1;
        rpc(&mut self.app.0, self.app.1, self.corr, method, params).await["result"].take()
    }

    async fn refused(&mut self, method: &str, params: Value) -> Value {
        self.corr += 1;
        rpc_error(&mut self.app.0, self.app.1, self.corr, method, params).await
    }

    async fn overview_until(&mut self, wanted: impl Fn(&Value) -> bool) -> Value {
        wait_overview(&mut self.app.0, self.app.1, &mut self.corr, wanted).await
    }

    fn write(&self, text: &str) {
        std::fs::write(self.daemon.home.join("project/notes.txt"), text).unwrap();
    }

    /// The device this computer is in the account, as its state file says.
    fn device(&self) -> String {
        let state = std::fs::read(data(&self.daemon.home).join("keystore.json")).unwrap();
        let state: Value = serde_json::from_slice(&state).unwrap();
        family::hex(&crate::cloud_v2::bytes::<16>(&state, "device_pseudonym"))
    }

    fn keys(&self) -> Vec<u8> {
        self.daemon.vault.state().items["keys"].value.clone()
    }

    /// Everything that a question without a yes must leave as it is.
    fn setup(&self) -> (Value, Vec<u8>) {
        let state = std::fs::read(data(&self.daemon.home).join("keystore.json")).unwrap();
        let mut state: Value = serde_json::from_slice(&state).unwrap();
        // The check of the recovery copy after a start notes here what it saw.
        state["verified_recovery_copy"].take();
        (state, self.keys())
    }

    async fn begin(&mut self, conversation: &str) {
        let params = json!({"sessionRef":conversation});
        self.call("session.register", params).await;
    }

    /// Write to a conversation. The code if it is refused.
    async fn say(&mut self, conversation: &str, text: &str) -> Result<(), String> {
        self.corr += 1;
        let bytes = family::hex(text.as_bytes());
        let params = json!({"sessionRef":conversation, "walBytes":bytes});
        let (ty, reply) = call(
            &mut self.app.0,
            self.app.1,
            self.corr,
            "session.admit",
            params,
        )
        .await;
        if ty == FrameType::Response {
            Ok(())
        } else {
            Err(reply["code"].as_str().unwrap().to_owned())
        }
    }

    /// Wait until the first record of a conversation is in the cloud.
    async fn uploaded(&mut self, conversation: &str) {
        let deadline = Instant::now() + WAIT;
        loop {
            let params = json!({"sessionRef":conversation});
            let status = self.call("session.status", params).await;
            if status["sessions"][0]["tokenLastSeq"].as_u64() >= Some(1) {
                return;
            }
            assert!(Instant::now() < deadline, "not uploaded: {status}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn say_until(
        &mut self,
        conversation: &str,
        text: &str,
        wanted: impl Fn(&Result<(), String>) -> bool,
    ) {
        let deadline = Instant::now() + WAIT;
        loop {
            let said = self.say(conversation, text).await;
            if wanted(&said) {
                return;
            }
            assert!(Instant::now() < deadline, "{text:?} stays {said:?}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

#[test]
fn a_copied_computer_gets_an_entry_of_its_own_on_the_real_local_worker() {
    if support::run_as_ckdev_test_with_env([("SUBC_TEST_OPERATOR_APP_HARNESS", HARNESS)]) {
        return;
    }
    let _kdf = support::kdf();
    let _serial = cloud_v2::serial();
    let Some(runtime) = cloud_v2::required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let client = worker.client_for_account([0xcb; 16]).unwrap();
    let (url, jwt) = (
        worker.base_url().to_owned(),
        client.account_jwt().to_owned(),
    );
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(two_computers(&url, &jwt));
}

async fn two_computers(url: &str, jwt: &str) {
    let approve = "approve\n".repeat(16);
    let mut original = Twin::new(Daemon::start_with(url, &approve, |_| {}).await).await;
    original.begin(COMMON).await;
    original.say(COMMON, "before").await.unwrap();
    let enrolled = original
        .call(
            "engram.enroll",
            json!({"workerUrl":url, "accountJwt":jwt, "quotaBytes":1_u64 << 30}),
        )
        .await;
    support::assert_vault_enrolled(&json!({"result": enrolled}));
    original.write("first");
    let first = original.call("backup.run", json!({"accountJwt":jwt})).await;
    assert_eq!(first["published"], true, "{first}");
    original.uploaded(COMMON).await;

    original.stop().await;
    let source = data(&original.daemon.home);
    let items = original.daemon.vault.state().items.clone();
    // This copy runs while the original is off, so the cloud lets it write
    // conversations as if it was the original. It is also in the place where
    // the original would be if that was put back from its own copy: the newest
    // backup will be one that it doesn't know.
    let second_copy = Daemon::start_with(url, &approve, |home| copy_tree(&source, &data(home)));
    let second_copy = second_copy.await;
    second_copy.vault.state().items.clone_from(&items);
    let mut second_copy = Twin::new(second_copy).await;
    // Its vault had nothing yet when Engram started there.
    second_copy
        .overview_until(|view| view["state"] == "up_to_date")
        .await;
    second_copy.begin(BEGUN_ON_COPY).await;
    second_copy
        .say_until(BEGUN_ON_COPY, "only on the copy", Result::is_ok)
        .await;

    let script = format!("decline\nhang\n{approve}");
    let copy = Daemon::start_with(url, &script, |home| copy_tree(&source, &data(home))).await;
    copy.vault.state().items = items;
    original.daemon.set_enabled(true).await;
    original.app = original.daemon.desktop().await;
    let mut copy = Twin::new(copy).await;
    // The original was not enrolled at its first start. Its first scheduled
    // recovery check can therefore finish only after this restart. Snapshot
    // the setup after that write, not while the person declines the join.
    tokio::time::timeout(Duration::from_secs(60), async {
        while !original.setup().0["completed_recovery_check"]["at_ms"].is_u64() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the original completed its recovery check after restarting");
    let (shared, shared_setup) = (original.device(), original.setup());
    assert_eq!(copy.device(), shared);
    copy.overview_until(|view| view["state"] == "up_to_date")
        .await;

    // The original goes on. The copy finds a backup that it didn't make.
    original.write("second");
    let second = original.call("backup.run", json!({})).await;
    assert_eq!(second["published"], true, "{second}");
    for twin in [&mut second_copy, &mut copy] {
        twin.write("from a copy");
        let refused = twin.refused("backup.run", json!({})).await;
        let code = refused["code"].as_str().unwrap();
        assert!(code.contains("equivocation"), "{refused}");
    }
    let shown = copy
        .overview_until(|view| view["setup"]["state"] == "copied")
        .await;
    assert_eq!(shown["state"], "failing", "{shown}");
    assert!(shown["sentence"]
        .as_str()
        .unwrap()
        .starts_with("Another computer is backing up as this one."));
    // The refused run made no backup. This one waits here for its upload. The
    // copy's own entry, which the person is asked about next, can't upload it.
    let waiting = copy.call("backup.run", json!({"stageOnly":true})).await;
    assert_eq!(waiting["published"], false, "{waiting}");
    let staged_at_ms: i64 = rusqlite::Connection::open_with_flags(
        data(&copy.daemon.home).join("store.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
    .query_row(
        "SELECT created_at * 1000 FROM generations WHERE device_seq = ?1",
        [waiting["generation"].as_i64().unwrap()],
        |row| row.get(0),
    )
    .unwrap();
    let before = copy.setup();

    // The person says no.
    let declined = copy.call(JOIN, json!({"requestKey":"no"})).await;
    assert_eq!(
        declined["setup"],
        json!({"state":"copied", "reason":"declined", "requestKey":"no",
            "waitingBackups":{"count":1,"newestAtMs":staged_at_ms}})
    );
    assert_eq!(copy.setup(), before);
    let asked = support::prompt_events(&copy.daemon.home.join("operator.events"));
    let asked = asked.last().unwrap().to_string();
    assert!(asked.contains(QUESTION), "{asked}");

    // The daemon asks nothing for 30 seconds after a no.
    let soon = copy.call(JOIN, json!({"requestKey":"soon"})).await;
    assert_eq!(soon["setup"]["reason"], "declined", "{soon}");
    tokio::time::sleep(Duration::from_secs(31)).await;

    // The app goes away while the question is open.
    let (mut stream, route) = copy.daemon.desktop().await;
    let press = tokio::spawn(async move {
        let params = json!({"requestKey":"gone"});
        call(&mut stream, route, 9_000, JOIN, params).await
    });
    let open = copy
        .overview_until(|view| view["setup"]["state"] == "waiting_for_person")
        .await;
    assert_eq!(open["setup"]["onlyHere"], true, "{open}");
    assert!(open["setup"].get("waitingFor").is_none(), "{open}");
    press.abort();
    assert!(press.await.unwrap_err().is_cancelled());
    let gone = copy
        .overview_until(|view| view["setup"]["state"] == "copied")
        .await;
    assert_eq!(gone["setup"]["reason"], "interrupted", "{gone}");
    assert_eq!(copy.setup(), before);
    assert_eq!(original.setup(), shared_setup);

    // The person agrees, and Engram stops before the new entry is there.
    let agreed = copy.call(JOIN, json!({"requestKey":"yes"})).await;
    assert_eq!(agreed["setup"]["state"], "setting_up", "{agreed}");
    copy.restart().await;
    let back = copy
        .overview_until(|view| view["state"] == "up_to_date")
        .await;
    assert_eq!(back["setup"], json!({"state":"on"}));
    let own = copy.device();
    assert_ne!(own, shared);

    // Two computers can show this at the same time, and an entry for one of
    // them changes nothing for the other: the backup that stopped it is still
    // the newest one of the shared entry.
    let shown = second_copy
        .overview_until(|view| view["setup"]["state"] == "copied")
        .await;
    assert_eq!(shown["state"], "failing", "{shown}");
    let refused = second_copy.refused("backup.run", json!({})).await;
    let code = refused["code"].as_str().unwrap();
    assert!(code.contains("equivocation"), "{refused}");
    second_copy.call(JOIN, json!({"requestKey":"yes"})).await;
    second_copy
        .overview_until(|view| view["state"] == "up_to_date")
        .await;
    assert!(![own, shared.clone()].contains(&second_copy.device()));

    // Each has a series of its own now, and nothing of the original changed.
    original.write("third");
    let third = original.call("backup.run", json!({})).await;
    assert_eq!(third["published"], true, "{third}");
    assert_eq!(
        third["generation"].as_u64().unwrap(),
        second["generation"].as_u64().unwrap() + 1
    );
    assert_eq!(original.device(), shared);
    assert_eq!(original.keys(), shared_setup.1);
    copy.write("a series of its own");
    let next = copy.call("backup.run", json!({})).await;
    assert_eq!(next["published"], true, "{next}");
    assert_eq!(next["generation"], 2, "its first backup came by itself");
    let shown = original
        .overview_until(|view| view["state"] == "up_to_date")
        .await;
    assert_eq!(shown["setup"], json!({"state":"on"}));

    // The uploaded backups can be restored from here, too.
    let target = copy.daemon.home.join("restored");
    let restore = json!({
        "device":shared, "generation":first["generation"], "targetRoot":target, "confirm":true,
    });
    copy.call("restore.run", restore).await;
    let mut files: Vec<_> = std::fs::read_dir(&target)
        .unwrap()
        .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect();
    files.sort();
    assert_eq!(files, ["first", "notes.txt\n"]);

    // With its old identity, the copy let go of the conversations. So the
    // original doesn't have to wait minutes until it can write again, and the
    // copy keeps the one that began there.
    original.say_until(COMMON, "original", Result::is_ok).await;
    second_copy
        .say_until(BEGUN_ON_COPY, "still on the copy", Result::is_ok)
        .await;

    // The original has the other conversation open, so no copy takes it over.
    copy.say_until(COMMON, "copy", |said| {
        assert!(said.is_err(), "two computers write one conversation");
        said.as_ref()
            .is_err_and(|code| code == "lease_held_elsewhere")
    })
    .await;
    original
        .say_until(COMMON, "original again", Result::is_ok)
        .await;
}
