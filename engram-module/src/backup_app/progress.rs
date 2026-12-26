use serde::Serialize;
use serde_json::{json, Value};
use std::{collections::HashSet, sync::Mutex};
use tokio::sync::{broadcast, watch};

pub(crate) struct BackupActivity {
    current: Mutex<Option<Progress>>,
    changes: watch::Sender<u64>,
    transitions: broadcast::Sender<Transition>,
    /// Backups were paused or resumed, or an upload stopped for a pause. The
    /// scheduler listens, so that it goes on as soon as a pause is over.
    pub(crate) pause_changed: tokio::sync::Notify,
}

impl Default for BackupActivity {
    fn default() -> Self {
        Self {
            current: Mutex::default(),
            changes: watch::Sender::default(),
            transitions: broadcast::channel(16).0,
            pause_changed: tokio::sync::Notify::new(),
        }
    }
}

#[derive(Clone)]
pub(super) struct Transition {
    pub(super) account: [u8; 16],
    pub(super) progress: Option<Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Progress {
    #[serde(skip)]
    account: [u8; 16],
    phase: &'static str,
    /// Set while an earlier full backup uploads before the requested one runs.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    waiting_backup: bool,
    started_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    entries_done: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entries_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_uploaded: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_to_upload: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    objects_uploaded: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    objects_to_upload: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    eta_seconds: Option<u64>,
    #[serde(skip)]
    upload_started_at: u64,
    #[serde(skip)]
    generation: Option<u64>,
    #[serde(skip)]
    transferred: HashSet<[u8; 16]>,
    #[serde(skip)]
    transferred_bytes: u64,
}

impl BackupActivity {
    pub(crate) fn snapshot(&self, account: Option<[u8; 16]>) -> Option<Value> {
        self.current
            .lock()
            .unwrap()
            .as_ref()
            .filter(|progress| Some(progress.account) == account)
            .map(|progress| json!(progress))
    }

    pub(crate) fn notify(&self) {
        self.notifier()();
    }

    /// `notify` for a thread that outlives the call it was started in.
    pub(super) fn notifier(&self) -> impl Fn() + Send + 'static {
        let changes = self.changes.clone();
        move || changes.send_modify(|rev| *rev = rev.wrapping_add(1))
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    pub(super) fn transitions(&self) -> broadcast::Receiver<Transition> {
        self.transitions.subscribe()
    }

    pub(crate) fn start(&self, account: [u8; 16], reading: bool) -> ActiveBackup<'_> {
        self.begin(
            account,
            if reading { "reading" } else { "uploading" },
            false,
        )
    }

    /// Upload a full backup that was already staged, ahead of the backup the
    /// person asked for.
    pub(crate) fn start_waiting_backup(&self, account: [u8; 16]) -> ActiveBackup<'_> {
        self.begin(account, "uploading", true)
    }

    fn begin(
        &self,
        account: [u8; 16],
        phase: &'static str,
        waiting_backup: bool,
    ) -> ActiveBackup<'_> {
        let started_at = super::now_ms();
        *self.current.lock().unwrap() = Some(Progress {
            account,
            phase,
            waiting_backup,
            started_at,
            entries_done: None,
            entries_total: None,
            bytes_uploaded: None,
            bytes_to_upload: None,
            objects_uploaded: None,
            objects_to_upload: None,
            eta_seconds: None,
            upload_started_at: started_at,
            generation: None,
            transferred: HashSet::new(),
            transferred_bytes: 0,
        });
        let _ = self.transitions.send(Transition {
            account,
            progress: self.snapshot(Some(account)),
        });
        ActiveBackup(self, account)
    }

    fn update(&self, change: impl FnOnce(&mut Progress)) {
        if let Some(progress) = self.current.lock().unwrap().as_mut() {
            change(progress);
        }
        self.notify();
    }

    pub(crate) fn entries(&self, done: u64, total: u64) {
        self.update(|p| {
            p.entries_done = Some(done);
            p.entries_total = Some(total);
        });
    }

    pub(crate) fn uploading(&self) {
        self.update(|p| {
            p.phase = "uploading";
            p.upload_started_at = super::now_ms();
        });
    }

    pub(crate) fn generation(&self, generation: u64) {
        self.update(|p| p.generation = Some(generation));
    }

    pub(crate) fn upload_totals(&self, claims: impl Iterator<Item = ([u8; 16], u64)>) {
        self.update(|p| {
            let (mut bytes, mut objects) = (p.transferred_bytes, p.transferred.len() as u64);
            for (id, len) in claims {
                if !p.transferred.contains(&id) {
                    bytes = bytes.saturating_add(len);
                    objects += 1;
                }
            }
            p.bytes_to_upload = Some(bytes);
            p.objects_to_upload = Some(objects);
            p.bytes_uploaded = Some(p.transferred_bytes);
            p.objects_uploaded = Some(p.transferred.len() as u64);
            p.eta_seconds = None;
            p.upload_started_at = super::now_ms();
        });
    }

    pub(crate) fn uploaded(&self, id: [u8; 16], len: u64) {
        self.update(|p| {
            if p.transferred.insert(id) {
                p.transferred_bytes = p.transferred_bytes.saturating_add(len);
            }
            let bytes = p.transferred_bytes;
            p.bytes_uploaded = Some(bytes);
            p.objects_uploaded = Some(p.transferred.len() as u64);
            let elapsed = super::now_ms().saturating_sub(p.upload_started_at);
            let remaining = p.bytes_to_upload.unwrap_or(bytes).saturating_sub(bytes);
            p.eta_seconds = u64::try_from(
                (u128::from(elapsed) * u128::from(remaining))
                    .checked_div(u128::from(bytes) * 1000)
                    .unwrap_or(u128::MAX),
            )
            .ok();
        });
    }

    pub(crate) fn finishing(&self) {
        self.update(|p| {
            p.phase = "finishing";
            p.eta_seconds = None;
        });
    }

    pub(crate) fn reading(&self) {
        self.update(|p| {
            p.phase = "reading";
            p.entries_done = None;
            p.entries_total = None;
            p.bytes_to_upload = None;
            p.objects_to_upload = None;
            p.eta_seconds = None;
        });
    }
}

pub(crate) struct ActiveBackup<'a>(&'a BackupActivity, [u8; 16]);

impl ActiveBackup<'_> {
    pub(crate) fn history(&self) -> (u64, Option<u64>, u64, u64) {
        let current = self.0.current.lock().unwrap();
        let p = current
            .as_ref()
            .expect("backup activity lives with its run guard");
        (
            p.started_at,
            p.generation,
            p.transferred_bytes,
            p.transferred.len() as u64,
        )
    }
}

impl Drop for ActiveBackup<'_> {
    fn drop(&mut self) {
        *self.0.current.lock().unwrap() = None;
        let _ = self.0.transitions.send(Transition {
            account: self.1,
            progress: None,
        });
    }
}
