//! The ACCOUNT Durable Object: the §2A linearization point (REQ-2A-7).
//!
//! Wraps the SAME `engram_core::cloud::account::AccountDo` model the
//! suite-4 schedules exhaustively verified — the model IS the
//! authorization/effect logic; this shell adds (a) durable persistence
//! of the model state across DO restarts, (b) the §2A signed-request
//! decode + roster verification in front of it, (c) the read view.
//!
//! Persistence discipline: the model produces a coalesced semantic drain
//! after every successful effect. The SQL adapter commits all table rows and
//! the schema marker together; rejected requests drop the checked-out model
//! instead of trying to infer validity from an empty journal.

use crate::metering::MeterDelta;
use crate::sql_state;
use engram_core::cloud::gateway::{retired_object_tombstone, retired_object_tombstone_token};
use engram_core::cloud::gateway::{
    BootstrapAuthz, DeleteConfirmOk, DeleteQueueEntry, Gateway, GatewayError, GatewayOk,
    GatewayState, ObjectState, PutClaimOk, UploadBinding,
};
use engram_core::cloud::session_gateway::{SessionRetiredOutboxEntry, SettlementOutboxEntry};
use engram_core::signed_req::Operation;
use serde::Deserialize;
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use worker::*;

#[path = "rows_sql.rs"]
pub mod rows_sql;

pub mod routes_v2 {
    use super::*;
    use worker::{Method, Request, Response, Result};

    /// Dispatch hook for v2 routes: C13-1 serves /state through AccountRows;
    /// C13-3 publishes the remaining route surface behind this seam.
    pub async fn dispatch<B: rows_sql::SqlBackend>(
        req: &mut Request,
        rows: &rows_sql::SqlRows<B>,
        _account_do: &EngramAccountDo,
    ) -> Option<Result<Response>> {
        let path = req.path();
        if req.method() == Method::Get && path.ends_with("/state") {
            let calling_device = req
                .headers()
                .get(crate::DEVICE_PSEUDONYM_HEADER)
                .ok()
                .flatten()
                .and_then(|value| hex_to_array::<16>(&value));

            match rows.read_account_state_view(calling_device) {
                Ok(payload) => Some(Response::from_json(&payload)),
                Err(e) => Some(Response::error(
                    format!("read account state failed: {e}"),
                    500,
                )),
            }
        } else {
            None
        }
    }
}

/// Wire cap for a staged GC-plan preimage: 512 candidates plus heads and
/// framing fit comfortably; anything larger is not a well-formed plan.
const MAX_GC_PLAN_PREIMAGE_BYTES: u64 = 256 * 1024;
const GC_PLAN_PREIMAGE_CAP: usize = 64;
const GC_PLAN_PREIMAGE_SWEEP_AGE_MS: u64 = 90 * 24 * 60 * 60 * 1000;
const GENERATION_MARKER_SUFFIX: &str = "generation";
const INCONSISTENT_GENERATION_ALARM_DELAY_MS: i64 = 60 * 60 * 1000;
// R2 accepts at most 1,000 keys in one bulk delete. Matching the list page to
// that cap keeps each invocation to one delete subrequest and one page in memory.
const PURGE_DELETE_BATCH_SIZE: u32 = 1_000;
const PURGE_COMPLETION_PROBE_LIMIT: u32 = 1;

#[derive(Debug, PartialEq, Eq)]
struct PurgePage {
    keys: Vec<String>,
    truncated: bool,
    cursor: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct PurgeProgress {
    objects_deleted: u64,
    complete: bool,
    cursor: Option<String>,
}

trait PurgeBackend {
    async fn list_purge_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<PurgePage>;
    async fn delete_purge_keys(&self, keys: Vec<String>) -> Result<()>;
    async fn delete_all_state(&self) -> Result<()>;
}

async fn execute_purge_slice<B: PurgeBackend>(
    backend: &B,
    prefix: &str,
    cursor: Option<&str>,
) -> Result<PurgeProgress> {
    let normalized_cursor = cursor.filter(|value| !value.is_empty());
    let mut page = backend
        .list_purge_page(prefix, normalized_cursor, PURGE_DELETE_BATCH_SIZE)
        .await?;

    // A caller can retry with an old cursor after earlier keys were removed.
    // Never treat an empty suffix as proof that the whole prefix is empty.
    if page.keys.is_empty() && normalized_cursor.is_some() {
        page = backend
            .list_purge_page(prefix, None, PURGE_DELETE_BATCH_SIZE)
            .await?;
    }
    if page.keys.is_empty() {
        backend.delete_all_state().await?;
        return Ok(PurgeProgress {
            objects_deleted: 0,
            complete: true,
            cursor: None,
        });
    }
    if page.keys.len() > PURGE_DELETE_BATCH_SIZE as usize {
        return Err(Error::RustError(
            "R2 purge listing exceeded the requested page limit".into(),
        ));
    }

    let objects_deleted = page.keys.len() as u64;
    let truncated = page.truncated;
    let resume_cursor = page.cursor;
    backend.delete_purge_keys(page.keys).await?;

    if truncated {
        let cursor = resume_cursor.ok_or_else(|| {
            Error::RustError("truncated R2 purge listing did not return a cursor".into())
        })?;
        return Ok(PurgeProgress {
            objects_deleted,
            complete: false,
            cursor: Some(cursor),
        });
    }

    // R2 said this was the final page. Re-list from the prefix root so DO state
    // is deleted only by an invocation that directly observes an empty listing.
    let completion_probe = backend
        .list_purge_page(prefix, None, PURGE_COMPLETION_PROBE_LIMIT)
        .await?;
    if completion_probe.keys.is_empty() {
        backend.delete_all_state().await?;
        Ok(PurgeProgress {
            objects_deleted,
            complete: true,
            cursor: None,
        })
    } else {
        // An empty cursor is the explicit resume marker for the prefix root.
        Ok(PurgeProgress {
            objects_deleted,
            complete: false,
            cursor: Some(String::new()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admission {
    Allowed,
    Exempt,
    RejectQuota,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignedOperationLoadPath {
    NarrowDeviceAuth,
    NarrowObjectReserve,
    NarrowHeadCas,
    NarrowJournalIntentAppend,
    NarrowRegisterHistorical,
    NarrowRegistrationComplete,
    NarrowAccountPurgeRequest,
    NarrowQuotaAdjust,
    NarrowRestorePin,
    NarrowRestorePinRelease,
    ExplicitWide,
}

/// Keep signed-operation access tiers closed over the wire enum. Adding an
/// operation now fails compilation until its author explicitly chooses the
/// narrow path or types `ExplicitWide` here.
fn signed_operation_load_path(operation: Operation) -> SignedOperationLoadPath {
    match operation {
        Operation::DeviceAuth => SignedOperationLoadPath::NarrowDeviceAuth,
        Operation::ObjectReserve => SignedOperationLoadPath::NarrowObjectReserve,
        Operation::ManifestHeadCas => SignedOperationLoadPath::NarrowHeadCas,
        Operation::JournalIntentAppend => SignedOperationLoadPath::NarrowJournalIntentAppend,
        Operation::RegisterHistorical => SignedOperationLoadPath::NarrowRegisterHistorical,
        Operation::RegistrationComplete => SignedOperationLoadPath::NarrowRegistrationComplete,
        Operation::AccountPurgeRequest => SignedOperationLoadPath::NarrowAccountPurgeRequest,
        Operation::QuotaAdjust => SignedOperationLoadPath::NarrowQuotaAdjust,
        Operation::RestorePin => SignedOperationLoadPath::NarrowRestorePin,
        Operation::RestorePinRelease => SignedOperationLoadPath::NarrowRestorePinRelease,
        Operation::GenesisCreate
        | Operation::ControlHeadCas
        | Operation::ObjectCommit
        | Operation::GcPlanSubmit
        | Operation::GcUnquarantine
        | Operation::LeaseAcquire
        | Operation::LeaseRenew
        | Operation::LeaseRelease
        | Operation::QuotaReserve
        | Operation::DoReseed
        | Operation::TokenHeadCas
        | Operation::ReseedConfirm
        | Operation::ReseedOverride
        | Operation::SessionRootsAttest
        | Operation::ManifestRetire
        | Operation::ManifestRescue
        | Operation::RetentionPolicySet
        | Operation::MigrationExclude => SignedOperationLoadPath::ExplicitWide,
    }
}

fn preimage_admission(count: usize, is_active_or_applied: bool) -> Admission {
    if is_active_or_applied {
        Admission::Exempt
    } else if count >= GC_PLAN_PREIMAGE_CAP {
        Admission::RejectQuota
    } else {
        Admission::Allowed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GenerationMarkerAlarmState {
    account_generation: u32,
    reseed_inventory_pending: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GenerationMarkerAlarmDecision {
    NoInconsistency,
    Inconsistency {
        marker_generation: u32,
        persisted_generation: u32,
        rearm_after_ms: i64,
    },
}

fn generation_marker_alarm_decision(
    marker_generation: Option<u32>,
    state: &GenerationMarkerAlarmState,
) -> GenerationMarkerAlarmDecision {
    match marker_generation {
        Some(marker_generation) if marker_generation > state.account_generation => {
            GenerationMarkerAlarmDecision::Inconsistency {
                marker_generation,
                persisted_generation: state.account_generation,
                rearm_after_ms: INCONSISTENT_GENERATION_ALARM_DELAY_MS,
            }
        }
        _ => GenerationMarkerAlarmDecision::NoInconsistency,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionRegistrationExpected {
    account_id: [u8; 16],
    session_ref: [u8; 16],
    generation: u32,
    key_generation: u32,
}

trait SessionRegistrationBackend {
    async fn register_session(&self, body: &[u8]) -> Result<u16>;
    async fn register_device(&self, pseudonym: [u8; 16], verifying_key: [u8; 32]) -> Result<u16>;
    async fn read_status(&self) -> Result<(u16, serde_json::Value)>;
}

struct DurableSessionRegistrationBackend {
    stub: Stub,
}

impl SessionRegistrationBackend for DurableSessionRegistrationBackend {
    async fn register_session(&self, body: &[u8]) -> Result<u16> {
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(body.to_vec().into()));
        let request = Request::new_with_init("https://do/session/register", &init)?;
        self.stub
            .fetch_with_request(request)
            .await
            .map(|response| response.status_code())
    }

    async fn register_device(&self, pseudonym: [u8; 16], verifying_key: [u8; 32]) -> Result<u16> {
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(
            serde_json::to_string(&serde_json::json!({
                "pseudonym": hex(&pseudonym),
                "verifyingKey": hex(&verifying_key),
            }))?
            .into(),
        ));
        let request = Request::new_with_init("https://do/session/register-device", &init)?;
        self.stub
            .fetch_with_request(request)
            .await
            .map(|response| response.status_code())
    }

    async fn read_status(&self) -> Result<(u16, serde_json::Value)> {
        let request = Request::new_with_init("https://do/session/status", &RequestInit::new())?;
        let mut response = self.stub.fetch_with_request(request).await?;
        let status = response.status_code();
        let payload = if status == 200 {
            response.json().await?
        } else {
            serde_json::Value::Null
        };
        Ok((status, payload))
    }
}

fn session_registration_matches(
    status: &serde_json::Value,
    expected: SessionRegistrationExpected,
) -> bool {
    let expected_account = hex(&expected.account_id);
    let expected_session = hex(&expected.session_ref);
    status["accountId"].as_str() == Some(expected_account.as_str())
        && status["sessionRef"].as_str() == Some(expected_session.as_str())
        && status["accountGeneration"].as_u64() == Some(expected.generation as u64)
        && status["handleKeyGeneration"].as_u64() == Some(expected.key_generation as u64)
}

async fn execute_session_registration<B: SessionRegistrationBackend>(
    backend: &B,
    body: &[u8],
    roster: &[([u8; 16], [u8; 32])],
    expected: SessionRegistrationExpected,
) -> Result<()> {
    let mut device_installation_confirmed = roster.is_empty();
    for _attempt in 0..3 {
        // A cross-DO mutation error does not prove non-mutation: the destination
        // may commit before its response is lost. Keep retrying the identical,
        // idempotent tuple so execution reaches the exact status readback.
        let registration_status = match backend.register_session(body).await {
            Ok(status) => status,
            Err(_) => continue,
        };
        if registration_status != 200 {
            continue;
        }

        let mut installed = true;
        for (pseudonym, device_key) in roster {
            let device_status = match backend.register_device(*pseudonym, *device_key).await {
                Ok(status) => status,
                Err(_) => {
                    installed = false;
                    break;
                }
            };
            if device_status != 200 {
                installed = false;
                break;
            }
        }
        if !installed {
            continue;
        }
        device_installation_confirmed = true;

        let status = match backend.read_status().await {
            Ok((200, status)) => status,
            Ok(_) | Err(_) => continue,
        };
        if session_registration_matches(&status, expected) {
            return Ok(());
        }
    }

    // A final exact read distinguishes a lost last response from a mutation
    // that never landed. Equality remains the fence; ambiguity is not success.
    if let Ok((200, status)) = backend.read_status().await {
        if device_installation_confirmed && session_registration_matches(&status, expected) {
            return Ok(());
        }
    }
    Err(Error::RustError(
        "session registration was not verified after retries".into(),
    ))
}

enum CacheState {
    Cold,
    Hydrating,
    Ready(Box<Gateway>),
    CheckedOut,
    Reconstructing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CheckoutEpoch(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckoutOwnershipError {
    /// Another request took the checkout while this one was suspended.
    Lost,
    /// The cache held a state no checkout holder can legitimately observe.
    /// Reported rather than panicked: this object serves every request for
    /// one account, so aborting the isolate denies the whole account instead
    /// of failing the one request that noticed.
    Inconsistent,
}

/// Tracks checkout ownership separately from the cached gateway state.
/// State alone cannot identify whose checkout it is: a non-storage await
/// lets another request legitimately take a checkout before the holder resumes.
struct GatewayCache {
    state: RefCell<CacheState>,
    checkout_epoch: Cell<u64>,
}

impl GatewayCache {
    fn new() -> Self {
        Self {
            state: RefCell::new(CacheState::Cold),
            checkout_epoch: Cell::new(0),
        }
    }

    fn drop(&self) {
        *self.state.borrow_mut() = CacheState::Cold;
    }

    fn is_reconstructing(&self) -> bool {
        matches!(*self.state.borrow(), CacheState::Reconstructing)
    }

    #[cfg(test)]
    fn is_checked_out(&self) -> bool {
        matches!(*self.state.borrow(), CacheState::CheckedOut)
    }

    #[cfg(test)]
    fn is_cold(&self) -> bool {
        matches!(*self.state.borrow(), CacheState::Cold)
    }

    #[cfg(test)]
    fn is_ready(&self) -> bool {
        matches!(*self.state.borrow(), CacheState::Ready(_))
    }

    fn hydrating(&self) {
        *self.state.borrow_mut() = CacheState::Hydrating;
    }

    fn mark_reconstructing(&self) {
        *self.state.borrow_mut() = CacheState::Reconstructing;
    }

    fn checkout(&self) -> (CacheState, CheckoutEpoch) {
        let epoch = self
            .checkout_epoch
            .get()
            .checked_add(1)
            .expect("checkout epoch exhausted");
        self.checkout_epoch.set(epoch);
        (
            std::mem::replace(&mut *self.state.borrow_mut(), CacheState::CheckedOut),
            CheckoutEpoch(epoch),
        )
    }

    fn supersede_checkout(&self) {
        let epoch = self
            .checkout_epoch
            .get()
            .checked_add(1)
            .expect("checkout epoch exhausted");
        self.checkout_epoch.set(epoch);
    }

    fn ensure_owner(
        &self,
        epoch: CheckoutEpoch,
    ) -> std::result::Result<(), CheckoutOwnershipError> {
        if self.checkout_epoch.get() == epoch.0 {
            Ok(())
        } else {
            Err(CheckoutOwnershipError::Lost)
        }
    }

    fn ready(
        &self,
        gateway: Gateway,
        epoch: CheckoutEpoch,
    ) -> std::result::Result<(), CheckoutOwnershipError> {
        self.ensure_owner(epoch)?;
        let previous = std::mem::replace(
            &mut *self.state.borrow_mut(),
            CacheState::Ready(Box::new(gateway.with_bootstrap(BootstrapAuthz::default()))),
        );
        // A checkout that had to hydrate a cold cache leaves the state
        // `Hydrating`, so both states mean the same thing here: this request
        // holds the checkout. Ownership itself was already proven by the
        // epoch above; this check only catches a state machine that has gone
        // inconsistent.
        if !matches!(previous, CacheState::CheckedOut | CacheState::Hydrating) {
            self.drop();
            return Err(CheckoutOwnershipError::Inconsistent);
        }
        Ok(())
    }

    fn ready_reconstructed(&self, gateway: Gateway) {
        *self.state.borrow_mut() =
            CacheState::Ready(Box::new(gateway.with_bootstrap(BootstrapAuthz::default())));
    }

    fn apply_device_auth_commit(
        &self,
        req: &engram_core::signed_req::SignedReq,
        committed: &sql_state::CommittedDeviceAuth,
    ) {
        // The storage input gate keeps other requests paused until the narrow
        // transaction commits. Supersede any checkout that was suspended on a
        // non-storage await before it can persist a snapshot missing this nonce.
        self.supersede_checkout();
        let inconsistent = {
            let mut state = self.state.borrow_mut();
            match &mut *state {
                CacheState::Ready(gateway) => {
                    gateway.apply_committed_device_auth(
                        req,
                        committed.now_do_ms,
                        committed.receipt.clone(),
                    );
                    false
                }
                CacheState::Cold => false,
                CacheState::Hydrating | CacheState::CheckedOut | CacheState::Reconstructing => true,
            }
        };
        if inconsistent {
            // The SQL commit is authoritative. Discard an impossible stale
            // cache state rather than letting a later checkout overwrite it.
            self.drop();
        }
    }

    fn begin_reconstructing(
        &self,
        epoch: CheckoutEpoch,
    ) -> std::result::Result<(), CheckoutOwnershipError> {
        self.ensure_owner(epoch)?;
        let previous = std::mem::replace(&mut *self.state.borrow_mut(), CacheState::Reconstructing);
        if !matches!(previous, CacheState::CheckedOut | CacheState::Hydrating) {
            self.drop();
            return Err(CheckoutOwnershipError::Inconsistent);
        }
        Ok(())
    }
}

#[durable_object]
pub struct EngramAccountDo {
    state: State,
    env: Env,
    cache: GatewayCache,
    reconstruction_account: RefCell<Option<String>>,
    request_meter: RefCell<MeterDelta>,
    instance_gauge: Arc<rows_sql::InstanceGauge>,
    test_retained_rows: RefCell<Vec<rows_sql::Tracked<Vec<u8>>>>,
}

impl PurgeBackend for EngramAccountDo {
    async fn list_purge_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<PurgePage> {
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let mut listing = bucket.list().prefix(prefix.to_string()).limit(limit);
        if let Some(cursor) = cursor {
            listing = listing.cursor(cursor.to_string());
        }
        let listed = listing.execute().await?;
        Ok(PurgePage {
            keys: listed
                .objects()
                .into_iter()
                .map(|object| object.key().to_string())
                .collect(),
            truncated: listed.truncated(),
            cursor: listed.cursor(),
        })
    }

    async fn delete_purge_keys(&self, keys: Vec<String>) -> Result<()> {
        self.env
            .bucket("ENGRAM_OBJECTS")?
            .delete_multiple(keys)
            .await
    }

    async fn delete_all_state(&self) -> Result<()> {
        self.state.storage().delete_all().await
    }
}

impl DurableObject for EngramAccountDo {
    fn new(state: State, env: Env) -> Self {
        static INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = format!("{:016x}{:08x}", Date::now().as_millis(), seq);
        Self {
            state,
            env,
            cache: GatewayCache::new(),
            reconstruction_account: RefCell::new(None),
            request_meter: RefCell::new(MeterDelta::default()),
            instance_gauge: Arc::new(rows_sql::InstanceGauge::new(nonce)),
            test_retained_rows: RefCell::new(Vec::new()),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let counters = rows_sql::RequestCounters::new(Arc::clone(&self.instance_gauge));

        #[cfg(target_arch = "wasm32")]
        let sql = Arc::new(self.state.storage().sql());
        #[cfg(target_arch = "wasm32")]
        let counting_sql = rows_sql::CountingSql::new(sql, counters.clone());
        #[cfg(target_arch = "wasm32")]
        let rows = rows_sql::SqlRows::new(counting_sql);

        #[cfg(not(target_arch = "wasm32"))]
        let mock = Arc::new(rows_sql::MockSqlBackend::new());
        #[cfg(not(target_arch = "wasm32"))]
        let counting_sql = rows_sql::CountingSql::new(mock, counters.clone());
        #[cfg(not(target_arch = "wasm32"))]
        let rows = rows_sql::SqlRows::new(counting_sql);

        // Check TEST_ROW_COUNTERS binding: test-only routes are ONLY active when binding is set!
        let test_binding_active = self.env.var(rows_sql::TEST_ROW_COUNTERS_BINDING).is_ok();

        if test_binding_active {
            let path = req.path();
            let is_query_retain = req
                .url()
                .ok()
                .and_then(|u| u.query().map(|q| q.contains("test_retain=1")))
                .unwrap_or(false);
            if path.ends_with("/test-retain-row") || is_query_retain {
                let token = counters.create_token();
                self.test_retained_rows
                    .borrow_mut()
                    .push(rows_sql::Tracked::new(vec![0xAA], token));
                let resp = Response::from_json(&serde_json::json!({
                    "status": "row_retained",
                    "retained_count": self.test_retained_rows.borrow().len()
                }))?;
                return self.attach_test_counters(resp, &counters);
            }

            if path.ends_with("/test-sampler")
                || req
                    .headers()
                    .get("x-engram-test-sampler")
                    .ok()
                    .flatten()
                    .is_some()
            {
                let resp = Response::from_json(&serde_json::json!({
                    "status": "sampler_ok",
                    "residual_sampled": counters.residual_sampled
                }))?;
                return self.attach_test_counters(resp, &counters);
            }
        }

        // v2 routes seam: dispatch /state through AccountRows
        if let Some(res) = routes_v2::dispatch(&mut req, &rows, self).await {
            return self.attach_test_counters(res?, &counters);
        }

        let response = self.dispatch_v1(req).await?;
        self.attach_test_counters(response, &counters)
    }

    async fn alarm(&self) -> Result<Response> {
        if !self.rebuilding() {
            let view = self.load_wide_state().await?.snapshot();
            let marker_alarm_state = GenerationMarkerAlarmState {
                account_generation: view.account_generation,
                reseed_inventory_pending: view.reseed_inventory_pending,
            };
            if !marker_alarm_state.reseed_inventory_pending {
                if let Some(account_id) = view
                    .chain
                    .first()
                    .and_then(|wire| engram_core::control::record_from_bytes(wire))
                    .and_then(|record| match record.body {
                        engram_core::control::RecordBody::Genesis { account_id, .. } => {
                            Some(account_id)
                        }
                        _ => None,
                    })
                {
                    let account = hex(&account_id);
                    let marker = self.read_generation_marker(&account).await?;
                    let meter = MeterDelta {
                        r2_class_b_ops: 1,
                        ..Default::default()
                    };
                    // The external generation marker must never exceed the
                    // account's durable generation: that pair means a reseed
                    // advanced externally without the account reflecting it.
                    if let GenerationMarkerAlarmDecision::Inconsistency {
                        marker_generation,
                        persisted_generation,
                        rearm_after_ms,
                    } = generation_marker_alarm_decision(
                        marker.as_ref().map(|(generation, _)| *generation),
                        &marker_alarm_state,
                    ) {
                        console_error!(
                            "generation marker inconsistency for account {account}: marker generation {marker_generation} exceeds persisted account generation {persisted_generation}"
                        );
                        if let Err(error) = sql_state::record_metering(
                            &self.state,
                            account_id,
                            meter,
                            Date::now().as_millis() as i64,
                        )
                        .await
                        {
                            console_error!("usage wake fold skipped: {error}");
                        }
                        self.state.storage().set_alarm(rearm_after_ms).await?;
                        return Response::error(
                            "generation marker exceeds persisted account generation",
                            500,
                        );
                    }
                    if let Err(error) = sql_state::record_metering(
                        &self.state,
                        account_id,
                        meter,
                        Date::now().as_millis() as i64,
                    )
                    .await
                    {
                        console_error!("usage wake fold skipped: {error}");
                    }
                }
                return Response::ok("no reconstruction pending");
            }
            self.cache.mark_reconstructing();
        }
        let mut gateway = Gateway::load(self.load_wide_state().await?)
            .map_err(|_| Error::RustError("gateway hydrate failed".into()))?;
        // The account identity must survive DO eviction mid-rebuild, so it
        // is derived from durable state (the verified chain's genesis
        // record), never from a memory-only cell: a fresh instance whose
        // alarm fires with no request context would otherwise re-arm
        // forever and brick the account.
        let account = match self.reconstruction_account.borrow().clone() {
            Some(account) => account,
            None => {
                let genesis_account = gateway
                    .snapshot()
                    .chain
                    .first()
                    .and_then(|wire| engram_core::control::record_from_bytes(wire))
                    .and_then(|record| match record.body {
                        engram_core::control::RecordBody::Genesis { account_id, .. } => {
                            Some(hex(&account_id))
                        }
                        _ => None,
                    });
                match genesis_account {
                    Some(account) => {
                        *self.reconstruction_account.borrow_mut() = Some(account.clone());
                        account
                    }
                    None => {
                        // No verified genesis: nothing to rebuild from.
                        self.drop_cache();
                        return Response::error("account rebuilding: no verified genesis", 500);
                    }
                }
            }
        };
        if !gateway.snapshot().reseed_inventory_pending {
            self.ready_gateway(gateway, None)?;
            return Response::ok("reconstruction complete");
        }
        let reconstruction_meter = match self.reconstruct_r2_inventory(&account, &mut gateway).await
        {
            Ok(meter) => meter,
            Err(error) => {
                self.drop_cache();
                self.state.storage().set_alarm(1000i64).await?;
                return Err(error);
            }
        };
        if let Err(error) = self
            .persist_state_uncounted(&mut gateway, reconstruction_meter, None)
            .await
        {
            self.drop_cache();
            self.state.storage().set_alarm(1000i64).await?;
            return Err(error);
        }
        self.ready_gateway(gateway, None)?;
        self.reconstruction_account.borrow_mut().take();
        if let Err(error) = self.push_reseed_sessions().await {
            self.state.storage().set_alarm(1000i64).await?;
            return Err(error);
        }
        self.state.storage().delete_alarm().await?;
        Response::ok("reconstruction complete")
    }
}

impl EngramAccountDo {
    fn attach_test_counters(
        &self,
        mut response: Response,
        counters: &rows_sql::RequestCounters,
    ) -> Result<Response> {
        if self.env.var(rows_sql::TEST_ROW_COUNTERS_BINDING).is_ok() {
            let snap = counters.snapshot();
            let headers = response.headers_mut();
            headers.set(rows_sql::HEADER_ROWS_READ, &snap.rows_read.to_string())?;
            headers.set(
                rows_sql::HEADER_ROWS_WRITTEN,
                &snap.rows_written.to_string(),
            )?;
            headers.set(
                rows_sql::HEADER_PEAK_ROWS,
                &snap.peak_rows_materialised.to_string(),
            )?;
            headers.set(
                rows_sql::HEADER_RESIDUAL_ROWS,
                &snap.residual_live_rows.to_string(),
            )?;
            headers.set(rows_sql::HEADER_INSTANCE_NONCE, &snap.instance_nonce)?;
        }
        Ok(response)
    }

    async fn dispatch_v1(&self, mut req: Request) -> Result<Response> {
        let path = req.path();
        if req
            .headers()
            .get("x-engram-edge-request")
            .ok()
            .flatten()
            .is_some()
        {
            let mut meter = self.request_meter.borrow_mut();
            meter.worker_requests = meter.worker_requests.saturating_add(1);
        }
        match (req.method(), path.as_str()) {
            (Method::Post, p) if p.ends_with("/put-claim") => {
                self.handle_narrow_put_mutation(&mut req, false).await
            }
            (Method::Post, p) if p.ends_with("/put-finalize") => {
                self.handle_narrow_put_mutation(&mut req, true).await
            }
            (Method::Post, p) if p.ends_with("/put-abort") => self.handle_put_abort(&mut req).await,
            (Method::Post, p) if p.ends_with("/delete-validate") => {
                self.handle_delete_mutation(&mut req, false).await
            }
            (Method::Post, p) if p.ends_with("/delete-confirm") => {
                self.handle_delete_mutation(&mut req, true).await
            }
            (Method::Post, p) if p.ends_with("/gc-delete") => {
                let account = p.trim_matches('/').split('/').nth(1).unwrap_or_default();
                self.execute_pending_deletes(account).await
            }
            (Method::Post, p) if p.ends_with("/meter") => {
                let account = p.trim_matches('/').split('/').nth(1).unwrap_or_default();
                self.handle_meter(account, &mut req).await
            }
            (Method::Post, p) if p.ends_with("/op") => {
                let account = p
                    .trim_matches('/')
                    .split('/')
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let body = req.bytes().await?;
                let load_path = split_signed_wire(&body)
                    .map(|(request, _)| signed_operation_load_path(request.operation))
                    .unwrap_or(SignedOperationLoadPath::ExplicitWide);
                // DeviceAuth is the one bearer-less signed route and uses a
                // dedicated SQL transaction. It must never enter
                // checkout_wide_gateway, whose cold path hydrates the object table.
                if load_path == SignedOperationLoadPath::NarrowDeviceAuth {
                    self.handle_device_auth(&body).await
                } else {
                    let bootstrap =
                        match crate::auth::verify_request_attestation(&req, &self.env).await {
                            Ok(att) => BootstrapAuthz {
                                enforce: crate::auth::attestation_enforced(&self.env),
                                verified_genesis_hash: att.map(|a| a.genesis_hash),
                            },
                            Err(resp) => return resp,
                        };
                    if load_path == SignedOperationLoadPath::NarrowObjectReserve {
                        self.handle_narrow_object_reserve(&body).await
                    } else if load_path == SignedOperationLoadPath::NarrowHeadCas {
                        self.handle_narrow_head_cas(&body).await
                    } else if load_path == SignedOperationLoadPath::NarrowJournalIntentAppend {
                        self.handle_narrow_journal_intent_append(&body).await
                    } else if load_path == SignedOperationLoadPath::NarrowRegisterHistorical {
                        self.handle_narrow_register_historical(&body).await
                    } else if load_path == SignedOperationLoadPath::NarrowRegistrationComplete {
                        self.handle_narrow_registration_complete(&body).await
                    } else if load_path == SignedOperationLoadPath::NarrowAccountPurgeRequest {
                        self.handle_narrow_account_purge_request(&body).await
                    } else if load_path == SignedOperationLoadPath::NarrowQuotaAdjust {
                        self.handle_narrow_quota_adjust(&body).await
                    } else if load_path == SignedOperationLoadPath::NarrowRestorePin {
                        self.handle_narrow_restore_pin(&body, false).await
                    } else if load_path == SignedOperationLoadPath::NarrowRestorePinRelease {
                        self.handle_narrow_restore_pin(&body, true).await
                    } else {
                        self.handle_explicit_wide_op(&account, &body, bootstrap)
                            .await
                    }
                }
            }
            (Method::Post, p) if p.ends_with("/authorize-session-op") => {
                self.authorize_session_op(&mut req).await
            }
            (Method::Post, p) if p.ends_with("/session-settlement") => {
                self.apply_session_settlement(&mut req).await
            }
            (Method::Post, p) if p.ends_with("/session-retirement") => {
                self.apply_session_retirement(&mut req).await
            }
            (Method::Post, p) if p.ends_with("/session-register") => {
                self.handle_session_register(&mut req).await
            }
            (Method::Post, p) if p.ends_with("/session-retire") => {
                self.handle_session_retire(&mut req).await
            }
            (Method::Post, p) if p.ends_with("/session-reseed-ack") => {
                self.handle_session_reseed_ack(&mut req).await
            }
            (Method::Get, p) if p.contains("/authorize-upload/") => {
                // §2b: is this publication-class object authorized by an
                // open reservation? Path: /account/<id>/authorize-upload/<oid>.
                let oid = path
                    .trim_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or_default();
                self.authorize_upload(oid).await
            }
            (Method::Get, p) if p.ends_with("/state") => self.read_view(&req).await,
            (Method::Get, p) if p.ends_with("/session-reseed-status") => {
                self.read_session_reseed_status().await
            }
            (Method::Get, p) if p.ends_with("/gc-snapshot") => {
                self.read_gc_snapshot(&req, true).await
            }
            (Method::Get, p) if p.ends_with("/gc-preview") => {
                self.read_gc_snapshot(&req, false).await
            }
            (Method::Get, p) if p.ends_with("/registry-projection") => {
                self.read_registry_projection(&req).await
            }
            (Method::Get, p) if p.contains("/gc-plan-status/") => {
                self.read_gc_plan_status(&req).await
            }
            (Method::Put, p) if p.contains("/gc-plan-preimage/") => {
                let account = p.trim_matches('/').split('/').nth(1).unwrap_or_default();
                let digest = p.trim_matches('/').split('/').nth(3).unwrap_or_default();
                self.put_gc_plan_preimage(account, digest, &mut req).await
            }
            (Method::Put, p) if p.contains("/manifest-retire-preimage/") => {
                let account = p.trim_matches('/').split('/').nth(1).unwrap_or_default();
                let digest = p.trim_matches('/').split('/').nth(3).unwrap_or_default();
                self.put_manifest_retire_preimage(account, digest, &mut req)
                    .await
            }
            (Method::Get, p) if p.ends_with("/inventory") => {
                let lease = req
                    .url()?
                    .query_pairs()
                    .find(|(key, _)| key == "lease")
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default();
                self.read_inventory(&lease).await
            }
            (Method::Delete, p) if p.ends_with("/purge") => {
                // Path shape: /account/<hex>/purge — the account id is
                // the R2 key prefix (the Worker edge already verified
                // the JWT matches it).
                let account = path
                    .trim_matches('/')
                    .split('/')
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let cursor = req
                    .url()?
                    .query_pairs()
                    .find(|(key, _)| key == "cursor")
                    .map(|(_, value)| value.into_owned());
                self.execute_purge(&account, cursor.as_deref()).await
            }
            (Method::Get, p) if p.contains("/chain") => {
                let account = p.trim_matches('/').split('/').nth(1).unwrap_or_default();
                let Some(account_id) = hex_to_array::<16>(account) else {
                    return Response::error("malformed account id", 400);
                };
                let from_seq = req
                    .url()?
                    .query_pairs()
                    .find(|(k, _)| k == "from")
                    .and_then(|(_, v)| v.parse().ok())
                    .unwrap_or(0);
                self.read_chain(account_id, from_seq).await
            }
            _ => Response::error("not found", 404),
        }
    }
    async fn authorize_session_op(&self, request: &mut Request) -> Result<Response> {
        let session_ref = request
            .url()?
            .query_pairs()
            .find(|(key, _)| key == "sessionRef")
            .map(|(_, value)| value.into_owned())
            .ok_or_else(|| Error::RustError("sessionRef is required".into()))?;
        let session_ref = required_hex::<16>(&session_ref, "session reference")?;
        let body = request.bytes().await?;
        let (req, op_body) = split_signed_wire(&body)?;
        let now = Date::now().as_millis();
        let (mut gateway, checkout_epoch) = self
            .checkout_wide_gateway(BootstrapAuthz::default())
            .await?;
        let handle = match gateway.authorize_session_op(&req, op_body, session_ref, now) {
            Ok(handle) => handle,
            Err(error) => {
                self.drop_cache();
                let (message, status) = gateway_error(&error);
                return Response::error(message, status);
            }
        };
        if let Err(error) = self.persist_state(&mut gateway, Some(checkout_epoch)).await {
            self.drop_cache();
            return Err(error);
        }
        self.ready_gateway(gateway, Some(checkout_epoch))?;
        Response::from_json(&serde_json::json!({
            "handle": hex(&handle.to_bytes()),
            "authorizationSeq": handle.authorization_seq,
            "requestDigest": hex(&handle.request_digest),
        }))
    }

    async fn apply_session_settlement(&self, request: &mut Request) -> Result<Response> {
        let entry: SettlementOutboxEntry = request.json().await?;
        let (mut gateway, checkout_epoch) = self
            .checkout_wide_gateway(BootstrapAuthz::default())
            .await?;
        if let Err(error) = gateway.apply_session_settlement(&entry) {
            self.drop_cache();
            let (message, status) = gateway_error(&error);
            return Response::error(message, status);
        }
        if let Err(error) = self.persist_state(&mut gateway, Some(checkout_epoch)).await {
            self.drop_cache();
            return Err(error);
        }
        self.ready_gateway(gateway, Some(checkout_epoch))?;
        Response::from_json(&serde_json::json!({
            "ok":"settlement_applied",
            "sessionRef":hex(&entry.session_ref),
            "tokenSeq":entry.token_seq,
        }))
    }

    async fn apply_session_retirement(&self, request: &mut Request) -> Result<Response> {
        let entry: SessionRetiredOutboxEntry = request.json().await?;
        let (mut gateway, checkout_epoch) = self
            .checkout_wide_gateway(BootstrapAuthz::default())
            .await?;
        if let Err(error) = gateway.apply_session_retirement(&entry) {
            self.drop_cache();
            let (message, status) = gateway_error(&error);
            return Response::error(message, status);
        }
        if let Err(error) = self.persist_state(&mut gateway, Some(checkout_epoch)).await {
            self.drop_cache();
            return Err(error);
        }
        self.ready_gateway(gateway, Some(checkout_epoch))?;
        Response::from_json(&serde_json::json!({
            "ok": "retirement_applied",
            "sessionRef": hex(&entry.session_ref),
            "tokenSeq": entry.token_seq,
        }))
    }

    async fn handle_session_register(&self, request: &mut Request) -> Result<Response> {
        let body = request.bytes().await?;
        let (req, op_body) = split_signed_wire(&body)?;
        let (mut gateway, checkout_epoch) = self
            .checkout_wide_gateway(BootstrapAuthz::default())
            .await?;
        let result = match gateway.session_register_retry(&req, op_body, Date::now().as_millis()) {
            Ok(result) => result,
            Err(error) => {
                self.drop_cache();
                let (message, status) = gateway_error(&error);
                return Response::error(message, status);
            }
        };
        let GatewayOk::SessionRegistered {
            session_ref,
            account_generation,
            handle_key_generation,
            handle_verifying_key,
        } = result
        else {
            self.drop_cache();
            return Response::error("session registration failed", 500);
        };
        if let Err(error) = self.persist_state(&mut gateway, Some(checkout_epoch)).await {
            self.drop_cache();
            return Err(error);
        }
        self.ready_gateway(gateway, Some(checkout_epoch))?;
        self.push_session_registration(
            session_ref,
            account_generation,
            handle_key_generation,
            handle_verifying_key,
        )
        .await?;
        Response::from_json(
            &serde_json::json!({"ok":"session_registered","sessionRef":hex(&session_ref)}),
        )
    }

    async fn handle_session_retire(&self, request: &mut Request) -> Result<Response> {
        let body = request.bytes().await?;
        let (req, op_body) = split_signed_wire(&body)?;
        let (mut gateway, checkout_epoch) = self
            .checkout_wide_gateway(BootstrapAuthz::default())
            .await?;
        let result = match gateway.session_retire(&req, op_body, Date::now().as_millis()) {
            Ok(result) => result,
            Err(error) => {
                self.drop_cache();
                let (message, status) = gateway_error(&error);
                return Response::error(message, status);
            }
        };
        if let Err(error) = self.persist_state(&mut gateway, Some(checkout_epoch)).await {
            self.drop_cache();
            return Err(error);
        }
        self.ready_gateway(gateway, Some(checkout_epoch))?;
        Response::from_json(&serde_json::json!({"ok":format!("{result:?}")}))
    }

    async fn handle_session_reseed_ack(&self, request: &mut Request) -> Result<Response> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Ack {
            session_ref: String,
            generation: u32,
            key_generation: u32,
        }
        let ack: Ack = request.json().await?;
        let session_ref = required_hex::<16>(&ack.session_ref, "session reference")?;
        let (mut gateway, checkout_epoch) = self
            .checkout_wide_gateway(BootstrapAuthz::default())
            .await?;
        gateway
            .acknowledge_session_reseed(session_ref, ack.generation, ack.key_generation)
            .map_err(internal_gateway_error)?;
        self.persist_state(&mut gateway, Some(checkout_epoch))
            .await?;
        self.ready_gateway(gateway, Some(checkout_epoch))?;
        Response::from_json(&serde_json::json!({"ok":"session_reseed_acknowledged"}))
    }

    async fn push_session_registration(
        &self,
        session_ref: [u8; 16],
        generation: u32,
        key_generation: u32,
        verifying_key: [u8; 32],
    ) -> Result<()> {
        let ns = self.env.durable_object("ENGRAM_SESSION")?;
        let account_id = self.account_id_from_state().await?;
        let name = format!("{}:{}", hex(&account_id), hex(&session_ref));
        let backend = DurableSessionRegistrationBackend {
            stub: ns.id_from_name(&name)?.get_stub()?,
        };
        let body = {
            let mut out = Vec::with_capacity(72);
            out.extend_from_slice(&account_id);
            out.extend_from_slice(&session_ref);
            out.extend_from_slice(&generation.to_le_bytes());
            out.extend_from_slice(&key_generation.to_le_bytes());
            out.extend_from_slice(&verifying_key);
            out
        };
        let roster = Gateway::load(self.load_wide_state().await?)
            .map_err(|e| Error::RustError(format!("account hydrate failed: {e:?}")))?
            .roster_devices();
        // Account registration is committed before this cross-DO request.
        // The destination accepts an identical registration tuple idempotently,
        // so bounded retries are safe and success still requires exact readback.
        execute_session_registration(
            &backend,
            &body,
            &roster,
            SessionRegistrationExpected {
                account_id,
                session_ref,
                generation,
                key_generation,
            },
        )
        .await
    }

    async fn account_id_from_state(&self) -> Result<[u8; 16]> {
        let view = self.load_wide_state().await?.snapshot();
        let record = view
            .chain
            .first()
            .and_then(|wire| engram_core::control::record_from_bytes(wire))
            .ok_or_else(|| Error::RustError("account genesis is missing".into()))?;
        match record.body {
            engram_core::control::RecordBody::Genesis { account_id, .. } => Ok(account_id),
            _ => Err(Error::RustError("account genesis is malformed".into())),
        }
    }

    async fn read_gc_snapshot(&self, request: &Request, lease_bound: bool) -> Result<Response> {
        let url = request.url()?;
        let query = url.query_pairs();
        let get = |name: &str| {
            query
                .clone()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        let cursor = get("cursor")
            .as_deref()
            .map(|value| required_hex::<16>(value, "snapshot cursor"))
            .transpose()?;
        let previous_digest = get("previousDigest")
            .or_else(|| get("prevDigest"))
            .as_deref()
            .map(|value| required_hex::<32>(value, "snapshot digest"))
            .transpose()?
            .unwrap_or([0; 32]);
        let page_size = get("pageSize")
            .as_deref()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(engram_core::cloud::gateway::GC_SNAPSHOT_PAGE_SIZE);
        let lease = if lease_bound {
            Some(
                get("lease")
                    .as_deref()
                    .map(|value| required_hex::<16>(value, "GC lease"))
                    .transpose()?
                    .ok_or_else(|| Error::RustError("GC snapshot requires lease".into()))?,
            )
        } else {
            None
        };
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let read = sql_state::read_gc_snapshot(
            &self.state,
            lease,
            cursor,
            previous_digest,
            page_size,
            Date::now().as_millis(),
        )?;
        let Some(read) = read else {
            return Err(self.narrow_read_rebuilding_error().await);
        };
        let response = match read.result {
            Ok(page) => Response::from_json(&gc_snapshot_json(&page)),
            Err(error) => {
                let (message, status) = gateway_error(&error);
                Response::error(message, status)
            }
        };
        self.record_read_meter_for_optional_account(read.account_id, MeterDelta::default())
            .await;
        response
    }

    async fn read_registry_projection(&self, request: &Request) -> Result<Response> {
        let url = request.url()?;
        let mut query = url.query_pairs();
        let device = query
            .clone()
            .find(|(key, _)| key == "device")
            .map(|(_, value)| value.into_owned())
            .ok_or_else(|| Error::RustError("registry projection requires device".into()))?;
        let device = required_hex::<16>(&device, "registry projection device")?;
        let after_rank = query
            .clone()
            .find(|(key, _)| key == "after")
            .map(|(_, value)| value.into_owned())
            .map(|value| {
                value
                    .parse::<u64>()
                    .map_err(|_| Error::RustError("bad registry projection cursor".into()))
            })
            .transpose()?;
        let limit = query
            .find(|(key, _)| key == "limit")
            .map(|(_, value)| value.into_owned())
            .map(|value| {
                value
                    .parse::<usize>()
                    .map_err(|_| Error::RustError("bad registry projection limit".into()))
            })
            .transpose()?
            .unwrap_or(engram_core::cloud::gateway::MAX_RETIRE_BATCH)
            .clamp(1, engram_core::cloud::gateway::MAX_RETIRE_BATCH);
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let read = sql_state::read_registry_projection(&self.state, device, after_rank, limit)?;
        let Some(read) = read else {
            return Err(self.narrow_read_rebuilding_error().await);
        };
        let response =
            Response::from_json(&registry_projection_json(&read.entries, read.next_rank));
        self.record_read_meter_for_optional_account(read.account_id, MeterDelta::default())
            .await;
        response
    }

    async fn push_reseed_sessions(&self) -> Result<()> {
        let view = self.load_wide_state().await?.snapshot();
        if view.session_reseed_unacked.is_empty() {
            return Ok(());
        }
        let mut gateway = Gateway::load(GatewayState::from_hydration(view.clone()))
            .map_err(|e| Error::RustError(format!("account hydrate failed: {e:?}")))?;
        let account_id = view
            .chain
            .first()
            .and_then(|wire| engram_core::control::record_from_bytes(wire))
            .and_then(|record| match record.body {
                engram_core::control::RecordBody::Genesis { account_id, .. } => Some(account_id),
                _ => None,
            })
            .ok_or_else(|| Error::RustError("account genesis is missing".into()))?;
        let ns = self.env.durable_object("ENGRAM_SESSION")?;
        let pending_sessions: Vec<[u8; 16]> =
            gateway.pending_session_reseed().iter().copied().collect();
        for session_ref in pending_sessions {
            let name = format!("{}:{}", hex(&account_id), hex(&session_ref));
            let stub = ns.id_from_name(&name)?.get_stub()?;
            let mut init = RequestInit::new();
            init.with_method(Method::Post);
            init.with_body(Some(
                serde_json::to_string(&serde_json::json!({
                    "generation": view.account_generation,
                    "keyGeneration": view.handle_key_generation,
                    "verifyingKey": hex(&gateway.handle_verifying_key()),
                }))?
                .into(),
            ));
            let request = Request::new_with_init("https://do/session/install-key", &init)?;
            let response = stub.fetch_with_request(request).await?;
            if response.status_code() != 200 {
                return Err(Error::RustError(format!(
                    "session reseed push returned {}",
                    response.status_code()
                )));
            }
            // The session DO durably installed the generation/key before
            // acknowledging this push. Clear the account-side freeze only
            // after that positive response; an interrupted loop leaves the
            // remaining references pending for the next alarm.
            gateway
                .acknowledge_session_reseed(
                    session_ref,
                    view.account_generation,
                    view.handle_key_generation,
                )
                .map_err(internal_gateway_error)?;
        }
        self.persist_state(&mut gateway, None).await?;
        Ok(())
    }

    async fn read_gc_plan_status(&self, request: &Request) -> Result<Response> {
        let path = request.path();
        let digest = path
            .trim_matches('/')
            .split('/')
            .nth(3)
            .ok_or_else(|| Error::RustError("missing plan digest".into()))?
            .to_string();
        let digest = required_hex::<32>(&digest, "plan digest")?;
        let state = self.load_wide_state().await?;
        let metering_view = state.snapshot();
        let payload = match state.applied_plans.get(&digest) {
            Some(plan) => serde_json::json!({
                "status": "applied",
                "phase": plan.phase,
                "affectedCount": plan.affected_count,
                "appliedAtMs": plan.applied_at_ms,
                "chainSeq": plan.chain_seq,
            }),
            None => serde_json::json!({"status": "unknown"}),
        };
        self.record_read_meter(&metering_view, MeterDelta::default())
            .await;
        Response::from_json(&payload)
    }

    async fn put_gc_plan_preimage(
        &self,
        account: &str,
        digest: &str,
        request: &mut Request,
    ) -> Result<Response> {
        let digest = required_hex::<32>(digest, "plan digest")?;
        // The path digest is the plan digest, which is contextual
        // (BLAKE3 over account + generation + signer + preimage), so the
        // edge cannot recompute it from the body alone. The staging
        // contract is therefore: bounded well-formed plan wire, stored
        // write-once under the CLAIMED digest. The binding is verified
        // authoritatively at GcPlanSubmit (recomputed digest must equal
        // the signed resource id) and the DO-internal re-persist rejects
        // byte-divergent rewrites of the same key. Squatting a future
        // plan's key would require predicting its digest.
        if request
            .headers()
            .get("content-length")?
            .and_then(|value| value.parse::<u64>().ok())
            .is_none_or(|length| length > MAX_GC_PLAN_PREIMAGE_BYTES)
        {
            return Response::error("plan preimage exceeds size cap", 413);
        }
        let body = request.bytes().await?;
        if body.len() as u64 > MAX_GC_PLAN_PREIMAGE_BYTES {
            return Response::error("plan preimage exceeds size cap", 413);
        }
        if engram_core::cloud::gateway::GcPlan::from_body(&body).is_err() {
            return Response::error("malformed plan preimage", 400);
        }
        let view = self.load_wide_state().await?.snapshot();
        let is_active_or_applied = view
            .sweep
            .current_plan
            .as_ref()
            .is_some_and(|plan| plan.plan_digest == digest)
            || view.applied_plans.contains_key(&digest);
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let prefix = format!("{account}/gc-plan/");
        // 64 × 256 KiB = 16 MiB worst-case staged preimages per account.
        // Listing one extra object is enough to reject at the cap without
        // allowing an attacker to force an unbounded R2 listing.
        let listed = bucket
            .list()
            .prefix(prefix)
            .limit((GC_PLAN_PREIMAGE_CAP + 1) as u32)
            .execute()
            .await?;
        let objects = listed.objects();
        let mut count = objects.len();
        let mut r2_class_a_ops = 1u64;
        if count > GC_PLAN_PREIMAGE_CAP / 2 {
            let cutoff = Date::now()
                .as_millis()
                .saturating_sub(GC_PLAN_PREIMAGE_SWEEP_AGE_MS);
            for object in objects.iter().take(GC_PLAN_PREIMAGE_CAP + 1) {
                if object.uploaded().as_millis() <= cutoff {
                    // Cleanup is opportunistic: a transient delete failure
                    // must never turn an otherwise admissible plan upload
                    // into a failed request.
                    if bucket.delete(object.key()).await.is_ok() {
                        count = count.saturating_sub(1);
                        r2_class_a_ops = r2_class_a_ops.saturating_add(1);
                    }
                }
            }
        }
        if matches!(
            preimage_admission(count, is_active_or_applied),
            Admission::RejectQuota
        ) {
            return Response::error("GC plan preimage quota exceeded", 429);
        }
        if self.persist_plan_preimage(account, digest, &body).await? {
            r2_class_a_ops = r2_class_a_ops.saturating_add(1);
        }
        self.record_read_meter(
            &view,
            MeterDelta {
                r2_class_a_ops,
                ..Default::default()
            },
        )
        .await;
        Response::from_json(&serde_json::json!({"ok":"preimage_stored","digest":hex(&digest)}))
    }

    async fn put_manifest_retire_preimage(
        &self,
        account: &str,
        digest: &str,
        request: &mut Request,
    ) -> Result<Response> {
        let digest = required_hex::<32>(digest, "retirement plan digest")?;
        if request
            .headers()
            .get("content-length")?
            .and_then(|value| value.parse::<u64>().ok())
            .is_none_or(|length| length > MAX_GC_PLAN_PREIMAGE_BYTES)
        {
            return Response::error("retirement plan preimage exceeds size cap", 413);
        }
        let body = request.bytes().await?;
        if body.len() as u64 > MAX_GC_PLAN_PREIMAGE_BYTES {
            return Response::error("retirement plan preimage exceeds size cap", 413);
        }
        if body.len() < 33 || body[1..33] != digest {
            return Response::error("retirement plan digest mismatch", 400);
        }
        if engram_core::cloud::gateway::manifest_retire_plan_digest([0; 16], 0, [0; 32], &body)
            .is_err()
        {
            return Response::error("malformed retirement plan preimage", 400);
        }
        let view = self.load_wide_state().await?.snapshot();
        let is_active_or_applied = view.retire_receipts.contains_key(&digest)
            || view
                .sweep
                .current_plan
                .as_ref()
                .is_some_and(|plan| plan.plan_digest == digest);
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let prefix = format!("{account}/manifest-retire/");
        let listed = bucket
            .list()
            .prefix(prefix)
            .limit((GC_PLAN_PREIMAGE_CAP + 1) as u32)
            .execute()
            .await?;
        let mut count = listed.objects().len();
        let mut r2_class_a_ops = 1u64;
        if count > GC_PLAN_PREIMAGE_CAP / 2 {
            let cutoff = Date::now()
                .as_millis()
                .saturating_sub(GC_PLAN_PREIMAGE_SWEEP_AGE_MS);
            for object in listed.objects().iter().take(GC_PLAN_PREIMAGE_CAP + 1) {
                if object.uploaded().as_millis() <= cutoff
                    && bucket.delete(object.key()).await.is_ok()
                {
                    count = count.saturating_sub(1);
                    r2_class_a_ops = r2_class_a_ops.saturating_add(1);
                }
            }
        }
        if matches!(
            preimage_admission(count, is_active_or_applied),
            Admission::RejectQuota
        ) {
            return Response::error("retirement plan preimage quota exceeded", 429);
        }
        if self
            .persist_manifest_retire_preimage(account, digest, &body)
            .await?
        {
            r2_class_a_ops = r2_class_a_ops.saturating_add(1);
        }
        self.record_read_meter(
            &view,
            MeterDelta {
                r2_class_a_ops,
                ..Default::default()
            },
        )
        .await;
        Response::from_json(&serde_json::json!({
            "ok": "preimage_stored",
            "digest": hex(&digest),
        }))
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutMutation {
    account_generation: u32,
    object_id: String,
    pub_id: Option<String>,
    attempt: u32,
    object_type: u8,
    bytes: u64,
    wire_b3: String,
    now_do_ms: u64,
    /// Both fields are required for a session-tail claim and both are absent
    /// for ordinary publication uploads.
    session_ref: Option<String>,
    claim_seq: Option<u64>,
    #[serde(default)]
    worker_requests: u64,
    #[serde(default)]
    r2_class_b_ops: u64,
}

struct PreparedPutMutation {
    account_generation: u32,
    object_id: [u8; 16],
    binding: UploadBinding,
    now_do_ms: u64,
    session_ref: Option<[u8; 16]>,
    claim_seq: Option<u64>,
    worker_requests: u64,
    r2_class_b_ops: u64,
}

#[derive(Debug)]
enum PutMutationFailure {
    Gateway(GatewayError),
    Runtime(Error),
}

trait PutMutationBackend {
    async fn commit_put_mutation(
        &self,
        mutation: &PreparedPutMutation,
        finalize: bool,
    ) -> Result<std::result::Result<sql_state::CommittedPutMutation, GatewayError>>;
}

trait StateViewBackend {
    fn state_view_rebuilding(&self) -> bool;
    async fn read_account_state(&self) -> Result<sql_state::AccountStateRead>;
}

trait ReadViewGateway {
    fn read_view_rebuilding(&self) -> bool;
    async fn checkout_wide_read_gateway(&self) -> Result<(Gateway, CheckoutEpoch)>;
    fn ready_read_gateway(&self, gateway: Gateway, epoch: CheckoutEpoch) -> Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MeterRefusal {
    MalformedAccount,
    ObjectMismatch,
}

trait MeterBackend {
    fn meter_path_names_object(&self, account_name: &str) -> Result<bool>;
    async fn write_meter(&self, account_id: [u8; 16], meter: MeterDelta);
}

async fn execute_meter_request<B: MeterBackend>(
    backend: &B,
    account_name: &str,
    meter: MeterDelta,
) -> Result<std::result::Result<[u8; 16], MeterRefusal>> {
    let Some(account_id) = hex_to_array::<16>(account_name) else {
        return Ok(Err(MeterRefusal::MalformedAccount));
    };
    if !backend.meter_path_names_object(account_name)? {
        return Ok(Err(MeterRefusal::ObjectMismatch));
    }
    backend.write_meter(account_id, meter).await;
    Ok(Ok(account_id))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionReseedStatus {
    account_id: [u8; 16],
    generation: u32,
    session_index_incomplete: bool,
}

fn session_reseed_status_payload(status: SessionReseedStatus) -> serde_json::Value {
    serde_json::json!({
        "generation": status.generation,
        "sessionIndexIncomplete": status.session_index_incomplete,
    })
}

async fn execute_session_reseed_status<B: ReadViewGateway>(
    backend: &B,
) -> Result<Option<SessionReseedStatus>> {
    if backend.read_view_rebuilding() {
        return Ok(None);
    }

    let (gateway, checkout_epoch) = backend.checkout_wide_read_gateway().await?;
    let status = gateway
        .account_id()
        .ok_or_else(|| Error::RustError("account genesis is missing or malformed".into()))
        .map(|account_id| SessionReseedStatus {
            account_id,
            generation: gateway.account_generation(),
            session_index_incomplete: gateway.session_index_incomplete(),
        });
    // A scalar-read failure still returns the checked-out gateway to the cache.
    // Leaving it checked out would make one malformed account strand every
    // subsequent request behind a false re-entry failure.
    backend.ready_read_gateway(gateway, checkout_epoch)?;
    Ok(Some(status?))
}

async fn execute_put_mutation<B: PutMutationBackend>(
    backend: &B,
    mutation: &PreparedPutMutation,
    finalize: bool,
) -> std::result::Result<serde_json::Value, PutMutationFailure> {
    // This path is client-facing (the object PUT), so gateway rejections carry
    // typed HTTP status (a write-once/binding conflict is a 409, not an opaque
    // 500). The backend commits the transition before returning success.
    let committed = backend
        .commit_put_mutation(mutation, finalize)
        .await
        .map_err(PutMutationFailure::Runtime)?
        .map_err(PutMutationFailure::Gateway)?;
    match committed {
        sql_state::CommittedPutMutation::Claim(result) => Ok(serde_json::json!({
            "ok": match result {
                PutClaimOk::Claimed => "claimed",
                PutClaimOk::RetryPending => "retry_pending",
                PutClaimOk::AlreadyLive => "already_live",
            }
        })),
        sql_state::CommittedPutMutation::Finalize(upload_seq) => {
            Ok(serde_json::json!({"ok":"registered","uploadSeq":upload_seq}))
        }
    }
}

fn account_state_payload(
    view: &sql_state::AccountStateRead,
    calling_device: Option<[u8; 16]>,
) -> serde_json::Value {
    let heads: std::collections::BTreeMap<String, serde_json::Value> = view
        .heads
        .iter()
        .map(|(p, (o, h, epoch, enc))| {
            (
                hex(p),
                serde_json::json!({
                    "objectId": hex(o),
                    "commitHash": hex(h),
                    "keyEpoch": epoch,
                    "encodingId": enc,
                }),
            )
        })
        .collect();
    let control = view.control_records.last().map(|record| {
        serde_json::json!({
            "head": hex(&engram_core::control::record_hash(record)),
            "seq": record.seq,
        })
    });
    let plan_signers: std::collections::BTreeMap<[u8; 32], [u8; 32]> = view
        .control_records
        .iter()
        .filter_map(|record| match &record.body {
            engram_core::control::RecordBody::GcPlan { plan_digest, .. } => {
                Some((*plan_digest, record.signer_pubkey))
            }
            _ => None,
        })
        .collect();
    let quarantines: Vec<serde_json::Value> = view
        .quarantines
        .iter()
        .map(|row| {
            serde_json::json!({
                "objectId": hex(&row.object_id),
                "objectType": row.object_type,
                // Absent rather than zero-filled. A pending delete has no plan,
                // and the previous shape emitted an all-zero digest plus a
                // planPath URL pointing at a plan that never existed -- a link
                // an operator could follow to a 404 and conclude the plan was
                // lost rather than absent.
                "planDigest": row.plan_digest.as_ref().map(|digest| hex(digest)),
                "planSigner": row
                    .plan_digest
                    .as_ref()
                    .and_then(|digest| plan_signers.get(digest))
                    .map(|key| hex(key)),
                "planPath": row
                    .plan_digest
                    .as_ref()
                    .map(|digest| format!("/account/<account-id>/gc-plan/{}", hex(digest))),
                "quarantinedAt": row.quarantined_at_ms,
                "deleteNotBefore": row.delete_not_before_ms,
                // What authorized the delete, when no plan did.
                "deleteToken": row.delete_token.as_ref().map(|token| hex(token)),
                "lifecycle": row.lifecycle,
            })
        })
        .collect();
    let signer = view.current_plan.as_ref().map(|plan| hex(&plan.signer));
    let pending_ack_sessions = view
        .pending_session_reseed
        .iter()
        .map(|session| hex(session))
        .collect::<Vec<_>>();
    let session_last_settled = view
        .session_index
        .values()
        .map(|session| {
            serde_json::json!({
                "sessionRef": hex(&session.session_ref),
                "lastSettledTokenSeq": session.last_settled_token_seq,
            })
        })
        .collect::<Vec<_>>();
    let session_roots_attests = view
        .session_roots_attest_info
        .values()
        .map(|attest| {
            serde_json::json!({
                "signerPseudonym": hex(&attest.signer_pseudonym),
                "receivedAtMs": attest.received_at_ms,
                "liveCount": attest.live_count,
                "retiredCount": attest.retired_count,
                "rootsDigest": hex(&attest.roots_digest),
            })
        })
        .collect::<Vec<_>>();
    let last_session_roots_attest = view
        .session_roots_attest_info
        .values()
        .max_by_key(|attest| attest.received_at_ms)
        .map(|attest| {
            serde_json::json!({
                "signerPseudonym": hex(&attest.signer_pseudonym),
                "receivedAtMs": attest.received_at_ms,
                "liveCount": attest.live_count,
                "retiredCount": attest.retired_count,
                "rootsDigest": hex(&attest.roots_digest),
            })
        });
    let mut payload = serde_json::json!({
        "chainLen": view.control_records.len(),
        "control": control,
        "heads": heads,
        "generation": view.account_generation,
        "quotaBytes": view.quota_bytes,
        "usedBytes": view.used_bytes,
        "gcAlert": !quarantines.is_empty(),
        "gcPlanSigner": signer,
        "quarantines": quarantines,
        "pendingR2Deletes": view.pending_r2_deletes,
        "retentionN": view.retention_n,
        "retentionMigrationPending": view.retention_migration_pending,
        "migrationPendingDevices": view
            .migration_pending_devices
            .iter()
            .map(|device| hex(device))
            .collect::<Vec<_>>(),
        "registryIncomplete": view
            .registry_incomplete
            .iter()
            .map(|device| hex(device))
            .collect::<Vec<_>>(),
        "registryEntries": view.registry_entries,
        "retirementEligible": view.retirement_eligible,
        "retirementQuarantined": view.retirement_quarantined,
        "retirementDeletesPending": view.retirement_deletes_pending,
        "sessionReseedUnacked": pending_ack_sessions.clone(),
        "pendingReseedAckSessions": pending_ack_sessions.clone(),
        "pendingAckSessions": pending_ack_sessions,
        "sessionIndexIncomplete": view.session_index_incomplete,
        "missingSessionRootsAttesters": view
            .missing_session_roots_attesters
            .iter()
            .map(|pseudonym| hex(pseudonym))
            .collect::<Vec<_>>(),
        "sessionRootsAttests": session_roots_attests,
        "lastSessionRootsAttest": last_session_roots_attest,
        "gcBlockers": view
            .pending_session_reseed
            .iter()
            .map(|session| format!("session reseed acknowledgement pending: {}", hex(session)))
            .collect::<Vec<_>>(),
        "sessions": view
            .session_index
            .values()
            .map(|session| serde_json::json!({
                "sessionRef": hex(&session.session_ref),
                "registeredAtGeneration": session.registered_at_generation,
                "state": if session.state == 0 { "live" } else { "retired" },
                "terminalRoot": session.terminal_root.as_deref().map(hex),
                "lastSettledTokenSeq": session.last_settled_token_seq,
            }))
            .collect::<Vec<_>>(),
        "sessionLastSettled": session_last_settled,
    });
    if let (Some(device), Some(fields)) = (calling_device, payload.as_object_mut()) {
        fields.insert(
            "unresolvedTokenCasAuthorization".into(),
            view.unresolved_authorizations
                .get(&(
                    device,
                    engram_core::cloud::session_gateway::OP_CLASS_TOKEN_CAS,
                ))
                .copied()
                .map_or(serde_json::Value::Null, serde_json::Value::from),
        );
    }
    payload
}

async fn execute_read_view<B, F>(
    backend: &B,
    parse_request: F,
) -> Result<Option<(serde_json::Value, Option<[u8; 16]>)>>
where
    B: StateViewBackend,
    F: FnOnce() -> Result<Option<[u8; 16]>>,
{
    if backend.state_view_rebuilding() {
        return Ok(None);
    }

    // Request parsing stays ahead of storage reads so malformed headers do not
    // perform work on an account the request cannot address.
    let calling_device = parse_request()?;
    let view = backend.read_account_state().await?;
    let account_id = view.account_id;
    Ok(Some((
        account_state_payload(&view, calling_device),
        account_id,
    )))
}

impl PutMutationBackend for EngramAccountDo {
    async fn commit_put_mutation(
        &self,
        mutation: &PreparedPutMutation,
        finalize: bool,
    ) -> Result<std::result::Result<sql_state::CommittedPutMutation, GatewayError>> {
        let mut meter = MeterDelta {
            worker_requests: mutation.worker_requests,
            r2_class_b_ops: mutation.r2_class_b_ops,
            ..Default::default()
        };
        meter.add_assign(self.take_request_meter());
        meter.do_requests = meter.do_requests.saturating_add(1);
        let outcome = sql_state::process_put_mutation(
            &self.state,
            &sql_state::PutMutation {
                account_generation: mutation.account_generation,
                object_id: mutation.object_id,
                binding: mutation.binding.clone(),
                now_do_ms: mutation.now_do_ms,
                session_ref: mutation.session_ref,
                claim_seq: mutation.claim_seq,
                finalize,
            },
            meter,
            Date::now().as_millis() as i64,
        )
        .await?;
        if outcome.is_ok() {
            // The SQL transaction is authoritative. Supersede any full
            // checkout suspended on a non-storage await and force the next
            // explicitly-wide route to hydrate the committed rows.
            self.cache.supersede_checkout();
            self.drop_cache();
        }
        Ok(outcome)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteMutation {
    account_generation: u32,
    object_id: String,
    delete_token: String,
    object_type: u8,
    bytes: u64,
    wire_b3: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutAbortMutation {
    session_ref: String,
    object_id: String,
}

impl StateViewBackend for EngramAccountDo {
    fn state_view_rebuilding(&self) -> bool {
        self.rebuilding()
    }

    async fn read_account_state(&self) -> Result<sql_state::AccountStateRead> {
        let view = sql_state::read_account_state(&self.state)?;
        if view.reseed_inventory_pending {
            self.cache.mark_reconstructing();
            let _ = self.state.storage().set_alarm(1000i64).await;
            return Err(Error::RustError("account rebuilding".into()));
        }
        Ok(view)
    }
}

impl ReadViewGateway for EngramAccountDo {
    fn read_view_rebuilding(&self) -> bool {
        self.rebuilding()
    }

    async fn checkout_wide_read_gateway(&self) -> Result<(Gateway, CheckoutEpoch)> {
        self.checkout_wide_gateway(BootstrapAuthz::default()).await
    }

    fn ready_read_gateway(&self, gateway: Gateway, epoch: CheckoutEpoch) -> Result<()> {
        self.ready_gateway(gateway, Some(epoch))
    }
}

impl MeterBackend for EngramAccountDo {
    fn meter_path_names_object(&self, account_name: &str) -> Result<bool> {
        // The path name selected this Durable Object. Re-derive that name and
        // compare it with the runtime identity before attributing any usage.
        let namespace = self.env.durable_object("ENGRAM_ACCOUNT")?;
        let named_object = namespace.id_from_name(account_name)?;
        Ok(named_object == self.state.id())
    }

    async fn write_meter(&self, account_id: [u8; 16], meter: MeterDelta) {
        let now = Date::now().as_millis() as i64;
        if let Err(error) = sql_state::record_metering(&self.state, account_id, meter, now).await {
            console_error!("usage meter request skipped: {error}");
        }
    }
}

impl EngramAccountDo {
    async fn handle_meter(&self, account_name: &str, request: &mut Request) -> Result<Response> {
        let meter: MeterDelta = request.json().await?;
        match execute_meter_request(self, account_name, meter).await? {
            Ok(_) => Response::from_json(&serde_json::json!({"ok":"metered"})),
            Err(MeterRefusal::MalformedAccount) => {
                Response::error("meter account must be 32 hex chars", 400)
            }
            Err(MeterRefusal::ObjectMismatch) => {
                Response::error("meter account does not name this object", 403)
            }
        }
    }

    fn take_request_meter(&self) -> MeterDelta {
        std::mem::take(&mut *self.request_meter.borrow_mut())
    }

    fn drop_cache(&self) {
        self.cache.drop();
    }

    fn rebuilding(&self) -> bool {
        self.cache.is_reconstructing()
    }

    fn rebuilding_response(&self) -> Result<Response> {
        Response::error("account rebuilding", 409)
    }

    async fn narrow_read_rebuilding_error(&self) -> Error {
        self.cache.mark_reconstructing();
        let _ = self.state.storage().set_alarm(1000i64).await;
        Error::RustError("account rebuilding".into())
    }

    async fn checkout_wide_gateway(
        &self,
        bootstrap: BootstrapAuthz,
    ) -> Result<(Gateway, CheckoutEpoch)> {
        let (previous, epoch) = self.cache.checkout();
        let gateway = match previous {
            CacheState::Ready(gateway) => *gateway,
            CacheState::Cold => {
                self.cache.hydrating();
                let state = match self.load_wide_state().await {
                    Ok(state) => state,
                    Err(error) => {
                        self.drop_cache();
                        return Err(error);
                    }
                };
                match Gateway::load(state) {
                    Ok(gateway) => gateway,
                    Err(error) => {
                        self.drop_cache();
                        return Err(Error::RustError(format!(
                            "gateway hydrate failed: {error:?}"
                        )));
                    }
                }
            }
            CacheState::Reconstructing => {
                self.drop_cache();
                return Err(Error::RustError("account is rebuilding".into()));
            }
            CacheState::Hydrating | CacheState::CheckedOut => {
                self.drop_cache();
                return Err(Error::RustError(
                    "account cache re-entry during checkout".into(),
                ));
            }
        };
        self.cache
            .ensure_owner(epoch)
            .map_err(checkout_ownership_error)?;
        // This flag is a read-only decision input: no mutation separates the
        // read from the branch, so an owned snapshot provides no extra safety.
        if gateway.reseed_inventory_pending() {
            self.cache.mark_reconstructing();
            let _ = self.state.storage().set_alarm(1000i64).await;
            return Err(Error::RustError("account rebuilding".into()));
        }
        Ok((gateway.with_bootstrap(bootstrap), epoch))
    }

    fn ready_gateway(&self, gateway: Gateway, epoch: Option<CheckoutEpoch>) -> Result<()> {
        match epoch {
            Some(epoch) => self
                .cache
                .ready(gateway, epoch)
                .map_err(checkout_ownership_error),
            None => {
                self.cache.ready_reconstructed(gateway);
                Ok(())
            }
        }
    }

    fn begin_reconstructing(
        &self,
        epoch: CheckoutEpoch,
    ) -> std::result::Result<(), CheckoutOwnershipError> {
        self.cache.begin_reconstructing(epoch)
    }

    async fn load_wide_state(&self) -> Result<GatewayState> {
        sql_state::load(&self.state).await
    }

    async fn persist_state(
        &self,
        gateway: &mut Gateway,
        epoch: Option<CheckoutEpoch>,
    ) -> Result<()> {
        self.persist_state_with_meter(gateway, MeterDelta::default(), epoch)
            .await
    }

    async fn persist_state_with_meter(
        &self,
        gateway: &mut Gateway,
        meter: MeterDelta,
        epoch: Option<CheckoutEpoch>,
    ) -> Result<()> {
        self.persist_state_counted(gateway, meter, true, epoch)
            .await
    }

    async fn persist_state_uncounted(
        &self,
        gateway: &mut Gateway,
        meter: MeterDelta,
        epoch: Option<CheckoutEpoch>,
    ) -> Result<()> {
        self.persist_state_counted(gateway, meter, false, epoch)
            .await
    }

    async fn persist_state_counted(
        &self,
        gateway: &mut Gateway,
        mut meter: MeterDelta,
        count_request: bool,
        epoch: Option<CheckoutEpoch>,
    ) -> Result<()> {
        if let Some(epoch) = epoch {
            self.cache
                .ensure_owner(epoch)
                .map_err(checkout_ownership_error)?;
        }
        meter.add_assign(self.take_request_meter());
        if count_request {
            meter.do_requests = meter.do_requests.saturating_add(1);
        }
        meter.do_sql_rows_read = meter
            .do_sql_rows_read
            .saturating_add(sql_state::take_last_load_rows());
        sql_state::persist_with_meter(
            &self.state,
            gateway,
            meter,
            Some(Date::now().as_millis() as i64),
        )
        .await
    }

    async fn record_read_meter(
        &self,
        view: &engram_core::cloud::gateway::GatewayHydration,
        meter: MeterDelta,
    ) {
        let meter = self.prepare_read_meter(meter);
        let Some(account_id) = view
            .chain
            .first()
            .and_then(|wire| engram_core::control::record_from_bytes(wire))
            .and_then(|record| match record.body {
                engram_core::control::RecordBody::Genesis { account_id, .. } => Some(account_id),
                _ => None,
            })
        else {
            return;
        };
        self.persist_read_meter(account_id, meter).await;
    }

    async fn record_read_meter_for_account(&self, account_id: [u8; 16], meter: MeterDelta) {
        let meter = self.prepare_read_meter(meter);
        self.persist_read_meter(account_id, meter).await;
    }

    async fn record_read_meter_for_optional_account(
        &self,
        account_id: Option<[u8; 16]>,
        meter: MeterDelta,
    ) {
        let meter = self.prepare_read_meter(meter);
        if let Some(account_id) = account_id {
            self.persist_read_meter(account_id, meter).await;
        }
    }

    fn prepare_read_meter(&self, mut meter: MeterDelta) -> MeterDelta {
        meter.add_assign(self.take_request_meter());
        meter.do_requests = meter.do_requests.saturating_add(1);
        meter.do_sql_rows_read = meter
            .do_sql_rows_read
            .saturating_add(sql_state::take_last_load_rows());
        meter
    }

    async fn persist_read_meter(&self, account_id: [u8; 16], meter: MeterDelta) {
        if let Err(error) = sql_state::record_metering(
            &self.state,
            account_id,
            meter,
            Date::now().as_millis() as i64,
        )
        .await
        {
            console_error!("usage read measurement skipped: {error}");
        }
    }

    async fn read_generation_marker(&self, account: &str) -> Result<Option<(u32, String)>> {
        let key = format!("{account}/{GENERATION_MARKER_SUFFIX}");
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let Some(object) = bucket.get(&key).execute().await? else {
            return Ok(None);
        };
        let etag = object.etag().to_string();
        let bytes = object
            .body()
            .ok_or_else(|| Error::RustError("generation marker has no body".into()))?
            .bytes()
            .await?;
        let bytes: [u8; 4] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::RustError("generation marker is malformed".into()))?;
        let generation = u32::from_be_bytes(bytes);
        Ok(Some((generation, etag)))
    }

    async fn write_generation_marker(
        &self,
        account: &str,
        generation: u32,
        expected_etag: Option<&str>,
    ) -> Result<bool> {
        let key = format!("{account}/{GENERATION_MARKER_SUFFIX}");
        let conditional = match expected_etag {
            Some(etag) => Conditional {
                etag_matches: Some(etag.to_string()),
                ..Default::default()
            },
            None => Conditional {
                etag_does_not_match: Some("*".to_string()),
                ..Default::default()
            },
        };
        Ok(self
            .env
            .bucket("ENGRAM_OBJECTS")?
            .put(&key, generation.to_be_bytes().to_vec())
            .only_if(conditional)
            .execute()
            .await?
            .is_some())
    }

    async fn handle_device_auth(&self, body: &[u8]) -> Result<Response> {
        let (request, op_body) = match split_signed_wire(body) {
            Ok(parts) => parts,
            Err(_) => return Response::error("malformed request", 400),
        };
        let worker_token_seed = crate::auth::worker_token_seed(&self.env);
        let platform_now_ms = Date::now().as_millis();
        // The single await is the Durable Object storage transaction; all
        // reads, authorization checks, nonce insertion, clock update, and
        // receipt write occur without yielding to process another request.
        let outcome = match sql_state::process_device_auth(
            &self.state,
            &request,
            op_body,
            platform_now_ms,
            worker_token_seed,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => return Response::error("device-auth state transaction failed", 500),
        };
        match outcome {
            Ok(committed) => {
                self.cache.apply_device_auth_commit(&request, &committed);
                let mut response = Response::from_json(&serde_json::json!({
                    "ok": "token_minted",
                    "token": committed.token,
                }))?;
                response.headers_mut().set("Cache-Control", "no-store")?;
                Ok(response)
            }
            Err(error) => {
                let (message, status) = gateway_error(&error);
                Response::error(message, status)
            }
        }
    }

    async fn handle_narrow_object_reserve(&self, body: &[u8]) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let (request, op_body) = match split_signed_wire(body) {
            Ok(parsed) => parsed,
            Err(_) => return Response::error("malformed request", 400),
        };
        let mut meter = self.take_request_meter();
        meter.do_requests = meter.do_requests.saturating_add(1);
        let outcome = match sql_state::process_object_reserve(
            &self.state,
            &request,
            op_body,
            Date::now().as_millis(),
            meter,
            Date::now().as_millis() as i64,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                console_error!("narrow object reserve transaction failed: {error}");
                return Response::error("object reserve state transaction failed", 500);
            }
        };
        match outcome {
            Ok(sql_state::CommittedObjectReserve::Reserved) => {
                // The SQL commit supersedes every snapshot that predates this
                // reservation or its expiry sweep.
                self.cache.supersede_checkout();
                self.drop_cache();
                Response::from_json(&serde_json::json!({"ok":"reserved"}))
            }
            Ok(sql_state::CommittedObjectReserve::ReservationState(state)) => {
                self.cache.supersede_checkout();
                self.drop_cache();
                Response::from_json(&serde_json::json!({"ok":"reservation_state","state":state}))
            }
            Err(error) => {
                let (message, status) = gateway_error(&error);
                Response::error(message, status)
            }
        }
    }

    async fn handle_narrow_head_cas(&self, body: &[u8]) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let (request, op_body) = match split_signed_wire(body) {
            Ok(parsed) => parsed,
            Err(_) => return Response::error("malformed request", 400),
        };
        let mut meter = self.take_request_meter();
        meter.do_requests = meter.do_requests.saturating_add(1);
        let outcome = match sql_state::process_head_cas(
            &self.state,
            &request,
            op_body,
            Date::now().as_millis(),
            meter,
            Date::now().as_millis() as i64,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                console_error!("narrow head CAS transaction failed: {error}");
                return Response::error("head CAS state transaction failed", 500);
            }
        };
        match outcome {
            Ok(_) => {
                // The SQL commit is authoritative. A suspended wide checkout
                // cannot later persist a snapshot that predates this head move.
                self.cache.supersede_checkout();
                self.drop_cache();
                Response::from_json(&serde_json::json!({"ok":"head_cas"}))
            }
            Err(refusal) => {
                let (mut message, status) = gateway_error(&refusal.error);
                if !refusal.offenders.is_empty() {
                    let ids = refusal
                        .offenders
                        .iter()
                        .map(|id| hex(id))
                        .collect::<Vec<_>>()
                        .join(",");
                    message.push_str("; offending object ids: ");
                    message.push_str(&ids);
                }
                Response::error(message, status)
            }
        }
    }

    async fn handle_narrow_journal_intent_append(&self, body: &[u8]) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let (request, op_body) = match split_signed_wire(body) {
            Ok(parsed) => parsed,
            Err(_) => return Response::error("malformed request", 400),
        };
        let mut meter = self.take_request_meter();
        meter.do_requests = meter.do_requests.saturating_add(1);
        let outcome = match sql_state::process_journal_intent_append(
            &self.state,
            &request,
            op_body,
            Date::now().as_millis(),
            meter,
            Date::now().as_millis() as i64,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                console_error!("narrow journal append transaction failed: {error}");
                return Response::error("journal append state transaction failed", 500);
            }
        };
        match outcome {
            Ok(committed) => {
                // SQL is authoritative; discard snapshots that predate this
                // device's journal tail and nonce/register updates.
                self.cache.supersede_checkout();
                self.drop_cache();
                Response::from_json(&serde_json::json!({
                    "ok":"intent_registered",
                    "intentSeq":committed.intent_seq,
                }))
            }
            Err(error) => {
                let (message, status) = gateway_error(&error);
                Response::error(message, status)
            }
        }
    }

    async fn handle_narrow_register_historical(&self, body: &[u8]) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let (request, op_body) = match split_signed_wire(body) {
            Ok(parsed) => parsed,
            Err(_) => return Response::error("malformed request", 400),
        };
        let mut meter = self.take_request_meter();
        meter.do_requests = meter.do_requests.saturating_add(1);
        let outcome = match sql_state::process_register_historical(
            &self.state,
            &request,
            op_body,
            Date::now().as_millis(),
            meter,
            Date::now().as_millis() as i64,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                console_error!("narrow historical registration transaction failed: {error}");
                return Response::error("historical registration state transaction failed", 500);
            }
        };
        match outcome {
            Ok(committed) => {
                // SQL is authoritative; discard snapshots that predate the
                // registry rows, frontier, nonce, and register updates.
                self.cache.supersede_checkout();
                self.drop_cache();
                Response::from_json(&serde_json::json!({
                    "ok":"register_historical",
                    "registered":committed.registered,
                }))
            }
            Err(error) => {
                let (message, status) = gateway_error(&error);
                Response::error(message, status)
            }
        }
    }

    async fn handle_narrow_registration_complete(&self, body: &[u8]) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let (request, op_body) = match split_signed_wire(body) {
            Ok(parsed) => parsed,
            Err(_) => return Response::error("malformed request", 400),
        };
        let mut meter = self.take_request_meter();
        meter.do_requests = meter.do_requests.saturating_add(1);
        let outcome = match sql_state::process_registration_complete(
            &self.state,
            &request,
            op_body,
            Date::now().as_millis(),
            meter,
            Date::now().as_millis() as i64,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                console_error!("narrow registration completion transaction failed: {error}");
                return Response::error("registration completion state transaction failed", 500);
            }
        };
        match outcome {
            Ok(committed) => {
                // SQL is authoritative; discard snapshots that predate the
                // migration registers, nonce, and metering updates.
                self.cache.supersede_checkout();
                self.drop_cache();
                Response::from_json(&serde_json::json!({
                    "ok":"registration_complete",
                    "device":hex(&committed.device),
                    "migrationComplete":committed.migration_complete,
                }))
            }
            Err(error) => {
                let (message, status) = gateway_error(&error);
                Response::error(message, status)
            }
        }
    }

    async fn handle_narrow_account_purge_request(&self, body: &[u8]) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let (request, op_body) = match split_signed_wire(body) {
            Ok(parsed) => parsed,
            Err(_) => return Response::error("malformed request", 400),
        };
        let outcome = match sql_state::process_account_purge_request(
            &self.state,
            &request,
            op_body,
            Date::now().as_millis(),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                console_error!("narrow account purge request transaction failed: {error}");
                return Response::error("account purge request state transaction failed", 500);
            }
        };
        match outcome {
            Ok(_) => {
                self.cache.supersede_checkout();
                self.drop_cache();
                Response::from_json(&serde_json::json!({
                    "ok":"purge_accepted",
                    "status":"run DELETE /account/<account-id>/purge to execute; state is queryable until deletion completes",
                }))
            }
            Err(error) => {
                let (message, status) = gateway_error(&error);
                Response::error(message, status)
            }
        }
    }

    async fn handle_narrow_restore_pin(&self, body: &[u8], release: bool) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let (request, op_body) = match split_signed_wire(body) {
            Ok(parsed) => parsed,
            Err(_) => return Response::error("malformed request", 400),
        };
        let mut meter = self.take_request_meter();
        meter.do_requests = meter.do_requests.saturating_add(1);
        let now = Date::now().as_millis();
        let result = if release {
            sql_state::process_restore_pin_release(
                &self.state,
                &request,
                op_body,
                now,
                meter,
                now as i64,
            )
            .await
        } else {
            sql_state::process_restore_pin(&self.state, &request, op_body, now, meter, now as i64)
                .await
        };
        match result {
            Ok(Ok(committed)) => {
                // A cached wide snapshot predating a committed pin must never overwrite it.
                self.cache.supersede_checkout();
                self.drop_cache();
                match committed {
                    GatewayOk::PinSet {
                        pin_id,
                        pin_generation,
                    } => Response::from_json(
                        &serde_json::json!({"ok":"pin_set","pinId":hex(&pin_id),"pinGeneration":pin_generation}),
                    ),
                    GatewayOk::PinReleased { pin_generation } => Response::from_json(
                        &serde_json::json!({"ok":"pin_released","pinGeneration":pin_generation}),
                    ),
                    _ => Response::error("unexpected restore pin result", 500),
                }
            }
            Ok(Err(error)) => {
                let (message, status) = gateway_error(&error);
                Response::error(message, status)
            }
            Err(error) => {
                console_error!("narrow restore pin transaction failed: {error}");
                Response::error("restore pin state transaction failed", 500)
            }
        }
    }

    async fn handle_narrow_quota_adjust(&self, body: &[u8]) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let (request, op_body) = match split_signed_wire(body) {
            Ok(parsed) => parsed,
            Err(_) => return Response::error("malformed request", 400),
        };
        let mut meter = self.take_request_meter();
        meter.do_requests = meter.do_requests.saturating_add(1);
        let outcome = match sql_state::process_quota_adjust(
            &self.state,
            &request,
            op_body,
            Date::now().as_millis(),
            meter,
            Date::now().as_millis() as i64,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                console_error!("narrow quota-adjust transaction failed: {error}");
                return Response::error("quota-adjust state transaction failed", 500);
            }
        };
        match outcome {
            Ok(committed) => {
                // SQL is authoritative; discard snapshots that predate the quota,
                // nonce, clock, and metering updates.
                self.cache.supersede_checkout();
                self.drop_cache();
                Response::from_json(&serde_json::json!({
                    "ok":"quota_adjusted",
                    "quotaBytes":committed.quota_bytes,
                }))
            }
            Err(error) => {
                let (message, status) = gateway_error(&error);
                Response::error(message, status)
            }
        }
    }

    async fn handle_explicit_wide_op(
        &self,
        account: &str,
        body: &[u8],
        bootstrap: BootstrapAuthz,
    ) -> Result<Response> {
        // The GC-plan preimage is a non-storage R2 write, which OPENS
        // the DO input gate (input gates only fence storage I/O). It
        // must happen BEFORE the state load so that the load → process →
        // persist sequence below has no gate-opening await between the
        // snapshot and its commit — otherwise a concurrent RESTORE_PIN
        // (or rescue/head move) landing during this R2 write would be
        // clobbered by the stale-snapshot overwrite, and the pinned
        // object could be quarantined and deleted. The preimage is a
        // write-once, self-keyed (digest = BLAKE3 of the body) read-only
        // visibility artifact never consulted for authorization, so
        // writing it before the request is signature-checked is inert:
        // process() below still rejects an unauthorized or stale plan.
        // Read the secret before checkout; the transaction itself performs
        // only pure gateway work and never awaits while holding the seed.
        let worker_token_seed = crate::auth::worker_token_seed(&self.env);
        let mut request_meter = MeterDelta::default();
        if let Some((digest, plan_body)) = gc_plan_body(body)? {
            if self
                .persist_plan_preimage(account, digest, plan_body)
                .await?
            {
                request_meter.r2_class_a_ops = request_meter.r2_class_a_ops.saturating_add(1);
            }
        }
        if let Some((digest, plan_body)) = manifest_retire_body(body)? {
            if self
                .persist_manifest_retire_preimage(account, digest, plan_body)
                .await?
            {
                request_meter.r2_class_a_ops = request_meter.r2_class_a_ops.saturating_add(1);
            }
        }
        let is_reseed = do_reseed_body(body)?;
        let mut reseed_attempt = 0;
        loop {
            // The marker read is deliberately before checkout. The only
            // await after checkout for a reseed is the CAS write below;
            // persistence then stays inside the storage transaction.
            let marker = if is_reseed {
                request_meter.r2_class_b_ops = request_meter.r2_class_b_ops.saturating_add(1);
                self.read_generation_marker(account).await?
            } else {
                None
            };
            let (mut gateway, checkout_epoch) =
                match self.checkout_wide_gateway(bootstrap.clone()).await {
                    Ok((gateway, epoch)) if is_reseed => (
                        gateway.with_generation_floor(
                            marker.as_ref().map_or(0, |(generation, _)| *generation),
                        ),
                        epoch,
                    ),
                    Ok((gateway, epoch)) => (gateway, epoch),
                    Err(_) => return Response::error("gateway load failed", 500),
                };
            let now = Date::now().as_millis().max(gateway.snapshot().last_do_ms);
            match gateway.process_with_seed(body, now, worker_token_seed) {
                Ok(ok) => {
                    if let GatewayOk::Reseeded {
                        account_generation, ..
                    } = &ok
                    {
                        let marker_written = self
                            .write_generation_marker(
                                account,
                                *account_generation,
                                marker.as_ref().map(|(_, etag)| etag.as_str()),
                            )
                            .await?;
                        if marker_written {
                            request_meter.r2_class_a_ops =
                                request_meter.r2_class_a_ops.saturating_add(1);
                        }
                        if !marker_written {
                            self.drop_cache();
                            if reseed_attempt == 0 {
                                reseed_attempt = 1;
                                continue;
                            }
                            return Response::error(
                                "generation marker changed concurrently; retry reseed",
                                409,
                            );
                        }
                        *self.reconstruction_account.borrow_mut() = Some(account.to_string());
                        if let Err(CheckoutOwnershipError::Lost) =
                            self.begin_reconstructing(checkout_epoch)
                        {
                            self.drop_cache();
                            if reseed_attempt == 0 {
                                reseed_attempt = 1;
                                continue;
                            }
                            return Response::error(
                                "gateway checkout changed concurrently; retry reseed",
                                409,
                            );
                        }
                        // Persist the generation fence and reconstruction
                        // freeze before the first R2 await. A crash or a
                        // concurrent request can therefore never observe an
                        // unfenced, partially rebuilt account.
                        if let Err(error) = self
                            .persist_state_with_meter(
                                &mut gateway,
                                request_meter,
                                Some(checkout_epoch),
                            )
                            .await
                        {
                            self.drop_cache();
                            return Err(error);
                        }
                        request_meter = MeterDelta::default();
                        self.state.storage().set_alarm(1000i64).await?;
                        let reconstruction_meter =
                            match self.reconstruct_r2_inventory(account, &mut gateway).await {
                                Ok(meter) => meter,
                                Err(error) => {
                                    self.drop_cache();
                                    return Err(error);
                                }
                            };
                        request_meter.add_assign(reconstruction_meter);
                    }
                    let reseeded = matches!(&ok, GatewayOk::Reseeded { .. });
                    let persist_result = if reseeded {
                        self.persist_state_uncounted(
                            &mut gateway,
                            request_meter,
                            Some(checkout_epoch),
                        )
                        .await
                    } else {
                        self.persist_state_with_meter(
                            &mut gateway,
                            request_meter,
                            Some(checkout_epoch),
                        )
                        .await
                    };
                    if let Err(error) = persist_result {
                        self.drop_cache();
                        return Err(error);
                    }
                    if reseeded {
                        self.reconstruction_account.borrow_mut().take();
                        self.state.storage().delete_alarm().await?;
                    }
                    let registration = match &ok {
                        GatewayOk::SessionRegistered {
                            session_ref,
                            account_generation,
                            handle_key_generation,
                            handle_verifying_key,
                        } => Some((
                            *session_ref,
                            *account_generation,
                            *handle_key_generation,
                            *handle_verifying_key,
                        )),
                        _ => None,
                    };
                    let payload = match ok {
                        GatewayOk::GenesisCreated { head } => {
                            serde_json::json!({"ok":"genesis_created","head":hex(&head)})
                        }
                        GatewayOk::ControlAppended { head, seq } => {
                            serde_json::json!({"ok":"control_appended","head":hex(&head),"seq":seq})
                        }
                        GatewayOk::HeadCasOk => serde_json::json!({"ok":"head_cas"}),
                        GatewayOk::Reserved => serde_json::json!({"ok":"reserved"}),
                        GatewayOk::ReservationState(state) => {
                            serde_json::json!({"ok":"reservation_state","state":state})
                        }
                        GatewayOk::PinSet {
                            pin_id,
                            pin_generation,
                        } => {
                            serde_json::json!({"ok":"pin_set","pinId":hex(&pin_id),"pinGeneration":pin_generation})
                        }
                        GatewayOk::PinReleased { pin_generation } => {
                            serde_json::json!({"ok":"pin_released","pinGeneration":pin_generation})
                        }
                        GatewayOk::LeaseAcquired {
                            sweep_epoch,
                            inventory_cutoff,
                        } => {
                            serde_json::json!({"ok":"lease_acquired","sweepEpoch":sweep_epoch,"inventoryCutoff":inventory_cutoff})
                        }
                        GatewayOk::LeaseRenewed => serde_json::json!({"ok":"lease_renewed"}),
                        GatewayOk::LeaseReleased => serde_json::json!({"ok":"lease_released"}),
                        GatewayOk::Quarantined { count, plan_digest } => {
                            serde_json::json!({"ok":"quarantined","count":count,"planDigest":hex(&plan_digest),"peerAlert":true})
                        }
                        GatewayOk::DeletePending { count, plan_digest } => {
                            serde_json::json!({"ok":"delete_pending","count":count,"planDigest":hex(&plan_digest),"retry":"POST /account/<account-id>/gc-delete"})
                        }
                        GatewayOk::GcPlanAlreadyApplied {
                            phase,
                            affected_count,
                        } => {
                            serde_json::json!({"ok":"gc_plan_already_applied","phase":phase,"count":affected_count})
                        }
                        GatewayOk::Unquarantined { count } => {
                            serde_json::json!({"ok":"unquarantined","count":count})
                        }
                        GatewayOk::IntentRegistered { intent_seq } => {
                            serde_json::json!({"ok":"intent_registered","intentSeq":intent_seq})
                        }
                        GatewayOk::Reseeded {
                            account_generation,
                            heads,
                        } => {
                            serde_json::json!({"ok":"reseeded","accountGeneration":account_generation,"heads":heads,"inventoryRebuilt":true})
                        }
                        GatewayOk::ReseedConfirmed { writes_open } => {
                            serde_json::json!({"ok":"reseed_confirmed","writesOpen":writes_open})
                        }
                        GatewayOk::PurgeAccepted => {
                            serde_json::json!({"ok":"purge_accepted","status":"run DELETE /account/<account-id>/purge to execute; state is queryable until deletion completes"})
                        }
                        GatewayOk::SessionRegistered {
                            session_ref,
                            account_generation,
                            handle_key_generation,
                            handle_verifying_key,
                        } => serde_json::json!({
                            "ok":"session_registered",
                            "sessionRef":hex(&session_ref),
                            "accountGeneration":account_generation,
                            "handleKeyGeneration":handle_key_generation,
                            "handleVerifyingKey":hex(&handle_verifying_key),
                        }),
                        GatewayOk::SessionRootsAttested {
                            index_complete,
                            missing_live,
                        } => serde_json::json!({
                            "ok":"session_roots_attested",
                            "indexComplete":index_complete,
                            "missingLive":missing_live,
                        }),
                        GatewayOk::SessionRetired { session_ref } => serde_json::json!({
                            "ok":"session_retired",
                            "sessionRef":hex(&session_ref),
                        }),
                        GatewayOk::TokenMinted { token } => serde_json::json!({
                            "ok":"token_minted",
                            "token":token,
                        }),
                        GatewayOk::QuotaAdjusted { quota_bytes } => serde_json::json!({
                            "ok":"quota_adjusted",
                            "quotaBytes":quota_bytes,
                        }),
                        GatewayOk::RetireExecuted {
                            phase,
                            candidate_count,
                            plan_digest,
                        } => serde_json::json!({
                            "ok":"retire_executed",
                            "phase":phase,
                            "candidateCount":candidate_count,
                            "planDigest":hex(&plan_digest),
                        }),
                        GatewayOk::RetireAlreadyApplied {
                            phase,
                            candidate_count,
                        } => serde_json::json!({
                            "ok":"retire_already_applied",
                            "phase":phase,
                            "candidateCount":candidate_count,
                        }),
                        GatewayOk::ManifestRescued { device, rank } => serde_json::json!({
                            "ok":"manifest_rescued",
                            "device":hex(&device),
                            "rank":rank,
                        }),
                        GatewayOk::RetentionPolicySet { retention_n } => serde_json::json!({
                            "ok":"retention_policy_set",
                            "retentionN":retention_n,
                        }),
                        GatewayOk::RegisterHistorical { registered } => serde_json::json!({
                            "ok":"register_historical",
                            "registered":registered,
                        }),
                        GatewayOk::RegistrationComplete {
                            device,
                            migration_complete,
                        } => serde_json::json!({
                            "ok":"registration_complete",
                            "device":hex(&device),
                            "migrationComplete":migration_complete,
                        }),
                        GatewayOk::MigrationExcluded {
                            device,
                            migration_complete,
                        } => serde_json::json!({
                            "ok":"migration_excluded",
                            "device":hex(&device),
                            "migrationComplete":migration_complete,
                        }),
                        GatewayOk::RegistryProjection { entries, next_rank } => {
                            serde_json::json!({
                                "ok":"registry_projection",
                                "entries":entries.iter().map(|e| serde_json::json!({
                                    "device":hex(&e.device),
                                    "rank":e.rank,
                                    "manifestId":hex(&e.manifest_id),
                                    "parentManifest":hex(&e.parent_manifest),
                                    "state":e.state as u8,
                                    "closureBytes":e.closure_bytes,
                                    "registeredAtMs":e.registered_at_ms,
                                     "quarantinedAtMs":e.quarantined_at_ms,
                                     "qPlanDigest":e.q_plan_digest.map(|digest| hex(&digest)),
                                     "deleteCompletion":e.delete_completion,
                                     "registryGeneration":e.registry_generation,
                                })).collect::<Vec<_>>(),
                                "nextRank":next_rank,
                            })
                        }
                    };
                    let ready_epoch = (!reseeded).then_some(checkout_epoch);
                    self.ready_gateway(gateway, ready_epoch)?;
                    if let Some((session_ref, generation, key_generation, verifying_key)) =
                        registration
                    {
                        self.push_session_registration(
                            session_ref,
                            generation,
                            key_generation,
                            verifying_key,
                        )
                        .await?;
                    }
                    let mut response = Response::from_json(&payload)?;
                    // A minted token is a bearer credential whichever route
                    // carried the op (bearer-less /device-auth or a
                    // WT-renewed /op): no cache layer may retain it.
                    if payload.get("token").is_some() {
                        response.headers_mut().set("Cache-Control", "no-store")?;
                    }
                    return Ok(response);
                }
                Err(error) => {
                    self.drop_cache();
                    let (message, status) = gateway_error(&error);
                    return Response::error(message, status);
                }
            }
        }
    }

    async fn handle_narrow_put_mutation(
        &self,
        request: &mut Request,
        finalize: bool,
    ) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        let mutation: PutMutation = request.json().await?;
        let object_id = required_hex::<16>(&mutation.object_id, "object id")?;
        let binding = UploadBinding {
            pub_id: mutation
                .pub_id
                .as_deref()
                .map(|value| required_hex::<16>(value, "publication id"))
                .transpose()?,
            attempt: mutation.attempt,
            object_type: mutation.object_type,
            bytes: mutation.bytes,
            wire_b3: required_hex::<32>(&mutation.wire_b3, "wire digest")?,
        };
        if mutation.session_ref.is_some() != mutation.claim_seq.is_some() {
            return Response::error(
                "session reference and claim sequence must be supplied together",
                400,
            );
        }
        let session_ref = mutation
            .session_ref
            .as_deref()
            .map(|value| required_hex::<16>(value, "session reference"))
            .transpose()?;
        let prepared = PreparedPutMutation {
            account_generation: mutation.account_generation,
            object_id,
            binding,
            now_do_ms: mutation.now_do_ms,
            session_ref,
            claim_seq: mutation.claim_seq,
            worker_requests: mutation.worker_requests,
            r2_class_b_ops: mutation.r2_class_b_ops,
        };
        let payload = match execute_put_mutation(self, &prepared, finalize).await {
            Ok(payload) => payload,
            Err(PutMutationFailure::Gateway(error)) => {
                let (message, status) = gateway_error(&error);
                return Response::error(message, status);
            }
            Err(PutMutationFailure::Runtime(error)) => return Err(error),
        };
        if let (Some(session_ref), Some(claim_seq)) = (session_ref, mutation.claim_seq) {
            self.push_claim_watermark(session_ref, claim_seq).await?;
        }
        Response::from_json(&payload)
    }

    async fn handle_put_abort(&self, request: &mut Request) -> Result<Response> {
        let mutation: PutAbortMutation = request.json().await?;
        let session_ref = required_hex::<16>(&mutation.session_ref, "session reference")?;
        let object_id = required_hex::<16>(&mutation.object_id, "object id")?;
        let (mut gateway, checkout_epoch) = self
            .checkout_wide_gateway(BootstrapAuthz::default())
            .await?;
        if let Err(error) = gateway.abort_session_claim(session_ref, object_id) {
            self.drop_cache();
            let (message, status) = gateway_error(&error);
            return Response::error(message, status);
        }
        self.persist_state(&mut gateway, Some(checkout_epoch))
            .await?;
        self.ready_gateway(gateway, Some(checkout_epoch))?;
        Response::from_json(&serde_json::json!({"ok":"session_claim_aborted"}))
    }

    async fn push_claim_watermark(&self, session_ref: [u8; 16], claim_seq: u64) -> Result<()> {
        let account_id = self.account_id_from_state().await?;
        let ns = self.env.durable_object("ENGRAM_SESSION")?;
        let name = format!("{}:{}", hex(&account_id), hex(&session_ref));
        let stub = ns.id_from_name(&name)?.get_stub()?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(
            serde_json::to_string(&serde_json::json!({
                "claimSeq": claim_seq,
            }))?
            .into(),
        ));
        let request = Request::new_with_init("https://do/session/claim-seq", &init)?;
        let response = stub.fetch_with_request(request).await?;
        if response.status_code() != 200 {
            return Err(Error::RustError(format!(
                "session claim watermark push returned {}",
                response.status_code()
            )));
        }
        Ok(())
    }

    async fn handle_delete_mutation(
        &self,
        request: &mut Request,
        confirm: bool,
    ) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        self.drop_cache();
        let mutation: DeleteMutation = request.json().await?;
        let object_id = required_hex::<16>(&mutation.object_id, "object id")?;
        let entry = DeleteQueueEntry {
            account_generation: mutation.account_generation,
            delete_token: required_hex::<16>(&mutation.delete_token, "delete token")?,
            object_type: mutation.object_type,
            bytes: mutation.bytes,
            wire_b3: required_hex::<32>(&mutation.wire_b3, "wire digest")?,
        };
        let (mut gateway, checkout_epoch) = self
            .checkout_wide_gateway(BootstrapAuthz::default())
            .await?;
        let mut validation_view = None;
        let payload = if confirm {
            let result =
                match gateway.confirm_r2_delete(mutation.account_generation, object_id, &entry) {
                    Ok(result) => result,
                    Err(error) => {
                        self.drop_cache();
                        return Err(internal_gateway_error(error));
                    }
                };
            if let Err(error) = self.persist_state(&mut gateway, Some(checkout_epoch)).await {
                self.drop_cache();
                return Err(error);
            }
            match result {
                DeleteConfirmOk::Retired { freed_bytes } => {
                    serde_json::json!({"ok":"retired","freedBytes":freed_bytes})
                }
                DeleteConfirmOk::AlreadyRetired => serde_json::json!({"ok":"already_retired"}),
            }
        } else {
            if let Err(error) =
                gateway.validate_delete_token(mutation.account_generation, object_id, &entry)
            {
                self.drop_cache();
                return Err(internal_gateway_error(error));
            }
            validation_view = Some(gateway.snapshot());
            serde_json::json!({"ok":"validated"})
        };
        self.ready_gateway(gateway, Some(checkout_epoch))?;
        if let Some(view) = validation_view {
            self.record_read_meter(&view, MeterDelta::default()).await;
        }
        Response::from_json(&payload)
    }

    async fn persist_plan_preimage(
        &self,
        account: &str,
        digest: [u8; 32],
        body: &[u8],
    ) -> Result<bool> {
        self.persist_preimage(account, "gc-plan", digest, body)
            .await
    }

    async fn persist_manifest_retire_preimage(
        &self,
        account: &str,
        digest: [u8; 32],
        body: &[u8],
    ) -> Result<bool> {
        self.persist_preimage(account, "manifest-retire", digest, body)
            .await
    }

    async fn persist_preimage(
        &self,
        account: &str,
        class: &str,
        digest: [u8; 32],
        body: &[u8],
    ) -> Result<bool> {
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let key = format!("{account}/{class}/{}", hex(&digest));
        if let Some(existing) = bucket.get(&key).execute().await? {
            let existing = existing
                .body()
                .ok_or_else(|| Error::RustError("plan object has no body".into()))?
                .bytes()
                .await?;
            if existing != body {
                return Err(Error::RustError(
                    "plan key already bound differently".into(),
                ));
            }
            return Ok(false);
        }
        let written = bucket
            .put(&key, body.to_vec())
            .only_if(Conditional {
                etag_does_not_match: Some("*".to_string()),
                ..Default::default()
            })
            .custom_metadata([
                ("plan_digest".to_string(), hex(&digest)),
                (
                    "wire_b3".to_string(),
                    blake3::hash(body).to_hex().to_string(),
                ),
                ("plan_class".to_string(), class.to_string()),
            ])
            .execute()
            .await?;
        if written.is_none() {
            let existing = bucket
                .get(&key)
                .execute()
                .await?
                .ok_or_else(|| Error::RustError("plan create race lost without an object".into()))?
                .body()
                .ok_or_else(|| Error::RustError("plan object has no body".into()))?
                .bytes()
                .await?;
            if existing != body {
                return Err(Error::RustError(
                    "plan key already bound differently".into(),
                ));
            }
        }
        Ok(true)
    }

    async fn reconstruct_r2_inventory(
        &self,
        account: &str,
        gateway: &mut Gateway,
    ) -> Result<MeterDelta> {
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let prefix = format!("{account}/");
        let mut all_keys = Vec::new();
        let mut meter = MeterDelta::default();
        let mut cursor: Option<String> = None;
        loop {
            let mut request = bucket.list().prefix(prefix.clone());
            if let Some(value) = cursor.as_deref() {
                request = request.cursor(value.to_string());
            }
            let page = request.execute().await?;
            meter.r2_class_a_ops = meter.r2_class_a_ops.saturating_add(1);
            all_keys.extend(page.objects().iter().map(|object| object.key().to_string()));
            if !page.truncated() {
                break;
            }
            cursor = page.cursor();
            if cursor.is_none() {
                return Err(Error::RustError(
                    "R2 returned a truncated inventory page without a cursor".into(),
                ));
            }
        }
        let mut object_keys: Vec<String> = all_keys
            .iter()
            .filter(|key| {
                key.strip_prefix(&prefix).is_some_and(|suffix| {
                    suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            })
            .cloned()
            .collect();
        object_keys.sort();
        let initial_view = gateway.snapshot();
        let generation = initial_view.account_generation;
        let reconstruction = initial_view
            .reconstruction_cursor
            .clone()
            .ok_or_else(|| Error::RustError("reconstruction cursor is missing".into()))?;
        let resume_after = reconstruction.last_key;
        let session = reconstruction.session;
        let account_id = required_hex::<16>(account, "account id")?;
        let object_ids: std::collections::BTreeSet<[u8; 16]> = object_keys
            .iter()
            .map(|key| {
                required_hex::<16>(
                    key.strip_prefix(&prefix).unwrap_or_default(),
                    "inventory object id",
                )
            })
            .collect::<Result<_>>()?;
        let mut sequence = initial_view.upload_seq_hi;
        let mut used_bytes = initial_view.used_bytes;
        let mut processed = 0usize;
        for key in object_keys {
            let object_id = required_hex::<16>(
                key.strip_prefix(&prefix).unwrap_or_default(),
                "inventory object id",
            )?;
            if resume_after.is_some_and(|last| object_id <= last) {
                continue;
            }
            meter.r2_class_b_ops = meter.r2_class_b_ops.saturating_add(1);
            let bytes = bucket
                .get(&key)
                .execute()
                .await?
                .ok_or_else(|| Error::RustError("R2 inventory object disappeared".into()))?
                .body()
                .ok_or_else(|| Error::RustError("R2 inventory object has no body".into()))?
                .bytes()
                .await?;
            if retired_object_tombstone_token(&bytes).is_some() {
                // Expired UploadPending cleanup leaves a short value at the
                // canonical key so an already-authorized create-if-absent PUT
                // cannot recreate bytes after retirement. It is retirement
                // metadata, not an account object or quota-bearing payload.
                gateway
                    .reseed_register_retired(generation, object_id)
                    .map_err(internal_gateway_error)?;
                processed += 1;
                if processed.is_multiple_of(128) {
                    gateway
                        .set_reconstruction_cursor(generation, session, 0, Some(object_id))
                        .map_err(internal_gateway_error)?;
                    gateway
                        .set_reconstruction_used_bytes(generation, used_bytes)
                        .map_err(internal_gateway_error)?;
                    self.persist_state_uncounted(gateway, meter, None).await?;
                    meter = MeterDelta::default();
                }
                continue;
            }
            // Reparse the public header rather than trusting metadata.
            // The prior lifecycle (Live/Q/DeletePending), however, is
            // not carried by the ciphertext. Fence the row as protected
            // unknown instead of guessing Live and silently making an
            // interrupted quarantine eligible after DO loss.
            let header = engram_core::envelope::parse_header(&bytes)
                .map_err(|_| Error::RustError("R2 inventory header is malformed".into()))?;
            let object_type = (header.object_type == engram_core::envelope::ObjectType::Token)
                .then_some(header.object_type as u8);
            sequence = sequence
                .checked_add(1)
                .ok_or_else(|| Error::RustError("upload sequence exhausted".into()))?;
            used_bytes = used_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| Error::RustError("quota accounting overflow".into()))?;
            gateway
                .reseed_register_object(
                    generation,
                    object_id,
                    object_type,
                    bytes.len() as u64,
                    *blake3::hash(&bytes).as_bytes(),
                    sequence,
                )
                .map_err(internal_gateway_error)?;
            processed += 1;
            if processed.is_multiple_of(128) {
                gateway
                    .set_reconstruction_cursor(generation, session, 0, Some(object_id))
                    .map_err(internal_gateway_error)?;
                gateway
                    .set_reconstruction_used_bytes(generation, used_bytes)
                    .map_err(internal_gateway_error)?;
                self.persist_state_uncounted(gateway, meter, None).await?;
                meter = MeterDelta::default();
            }
        }
        // A committed D-plan is durable outside the DO. If one of its
        // candidates is already absent from R2, retain its id forever
        // even when the callback was the cut point that lost the DO.
        // Present candidates stay protected-unknown: old-generation
        // delete authority is deliberately not reconstructed.
        let old_generation = generation.saturating_sub(1);
        let plan_prefix = format!("{account}/gc-plan/");
        for object_key in &all_keys {
            let Some(digest_hex) = object_key.strip_prefix(&plan_prefix) else {
                continue;
            };
            let expected_digest = required_hex::<32>(digest_hex, "plan object digest")?;
            meter.r2_class_b_ops = meter.r2_class_b_ops.saturating_add(1);
            let body = bucket
                .get(object_key)
                .execute()
                .await?
                .ok_or_else(|| Error::RustError("R2 plan object disappeared".into()))?
                .body()
                .ok_or_else(|| Error::RustError("R2 plan object has no body".into()))?
                .bytes()
                .await?;
            let plan = engram_core::cloud::gateway::GcPlan::from_body(&body)
                .map_err(internal_gateway_error)?;
            let snapshot = gateway.snapshot();
            let Some(record_wire) = snapshot.chain.get(plan.chain_seq as usize) else {
                continue;
            };
            let Some(record) = engram_core::control::record_from_bytes(record_wire) else {
                return Err(Error::RustError("reseed chain record malformed".into()));
            };
            let record_matches = record.seq == plan.chain_seq
                && record.parent == plan.chain_parent
                && matches!(
                    record.body,
                    engram_core::control::RecordBody::GcPlan { plan_digest, sweep_epoch, .. }
                        if plan_digest == expected_digest && sweep_epoch == plan.sweep_epoch
                )
                && plan.plan_digest == expected_digest
                && plan
                    .compute_digest(account_id, old_generation, record.signer_pubkey)
                    .is_ok_and(|digest| digest == expected_digest);
            if !record_matches || plan.phase != 2 {
                continue;
            }
            for candidate in plan.candidates {
                if !object_ids.contains(&candidate.object_id) {
                    gateway
                        .reseed_register_retired(generation, candidate.object_id)
                        .map_err(internal_gateway_error)?;
                }
            }
        }

        for object_key in &all_keys {
            let marker_prefix = format!("{account}/gc-retired/");
            if let Some(object_id) = object_key.strip_prefix(&marker_prefix) {
                gateway
                    .reseed_register_retired(
                        generation,
                        required_hex::<16>(object_id, "retired marker")?,
                    )
                    .map_err(internal_gateway_error)?;
            }
        }
        gateway
            .set_reconstruction_used_bytes(generation, used_bytes)
            .map_err(internal_gateway_error)?;
        gateway
            .complete_reseed_inventory(generation)
            .map_err(internal_gateway_error)?;
        Ok(meter)
    }

    async fn execute_pending_deletes(&self, account: &str) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        self.drop_cache();
        if account.len() != 32 || !account.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Response::error("malformed account id", 400);
        }
        let bucket = self.env.bucket("ENGRAM_OBJECTS")?;
        let view = self.load_wide_state().await?.snapshot();
        let pending: Vec<([u8; 16], DeleteQueueEntry, bool)> = view
            .pending_r2_delete
            .iter()
            .map(|(object_id, entry)| {
                let fence_late_puts = view
                    .objects
                    .get(object_id)
                    .is_some_and(|row| row.upload_seq == 0);
                (*object_id, entry.clone(), fence_late_puts)
            })
            .collect();
        let mut deleted = 0u64;
        let mut counted_request = false;
        for (object_id, entry, fence_late_puts) in pending {
            let mut meter = MeterDelta::default();
            // Re-load and revalidate through the account's current
            // generation immediately before this exact-key delete.
            let gateway = Gateway::load(self.load_wide_state().await?)
                .map_err(|_| Error::RustError("gateway load failed".into()))?;
            gateway
                .validate_delete_token(entry.account_generation, object_id, &entry)
                .map_err(internal_gateway_error)?;
            let key = crate::objects::object_key(account, &object_id);
            let prefix_object = bucket
                .get(&key)
                .range(Range::Prefix { length: 43 })
                .execute()
                .await?;
            meter.r2_class_b_ops = meter.r2_class_b_ops.saturating_add(1);
            let tombstone = retired_object_tombstone(entry.delete_token);
            let mut canonical_key_fenced = false;
            if let Some(prefix_object) = prefix_object {
                let header_bytes = prefix_object
                    .body()
                    .ok_or_else(|| Error::RustError("R2 range read has no body".into()))?
                    .bytes()
                    .await?;
                if let Some(token) = retired_object_tombstone_token(&header_bytes) {
                    if !fence_late_puts || token != entry.delete_token {
                        return Err(Error::RustError(
                            "retired object tombstone binding mismatch".into(),
                        ));
                    }
                    canonical_key_fenced = true;
                } else {
                    let header =
                        engram_core::envelope::parse_header(&header_bytes).map_err(|_| {
                            Error::RustError("delete header verification failed".into())
                        })?;
                    if header.object_type as u8 != entry.object_type {
                        return Err(Error::RustError("delete type binding mismatch".into()));
                    }
                    let full = bucket
                        .get(&key)
                        .execute()
                        .await?
                        .ok_or_else(|| {
                            Error::RustError("R2 object disappeared during verify".into())
                        })?
                        .body()
                        .ok_or_else(|| Error::RustError("R2 object has no body".into()))?
                        .bytes()
                        .await?;
                    meter.r2_class_b_ops = meter.r2_class_b_ops.saturating_add(1);
                    if full.len() as u64 != entry.bytes
                        || *blake3::hash(&full).as_bytes() != entry.wire_b3
                    {
                        return Err(Error::RustError("delete byte binding mismatch".into()));
                    }
                    // Verification performs R2 I/O, so re-read the DO state
                    // once more immediately before exercising delete authority.
                    let gateway = Gateway::load(self.load_wide_state().await?)
                        .map_err(|_| Error::RustError("gateway load failed".into()))?;
                    gateway
                        .validate_delete_token(entry.account_generation, object_id, &entry)
                        .map_err(internal_gateway_error)?;
                    if fence_late_puts {
                        // A PUT already authorized by the expired claim can be
                        // concurrent with cleanup. Replacing the payload with a
                        // permanent canonical-key tombstone is atomic at R2: a
                        // prior PUT is overwritten and a later create-if-absent
                        // PUT is refused. Deleting the key would reopen exactly
                        // the race this cleanup is responsible for closing.
                        bucket.put(&key, tombstone.clone()).execute().await?;
                    } else {
                        bucket.delete(&key).await?;
                    }
                    meter.r2_class_a_ops = meter.r2_class_a_ops.saturating_add(1);
                    deleted += 1;
                    canonical_key_fenced = fence_late_puts;
                }
            }
            if fence_late_puts && !canonical_key_fenced {
                // The original writer may still be between its durable claim
                // and R2 PUT. Install the same-key fence even when no payload is
                // visible yet; R2 linearizes it against that conditional PUT.
                let gateway = Gateway::load(self.load_wide_state().await?)
                    .map_err(|_| Error::RustError("gateway load failed".into()))?;
                gateway
                    .validate_delete_token(entry.account_generation, object_id, &entry)
                    .map_err(internal_gateway_error)?;
                bucket.put(&key, tombstone).execute().await?;
                meter.r2_class_a_ops = meter.r2_class_a_ops.saturating_add(1);
            }
            // The marker survives DO loss between R2 reclamation and callback,
            // preserving permanent id retirement during reconstruction. The
            // canonical tombstone additionally fences late UploadPending PUTs.
            let marker = format!("{account}/gc-retired/{}", hex(&object_id));
            bucket
                .put(&marker, entry.delete_token.to_vec())
                .only_if(Conditional {
                    etag_does_not_match: Some("*".to_string()),
                    ..Default::default()
                })
                .execute()
                .await?;
            meter.r2_class_a_ops = meter.r2_class_a_ops.saturating_add(1);
            let mut gateway = Gateway::load(self.load_wide_state().await?)
                .map_err(|_| Error::RustError("gateway load failed".into()))?;
            gateway
                .confirm_r2_delete(entry.account_generation, object_id, &entry)
                .map_err(internal_gateway_error)?;
            if counted_request {
                self.persist_state_uncounted(&mut gateway, meter, None)
                    .await?;
            } else {
                self.persist_state_with_meter(&mut gateway, meter, None)
                    .await?;
                counted_request = true;
            }
        }
        Response::from_json(
            &serde_json::json!({"ok":"gc_delete_complete","objectsDeleted":deleted}),
        )
    }

    /// §2b upload authorization: does an OPEN reservation authorize a
    /// publication-class PUT of this object? Loads state, asks the pure
    /// gateway, answers {authorized: bool}. Read-only (no persist).
    async fn authorize_upload(&self, object_id_hex: &str) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        self.drop_cache();
        let Some(oid) = hex_to_array::<16>(object_id_hex) else {
            return Response::error("bad object id", 400);
        };
        let gs = self.load_wide_state().await?;
        let gateway = match Gateway::load(gs.clone()) {
            Ok(g) => g,
            Err(_) => return Response::error("gateway load failed", 500),
        };
        let response = Response::from_json(&serde_json::json!({
            "authorized": gateway.is_upload_authorized(&oid)
        }))?;
        self.record_read_meter(&gs, MeterDelta::default()).await;
        Ok(response)
    }

    /// Purge execution deletes one bounded R2 page under the account
    /// prefix, then wipe DO storage only after an empty root listing. Retryable —
    /// a partial failure leaves `purging=true`, mutations stay fenced, and the
    /// next call resumes (R2 list is the ground truth, deletion is idempotent).
    /// Authorized by the purge flag itself: only ACCOUNT_PURGE_REQUEST
    /// (a signed op) sets it, so this route holds no extra authority.
    async fn execute_purge(&self, account: &str, cursor: Option<&str>) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        self.drop_cache();
        if !sql_state::purge_requested(&self.state)? {
            return Response::error("account is not marked for purge", 412);
        }
        if account.len() != 32 || !account.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Response::error("malformed account id", 400);
        }

        let progress = execute_purge_slice(self, &format!("{account}/"), cursor).await?;
        if progress.complete {
            Response::from_json(&serde_json::json!({
                "ok": "purged",
                "complete": true,
                "objectsDeleted": progress.objects_deleted,
            }))
        } else {
            Ok(Response::from_json(&serde_json::json!({
                "status": "in_progress",
                "complete": false,
                "objectsDeleted": progress.objects_deleted,
                "cursor": progress.cursor,
            }))?
            .with_status(202))
        }
    }

    async fn read_inventory(&self, lease_hex: &str) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        self.drop_cache();
        let lease_id = match hex_to_array::<16>(lease_hex) {
            Some(lease_id) => lease_id,
            None => return Response::error("lease must be 32 hex chars", 400),
        };
        let metering_view = self.load_wide_state().await?;
        let gateway = Gateway::load(metering_view.clone())
            .map_err(|_| Error::RustError("gateway load failed".into()))?;
        let rows = gateway
            .inventory(lease_id)
            .map_err(internal_gateway_error)?
            .into_iter()
            .map(|(object_id, row)| {
                let lifecycle = match row.state {
                    ObjectState::UploadPending => "upload_pending",
                    ObjectState::Live => "live",
                    ObjectState::Quarantined { .. } => "quarantined",
                    ObjectState::DeletePending => "delete_pending",
                };
                serde_json::json!({
                    "objectId": hex(&object_id),
                    "objectType": row.object_type,
                    "uploadSeq": row.upload_seq,
                    "bytes": row.bytes,
                    "lifecycle": lifecycle,
                })
            })
            .collect::<Vec<_>>();
        self.record_read_meter(&metering_view, MeterDelta::default())
            .await;
        Response::from_json(&serde_json::json!({"objects": rows}))
    }

    async fn read_session_reseed_status(&self) -> Result<Response> {
        let Some(status) = execute_session_reseed_status(self).await? else {
            return self.rebuilding_response();
        };
        let response = Response::from_json(&session_reseed_status_payload(status))?;
        self.record_read_meter_for_account(status.account_id, MeterDelta::default())
            .await;
        Ok(response)
    }

    /// Read view: device heads (full CommitRef fields — a cold client
    /// starts traversal from here, gate-3 finding 7), the control
    /// chain's current head/seq (clients verify records themselves;
    /// this is the sync anchor), and quota. JWT-gated at the edge.
    async fn read_view(&self, request: &Request) -> Result<Response> {
        let execution = execute_read_view(self, || {
            request
                .headers()
                .get(crate::DEVICE_PSEUDONYM_HEADER)
                .map(|value| value.and_then(|value| hex_to_array::<16>(&value)))
        })
        .await?;
        let Some((payload, account_id)) = execution else {
            return self.rebuilding_response();
        };
        let response = Response::from_json(&payload)?;
        self.record_read_meter_for_optional_account(account_id, MeterDelta::default())
            .await;
        Ok(response)
    }

    /// Serve the raw control chain from `seq` onward (wire records,
    /// length-prefixed). Plaintext by design: clients re-verify every record,
    /// so the server cannot forge records it cannot sign.
    async fn read_chain(&self, account_id: [u8; 16], from_seq: u64) -> Result<Response> {
        if self.rebuilding() {
            return self.rebuilding_response();
        }
        // Metering writes before the chain read. The only await is Durable
        // Object storage, whose input gate prevents another request from
        // interleaving; after the narrow SELECTs below there is no await or
        // write based on their result.
        self.record_read_meter_for_account(account_id, MeterDelta::default())
            .await;
        let chain = sql_state::read_chain(&self.state, from_seq)?;
        let quarantine_count = chain.quarantine_count();
        // The stream runs one bounded SQL page per response pull. The isolate
        // therefore retains one capped record rather than a Vec containing the
        // account's entire control chain.
        let mut response = Response::from_stream(chain.into_stream())?;
        response
            .headers_mut()
            .set("Content-Type", "application/octet-stream")?;
        response.headers_mut().set(
            "x-engram-gc-alert",
            if quarantine_count == 0 {
                "false"
            } else {
                "true"
            },
        )?;
        response
            .headers_mut()
            .set("x-engram-quarantine-count", &quarantine_count.to_string())?;
        Ok(response)
    }
}

fn checkout_ownership_error(error: CheckoutOwnershipError) -> Error {
    match error {
        CheckoutOwnershipError::Lost => Error::RustError("gateway checkout was superseded".into()),
        CheckoutOwnershipError::Inconsistent => {
            // Loud, because it means the cache state machine disagrees with
            // itself; the cache has already been dropped, so the next request
            // rehydrates from durable storage.
            console_error!("gateway cache reached an inconsistent state; dropped and rehydrating");
            Error::RustError("gateway cache inconsistent".into())
        }
    }
}

fn gateway_error(e: &GatewayError) -> (String, u16) {
    match e {
        GatewayError::Malformed => ("malformed request".into(), 400),
        GatewayError::Req(_) => ("request verification failed".into(), 403),
        GatewayError::NonceReplayed => ("nonce replayed".into(), 409),
        GatewayError::Expired => ("envelope expired".into(), 401),
        GatewayError::Precondition(why @ "account is being purged") => ((*why).into(), 412),
        GatewayError::Precondition(why) => ((*why).into(), 409),
        GatewayError::NotImplemented(_) => ("operation not yet available".into(), 501),
        GatewayError::CorruptState => ("account state failed verification".into(), 500),
    }
}

fn do_reseed_body(body: &[u8]) -> Result<bool> {
    if body.len() < 4 {
        return Ok(false);
    }
    let request_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
    let request_wire = body
        .get(4..4 + request_len)
        .ok_or_else(|| Error::RustError("malformed signed request".into()))?;
    let request = engram_core::signed_req::req_from_bytes(request_wire)
        .ok_or_else(|| Error::RustError("malformed signed request".into()))?;
    Ok(request.operation == engram_core::signed_req::Operation::DoReseed)
}

fn split_signed_wire(body: &[u8]) -> Result<(engram_core::signed_req::SignedReq, &[u8])> {
    if body.len() < 4 {
        return Err(Error::RustError("malformed signed request".into()));
    }
    let request_len = u32::from_le_bytes(
        body[..4]
            .try_into()
            .map_err(|_| Error::RustError("malformed signed request".into()))?,
    ) as usize;
    let request_wire = body
        .get(4..4 + request_len)
        .ok_or_else(|| Error::RustError("malformed signed request".into()))?;
    let request = engram_core::signed_req::req_from_bytes(request_wire)
        .ok_or_else(|| Error::RustError("malformed signed request".into()))?;
    let op_body = body
        .get(4 + request_len..)
        .ok_or_else(|| Error::RustError("missing operation body".into()))?;
    Ok((request, op_body))
}

fn gc_plan_body(body: &[u8]) -> Result<Option<([u8; 32], &[u8])>> {
    if body.len() < 4 {
        return Ok(None);
    }
    let request_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
    let request_wire = body
        .get(4..4 + request_len)
        .ok_or_else(|| Error::RustError("malformed signed request".into()))?;
    let request = engram_core::signed_req::req_from_bytes(request_wire)
        .ok_or_else(|| Error::RustError("malformed signed request".into()))?;
    if request.operation != engram_core::signed_req::Operation::GcPlanSubmit {
        return Ok(None);
    }
    let plan_body = body
        .get(4 + request_len..)
        .ok_or_else(|| Error::RustError("GC plan body missing".into()))?;
    let plan = engram_core::cloud::gateway::GcPlan::from_body(plan_body)
        .map_err(internal_gateway_error)?;
    Ok(Some((plan.plan_digest, plan_body)))
}

fn manifest_retire_body(body: &[u8]) -> Result<Option<([u8; 32], &[u8])>> {
    if body.len() < 4 {
        return Ok(None);
    }
    let request_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
    let request_wire = body
        .get(4..4 + request_len)
        .ok_or_else(|| Error::RustError("malformed signed request".into()))?;
    let request = engram_core::signed_req::req_from_bytes(request_wire)
        .ok_or_else(|| Error::RustError("malformed signed request".into()))?;
    if request.operation != engram_core::signed_req::Operation::ManifestRetire {
        return Ok(None);
    }
    let plan_body = body
        .get(4 + request_len..)
        .ok_or_else(|| Error::RustError("retirement plan body missing".into()))?;
    if plan_body.len() < 33 {
        return Err(Error::RustError("retirement plan body is malformed".into()));
    }
    let digest: [u8; 32] = plan_body[1..33]
        .try_into()
        .map_err(|_| Error::RustError("retirement plan digest is malformed".into()))?;
    engram_core::cloud::gateway::manifest_retire_plan_digest(
        request.account_id,
        request.account_generation,
        request.signer_pubkey,
        plan_body,
    )
    .map_err(internal_gateway_error)?;
    if request.resource_id != digest {
        return Err(Error::RustError(
            "retirement plan resource digest mismatch".into(),
        ));
    }
    Ok(Some((digest, plan_body)))
}

fn internal_gateway_error(error: GatewayError) -> Error {
    Error::RustError(format!("gateway rejected internal mutation: {error:?}"))
}

fn required_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    hex_to_array(value).ok_or_else(|| Error::RustError(format!("bad {label}")))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn gc_snapshot_json(page: &engram_core::cloud::gateway::GcSnapshotPage) -> serde_json::Value {
    let heads = page
        .heads
        .iter()
        .map(|(device, head)| {
            (
                hex(device),
                serde_json::json!({
                    "objectId": hex(&head.0),
                    "commitHash": hex(&head.1),
                    "keyEpoch": head.2,
                    "encodingId": head.3,
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let rows = page
        .rows
        .iter()
        .map(|row| {
            let (q_plan_digest, quarantined_at_ms) = match &row.state {
                ObjectState::Quarantined {
                    plan_digest,
                    quarantined_at_ms,
                } => (Some(hex(plan_digest)), Some(*quarantined_at_ms)),
                _ => (None, None),
            };
            serde_json::json!({
                "objectId": hex(&row.object_id),
                "type": row.object_type,
                "state": match row.state {
                    ObjectState::UploadPending => "upload_pending",
                    ObjectState::Live => "live",
                    ObjectState::Quarantined { .. } => "quarantined",
                    ObjectState::DeletePending => "delete_pending",
                },
                "wireBytes": row.wire_bytes,
                "uploadSeq": row.upload_seq,
                "gcProtected": row.gc_protected,
                "qPlanDigest": q_plan_digest,
                "quarantinedAtMs": quarantined_at_ms,
                "deleteNotBefore": row.delete_not_before_ms,
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
            "pinGeneration": page.pin_generation,
            "gcProtectionGeneration": page.gc_protection_generation,
            "sessionProtectionGeneration": page.session_protection_generation,
        "sweepEpoch": page.sweep_epoch,
        "inventoryCutoff": page.inventory_cutoff,
        "serverNowMs": page.server_now_ms,
        "heads": heads,
        "rows": rows,
        "nextCursor": page.next_cursor.map(|cursor| hex(&cursor)),
        "terminal": page.terminal,
        "totalCount": page.total_count,
        "pageDigest": hex(&page.page_digest),
        "snapshotDigest": hex(&page.snapshot_digest),
    })
}

fn registry_projection_json(
    entries: &[engram_core::cloud::gateway::RegistryProjectionEntry],
    next_rank: Option<u64>,
) -> serde_json::Value {
    serde_json::json!({
        "entries": entries.iter().map(|entry| serde_json::json!({
            "device": hex(&entry.device),
            "rank": entry.rank,
            "manifestId": hex(&entry.manifest_id),
            "parentManifest": hex(&entry.parent_manifest),
            "state": match entry.state {
                engram_core::cloud::gateway::EntryState::ActiveRetained => "active_retained",
                engram_core::cloud::gateway::EntryState::RetirementEligible => "retirement_eligible",
                engram_core::cloud::gateway::EntryState::Quarantined => "quarantined",
                engram_core::cloud::gateway::EntryState::DeletePending => "delete_pending",
                engram_core::cloud::gateway::EntryState::RetiredMetadata => "retired_metadata",
            },
            "closureBytes": entry.closure_bytes,
            "registeredAtMs": entry.registered_at_ms,
            "quarantinedAtMs": entry.quarantined_at_ms,
            "qPlanDigest": entry.q_plan_digest.map(|digest| hex(&digest)),
            "deleteCompletion": entry.delete_completion,
            "registryGeneration": entry.registry_generation,
        })).collect::<Vec<_>>(),
        "nextRank": next_rank,
    })
}

fn hex_to_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{
        account_state_payload, checkout_ownership_error, execute_meter_request,
        execute_purge_slice, execute_put_mutation, execute_read_view, execute_session_registration,
        execute_session_reseed_status, gateway_error, gc_snapshot_json,
        generation_marker_alarm_decision, hex, preimage_admission, registry_projection_json,
        required_hex, session_reseed_status_payload, signed_operation_load_path, Admission,
        CacheState, CheckoutEpoch, CheckoutOwnershipError, GatewayCache,
        GenerationMarkerAlarmDecision, GenerationMarkerAlarmState, MeterBackend, MeterDelta,
        MeterRefusal, PreparedPutMutation, PurgeBackend, PurgePage, PutMutationBackend,
        PutMutationFailure, ReadViewGateway, SessionRegistrationBackend,
        SessionRegistrationExpected, SignedOperationLoadPath, StateViewBackend,
        INCONSISTENT_GENERATION_ALARM_DELAY_MS, PURGE_DELETE_BATCH_SIZE,
    };
    use crate::sql_state;
    use ed25519_dalek::SigningKey;
    use engram_core::cloud::gateway::{
        ActiveGcPlan, DeleteQueueEntry, EntryState, Gateway, GatewayError, GatewayHydration,
        GatewayOk, GatewayState, GenerationEntry, ObjectRow, ObjectState, ReservationRow,
        SessionIndexRow, SessionRootsAttestInfo, SweepState, UploadBinding, MAX_RETIRE_BATCH,
    };
    use engram_core::control::{record_to_bytes, sign_record, RecordBody};
    use engram_core::envelope::ObjectType;
    use engram_core::signed_req::Operation;
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    struct TestPurgeBackend {
        prefix: String,
        keys: RefCell<BTreeSet<String>>,
        delete_batch_sizes: RefCell<Vec<usize>>,
        delete_all_calls: Cell<u64>,
    }

    impl TestPurgeBackend {
        fn with_objects(prefix: &str, count: usize) -> Self {
            Self {
                prefix: prefix.to_string(),
                keys: RefCell::new(
                    (0..count)
                        .map(|index| format!("{prefix}{index:08}"))
                        .collect(),
                ),
                delete_batch_sizes: RefCell::new(Vec::new()),
                delete_all_calls: Cell::new(0),
            }
        }
    }

    impl PurgeBackend for TestPurgeBackend {
        async fn list_purge_page(
            &self,
            prefix: &str,
            cursor: Option<&str>,
            limit: u32,
        ) -> worker::Result<PurgePage> {
            assert_eq!(prefix, self.prefix);
            let mut keys: Vec<String> = self
                .keys
                .borrow()
                .iter()
                .filter(|key| cursor.is_none_or(|cursor| key.as_str() > cursor))
                .take(limit as usize + 1)
                .cloned()
                .collect();
            let truncated = keys.len() > limit as usize;
            if truncated {
                keys.truncate(limit as usize);
            }
            let cursor = truncated.then(|| keys.last().unwrap().clone());
            Ok(PurgePage {
                keys,
                truncated,
                cursor,
            })
        }

        async fn delete_purge_keys(&self, keys: Vec<String>) -> worker::Result<()> {
            self.delete_batch_sizes.borrow_mut().push(keys.len());
            let mut stored = self.keys.borrow_mut();
            for key in keys {
                stored.remove(&key);
            }
            Ok(())
        }

        async fn delete_all_state(&self) -> worker::Result<()> {
            self.delete_all_calls
                .set(self.delete_all_calls.get().saturating_add(1));
            Ok(())
        }
    }

    struct TestMeterBackend {
        object_name: String,
        identity_checks: Cell<u64>,
        writes: Cell<u64>,
        full_hydrations: Cell<u64>,
        recorded_account: RefCell<Option<[u8; 16]>>,
        recorded_meter: RefCell<Option<MeterDelta>>,
    }

    impl TestMeterBackend {
        fn new(object_name: String) -> Self {
            Self {
                object_name,
                identity_checks: Cell::new(0),
                writes: Cell::new(0),
                full_hydrations: Cell::new(0),
                recorded_account: RefCell::new(None),
                recorded_meter: RefCell::new(None),
            }
        }
    }

    impl MeterBackend for TestMeterBackend {
        fn meter_path_names_object(&self, account_name: &str) -> worker::Result<bool> {
            self.identity_checks
                .set(self.identity_checks.get().saturating_add(1));
            Ok(account_name == self.object_name)
        }

        async fn write_meter(&self, account_id: [u8; 16], meter: MeterDelta) {
            self.writes.set(self.writes.get().saturating_add(1));
            self.recorded_account.replace(Some(account_id));
            self.recorded_meter.replace(Some(meter));
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum LostRegistrationResponse {
        Register,
        Device,
        Status,
    }

    struct TestSessionRegistrationBackend {
        expected: SessionRegistrationExpected,
        expected_body: Vec<u8>,
        expected_device: ([u8; 16], [u8; 32]),
        persist_registration: bool,
        persist_device: Cell<bool>,
        lost_response: Cell<Option<LostRegistrationResponse>>,
        status_override: Option<SessionRegistrationExpected>,
        registered: Cell<bool>,
        devices: RefCell<BTreeSet<[u8; 16]>>,
        register_calls: Cell<u64>,
        device_calls: Cell<u64>,
        status_calls: Cell<u64>,
    }

    impl TestSessionRegistrationBackend {
        fn new(
            lost_response: Option<LostRegistrationResponse>,
            persist_registration: bool,
            status_override: Option<SessionRegistrationExpected>,
        ) -> Self {
            let expected = SessionRegistrationExpected {
                account_id: [1; 16],
                session_ref: [2; 16],
                generation: 7,
                key_generation: 7,
            };
            let verifying_key = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
            let mut expected_body = Vec::with_capacity(72);
            expected_body.extend_from_slice(&expected.account_id);
            expected_body.extend_from_slice(&expected.session_ref);
            expected_body.extend_from_slice(&expected.generation.to_le_bytes());
            expected_body.extend_from_slice(&expected.key_generation.to_le_bytes());
            expected_body.extend_from_slice(&verifying_key);
            Self {
                expected,
                expected_body,
                expected_device: (
                    [4; 16],
                    SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes(),
                ),
                persist_registration,
                persist_device: Cell::new(true),
                lost_response: Cell::new(lost_response),
                status_override,
                registered: Cell::new(false),
                devices: RefCell::new(BTreeSet::new()),
                register_calls: Cell::new(0),
                device_calls: Cell::new(0),
                status_calls: Cell::new(0),
            }
        }

        fn lose(&self, site: LostRegistrationResponse) -> bool {
            if self.lost_response.get() == Some(site) {
                self.lost_response.set(None);
                true
            } else {
                false
            }
        }

        fn status_payload(&self) -> serde_json::Value {
            let status = self.status_override.unwrap_or(self.expected);
            if !self.registered.get() {
                return serde_json::json!({
                    "accountId": hex(&[0; 16]),
                    "sessionRef": hex(&[0; 16]),
                    "accountGeneration": 0,
                    "handleKeyGeneration": 0,
                });
            }
            serde_json::json!({
                "accountId": hex(&status.account_id),
                "sessionRef": hex(&status.session_ref),
                "accountGeneration": status.generation,
                "handleKeyGeneration": status.key_generation,
            })
        }
    }

    impl SessionRegistrationBackend for TestSessionRegistrationBackend {
        async fn register_session(&self, body: &[u8]) -> worker::Result<u16> {
            self.register_calls
                .set(self.register_calls.get().saturating_add(1));
            if body != self.expected_body {
                return Ok(400);
            }
            if !self.persist_registration {
                return Ok(503);
            }
            // The simulated destination commits before its response can be lost.
            self.registered.set(true);
            if self.lose(LostRegistrationResponse::Register) {
                return Err(worker::Error::RustError(
                    "register response lost after commit".into(),
                ));
            }
            Ok(200)
        }

        async fn register_device(
            &self,
            pseudonym: [u8; 16],
            verifying_key: [u8; 32],
        ) -> worker::Result<u16> {
            self.device_calls
                .set(self.device_calls.get().saturating_add(1));
            if !self.registered.get() || (pseudonym, verifying_key) != self.expected_device {
                return Ok(409);
            }
            if !self.persist_device.get() {
                return Err(worker::Error::RustError(
                    "device request failed before commit".into(),
                ));
            }
            self.devices.borrow_mut().insert(pseudonym);
            if self.lose(LostRegistrationResponse::Device) {
                return Err(worker::Error::RustError(
                    "device response lost after commit".into(),
                ));
            }
            Ok(200)
        }

        async fn read_status(&self) -> worker::Result<(u16, serde_json::Value)> {
            self.status_calls
                .set(self.status_calls.get().saturating_add(1));
            if self.lose(LostRegistrationResponse::Status) {
                return Err(worker::Error::RustError("status response lost".into()));
            }
            Ok((200, self.status_payload()))
        }
    }

    fn run_session_registration(backend: &TestSessionRegistrationBackend) -> worker::Result<()> {
        futures_executor::block_on(execute_session_registration(
            backend,
            &backend.expected_body,
            &[backend.expected_device],
            backend.expected,
        ))
    }

    struct TestPutGateway {
        cache: GatewayCache,
        durable: RefCell<GatewayState>,
        hydrations: Cell<u64>,
        pause_next_persist: Cell<bool>,
    }

    impl TestPutGateway {
        fn new(durable: GatewayState) -> Self {
            Self {
                cache: GatewayCache::new(),
                durable: RefCell::new(durable),
                hydrations: Cell::new(0),
                pause_next_persist: Cell::new(false),
            }
        }

        async fn checkout_test_gateway(&self) -> worker::Result<(Gateway, CheckoutEpoch)> {
            let (previous, epoch) = self.cache.checkout();
            let gateway = match previous {
                CacheState::Ready(gateway) => *gateway,
                CacheState::Cold => {
                    self.cache.hydrating();
                    self.hydrations.set(self.hydrations.get().saturating_add(1));
                    Gateway::load(self.durable.borrow().clone()).map_err(|error| {
                        worker::Error::RustError(format!("gateway hydrate failed: {error:?}"))
                    })?
                }
                CacheState::Reconstructing => {
                    self.cache.drop();
                    return Err(worker::Error::RustError("account is rebuilding".into()));
                }
                CacheState::Hydrating | CacheState::CheckedOut => {
                    self.cache.drop();
                    return Err(worker::Error::RustError(
                        "account cache re-entry during checkout".into(),
                    ));
                }
            };
            self.cache
                .ensure_owner(epoch)
                .map_err(checkout_ownership_error)?;
            Ok((gateway, epoch))
        }

        async fn persist_test_gateway(
            &self,
            gateway: &mut Gateway,
            epoch: CheckoutEpoch,
        ) -> worker::Result<()> {
            if self.pause_next_persist.replace(false) {
                YieldOnce::default().await;
            }
            self.cache
                .ensure_owner(epoch)
                .map_err(checkout_ownership_error)?;
            self.durable
                .replace(GatewayState::from_hydration(gateway.snapshot()));
            gateway.drain_committed();
            Ok(())
        }

        fn ready_test_gateway(&self, gateway: Gateway, epoch: CheckoutEpoch) -> worker::Result<()> {
            self.cache
                .ready(gateway, epoch)
                .map_err(checkout_ownership_error)
        }
    }

    impl StateViewBackend for TestPutGateway {
        fn state_view_rebuilding(&self) -> bool {
            self.cache.is_reconstructing()
        }

        async fn read_account_state(&self) -> worker::Result<sql_state::AccountStateRead> {
            let view = self.durable.borrow().snapshot();
            if view.reseed_inventory_pending {
                self.cache.mark_reconstructing();
                return Err(worker::Error::RustError("account rebuilding".into()));
            }
            sql_state::account_state_read_from_hydration(view)
        }
    }

    impl ReadViewGateway for TestPutGateway {
        fn read_view_rebuilding(&self) -> bool {
            self.cache.is_reconstructing()
        }

        async fn checkout_wide_read_gateway(&self) -> worker::Result<(Gateway, CheckoutEpoch)> {
            self.checkout_test_gateway().await
        }

        fn ready_read_gateway(&self, gateway: Gateway, epoch: CheckoutEpoch) -> worker::Result<()> {
            self.ready_test_gateway(gateway, epoch)
        }
    }

    impl PutMutationBackend for TestPutGateway {
        async fn commit_put_mutation(
            &self,
            mutation: &PreparedPutMutation,
            finalize: bool,
        ) -> worker::Result<std::result::Result<sql_state::CommittedPutMutation, GatewayError>>
        {
            let (mut gateway, epoch) = self.checkout_test_gateway().await?;
            let committed = if finalize {
                gateway
                    .put_finalize(
                        mutation.account_generation,
                        mutation.object_id,
                        &mutation.binding,
                        mutation.now_do_ms,
                    )
                    .map(sql_state::CommittedPutMutation::Finalize)
            } else {
                gateway
                    .put_claim_with_session(
                        mutation.account_generation,
                        mutation.object_id,
                        mutation.binding.clone(),
                        mutation.now_do_ms,
                        mutation.session_ref,
                        mutation.claim_seq,
                    )
                    .map(sql_state::CommittedPutMutation::Claim)
            };
            let committed = match committed {
                Ok(committed) => committed,
                Err(error) => {
                    self.cache.drop();
                    return Ok(Err(error));
                }
            };
            if let Err(error) = self.persist_test_gateway(&mut gateway, epoch).await {
                self.cache.drop();
                return Err(error);
            }
            self.ready_test_gateway(gateway, epoch)?;
            Ok(Ok(committed))
        }
    }

    #[derive(Default)]
    struct YieldOnce {
        yielded: bool,
    }

    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
            if self.yielded {
                Poll::Ready(())
            } else {
                self.yielded = true;
                context.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    fn publication_state() -> GatewayState {
        let device = SigningKey::from_bytes(&[7; 32]);
        let genesis = sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [0xCC; 16],
                recovery_authority_pubkey: device.verifying_key().to_bytes(),
                bmk_commitment: [0xDD; 32],
                wrapper_locator: [0xEE; 32],
                ts: 1,
            },
        );
        let pub_id = [0x44; 16];
        let mut reservations = std::collections::BTreeMap::new();
        reservations.insert(
            (pub_id, 0),
            ReservationRow {
                pub_id,
                attempt: 0,
                intent_digest: [0x55; 32],
                bytes: 20,
                pins: Vec::new(),
                upload_ids: vec![[1; 16], [2; 16]],
                state: 0,
                expires_do_ms: 10_000,
            },
        );
        GatewayState::from_hydration(GatewayHydration {
            quota_bytes: 1_000,
            chain: vec![record_to_bytes(&genesis)],
            reservations,
            ..Default::default()
        })
    }

    fn gateway_with_reseed_inventory_pending(pending: bool) -> Gateway {
        let mut hydration = publication_state().snapshot();
        hydration.reseed_inventory_pending = pending;
        Gateway::load(GatewayState::from_hydration(hydration)).unwrap()
    }

    fn checkout_wide_gateway_source() -> &'static str {
        include_str!("account_do.rs")
            .split_once("    async fn checkout_wide_gateway(")
            .unwrap()
            .1
            .split_once("\n    fn ready_gateway(")
            .unwrap()
            .0
    }

    fn read_gc_snapshot_source() -> &'static str {
        include_str!("account_do.rs")
            .split_once("    async fn read_gc_snapshot(")
            .unwrap()
            .1
            .split_once("\n    async fn read_registry_projection(")
            .unwrap()
            .0
    }

    fn read_registry_projection_source() -> &'static str {
        include_str!("account_do.rs")
            .split_once("    async fn read_registry_projection(")
            .unwrap()
            .1
            .split_once("\n    async fn push_reseed_sessions(")
            .unwrap()
            .0
    }

    #[test]
    fn narrow_read_route_source_holds_no_snapshot_or_wide_checkout() {
        // This source-text tripwire is intentionally weaker than the behavioural
        // equivalence and poisoned-hydration tests. It makes the specific deep
        // clone regression loud if either route directly reintroduces it.
        for (name, source, narrow_call) in [
            (
                "gc snapshot",
                read_gc_snapshot_source(),
                "sql_state::read_gc_snapshot(",
            ),
            (
                "registry projection",
                read_registry_projection_source(),
                "sql_state::read_registry_projection(",
            ),
        ] {
            assert_eq!(
                source.matches("snapshot()").count(),
                0,
                "{name} must not clone a gateway snapshot"
            );
            assert_eq!(
                source.matches("checkout_wide_gateway").count(),
                0,
                "{name} must not enter wide gateway hydration"
            );
            assert_eq!(
                source.matches(narrow_call).count(),
                1,
                "{name} must call its narrow SQL reader exactly once"
            );
        }
    }

    #[test]
    fn checkout_clear_fence_uses_no_owned_snapshot_and_proceeds() {
        let gateway = gateway_with_reseed_inventory_pending(false);
        let cache = GatewayCache::new();
        let (_previous, epoch) = cache.checkout();
        assert!(!gateway.reseed_inventory_pending());
        cache.ready(gateway, epoch).unwrap();
        assert!(cache.is_ready(), "the checkout path must proceed");

        // Reading `reseed_inventory_pending` directly or from a cloned Hydration
        // returns the same value, so verify checkout does not allocate the clone.
        let checkout_source = checkout_wide_gateway_source();
        let checkout_calls = checkout_source.matches("self.cache.checkout()").count();
        let snapshot_clones = checkout_source.matches("gateway.snapshot()").count();
        assert!(
            checkout_calls >= 1,
            "the guarded checkout must still execute"
        );
        assert_eq!(snapshot_clones, 0, "checkout must not clone Hydration");
        assert_eq!(
            checkout_source
                .matches("gateway.reseed_inventory_pending()")
                .count(),
            1,
            "checkout must use the borrowed scalar accessor exactly once"
        );
    }

    #[test]
    fn checkout_set_fence_still_reconstructs_arms_and_refuses() {
        let gateway = gateway_with_reseed_inventory_pending(true);
        let cache = GatewayCache::new();
        let (_previous, _epoch) = cache.checkout();
        let alarms = Cell::new(0u64);
        let mut error = None;

        if gateway.reseed_inventory_pending() {
            cache.mark_reconstructing();
            alarms.set(alarms.get().saturating_add(1));
            error = Some("account rebuilding");
        }

        assert!(cache.is_reconstructing());
        assert_eq!(alarms.get(), 1);
        assert_eq!(error, Some("account rebuilding"));

        let checkout_source = checkout_wide_gateway_source();
        assert!(checkout_source.contains("self.cache.mark_reconstructing()"));
        assert!(checkout_source.contains("self.state.storage().set_alarm(1000i64).await"));
        assert!(checkout_source.contains("Error::RustError(\"account rebuilding\".into())"));
    }

    fn publication_put(object: u8) -> PreparedPutMutation {
        PreparedPutMutation {
            account_generation: 0,
            object_id: [object; 16],
            binding: UploadBinding {
                pub_id: Some([0x44; 16]),
                attempt: 0,
                object_type: ObjectType::Chunk as u8,
                bytes: 10,
                wire_b3: [object; 32],
            },
            now_do_ms: 100,
            session_ref: None,
            claim_seq: None,
            worker_requests: 0,
            r2_class_b_ops: 0,
        }
    }

    fn runtime_message(result: PutMutationFailure) -> String {
        match result {
            PutMutationFailure::Runtime(worker::Error::RustError(message)) => message,
            PutMutationFailure::Runtime(error) => format!("{error:?}"),
            PutMutationFailure::Gateway(error) => format!("gateway error: {error:?}"),
        }
    }

    fn read_payload(execution: Option<(serde_json::Value, Option<[u8; 16]>)>) -> serde_json::Value {
        execution
            .map(|(payload, _)| payload)
            .expect("state read unexpectedly hit the reseed fence")
    }

    fn wide_state_payload(
        gateway: &Gateway,
        calling_device: Option<[u8; 16]>,
    ) -> serde_json::Value {
        let gateway_view = gateway.snapshot();
        let heads: BTreeMap<String, serde_json::Value> = gateway_view
            .heads
            .iter()
            .map(|(p, (o, h, epoch, enc))| {
                (
                    hex(p),
                    serde_json::json!({
                        "objectId": hex(o),
                        "commitHash": hex(h),
                        "keyEpoch": epoch,
                        "encodingId": enc,
                    }),
                )
            })
            .collect();
        let control = gateway_view.chain.last().and_then(|wire| {
            let record = engram_core::control::record_from_bytes(wire)?;
            Some(serde_json::json!({
                "head": hex(&engram_core::control::record_hash(&record)),
                "seq": record.seq,
            }))
        });
        let plan_signers: BTreeMap<[u8; 32], [u8; 32]> = gateway_view
            .chain
            .iter()
            .filter_map(|wire| {
                let record = engram_core::control::record_from_bytes(wire)?;
                match record.body {
                    RecordBody::GcPlan { plan_digest, .. } => {
                        Some((plan_digest, record.signer_pubkey))
                    }
                    _ => None,
                }
            })
            .collect();
        let quarantines = gateway
            .active_quarantines()
            .into_iter()
            .map(|row| {
                serde_json::json!({
                    "objectId": hex(&row.object_id),
                    "objectType": row.object_type,
                    "planDigest": row.plan_digest.as_ref().map(|digest| hex(digest)),
                    "planSigner": row
                        .plan_digest
                        .as_ref()
                        .and_then(|digest| plan_signers.get(digest))
                        .map(|key| hex(key)),
                    "planPath": row
                        .plan_digest
                        .as_ref()
                        .map(|digest| format!("/account/<account-id>/gc-plan/{}", hex(digest))),
                    "quarantinedAt": row.quarantined_at_ms,
                    "deleteNotBefore": row.delete_not_before_ms,
                    "deleteToken": row.delete_token.as_ref().map(|token| hex(token)),
                    "lifecycle": row.lifecycle,
                })
            })
            .collect::<Vec<_>>();
        let signer = gateway_view
            .sweep
            .current_plan
            .as_ref()
            .map(|plan| hex(&plan.signer));
        let pending_ack_sessions = gateway
            .pending_session_reseed()
            .iter()
            .map(|session| hex(session))
            .collect::<Vec<_>>();
        let session_last_settled = gateway
            .session_index()
            .values()
            .map(|session| {
                serde_json::json!({
                    "sessionRef": hex(&session.session_ref),
                    "lastSettledTokenSeq": session.last_settled_token_seq,
                })
            })
            .collect::<Vec<_>>();
        let missing_session_roots_attesters = gateway
            .missing_session_roots_attesters()
            .iter()
            .map(|pseudonym| hex(pseudonym))
            .collect::<Vec<_>>();
        let session_roots_attests = gateway_view
            .session_roots_attest_info
            .values()
            .map(|attest| {
                serde_json::json!({
                    "signerPseudonym": hex(&attest.signer_pseudonym),
                    "receivedAtMs": attest.received_at_ms,
                    "liveCount": attest.live_count,
                    "retiredCount": attest.retired_count,
                    "rootsDigest": hex(&attest.roots_digest),
                })
            })
            .collect::<Vec<_>>();
        let last_session_roots_attest = gateway_view
            .session_roots_attest_info
            .values()
            .max_by_key(|attest| attest.received_at_ms)
            .map(|attest| {
                serde_json::json!({
                    "signerPseudonym": hex(&attest.signer_pseudonym),
                    "receivedAtMs": attest.received_at_ms,
                    "liveCount": attest.live_count,
                    "retiredCount": attest.retired_count,
                    "rootsDigest": hex(&attest.roots_digest),
                })
            });
        let registry_entries = gateway_view.generation_registry.len();
        let registry_eligible = gateway_view
            .generation_registry
            .values()
            .filter(|entry| entry.state == EntryState::RetirementEligible)
            .count();
        let registry_quarantined = gateway_view
            .generation_registry
            .values()
            .filter(|entry| entry.state == EntryState::Quarantined)
            .count();
        let mut payload = serde_json::json!({
            "chainLen": gateway_view.chain.len(),
            "control": control,
            "heads": heads,
            "generation": gateway_view.account_generation,
            "quotaBytes": gateway_view.quota_bytes,
            "usedBytes": gateway_view.used_bytes,
            "gcAlert": !quarantines.is_empty(),
            "gcPlanSigner": signer,
            "quarantines": quarantines,
            "pendingR2Deletes": gateway_view.pending_r2_delete.len(),
            "retentionN": gateway_view.retention_n,
            "retentionMigrationPending": gateway_view.retention_migration_pending,
            "migrationPendingDevices": gateway_view
                .migration_pending_devices
                .iter()
                .map(|device| hex(device))
                .collect::<Vec<_>>(),
            "registryIncomplete": gateway_view
                .registry_incomplete
                .iter()
                .map(|device| hex(device))
                .collect::<Vec<_>>(),
            "registryEntries": registry_entries,
            "retirementEligible": registry_eligible,
            "retirementQuarantined": registry_quarantined,
            "retirementDeletesPending": gateway_view.delete_attribution.len(),
            "sessionReseedUnacked": pending_ack_sessions.clone(),
            "pendingReseedAckSessions": pending_ack_sessions.clone(),
            "pendingAckSessions": pending_ack_sessions,
            "sessionIndexIncomplete": gateway_view.session_index_incomplete,
            "missingSessionRootsAttesters": missing_session_roots_attesters,
            "sessionRootsAttests": session_roots_attests,
            "lastSessionRootsAttest": last_session_roots_attest,
            "gcBlockers": gateway
                .pending_session_reseed()
                .iter()
                .map(|session| format!("session reseed acknowledgement pending: {}", hex(session)))
                .collect::<Vec<_>>(),
            "sessions": gateway
                .session_index()
                .values()
                .map(|session| serde_json::json!({
                    "sessionRef": hex(&session.session_ref),
                    "registeredAtGeneration": session.registered_at_generation,
                    "state": if session.state == 0 { "live" } else { "retired" },
                    "terminalRoot": session.terminal_root.as_deref().map(hex),
                    "lastSettledTokenSeq": session.last_settled_token_seq,
                }))
                .collect::<Vec<_>>(),
            "sessionLastSettled": session_last_settled,
        });
        if let (Some(device), Some(fields)) = (calling_device, payload.as_object_mut()) {
            fields.insert(
                "unresolvedTokenCasAuthorization".into(),
                gateway
                    .unresolved_token_cas_authorization(device)
                    .map_or(serde_json::Value::Null, serde_json::Value::from),
            );
        }
        payload
    }

    fn populated_state_view() -> GatewayHydration {
        let device = SigningKey::from_bytes(&[7; 32]);
        let second_device = SigningKey::from_bytes(&[8; 32]);
        let account_id = [0xAA; 16];
        let first_pseudonym = [0xCC; 16];
        let second_pseudonym = [0xCD; 16];
        let genesis = sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id,
                keyset_id: [0xBB; 16],
                device_pseudonym: first_pseudonym,
                recovery_authority_pubkey: device.verifying_key().to_bytes(),
                bmk_commitment: [0xDD; 32],
                wrapper_locator: [0xEE; 32],
                ts: 1,
            },
        );
        let plan_digest = [0x31; 32];
        let gc_plan = sign_record(
            engram_core::control::record_hash(&genesis),
            1,
            &device,
            RecordBody::GcPlan {
                plan_digest,
                sweep_epoch: 9,
                ts: 2,
            },
        );
        let roster_add = sign_record(
            engram_core::control::record_hash(&gc_plan),
            2,
            &device,
            RecordBody::RosterAdd {
                new_pubkey: second_device.verifying_key().to_bytes(),
                device_pseudonym: second_pseudonym,
                ts: 3,
            },
        );
        let quarantined_id = [0x41; 16];
        let delete_pending_id = [0x42; 16];
        let live_session = [0x51; 16];
        let retired_session = [0x52; 16];
        let eligible_entry = GenerationEntry {
            device: first_pseudonym,
            rank: 1,
            manifest_id: [0x61; 16],
            parent_manifest: [0x60; 16],
            closure: BTreeSet::from([quarantined_id]),
            closure_bytes: 11,
            state: EntryState::RetirementEligible,
            registered_at_ms: 101,
            quarantined_at_ms: None,
            q_plan_digest: None,
            delete_completion: None,
        };
        let quarantined_entry = GenerationEntry {
            rank: 2,
            manifest_id: [0x62; 16],
            state: EntryState::Quarantined,
            quarantined_at_ms: Some(102),
            q_plan_digest: Some(plan_digest),
            ..eligible_entry.clone()
        };
        let delete_entry = GenerationEntry {
            rank: 3,
            manifest_id: [0x63; 16],
            state: EntryState::DeletePending,
            quarantined_at_ms: Some(103),
            q_plan_digest: Some(plan_digest),
            delete_completion: Some(1),
            ..eligible_entry.clone()
        };
        GatewayHydration {
            chain: vec![
                record_to_bytes(&genesis),
                record_to_bytes(&gc_plan),
                record_to_bytes(&roster_add),
            ],
            heads: BTreeMap::from([(first_pseudonym, (quarantined_id, [0x71; 32], 4, 2))]),
            account_generation: 17,
            objects: BTreeMap::from([
                (
                    quarantined_id,
                    ObjectRow {
                        bytes: 11,
                        pin_count: 0,
                        object_type: 2,
                        upload_seq: 1,
                        wire_b3: [0x81; 32],
                        state: ObjectState::Quarantined {
                            plan_digest,
                            quarantined_at_ms: 1_000,
                        },
                    },
                ),
                (
                    delete_pending_id,
                    ObjectRow {
                        bytes: 12,
                        pin_count: 0,
                        object_type: 3,
                        upload_seq: 2,
                        wire_b3: [0x82; 32],
                        state: ObjectState::DeletePending,
                    },
                ),
            ]),
            upload_seq_hi: 2,
            pending_r2_delete: BTreeMap::from([(
                delete_pending_id,
                DeleteQueueEntry {
                    account_generation: 17,
                    delete_token: [0x83; 16],
                    object_type: 3,
                    bytes: 12,
                    wire_b3: [0x82; 32],
                },
            )]),
            sweep: SweepState {
                sweep_epoch: 9,
                lease: None,
                current_plan: Some(ActiveGcPlan {
                    phase: 1,
                    plan_digest,
                    signer: device.verifying_key().to_bytes(),
                    chain_seq: 1,
                    chain_parent: engram_core::control::record_hash(&genesis),
                    q_plan_digest: Some(plan_digest),
                }),
            },
            quota_bytes: 10_000,
            used_bytes: 23,
            session_index: BTreeMap::from([
                (
                    live_session,
                    SessionIndexRow {
                        session_ref: live_session,
                        registered_at_generation: 16,
                        state: 0,
                        terminal_root: None,
                        last_settled_token_seq: 7,
                    },
                ),
                (
                    retired_session,
                    SessionIndexRow {
                        session_ref: retired_session,
                        registered_at_generation: 15,
                        state: 1,
                        terminal_root: Some(vec![0x91; 48]),
                        last_settled_token_seq: 8,
                    },
                ),
            ]),
            session_reseed_unacked: BTreeSet::from([live_session]),
            session_index_incomplete: true,
            session_roots_attested: BTreeMap::from([(
                first_pseudonym,
                BTreeSet::from([live_session]),
            )]),
            session_roots_attest_info: BTreeMap::from([(
                first_pseudonym,
                SessionRootsAttestInfo {
                    signer_pseudonym: first_pseudonym,
                    received_at_ms: 2_000,
                    live_count: 1,
                    retired_count: 1,
                    roots_digest: [0x92; 32],
                },
            )]),
            generation_registry: BTreeMap::from([
                ((first_pseudonym, 1), eligible_entry),
                ((first_pseudonym, 2), quarantined_entry),
                ((first_pseudonym, 3), delete_entry),
            ]),
            delete_attribution: BTreeMap::from([(delete_pending_id, (first_pseudonym, 3))]),
            retention_n: 3,
            retention_migration_pending: true,
            migration_pending_devices: BTreeSet::from([first_pseudonym]),
            registry_incomplete: BTreeSet::from([second_pseudonym]),
            unresolved_authorizations: BTreeMap::from([(
                (
                    first_pseudonym,
                    engram_core::cloud::session_gateway::OP_CLASS_TOKEN_CAS,
                ),
                42,
            )]),
            ..Default::default()
        }
    }

    #[test]
    fn lost_session_register_response_is_reconciled_by_exact_readback() {
        let backend = TestSessionRegistrationBackend::new(
            Some(LostRegistrationResponse::Register),
            true,
            None,
        );

        assert!(run_session_registration(&backend).is_ok());
        assert!(backend.registered.get());
        assert!(backend.register_calls.get() >= 2);
        assert!(backend.status_calls.get() >= 1);
    }

    #[test]
    fn lost_device_key_response_is_reconciled_by_exact_readback() {
        let backend =
            TestSessionRegistrationBackend::new(Some(LostRegistrationResponse::Device), true, None);

        assert!(run_session_registration(&backend).is_ok());
        assert!(backend
            .devices
            .borrow()
            .contains(&backend.expected_device.0));
        assert!(backend.device_calls.get() >= 2);
        assert!(backend.status_calls.get() >= 1);
    }

    #[test]
    fn lost_status_response_is_retried_and_exact_readback_succeeds() {
        let backend =
            TestSessionRegistrationBackend::new(Some(LostRegistrationResponse::Status), true, None);

        assert!(run_session_registration(&backend).is_ok());
        assert!(backend.status_calls.get() >= 2);
    }

    #[test]
    fn registration_without_remote_mutation_fails_after_refuted_readback() {
        let backend = TestSessionRegistrationBackend::new(None, false, None);

        assert!(run_session_registration(&backend).is_err());
        assert!(!backend.registered.get());
        assert_eq!(backend.register_calls.get(), 3);
        assert_eq!(backend.status_calls.get(), 1);
    }

    #[test]
    fn registration_fails_when_device_mutation_never_lands() {
        let backend = TestSessionRegistrationBackend::new(None, true, None);
        backend.persist_device.set(false);

        assert!(run_session_registration(&backend).is_err());
        assert!(backend.registered.get());
        assert!(backend.devices.borrow().is_empty());
        assert_eq!(backend.device_calls.get(), 3);
        assert_eq!(backend.status_calls.get(), 1);
    }

    #[test]
    fn different_generation_or_key_generation_still_fails() {
        for (generation, key_generation) in [(8, 7), (7, 8)] {
            let backend = TestSessionRegistrationBackend::new(
                None,
                true,
                Some(SessionRegistrationExpected {
                    account_id: [1; 16],
                    session_ref: [2; 16],
                    generation,
                    key_generation,
                }),
            );

            assert!(run_session_registration(&backend).is_err());
            assert_eq!(backend.status_calls.get(), 4);
        }
    }

    #[test]
    fn meter_route_records_without_hydration_and_preserves_account_attribution() {
        let legacy_account = Gateway::load(publication_state())
            .unwrap()
            .account_id()
            .unwrap();
        let backend = TestMeterBackend::new(hex(&legacy_account));
        let meter = MeterDelta {
            worker_requests: 7,
            ..Default::default()
        };

        let attributed = futures_executor::block_on(execute_meter_request(
            &backend,
            &hex(&legacy_account),
            meter,
        ))
        .unwrap()
        .unwrap();

        assert_eq!(backend.identity_checks.get(), 1);
        assert!(
            backend.writes.get() >= 1,
            "the metering path must write usage"
        );
        assert_eq!(backend.writes.get(), 1);
        assert_eq!(backend.full_hydrations.get(), 0);
        assert_eq!(attributed, legacy_account);
        assert_eq!(*backend.recorded_account.borrow(), Some(legacy_account));
        assert_eq!(*backend.recorded_meter.borrow(), Some(meter));
    }

    #[test]
    fn account_purge_request_uses_narrow_load_path() {
        assert_eq!(
            signed_operation_load_path(Operation::AccountPurgeRequest),
            SignedOperationLoadPath::NarrowAccountPurgeRequest
        );
    }

    #[test]
    fn quota_adjust_uses_narrow_load_path() {
        assert_eq!(
            signed_operation_load_path(Operation::QuotaAdjust),
            SignedOperationLoadPath::NarrowQuotaAdjust
        );
    }

    #[test]
    fn purge_slice_resumes_without_deleting_state_before_r2_is_empty() {
        let prefix = "0123456789abcdef0123456789abcdef/";
        let backend = TestPurgeBackend::with_objects(prefix, PURGE_DELETE_BATCH_SIZE as usize + 1);

        let first =
            futures_executor::block_on(execute_purge_slice(&backend, prefix, None)).unwrap();
        assert!(!first.complete);
        assert_eq!(first.objects_deleted, u64::from(PURGE_DELETE_BATCH_SIZE));
        assert!(
            first.cursor.is_some(),
            "an incomplete page must be resumable"
        );
        assert_eq!(backend.keys.borrow().len(), 1);
        assert_eq!(
            backend.delete_all_calls.get(),
            0,
            "an incomplete R2 slice must preserve the purge flag and all DO state"
        );

        let second = futures_executor::block_on(execute_purge_slice(
            &backend,
            prefix,
            first.cursor.as_deref(),
        ))
        .unwrap();
        assert!(second.complete);
        assert_eq!(second.objects_deleted, 1);
        assert!(backend.keys.borrow().is_empty());
        assert_eq!(backend.delete_all_calls.get(), 1);
        assert_eq!(
            backend.delete_batch_sizes.borrow().as_slice(),
            &[PURGE_DELETE_BATCH_SIZE as usize, 1]
        );
    }

    #[test]
    fn purge_completion_probe_preserves_state_when_earlier_keys_survive() {
        let prefix = "0123456789abcdef0123456789abcdef/";
        let backend = TestPurgeBackend::with_objects(prefix, 0);
        let earlier_key = format!("{prefix}00000000");
        let cursor = format!("{prefix}50000000");
        let later_key = format!("{prefix}99999999");
        backend
            .keys
            .borrow_mut()
            .extend([earlier_key.clone(), later_key]);

        let progress =
            futures_executor::block_on(execute_purge_slice(&backend, prefix, Some(&cursor)))
                .unwrap();

        assert_eq!(
            backend.delete_all_calls.get(),
            0,
            "a nonempty root completion probe must preserve all DO state"
        );
        assert!(!progress.complete);
        assert_eq!(progress.objects_deleted, 1);
        assert_eq!(progress.cursor.as_deref(), Some(""));
        assert_eq!(backend.keys.borrow().len(), 1);
        assert!(backend.keys.borrow().contains(&earlier_key));
    }

    #[test]
    fn purge_empty_initial_listing_deletes_state() {
        let prefix = "0123456789abcdef0123456789abcdef/";
        let backend = TestPurgeBackend::with_objects(prefix, 0);

        let progress =
            futures_executor::block_on(execute_purge_slice(&backend, prefix, None)).unwrap();

        assert!(progress.complete);
        assert_eq!(progress.objects_deleted, 0);
        assert_eq!(progress.cursor, None);
        assert_eq!(backend.delete_all_calls.get(), 1);
        assert!(backend.delete_batch_sizes.borrow().is_empty());
    }

    #[test]
    fn historical_registration_ceremony_uses_narrow_paths() {
        assert_eq!(
            signed_operation_load_path(Operation::RegisterHistorical),
            SignedOperationLoadPath::NarrowRegisterHistorical
        );
        assert_eq!(
            signed_operation_load_path(Operation::RegistrationComplete),
            SignedOperationLoadPath::NarrowRegistrationComplete
        );
        for operation in Operation::all() {
            if matches!(
                operation,
                Operation::DeviceAuth
                    | Operation::ObjectReserve
                    | Operation::ManifestHeadCas
                    | Operation::JournalIntentAppend
                    | Operation::RegisterHistorical
                    | Operation::RegistrationComplete
                    | Operation::AccountPurgeRequest
                    | Operation::QuotaAdjust
                    | Operation::RestorePin
                    | Operation::RestorePinRelease
            ) {
                continue;
            }
            assert_eq!(
                signed_operation_load_path(*operation),
                SignedOperationLoadPath::ExplicitWide,
                "{operation:?} must remain on the existing wide path"
            );
        }
    }

    #[test]
    fn meter_route_refuses_object_identity_mismatch_without_recording_usage() {
        let backend = TestMeterBackend::new(hex(&[0xAA; 16]));
        let meter = MeterDelta {
            worker_requests: 1,
            ..Default::default()
        };

        let result =
            futures_executor::block_on(execute_meter_request(&backend, &hex(&[0xBB; 16]), meter))
                .unwrap();

        assert_eq!(result, Err(MeterRefusal::ObjectMismatch));
        assert_eq!(backend.identity_checks.get(), 1);
        assert_eq!(backend.writes.get(), 0);
        assert_eq!(backend.full_hydrations.get(), 0);
        assert_eq!(*backend.recorded_account.borrow(), None);
        assert_eq!(*backend.recorded_meter.borrow(), None);
    }

    // This unit test isolates payload shaping: the narrow fixture is built from
    // hydration and therefore does not exercise SQL extraction. The real Worker
    // poison test covers the SQL path and proves it succeeds when wide hydration
    // fails on the same durable rows.
    #[test]
    fn narrow_state_payload_matches_every_full_state_field() {
        let calling_device = [0xCC; 16];
        let view = populated_state_view();
        let gateway = Gateway::load(GatewayState::from_hydration(view.clone())).unwrap();
        let wide = wide_state_payload(&gateway, Some(calling_device));
        let narrow_view = sql_state::account_state_read_from_hydration(view).unwrap();
        let narrow = account_state_payload(&narrow_view, Some(calling_device));

        let wide_fields = wide.as_object().unwrap();
        let narrow_fields = narrow.as_object().unwrap();
        assert_eq!(
            narrow_fields.keys().collect::<BTreeSet<_>>(),
            wide_fields.keys().collect::<BTreeSet<_>>(),
            "the narrow route must emit exactly the full route's key set"
        );
        for (key, wide_value) in wide_fields {
            assert_eq!(
                narrow_fields.get(key),
                Some(wide_value),
                "narrow state field {key} diverged from the full read"
            );
        }
        assert_eq!(
            narrow["quarantines"].as_array().map(Vec::len),
            Some(2),
            "the equivalence fixture must exercise populated quarantine rows"
        );
        assert_eq!(
            serde_json::to_vec(&narrow).unwrap(),
            serde_json::to_vec(&wide).unwrap(),
            "serialized state payloads must remain byte-identical"
        );
    }

    #[test]
    fn narrow_registry_payload_matches_every_full_projection_field() {
        let device = [0xCC; 16];
        let mut view = populated_state_view();
        view.retention_registry_generation.insert(device, 27);
        let gateway = Gateway::load(GatewayState::from_hydration(view.clone())).unwrap();
        let GatewayOk::RegistryProjection {
            entries: wide_entries,
            next_rank: wide_next_rank,
        } = gateway
            .registry_projection(device, None, MAX_RETIRE_BATCH)
            .unwrap()
        else {
            panic!("wide registry projection returned the wrong result");
        };
        let narrow = sql_state::registry_projection_read_from_hydration(
            &view,
            device,
            None,
            MAX_RETIRE_BATCH,
        );
        assert_eq!(
            narrow.entries, wide_entries,
            "narrow registry rows and ordering diverged from the full projection"
        );
        assert_eq!(
            narrow.next_rank, wide_next_rank,
            "narrow registry cursor diverged from the full projection"
        );

        let wide = registry_projection_json(&wide_entries, wide_next_rank);
        let narrow = registry_projection_json(&narrow.entries, narrow.next_rank);
        let wide_fields = wide.as_object().unwrap();
        let narrow_fields = narrow.as_object().unwrap();
        assert_eq!(
            narrow_fields.keys().collect::<BTreeSet<_>>(),
            wide_fields.keys().collect::<BTreeSet<_>>(),
            "the narrow registry route must emit exactly the full route's key set"
        );
        for (key, wide_value) in wide_fields {
            assert_eq!(
                narrow_fields.get(key),
                Some(wide_value),
                "narrow registry field {key} diverged from the full read"
            );
        }
        assert_eq!(
            narrow["entries"].as_array().map(Vec::len),
            Some(3),
            "the registry equivalence fixture must exercise every lifecycle field"
        );
        assert_eq!(
            serde_json::to_vec(&narrow).unwrap(),
            serde_json::to_vec(&wide).unwrap(),
            "serialized registry payloads must remain byte-identical"
        );
    }

    #[test]
    fn narrow_gc_snapshot_matches_registry_protected_set_and_digest_byte_for_byte() {
        let view = populated_state_view();
        let gateway = Gateway::load(GatewayState::from_hydration(view.clone())).unwrap();
        let mut cursor = None;
        let mut previous_digest = [0xA7; 32];
        for page_index in 0..2 {
            let wide = gateway
                .gc_preview(cursor, previous_digest, 1, 4_000)
                .unwrap();
            let narrow = sql_state::gc_snapshot_read_from_hydration(
                &view,
                None,
                cursor,
                previous_digest,
                1,
                4_000,
            )
            .result
            .unwrap();
            assert_eq!(
                narrow, wide,
                "narrow GC page {page_index} diverged from the full page including row order and both digests"
            );
            assert_eq!(
                narrow.rows[0].gc_protected,
                page_index == 0,
                "the registry-only fixture must exercise protected and unprotected rows"
            );
            if page_index == 0 {
                assert!(
                    view.head_closures
                        .values()
                        .all(|closure| !closure.contains(&narrow.rows[0].object_id)),
                    "the protected row must rely on its registry closure alone"
                );
            }
            assert_eq!(
                narrow.snapshot_digest.as_slice(),
                wide.snapshot_digest.as_slice(),
                "snapshot digests must match as raw bytes"
            );

            let wide_payload = gc_snapshot_json(&wide);
            let narrow_payload = gc_snapshot_json(&narrow);
            let wide_fields = wide_payload.as_object().unwrap();
            let narrow_fields = narrow_payload.as_object().unwrap();
            assert_eq!(
                narrow_fields.keys().collect::<BTreeSet<_>>(),
                wide_fields.keys().collect::<BTreeSet<_>>(),
                "narrow GC page {page_index} must emit exactly the full key set"
            );
            for (key, wide_value) in wide_fields {
                assert_eq!(
                    narrow_fields.get(key),
                    Some(wide_value),
                    "narrow GC page {page_index} field {key} diverged from the full read"
                );
            }
            assert_eq!(
                serde_json::to_vec(&narrow_payload).unwrap(),
                serde_json::to_vec(&wide_payload).unwrap(),
                "serialized GC page {page_index} must remain byte-identical"
            );
            previous_digest = wide.page_digest;
            cursor = wide.next_cursor;
        }
        assert!(cursor.is_none(), "the second one-row page must be terminal");
    }

    #[test]
    fn session_reseed_status_matches_full_state_values() {
        let mut view = publication_state().snapshot();
        view.account_generation = 17;
        view.session_index_incomplete = true;
        let backend = TestPutGateway::new(GatewayState::from_hydration(view));

        let (full, narrow) = futures_executor::block_on(async {
            let full = execute_read_view(&backend, || Ok(None)).await.unwrap();
            let narrow = execute_session_reseed_status(&backend)
                .await
                .unwrap()
                .unwrap();
            (read_payload(full), session_reseed_status_payload(narrow))
        });

        assert_eq!(narrow["generation"], full["generation"]);
        assert_eq!(
            narrow["sessionIndexIncomplete"],
            full["sessionIndexIncomplete"]
        );
    }

    #[test]
    fn session_reseed_status_reuses_one_hydration_across_consecutive_reads() {
        let backend = TestPutGateway::new(publication_state());

        let (first, second) = futures_executor::block_on(async {
            let first = execute_session_reseed_status(&backend)
                .await
                .unwrap()
                .unwrap();
            let second = execute_session_reseed_status(&backend)
                .await
                .unwrap()
                .unwrap();
            (first, second)
        });

        assert_eq!(second, first);
        let hydrations = backend.hydrations.get();
        assert!(
            hydrations >= 1,
            "the narrow handler must execute the cold hydration path"
        );
        assert_eq!(
            hydrations, 1,
            "the second narrow read must reuse the ready gateway"
        );
        assert!(backend.cache.is_ready());
    }

    #[test]
    fn state_handler_reads_narrow_state_without_hydrating_the_gateway() {
        let backend = TestPutGateway::new(publication_state());

        let (first, second) = futures_executor::block_on(async {
            let first = execute_read_view(&backend, || Ok(None)).await.unwrap();
            let second = execute_read_view(&backend, || Ok(None)).await.unwrap();
            (read_payload(first), read_payload(second))
        });

        assert_eq!(first["generation"], 0);
        assert_eq!(second, first);
        assert_eq!(
            backend.hydrations.get(),
            0,
            "state reads must not hydrate the wide gateway"
        );
        assert!(backend.cache.is_cold());
    }

    #[test]
    fn state_handler_leaves_wide_cache_cold_for_following_mutation() {
        let backend = TestPutGateway::new(publication_state());
        let mutation = publication_put(1);

        futures_executor::block_on(async {
            let state = execute_read_view(&backend, || Ok(None)).await.unwrap();
            assert_eq!(read_payload(state)["generation"], 0);
            assert_eq!(backend.hydrations.get(), 0);
            assert!(backend.cache.is_cold());
            assert_eq!(
                execute_put_mutation(&backend, &mutation, false)
                    .await
                    .unwrap()["ok"],
                "claimed"
            );
        });

        assert_eq!(
            backend.hydrations.get(),
            1,
            "the later wide mutation must perform its own cold hydration"
        );
        assert!(backend.cache.is_ready());
    }

    #[test]
    fn state_handler_discovers_cold_reseed_fence_without_hydrating() {
        let mut view = publication_state().snapshot();
        view.reseed_inventory_pending = true;
        let backend = TestPutGateway::new(GatewayState::from_hydration(view));

        let error = futures_executor::block_on(execute_read_view(&backend, || Ok(None)))
            .expect_err("the inventory-reseed fence must refuse the state read");

        assert!(format!("{error:?}").contains("account rebuilding"));
        assert_eq!(backend.hydrations.get(), 0);
        assert!(backend.cache.is_reconstructing());
    }

    #[test]
    fn state_handler_reseed_fence_precedes_parsing_and_sql_read() {
        let backend = TestPutGateway::new(publication_state());
        backend.cache.mark_reconstructing();
        let parsed = Cell::new(false);

        let execution = futures_executor::block_on(execute_read_view(&backend, || {
            parsed.set(true);
            Ok(None)
        }))
        .unwrap();

        assert!(execution.is_none());
        assert!(
            !parsed.get(),
            "the rebuilding guard must run before request parsing"
        );
        assert_eq!(backend.hydrations.get(), 0);
        assert!(backend.cache.is_reconstructing());
    }

    #[test]
    fn put_handler_reuses_one_cold_hydration_across_claim_finalize_and_next_claim() {
        let backend = TestPutGateway::new(publication_state());
        let first = publication_put(1);
        let second = publication_put(2);

        futures_executor::block_on(async {
            assert_eq!(
                execute_put_mutation(&backend, &first, false).await.unwrap()["ok"],
                "claimed"
            );
            assert_eq!(
                execute_put_mutation(&backend, &first, true).await.unwrap()["ok"],
                "registered"
            );
            assert_eq!(
                execute_put_mutation(&backend, &second, false)
                    .await
                    .unwrap()["ok"],
                "claimed"
            );
        });

        let hydrations = backend.hydrations.get();
        assert!(hydrations >= 1, "the cold path must hydrate at least once");
        assert_eq!(hydrations, 1, "later PUT mutations must reuse the cache");
    }

    #[test]
    fn put_handler_refuses_lost_checkout_and_completes_both_interleaved_requests() {
        let backend = TestPutGateway::new(publication_state());
        backend.pause_next_persist.set(true);
        let first_mutation = publication_put(1);
        let second_mutation = publication_put(2);
        let mut first = Box::pin(execute_put_mutation(&backend, &first_mutation, false));
        let mut context = Context::from_waker(Waker::noop());

        assert!(matches!(first.as_mut().poll(&mut context), Poll::Pending));
        let second =
            futures_executor::block_on(execute_put_mutation(&backend, &second_mutation, false));
        let first = futures_executor::block_on(first);

        let second_error = runtime_message(second.unwrap_err());
        let first_error = runtime_message(first.unwrap_err());
        assert!(second_error.contains("cache re-entry"), "{second_error}");
        assert!(first_error.contains("superseded"), "{first_error}");
        assert!(backend.cache.is_cold());
        assert!(backend.durable.borrow().snapshot().objects.is_empty());
    }

    #[test]
    fn narrow_commit_supersedes_a_suspended_full_checkout() {
        let cache = GatewayCache::new();
        let (_, suspended_epoch) = cache.checkout();

        cache.supersede_checkout();

        assert_eq!(
            cache.ensure_owner(suspended_epoch),
            Err(CheckoutOwnershipError::Lost)
        );
        assert!(cache.is_checked_out());
    }

    #[test]
    fn checkout_epoch_loss_preserves_the_new_owner_checkout() {
        let cache = GatewayCache::new();
        let (_, original_epoch) = cache.checkout();
        let (_, winning_epoch) = cache.checkout();

        assert_ne!(original_epoch, winning_epoch);
        assert_eq!(
            cache.begin_reconstructing(original_epoch),
            Err(CheckoutOwnershipError::Lost)
        );
        assert!(cache.is_checked_out());

        let gateway = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(cache.ready(gateway, winning_epoch), Ok(()));
        assert!(cache.is_ready());
    }

    /// A checkout that finds the cache COLD hydrates it, which leaves the
    /// state `Hydrating` rather than `CheckedOut`. That is the ordinary
    /// first-request-after-eviction path — not a race — and it must complete
    /// normally. This regression fired in production as a panic that denied
    /// every request on the account until the build was rolled back.
    #[test]
    fn a_checkout_that_hydrated_a_cold_cache_can_still_ready() {
        let cache = GatewayCache::new();
        let (previous, epoch) = cache.checkout();
        assert!(matches!(previous, CacheState::Cold));

        // What `checkout_wide_gateway` does on the cold path before awaiting the
        // durable load.
        cache.hydrating();

        let gateway = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(cache.ready(gateway, epoch), Ok(()));
        assert!(cache.is_ready());
    }

    /// The same cold-hydrate path, for a checkout that goes on to reconstruct.
    #[test]
    fn a_checkout_that_hydrated_a_cold_cache_can_still_begin_reconstructing() {
        let cache = GatewayCache::new();
        let (_, epoch) = cache.checkout();
        cache.hydrating();

        assert_eq!(cache.begin_reconstructing(epoch), Ok(()));
        assert!(cache.is_reconstructing());
    }

    /// An unreachable cache state is REPORTED, never panicked: this object
    /// serves every request for one account, so aborting the isolate denies
    /// the account rather than the request that noticed.
    #[test]
    fn an_inconsistent_cache_state_is_reported_rather_than_panicking() {
        let cache = GatewayCache::new();
        let (_, epoch) = cache.checkout();
        cache.mark_reconstructing();

        let gateway = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(
            cache.ready(gateway, epoch),
            Err(CheckoutOwnershipError::Inconsistent)
        );
        // Dropped, so the next request rehydrates from durable storage
        // instead of inheriting the bad state.
        assert!(cache.is_cold());
    }

    #[test]
    fn checkout_epoch_allows_the_holder_to_begin_reconstructing() {
        let cache = GatewayCache::new();
        let (_, epoch) = cache.checkout();

        assert_eq!(cache.begin_reconstructing(epoch), Ok(()));
        assert!(cache.is_reconstructing());
    }

    /// Reconstruction without a checkout is still refused, and the refusal is
    /// a typed error rather than a panic.
    ///
    /// `CheckoutEpoch(0)` is never issued — `checkout` pre-increments, so the
    /// first holder gets 1 — but it does equal the counter's initial value, so
    /// the epoch comparison alone admits it on a never-checked-out cache. The
    /// state check is what refuses here, which is precisely the defence the
    /// epoch cannot provide.
    #[test]
    fn reconstruction_without_a_checkout_remains_fail_closed() {
        let cache = GatewayCache::new();

        assert_eq!(
            cache.begin_reconstructing(CheckoutEpoch(0)),
            Err(CheckoutOwnershipError::Inconsistent)
        );
        assert!(cache.is_cold());
    }

    #[test]
    fn generation_marker_alarm_ignores_absent_marker_without_mutating_state() {
        let state = GenerationMarkerAlarmState {
            account_generation: 7,
            reseed_inventory_pending: false,
        };
        let before = state;

        assert_eq!(
            generation_marker_alarm_decision(None, &state),
            GenerationMarkerAlarmDecision::NoInconsistency
        );
        assert_eq!(state, before);
    }

    #[test]
    fn generation_marker_alarm_ignores_matching_marker_without_mutating_state() {
        let state = GenerationMarkerAlarmState {
            account_generation: 7,
            reseed_inventory_pending: false,
        };
        let before = state;

        assert_eq!(
            generation_marker_alarm_decision(Some(7), &state),
            GenerationMarkerAlarmDecision::NoInconsistency
        );
        assert_eq!(state, before);
    }

    #[test]
    fn generation_marker_alarm_reports_ahead_marker_without_mutating_state() {
        let state = GenerationMarkerAlarmState {
            account_generation: 7,
            reseed_inventory_pending: false,
        };
        let before = state;

        assert_eq!(
            generation_marker_alarm_decision(Some(8), &state),
            GenerationMarkerAlarmDecision::Inconsistency {
                marker_generation: 8,
                persisted_generation: 7,
                rearm_after_ms: INCONSISTENT_GENERATION_ALARM_DELAY_MS,
            }
        );
        assert_eq!(state, before);
    }

    #[test]
    fn preimage_digest_parser_refuses_absent_or_malformed_values() {
        let digest = "01".repeat(32);
        assert_eq!(required_hex::<32>(&digest, "plan digest").unwrap(), [1; 32]);
        for malformed in [
            "",
            "01",
            "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
        ] {
            assert!(
                required_hex::<32>(malformed, "plan digest").is_err(),
                "the Durable Object must refuse malformed digest `{malformed}`"
            );
        }
    }

    #[test]
    fn preimage_admission_enforces_count_cap_but_exempts_live_receipts() {
        assert_eq!(preimage_admission(0, false), Admission::Allowed);
        assert_eq!(preimage_admission(63, false), Admission::Allowed);
        assert_eq!(preimage_admission(64, false), Admission::RejectQuota);
        assert_eq!(preimage_admission(128, false), Admission::RejectQuota);
        assert_eq!(preimage_admission(64, true), Admission::Exempt);
    }

    #[test]
    fn reserved_retirement_operations_are_typed_not_implemented_responses() {
        for operation in Operation::all()
            .iter()
            .copied()
            .filter(|operation| (*operation as u8) >= 22)
        {
            assert_eq!(
                gateway_error(&GatewayError::NotImplemented(operation)),
                ("operation not yet available".into(), 501)
            );
        }
        assert!(Operation::ManifestRetire.is_manifest_retire());
        assert_eq!(
            Operation::all()
                .iter()
                .filter(|op| op.is_manifest_retire())
                .count(),
            1
        );
    }
}
