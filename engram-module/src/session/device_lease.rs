//! Process-local authority for v3 sessions. Nothing in this cache survives a
//! daemon restart: a durable lease row alone never authorizes a local append.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use crate::cloud::{CloudError, CloudTarget};
use engram_core::cloud::session_lease::{device_renewal_interval_ms, LEASE_TTL_MS};
use engram_core::cloud::v3::{
    lease_wire::DeviceLeaseReply,
    session::{Container, Head, Hex, SessionReply, SessionRequest, Uploaded},
};

pub(crate) mod moved;
pub(crate) mod removal;
pub(crate) mod replacement;
pub(crate) mod tails;
pub(crate) mod worker_features;

type Key = (String, [u8; 16], [u8; 16], [u8; 16]);
type Registry = HashMap<Key, Arc<Mutex<DeviceLease>>>;
static LEASES: OnceLock<Mutex<Registry>> = OnceLock::new();
static INSTANCE: OnceLock<[u8; 16]> = OnceLock::new();
static ADMISSION: OnceLock<Mutex<AdmissionCache>> = OnceLock::new();
static STOPPING: AtomicBool = AtomicBool::new(false);
const CLOCK_STEP_TOLERANCE: Duration = Duration::from_secs(5);

type SessionKey = ([u8; 16], [u8; 16], [u8; 16], [u8; 16]);

#[derive(Default)]
struct AdmissionCache {
    grants: HashMap<Key, Admission>,
    // Renewal can publish a new device expiry without checking the container.
    // Only a fresh bind may reopen a session refused on clock grounds.
    clock_refusals: HashSet<SessionKey>,
}

struct Admission {
    grant: Arc<DeviceGrant>,
    expires: Option<Instant>,
    bound: HashMap<[u8; 16], GrantTime>,
}

struct DeviceGrant {
    term: u64,
    acquired: Instant,
    invalidated: AtomicBool,
}

impl DeviceGrant {
    fn invalidate(&self) {
        self.invalidated.store(true, Ordering::Relaxed);
    }

    fn valid(&self) -> bool {
        !self.invalidated.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct GrantTime {
    wall_ms: u64,
    pub(crate) instant: Instant,
}

impl GrantTime {
    pub(crate) fn now() -> Self {
        #[cfg(test)]
        if let Some((wall_ms, instant)) = TEST_ADMISSION_CLOCK.get() {
            return Self { wall_ms, instant };
        }
        Self {
            wall_ms: crate::session_wall_now_ms(),
            instant: Instant::now(),
        }
    }

    fn clock_stepped(self, now: Self) -> bool {
        // Signed elapsed wall time matters: a step back may put us before
        // the grant, even if almost no monotonic time has passed.
        let wall_ms = i128::from(now.wall_ms) - i128::from(self.wall_ms);
        let elapsed_ms = now
            .instant
            .saturating_duration_since(self.instant)
            .as_millis();
        wall_ms.abs_diff(elapsed_ms as i128) > CLOCK_STEP_TOLERANCE.as_millis()
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_INSTANCE_ID: std::cell::Cell<Option<[u8; 16]>> = const { std::cell::Cell::new(None) };
    pub(crate) static TEST_ADMISSION_CLOCK: std::cell::Cell<Option<(u64, Instant)>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn admission_wall_now_ms() -> u64 {
    #[cfg(test)]
    if let Some((now, _)) = TEST_ADMISSION_CLOCK.get() {
        return now;
    }
    crate::session_wall_now_ms()
}

pub(crate) fn instance_id() -> [u8; 16] {
    #[cfg(test)]
    if let Some(id) = TEST_INSTANCE_ID.get() {
        return id;
    }
    *INSTANCE.get_or_init(|| {
        let mut id = [0; 16];
        getrandom::getrandom(&mut id).expect("OS CSPRNG");
        id
    })
}

pub(crate) fn runtime(
    target: &CloudTarget,
    account: [u8; 16],
    device: [u8; 16],
) -> Arc<Mutex<DeviceLease>> {
    let key = (target.base_url.clone(), account, device, instance_id());
    LEASES
        .get_or_init(Default::default)
        .lock()
        .expect("device lease registry")
        .entry(key.clone())
        .or_insert_with(|| {
            Arc::new(Mutex::new(DeviceLease {
                key: Some(key),
                ..Default::default()
            }))
        })
        .clone()
}

pub(crate) async fn release_on_shutdown(
    store: Option<engram_store::EngramStore>,
    budget: Duration,
) {
    STOPPING.store(true, Ordering::Release);
    let Some(leases) = LEASES.get() else { return };
    let instance = instance_id();
    let leases: Vec<_> = leases
        .lock()
        .expect("device lease registry")
        .iter()
        .filter(|(key, _)| key.3 == instance)
        .map(|(key, lease)| (key.1, key.2, Arc::clone(lease)))
        .collect();
    let deadline = Instant::now() + budget;
    let release = tokio::task::spawn_blocking(move || {
        // Close admission before draining the store's writer lock. An append
        // that already checked its grant must commit before another device
        // can take over, while one checking after this point must be refused.
        if store.is_some_and(|store| store.drain_session_appends().is_err()) {
            return;
        }
        for (account, device, lease) in leases {
            if Instant::now() >= deadline {
                break;
            }
            let (target, term) = {
                let mut lease = lease.lock().expect("device lease");
                (lease.release_target.take(), lease.term)
            };
            if let Some(target) = target {
                target.release_device_lease_once(account, device, term, instance, deadline);
            }
        }
    });
    let _ = tokio::time::timeout(budget, release).await;
}

/// Release everything this process holds in the cloud as `device`, because this
/// computer goes on under another identity. Otherwise the conversations it had
/// open would count as another device's until the lease ends, which takes
/// minutes, or for as long as another computer keeps the same identity.
///
/// This only saves time, so it doesn't wait longer than `budget`. The caller
/// keeps the sessions' lanes, so that nothing binds them again meanwhile.
pub(crate) fn let_go(target: &CloudTarget, account: [u8; 16], device: [u8; 16], budget: Duration) {
    let key = (target.base_url.clone(), account, device, instance_id());
    let lease = LEASES.get().and_then(|leases| {
        leases
            .lock()
            .expect("device lease registry")
            .get(&key)
            .cloned()
    });
    if let Some(lease) = lease {
        let target = target.clone();
        let (done, finished) = std::sync::mpsc::channel();
        let release = std::thread::Builder::new().name("lease release".into());
        let started = release.spawn(move || {
            crate::thread_protection::protect_current_thread("lease release");
            lease
                .lock()
                .expect("device lease")
                .release_all(&target, account);
            let _ = done.send(());
        });
        if started.is_ok() && finished.recv_timeout(budget).is_err() {
            tracing::info!("the cloud didn't confirm in time that this computer let go of its open conversations");
        }
    }
    forget_account(account, device);
}

/// A wipe resets the server's device lease as well as its container bindings.
/// The next bind must not reuse the old term or the cached upload receipts.
pub(crate) fn forget_account(account: [u8; 16], device: [u8; 16]) {
    let keep = |key: &Key| key.1 != account || key.2 != device;
    if let Some(leases) = LEASES.get() {
        leases
            .lock()
            .expect("device lease registry")
            .retain(|key, _| keep(key));
    }
    if let Some(admission) = ADMISSION.get() {
        let mut admission = admission.lock().expect("admission cache");
        admission.grants.retain(|key, _| keep(key));
        admission
            .clock_refusals
            .retain(|(a, d, _, _)| (*a, *d) != (account, device));
    }
}

pub(crate) fn refuse_term(
    base_url: &str,
    account: [u8; 16],
    device: [u8; 16],
    instance: [u8; 16],
    term: u64,
    sent: Instant,
) {
    let Some(admission) = ADMISSION.get() else {
        return;
    };
    let cache = admission.lock().expect("admission cache");
    let key = (base_url.to_owned(), account, device, instance);
    if let Some(admission) = cache.grants.get(&key) {
        let grant = &admission.grant;
        // The device mutex may be held by the caller. Share the invalidation
        // with admission immediately, and ignore replies sent before a re-acquire.
        if grant.term == term && grant.acquired <= sent {
            grant.invalidate();
        }
    }
}

#[cfg(test)]
pub(crate) fn bind_fixture(
    target: &CloudTarget,
    account: [u8; 16],
    device: [u8; 16],
    session: [u8; 16],
) {
    // Local door tests supply the same short-lived, container-specific authority
    // as a successful device lease and bind, without a network transport.
    let runtime = runtime(target, account, device);
    let mut lease = runtime.lock().unwrap();
    let started = GrantTime::now();
    if lease.grant.is_none() {
        lease.grant = Some(Arc::new(DeviceGrant {
            term: 1,
            acquired: started.instant,
            invalidated: AtomicBool::new(false),
        }));
    }
    lease.term = 1;
    lease.renewed_at = Some(started);
    lease.lifetime_ms = LEASE_TTL_MS;
    lease.expires =
        Some(started.instant + Duration::from_millis(LEASE_TTL_MS) - CLOCK_STEP_TOLERANCE);
    lease.bindings.insert(
        session,
        Binding {
            verified_tail: None,
            journal: None,
            generation: 1,
            term: 1,
            acquire_id: [0; 16],
            granted: started,
        },
    );
    lease.publish();
}

pub(crate) fn admits(account: [u8; 16], device: [u8; 16], session: [u8; 16]) -> bool {
    if STOPPING.load(Ordering::Acquire) {
        return false;
    }
    let key = (account, device, instance_id(), session);
    let cache = ADMISSION
        .get_or_init(Default::default)
        .lock()
        .expect("admission cache");
    let now = GrantTime::now();
    !cache.clock_refusals.contains(&key)
        && cache.bindings(key).any(|(admission, granted)| {
            if granted.clock_stepped(now) {
                admission.grant.invalidate();
            }
            admission.grant.valid() && admission.expires.is_some_and(|at| now.instant < at)
        })
}

impl AdmissionCache {
    fn bindings(
        &self,
        (account, device, instance, session): SessionKey,
    ) -> impl Iterator<Item = (&Admission, GrantTime)> + '_ {
        self.grants
            .iter()
            .filter_map(move |((_, a, d, i), admission)| {
                if (*a, *d, *i) != (account, device, instance) {
                    return None;
                }
                Some((admission, *admission.bound.get(&session)?))
            })
    }
}

pub(crate) enum DoorGrant {
    Live,
    Missing,
    ClockRefused,
    NeedsRecovery,
}

/// Only take the admission lock, including when the caller holds the store's
/// write transaction: the device lock can be held across network requests.
pub(crate) fn check_door_grant(
    account: [u8; 16],
    device: [u8; 16],
    session: [u8; 16],
    deadline: Option<u64>,
) -> DoorGrant {
    if STOPPING.load(Ordering::Acquire) {
        return DoorGrant::Missing;
    }
    let key = (account, device, instance_id(), session);
    let mut cache = ADMISSION
        .get_or_init(Default::default)
        .lock()
        .expect("admission cache");
    if cache.clock_refusals.contains(&key) {
        return DoorGrant::NeedsRecovery;
    }
    let now = GrantTime::now();
    let mut live = false;
    let mut refused = false;
    for (admission, granted) in cache.bindings(key) {
        let stepped = granted.clock_stepped(now);
        if stepped {
            admission.grant.invalidate();
        }
        if stepped || deadline.is_none_or(|deadline| now.wall_ms >= deadline) {
            refused = true;
        }
        live |= admission.grant.valid() && admission.expires.is_some_and(|at| now.instant < at);
    }
    if refused {
        cache.clock_refusals.insert(key);
        DoorGrant::ClockRefused
    } else if live {
        DoorGrant::Live
    } else {
        DoorGrant::Missing
    }
}

#[cfg(test)]
pub(crate) fn alias_fixture(target: &CloudTarget, account: [u8; 16], device: [u8; 16]) {
    // Recording proxies are aliases of the same Worker in the scale fixtures.
    // Share the real grant instead of manufacturing another local authority.
    let mut leases = LEASES.get_or_init(Default::default).lock().unwrap();
    let existing = leases.iter().find_map(|((_, a, d, i), lease)| {
        (*a == account && *d == device && *i == instance_id() && lease.lock().unwrap().live())
            .then(|| lease.clone())
    });
    if let Some(lease) = existing {
        leases.insert(
            (target.base_url.clone(), account, device, instance_id()),
            lease,
        );
    }
}

#[derive(Clone)]
struct Binding {
    verified_tail: Option<Hex<16>>,
    journal: Option<JournalBinding>,
    generation: u64,
    term: u64,
    acquire_id: [u8; 16],
    granted: GrantTime,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct JournalBinding {
    pub(crate) head: Head,
    pub(crate) tail: Option<engram_core::cloud::v3::journal_wire::TailView>,
    pub(crate) header_interval: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindMode {
    Ordinary,
    Forced,
    RecoverOwn,
}

#[derive(Default)]
pub(crate) struct DeviceLease {
    key: Option<Key>,
    term: u64,
    release_target: Option<CloudTarget>,
    grant: Option<Arc<DeviceGrant>>,
    lifetime_ms: u64,
    expires: Option<Instant>,
    renew_at: Option<Instant>,
    renewed_at: Option<GrantTime>,
    bindings: HashMap<[u8; 16], Binding>,
    pub(crate) receipts: Receipts,
    /// The account's signed history, for checking who signed a session record.
    pub(crate) signers: Arc<crate::session_runtime::signers::SignerCache>,
    pub(crate) upload_metadata: HashMap<[u8; 16], ([u8; 16], Vec<u8>)>,
    /// See `Approved`.
    approved: HashMap<[u8; 16], Option<tails::ObservedContainer>>,
}

/// The container of a conversation that has no history here, as it was when the
/// door found that this computer may go on with it. While this exists, an
/// ordinary bind or take names exactly that container. If it has changed since,
/// the cloud refuses, and the door asks again.
pub(crate) struct Approved {
    lease: Arc<Mutex<DeviceLease>>,
    session: [u8; 16],
}

impl Approved {
    pub(crate) fn new(
        lease: Arc<Mutex<DeviceLease>>,
        session: [u8; 16],
        container: Option<tails::ObservedContainer>,
    ) -> Self {
        lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .approved
            .insert(session, container);
        Self { lease, session }
    }
}

impl Drop for Approved {
    fn drop(&mut self) {
        self.lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .approved
            .remove(&self.session);
    }
}

/// Upload receipts held in memory for every session on this device lease,
/// looked up by object id. Each receipt remembers the session whose claim
/// batch produced it, so that releasing one session's container, or throwing
/// away one session's expired claims, removes only that session's receipts.
/// Clearing them all would pull receipts out from under another session's
/// token CAS that is running at the same time.
#[derive(Default)]
pub(crate) struct Receipts(HashMap<[u8; 16], ([u8; 16], Uploaded)>);

impl Receipts {
    pub(crate) fn insert(&mut self, session: [u8; 16], proof: Uploaded) {
        self.0.insert(proof.object_id.0, (session, proof));
    }

    pub(crate) fn get(&self, object: &[u8; 16]) -> Option<&Uploaded> {
        self.0.get(object).map(|(_, proof)| proof)
    }

    pub(crate) fn contains_key(&self, object: &[u8; 16]) -> bool {
        self.0.contains_key(object)
    }

    pub(crate) fn remove(&mut self, object: &[u8; 16]) -> Option<Uploaded> {
        self.0.remove(object).map(|(_, proof)| proof)
    }

    /// A copy of one session's receipts, keyed by object id.
    pub(crate) fn for_session(&self, session: [u8; 16]) -> HashMap<[u8; 16], Uploaded> {
        self.0
            .iter()
            .filter(|(_, (owner, _))| *owner == session)
            .map(|(object, (_, proof))| (*object, proof.clone()))
            .collect()
    }

    pub(crate) fn clear_session(&mut self, session: [u8; 16]) {
        self.0.retain(|_, (owner, _)| *owner != session);
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Drop every receipt, as a daemon restart does.
    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

fn invalid(message: &str) -> CloudError {
    CloudError::Http(message.into())
}

fn inactive() -> CloudError {
    CloudError::Rejected(409, "{\"code\":\"device_lease_not_active\"}".into())
}

pub(crate) const BUSY_WINDOW_MS: u64 = 30 * 60 * 1000;

pub(crate) fn busy(unuploaded: u64, written_at: Option<u64>, now: u64) -> bool {
    unuploaded > 0 || written_at.is_some_and(|at| now.saturating_sub(at) < BUSY_WINDOW_MS)
}

impl DeviceLease {
    pub(crate) fn journal_binding(
        &self,
        session: [u8; 16],
        term: u64,
    ) -> Option<(u64, JournalBinding)> {
        if !self.has_live_binding(session, term) {
            return None;
        }
        let binding = self.bindings.get(&session)?;
        Some((binding.generation, binding.journal.clone()?))
    }

    pub(crate) fn set_journal_binding(
        &mut self,
        session: [u8; 16],
        term: u64,
        generation: u64,
        observed: JournalBinding,
    ) {
        if let Some(binding) = self
            .bindings
            .get_mut(&session)
            .filter(|binding| binding.term == term && binding.generation == generation)
        {
            binding.journal = Some(observed);
        }
    }

    pub(crate) fn journal_cover(
        &mut self,
        session: [u8; 16],
        head: Head,
        through: u64,
        folded: bool,
    ) {
        if let Some(binding) = self.bindings.get_mut(&session) {
            if let Some(view) = &mut binding.journal {
                if head.seq <= view.head.seq {
                    return;
                }
                view.header_interval = if folded {
                    1
                } else {
                    view.header_interval.saturating_add(1)
                };
                view.head = head;
                if let Some(tail) = &mut view.tail {
                    if tail.last_seq <= through {
                        tail.last_seq = 0;
                        tail.object = None;
                    }
                }
            }
        }
    }

    pub(crate) fn verified_tail(&self, session: [u8; 16], term: u64) -> Option<(u64, Hex<16>)> {
        let binding = self
            .bindings
            .get(&session)
            .filter(|binding| binding.term == term)?;
        Some((binding.generation, binding.verified_tail?))
    }

    pub(crate) fn set_verified_tail(
        &mut self,
        session: [u8; 16],
        term: u64,
        generation: u64,
        tail: Option<Hex<16>>,
    ) {
        if let Some(binding) = self
            .bindings
            .get_mut(&session)
            .filter(|binding| binding.term == term && binding.generation == generation)
        {
            binding.verified_tail = tail;
        }
    }

    pub(crate) fn acknowledged_tail(
        &mut self,
        session: [u8; 16],
        term: u64,
        observed: Option<(u64, Hex<16>)>,
    ) {
        if let Some((generation, _)) =
            observed.filter(|_| self.verified_tail(session, term) == observed)
        {
            self.set_verified_tail(session, term, generation, None);
        }
    }

    pub(crate) fn clear_upload_metadata(&mut self, session: [u8; 16]) {
        self.upload_metadata
            .retain(|_, (owner, _)| *owner != session);
    }

    fn live(&self) -> bool {
        self.live_at(GrantTime::now())
    }

    fn live_at(&self, now: GrantTime) -> bool {
        if STOPPING.load(Ordering::Acquire) {
            return false;
        }
        if let Some(grant) = &self.grant {
            if self.renewed_at.is_some_and(|at| at.clock_stepped(now)) {
                grant.invalidate();
            }
            grant.valid() && self.expires.is_some_and(|at| now.instant < at)
        } else {
            false
        }
    }

    fn clear(&mut self) {
        if let Some(grant) = self.grant.take() {
            grant.invalidate();
        }
        self.expires = None;
        self.renew_at = None;
        self.renewed_at = None;
        self.bindings.clear();
        self.upload_metadata.clear();
        self.publish();
    }

    /// Whether the cloud row still names this device as holder at this
    /// process's current device term, unreleased and not handed off. Device
    /// terms are per-device counters, so a term is only compared once the
    /// holder is known to be this device; a matching term also means this
    /// process instance, because the Worker only issues a new instance a new
    /// term.
    fn holds_unreleased(&self, container: &Container) -> bool {
        self.key
            .as_ref()
            .is_some_and(|(_, _, device, _)| container.holder_device.0 == *device)
            && container.holder_term == self.term
            && !container.released
            && container.handoff_to.is_none()
    }

    /// Whether this process can release `session` as bound at `term`: either
    /// it still has the local binding, or the device lease is live at that
    /// same term. In the second case `release` first reads the container's
    /// current binding generation from the cloud and sends it with the
    /// request, so the cloud refuses the release if anyone has rebound the
    /// container since.
    pub(crate) fn can_release(&self, session: [u8; 16], term: u64) -> bool {
        (self.live() && self.term == term)
            || (self.grant.as_ref().is_some_and(|grant| grant.valid())
                && self.bindings.get(&session).is_some_and(|b| b.term == term))
    }

    fn publish(&self) {
        self.publish_grant(None);
    }

    fn publish_grant(&self, rebound: Option<[u8; 16]>) {
        if let Some(key) = &self.key {
            let mut cache = ADMISSION
                .get_or_init(Default::default)
                .lock()
                .expect("admission cache");
            let Some(grant) = &self.grant else {
                cache.grants.remove(key);
                return;
            };
            if let Some(session) = rebound {
                cache.clock_refusals.remove(&(key.1, key.2, key.3, session));
            }
            cache.grants.insert(
                key.clone(),
                Admission {
                    grant: grant.clone(),
                    expires: self.expires,
                    bound: self
                        .bindings
                        .iter()
                        .filter(|(_, b)| b.term == self.term)
                        .map(|(id, b)| (*id, b.granted))
                        .collect(),
                },
            );
        }
    }

    fn observe(&mut self, reply: DeviceLeaseReply, started: GrantTime) -> Result<(), CloudError> {
        if reply.instance_id.0 != instance_id() {
            return Err(invalid("device lease reply names another instance"));
        }
        if self.grant.is_none() {
            self.grant = Some(Arc::new(DeviceGrant {
                term: reply.term,
                acquired: started.instant,
                invalidated: AtomicBool::new(false),
            }));
        } else if self.term != reply.term {
            return Err(invalid("renewal reply names another term"));
        }
        for binding in self.bindings.values_mut() {
            binding.granted = started;
        }
        self.term = reply.term;
        self.lifetime_ms = reply
            .expires_at
            .saturating_sub(reply.renewed_at)
            .min(LEASE_TTL_MS);
        let lifetime = Duration::from_millis(self.lifetime_ms);
        self.expires = Some(started.instant + lifetime.saturating_sub(CLOCK_STEP_TOLERANCE));
        self.renew_at = Some(started.instant + self.renewal_interval());
        self.renewed_at = Some(started);
        self.publish();
        Ok(())
    }

    fn renewal_interval(&self) -> Duration {
        Duration::from_millis(device_renewal_interval_ms(self.lifetime_ms))
    }

    pub(crate) fn takeover_refresh_window_ms(&self) -> u64 {
        self.lifetime_ms / 2
    }

    pub(crate) fn acquire(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
    ) -> Result<(), CloudError> {
        if STOPPING.load(Ordering::Acquire) {
            return Err(inactive());
        }
        if self.live() {
            return Ok(());
        }
        self.clear();
        let started = GrantTime::now();
        let reply = target.v3_session_request(
            account,
            &serde_json::json!({
                "operation":"v3.device_lease", "instance_id":Hex(instance_id())
            }),
        )?;
        let reply =
            serde_json::from_value(reply).map_err(|_| invalid("invalid device lease reply"))?;
        self.observe(reply, started)?;
        self.release_target = Some(target.clone().without_container_work_check());
        Ok(())
    }

    pub(crate) fn renew(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
    ) -> Result<Duration, CloudError> {
        let started = GrantTime::now();
        if !self.live_at(started) {
            self.clear();
            return Err(inactive());
        }
        if self.renew_at.is_none_or(|at| started.instant >= at) {
            let reply = target.v3_session_request(account, &serde_json::json!({
                "operation":"v3.device_lease_renew", "term":self.term, "instance_id":Hex(instance_id())
            }))?;
            // Check the previous clock anchor before replacing it with the
            // grant's timestamp. Another thread may also have refused it.
            self.live();
            self.observe(
                serde_json::from_value(reply).map_err(|_| invalid("invalid renewal reply"))?,
                started,
            )?;
            self.release_target = Some(target.clone());
        }
        let now = GrantTime::now();
        if !self.live_at(now) {
            self.clear();
            return Err(inactive());
        }
        Ok(self.expires.unwrap().saturating_duration_since(now.instant))
    }

    pub(crate) fn writer(&self) -> Result<(u64, [u8; 16]), CloudError> {
        if !self.live() {
            return Err(inactive());
        }
        Ok((self.term, instance_id()))
    }

    /// The last term granted to this process, even after expiry. This is
    /// evidence of which rows renewal may reconcile, not authority to write.
    pub(crate) fn last_granted_term(&self) -> Option<u64> {
        (self.term != 0).then_some(self.term)
    }

    /// The device this lease belongs to; every lease from `runtime` has one.
    pub(crate) fn device(&self) -> Option<[u8; 16]> {
        self.key.as_ref().map(|key| key.2)
    }

    pub(crate) fn next_renewal(&self) -> Duration {
        self.renew_at
            .map(|at| at.saturating_duration_since(GrantTime::now().instant))
            .unwrap_or_default()
    }

    pub(crate) fn renewal_deadline_unix_ms(&self) -> Option<u64> {
        let renewed = self.renewed_at?;
        let remaining = self.expires?.saturating_duration_since(renewed.instant);
        Some(renewed.wall_ms.saturating_add(remaining.as_millis() as u64))
    }

    pub(crate) fn traffic(&mut self, term: u64, started: GrantTime) {
        if self.grant.as_ref().is_some_and(|grant| {
            grant.term == term && grant.acquired <= started.instant && grant.valid()
        }) {
            self.traffic_with_bind(started, None);
        }
    }

    fn traffic_with_bind(&mut self, started: GrantTime, rebound: Option<[u8; 16]>) {
        // Do not overwrite the clock anchor before checking for a step during
        // the request. The next bind must first acquire fresh device authority.
        self.live();
        if !self.grant.as_ref().is_some_and(|grant| grant.valid()) {
            return;
        }
        let cadence = self.renewal_interval();
        if self
            .renewed_at
            .is_some_and(|at| started.instant.saturating_duration_since(at.instant) >= cadence)
        {
            self.renewed_at = Some(started);
            // A mutation's reply does not say whether it renewed the lease.
            // The grant may already be one cadence old at the Worker, so use
            // only the time guaranteed to remain, minus the clock margin.
            let remaining = Duration::from_millis(self.lifetime_ms)
                .saturating_sub(cadence)
                .saturating_sub(CLOCK_STEP_TOLERANCE);
            self.expires = Some(started.instant + remaining);
            self.renew_at = Some(started.instant + cadence);
            for binding in self.bindings.values_mut() {
                binding.granted = started;
            }
        }
        self.publish_grant(rebound);
    }

    pub(crate) fn invalidate(&mut self, session: [u8; 16]) {
        self.bindings.remove(&session);
        self.publish();
    }

    #[cfg(test)]
    pub(crate) fn expire_for_test(&mut self) {
        self.expires = Some(Instant::now() - Duration::from_millis(1));
        self.publish();
    }

    pub(crate) fn acquire_id(&self, session: [u8; 16]) -> Option<[u8; 16]> {
        self.grant.as_ref().filter(|grant| grant.valid())?;
        self.bindings.get(&session).map(|b| b.acquire_id)
    }

    pub(crate) fn bind_generation(&self, session: [u8; 16]) -> Option<u64> {
        self.grant.as_ref().filter(|grant| grant.valid())?;
        self.bindings.get(&session).map(|b| b.generation)
    }

    pub(crate) fn has_live_binding(&self, session: [u8; 16], term: u64) -> bool {
        self.live()
            && self.term == term
            && self.bindings.get(&session).is_some_and(|b| b.term == term)
    }

    pub(crate) fn bind(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
        session: [u8; 16],
        acquire_id: [u8; 16],
        mode: BindMode,
    ) -> Result<(u64, u64), CloudError> {
        for round in 0..3 {
            match self.bind_once(target, account, session, acquire_id, mode, round != 0) {
                Err(error) if round < 2 && tails::changed(&error) => continue,
                result => return result,
            }
        }
        unreachable!("bounded bind loop returns on the last round")
    }

    fn bind_once(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
        session: [u8; 16],
        acquire_id: [u8; 16],
        mode: BindMode,
        refresh_tail: bool,
    ) -> Result<(u64, u64), CloudError> {
        self.acquire(target, account)?;
        let approved = (mode == BindMode::Ordinary)
            .then(|| self.approved.get(&session).cloned())
            .flatten();
        let only_approved = approved.is_some();
        let observed = match approved {
            Some(container) if refresh_tail => {
                let (_, current) = tails::read_container(target, account, session)?;
                let fence = |view: Option<&tails::ObservedContainer>| {
                    view.map(|view| {
                        (
                            view.container.head.clone(),
                            view.container.bind_gen,
                            view.container.holder_device,
                        )
                    })
                };
                if fence(container.as_ref()) != fence(current.as_ref()) {
                    return Err(invalid("approved container changed before bind"));
                }
                current
            }
            Some(container) => container,
            None => tails::read_container(target, account, session)?.1,
        };
        let tail = observed
            .as_ref()
            .and_then(tails::ObservedContainer::tail_id);
        let container = observed.as_ref().map(|view| &view.container);
        let force = mode == BindMode::Forced;
        let foreign = container.as_ref().is_some_and(|c| {
            self.key
                .as_ref()
                .is_some_and(|(_, _, device, _)| c.holder_device.0 != *device)
        });
        if foreign && mode == BindMode::RecoverOwn {
            return Err(CloudError::Rejected(
                409,
                "{\"code\":\"taken_over\"}".into(),
            ));
        }
        let head = container
            .as_ref()
            .map(|c| c.head.clone())
            .unwrap_or_else(empty_head);
        let generation = container.as_ref().map_or(0, |c| c.bind_gen);
        // The local binding can be dropped while the cloud row stays bound to
        // this device at this same term: the client lease view lapsed before
        // the server's and reacquiring returned the same term, or the writer
        // invalidated the binding after a refusal. The Worker treats a bind
        // at the current term as new only when it names the generation from
        // before that bind, and otherwise reports taken_over. Name that
        // earlier generation so the Worker answers with the existing binding,
        // exactly as it does for a resent bind whose reply was lost. Every
        // fence still applies: the Worker accepts this only for the same
        // device, term, instance and head, with the row unreleased.
        let replay_gen = container
            .as_ref()
            .filter(|c| !force && self.holds_unreleased(c))
            .and_then(|c| c.bind_gen.checked_sub(1));
        // Taking requires an existing row. Even an operator-confirmed first
        // acquisition creates the container with the sole creation operation.
        let request = if container.is_some() && (force || foreign) {
            SessionRequest::ContainerTake {
                session_ref: Hex(session),
                term: self.term,
                instance_id: Hex(instance_id()),
                expected_seq: head.seq,
                expected_bind_gen: generation,
                force,
            }
        } else {
            SessionRequest::ContainerBind {
                session_ref: Hex(session),
                term: self.term,
                instance_id: Hex(instance_id()),
                expected_head: head.clone(),
                expected_bind_gen: replay_gen.unwrap_or(generation),
            }
        };
        let started = GrantTime::now();
        let response = tails::acquire(target, account, request, tail);
        let response = match response {
            Err(CloudError::Rejected(_, ref body))
                if mode == BindMode::Ordinary && !only_approved && body.contains("taken_over") =>
            {
                // A non-forced take is admitted only once the previous device's
                // lease expires. The previous device can also have released the
                // container, or said that it gave the conversation away, since
                // the read above; both raise the generation. The caller still
                // runs TakeoverVerify afterwards.
                let current = tails::read_container(target, account, session)?.1;
                let (seq, generation) = current.as_ref().map_or((head.seq, generation), |c| {
                    (c.container.head.seq, c.container.bind_gen)
                });
                tails::acquire(
                    target,
                    account,
                    SessionRequest::ContainerTake {
                        session_ref: Hex(session),
                        term: self.term,
                        instance_id: Hex(instance_id()),
                        expected_seq: seq,
                        expected_bind_gen: generation,
                        force: false,
                    },
                    current.as_ref().and_then(tails::ObservedContainer::tail_id),
                )?
            }
            other => other?,
        };
        let (head, generation) = match response.reply {
            SessionReply::ContainerBound { head, bind_gen }
            | SessionReply::ContainerTaken { head, bind_gen } => (head, bind_gen),
            _ => return Err(invalid("unexpected bind reply")),
        };
        let bound = self.remember_binding(session, acquire_id, generation, started)?;
        self.set_journal_binding(
            session,
            bound.0,
            generation,
            JournalBinding {
                header_interval: head.seq as usize,
                head,
                tail: response.tail,
            },
        );
        Ok(bound)
    }

    /// Bind exactly the observed container; never substitute a newer head after
    /// a refusal. A take names its sequence and bind generation on the wire and
    /// must return the entire head we compared before we use the binding.
    pub(crate) fn bind_compared(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
        session: [u8; 16],
        observed: Option<&tails::ObservedContainer>,
    ) -> Result<u64, CloudError> {
        self.acquire(target, account)?;
        let container = observed.map(|view| &view.container);
        let tail = observed.and_then(tails::ObservedContainer::tail_id);
        let expected = container.map(|c| c.head.clone()).unwrap_or_else(empty_head);
        let generation = container.map_or(0, |c| c.bind_gen);
        let own_replay = container.is_some_and(|c| self.holds_unreleased(c));
        let taking = container.is_some_and(|c| Some(c.holder_device.0) != self.device());
        let request = if taking {
            let (_, current) = tails::read_container(target, account, session)?;
            if !current.is_some_and(|current| {
                current.container.head == expected
                    && current.container.bind_gen == generation
                    && current.tail_id() == tail
                    && container.is_some_and(|compared| {
                        current.container.holder_device == compared.holder_device
                    })
            }) {
                return Err(invalid("compared container changed before take"));
            }
            SessionRequest::ContainerTake {
                session_ref: Hex(session),
                term: self.term,
                instance_id: Hex(instance_id()),
                expected_seq: expected.seq,
                expected_bind_gen: generation,
                force: false,
            }
        } else {
            SessionRequest::ContainerBind {
                session_ref: Hex(session),
                term: self.term,
                instance_id: Hex(instance_id()),
                expected_head: expected.clone(),
                expected_bind_gen: if own_replay {
                    generation
                        .checked_sub(1)
                        .ok_or_else(|| invalid("invalid bind generation"))?
                } else {
                    generation
                },
            }
        };
        let started = GrantTime::now();
        let response = tails::acquire(target, account, request, tail)?;
        let (head, observed) = match response.reply {
            SessionReply::ContainerBound { head, bind_gen }
            | SessionReply::ContainerTaken { head, bind_gen } => (head, bind_gen),
            _ => return Err(invalid("unexpected compared bind reply")),
        };
        #[cfg(test)]
        let head = EDIT_COMPARED_REPLY_HEAD.with(|hook| {
            let mut head = head;
            if let Some(edit) = hook.borrow_mut().take() {
                edit(&mut head);
            }
            head
        });
        let bound_generation = if own_replay {
            Some(generation)
        } else {
            generation.checked_add(1)
        };
        // Removal and recreation could reuse a sequence and generation between
        // the read and take. Taking does not change the head or records; never
        // activate a binding on the strength of the reused numbers alone.
        if head != expected {
            return Err(invalid("compared container changed before bind"));
        }
        if Some(observed) != bound_generation {
            // Taking back a set-aside copy advances past both bindings. A
            // larger generation is usable only if the exact compared head is
            // now bound to this live writer.
            let restored = taking
                && bound_generation.is_some_and(|next| observed > next)
                && tails::read_container(target, account, session)?
                    .1
                    .is_some_and(|current| {
                        current.container.head == expected
                            && current.container.bind_gen == observed
                            && current.tail_id() == tail
                            && self.holds_unreleased(&current.container)
                    });
            if !restored {
                return Err(invalid("compared container changed before bind"));
            }
        }
        let (term, _) = self.remember_binding(session, [0; 16], observed, started)?;
        self.set_journal_binding(
            session,
            term,
            observed,
            JournalBinding {
                header_interval: head.seq as usize,
                head,
                tail: response.tail,
            },
        );
        Ok(term)
    }

    fn remember_binding(
        &mut self,
        session: [u8; 16],
        acquire_id: [u8; 16],
        generation: u64,
        started: GrantTime,
    ) -> Result<(u64, u64), CloudError> {
        self.bindings.insert(
            session,
            Binding {
                verified_tail: None,
                journal: None,
                generation,
                term: self.term,
                acquire_id,
                granted: started,
            },
        );
        self.traffic_with_bind(started, Some(session));
        let now = GrantTime::now();
        if !self.live_at(now) {
            self.clear();
            return Err(inactive());
        }
        Ok((
            self.term,
            self.expires
                .unwrap()
                .saturating_duration_since(now.instant)
                .as_millis() as u64,
        ))
    }

    fn release_all(&mut self, target: &CloudTarget, account: [u8; 16]) {
        let bound: Vec<_> = self
            .bindings
            .iter()
            .map(|(session, binding)| (*session, binding.term, binding.generation))
            .collect();
        for (session, term, generation) in bound {
            let released = self.release(target, account, session, term, Some(generation));
            // A refusal is about this one conversation.
            if !matches!(released, Ok(()) | Err(CloudError::Rejected(..))) {
                return;
            }
        }
        if let Ok((term, instance)) = self.writer() {
            // If this fails, the lease ends by itself.
            let _ = target.v3_session_request(
                account,
                &serde_json::json!({
                    "operation":"v3.device_lease_release", "term":term, "instance_id":Hex(instance)
                }),
            );
        }
        self.clear();
    }

    pub(crate) fn release(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
        session: [u8; 16],
        term: u64,
        generation: Option<u64>,
    ) -> Result<(), CloudError> {
        let local = self.bindings.get(&session).cloned();
        if local
            .as_ref()
            .is_some_and(|b| b.term != term || generation != Some(b.generation))
        {
            return Err(invalid("release names an older bind"));
        }
        let (_, container) = read(target, account, session)?;
        let container = container.ok_or_else(|| invalid("container absent"))?;
        let seq = container.head.seq;
        let bind_gen = match local {
            Some(binding) => binding.generation,
            // A failed or interrupted release has already evicted the local
            // binding below, and an invalidated binding is gone too, while
            // the cloud row can still be bound to this device at this term.
            // Release it with the generation read from the cloud, so a retry
            // does not fail locally. A caller that knows the generation it
            // bound must still match it, and the Worker fences the request by
            // device, term, instance, sequence and generation.
            None if self.live()
                && term == self.term
                && self.holds_unreleased(&container)
                && generation.is_none_or(|g| g == container.bind_gen) =>
            {
                container.bind_gen
            }
            None => return Err(invalid("container has no current bind")),
        };
        // Evict before sending: a lost release reply cannot leave admission open.
        self.bindings.remove(&session);
        self.receipts.clear_session(session);
        self.clear_upload_metadata(session);
        self.publish();
        send(
            target,
            account,
            SessionRequest::ContainerRelease {
                session_ref: Hex(session),
                term,
                instance_id: Hex(instance_id()),
                expected_seq: seq,
                expected_bind_gen: bind_gen,
                moved: false,
            },
        )?;
        Ok(())
    }
}

pub(crate) fn empty_head() -> Head {
    Head {
        seq: 0,
        token_object_id: None,
        token_digest: None,
        header_hash: None,
    }
}

pub(crate) fn send(
    target: &CloudTarget,
    account: [u8; 16],
    request: SessionRequest,
) -> Result<SessionReply, CloudError> {
    send_note(target, account, request, None, None)
}

pub(crate) fn send_note(
    target: &CloudTarget,
    account: [u8; 16],
    request: SessionRequest,
    note: Option<engram_core::cloud::v3::session_wire::HeadNote>,
    tail_read: Option<Hex<16>>,
) -> Result<SessionReply, CloudError> {
    let mut body = request_body(request)?;
    if let Some(note) = note {
        body["note"] = serde_json::to_value(note).map_err(|_| invalid("invalid session note"))?;
    }
    if let Some(tail_read) = tail_read {
        body["tail_read"] =
            serde_json::to_value(tail_read).map_err(|_| invalid("invalid tail name"))?;
    }
    serde_json::from_value(target.v3_session_request(account, &body)?)
        .map_err(|_| invalid("invalid session reply"))
}

fn request_body(request: SessionRequest) -> Result<serde_json::Value, CloudError> {
    let mut body = serde_json::to_value(request).map_err(|_| invalid("invalid session request"))?;
    let op = body.as_object_mut().unwrap().remove("op").unwrap();
    body["operation"] = format!("v3.{}", op.as_str().unwrap()).into();
    Ok(body)
}

pub(crate) fn read(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
) -> Result<(u64, Option<Container>), CloudError> {
    read_as(target, account, session, false)
}

fn read_as(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
    with_moved: bool,
) -> Result<(u64, Option<Container>), CloudError> {
    match send(
        target,
        account,
        SessionRequest::ContainerRead {
            session_ref: Hex(session),
            with_moved,
        },
    )? {
        SessionReply::ContainerRead {
            now_do_ms,
            container,
        } => Ok((now_do_ms, container)),
        _ => Err(invalid("unexpected container read reply")),
    }
}

/// The container's lease view as JSON. `term` and `holder` name the device
/// and device term of the last bind, and are kept after a release, which only
/// sets `released`. Device terms are per-device counters, so `term` can only
/// be compared with a term of the device named by `holder`. `unexpired` is
/// true when the row is unreleased and the holder device has any live device
/// lease, which may be a later term or process instance than the bind.
pub(crate) fn status(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
) -> Result<serde_json::Value, CloudError> {
    #[cfg(test)]
    SESSION_STATUS_READS.set(SESSION_STATUS_READS.get() + 1);
    let (now, container) = tails::read_container(target, account, session)?;
    let Some(observed) = container else {
        return Ok(
            serde_json::json!({"term":0,"holder":null,"released":false,"unexpired":false,"expiryDoMs":0,"nowDoMs":now,"tokenSeq":0,"currentBlobB3":null,"headerInterval":[],"cumulativeArchiveIndex":[]}),
        );
    };
    let c = &observed.container;
    Ok(
        serde_json::json!({"term":c.holder_term,"holder":c.holder_device,"released":c.released,"unexpired":!c.released && c.holder_lease_unexpired,"expiryDoMs":c.holder_lease_expires_at,"nowDoMs":now,"tokenSeq":c.head.seq,"currentBlobB3":c.head.token_digest,"currentObjectId":c.head.token_object_id,"currentHeaderHash":c.head.header_hash,"closureDigest":c.closure_digest,"headerInterval":c.header_interval,"cumulativeArchiveIndex":c.cumulative_archive_index,"lastCasWasFold":c.last_cas_was_fold,"plane":c.plane,"handoffTo":c.handoff_to,"cutId":c.cut_id,"parked":c.parked,"forked":c.forked,"bindGen":c.bind_gen,"tail":observed.tail}),
    )
}

#[cfg(test)]
thread_local! {
    pub(crate) static SESSION_STATUS_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static EDIT_COMPARED_REPLY_HEAD: std::cell::RefCell<Option<fn(&mut Head)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;

    mod compat;

    fn reply(term: u64) -> DeviceLeaseReply {
        DeviceLeaseReply {
            term,
            instance_id: Hex(instance_id()),
            previous_instance_id: None,
            expires_at: 60_000,
            renewed_at: 0,
        }
    }

    #[test]
    fn f1_busy_means_unuploaded_or_written_within_thirty_minutes() {
        assert!(!busy(0, None, 2_000_000));
        assert!(busy(1, None, 2_000_000));
        assert!(busy(0, Some(200_001), 2_000_000));
        assert!(!busy(0, Some(200_000), 2_000_000));
    }

    #[test]
    fn f1_current_term_bind_is_required_after_start_lapse_and_release() {
        let target = CloudTarget::new("http://bind-cache-test".into(), String::new(), None);
        let runtime = runtime(&target, [0xb1; 16], [0xb2; 16]);
        let mut driver = runtime.lock().unwrap();
        driver.observe(reply(1), GrantTime::now()).unwrap();
        assert!(!admits([0xb1; 16], [0xb2; 16], [0xb3; 16]));
        driver.bindings.insert(
            [0xb3; 16],
            Binding {
                verified_tail: None,
                journal: None,
                generation: 1,
                term: 1,
                acquire_id: [1; 16],
                granted: GrantTime::now(),
            },
        );
        driver.publish();
        // Admission uses a separate snapshot, not the mutex held across renew's
        // HTTP request, so a network stall cannot block an otherwise local admit.
        assert!(admits([0xb1; 16], [0xb2; 16], [0xb3; 16]));
        driver.expires = Some(Instant::now() - Duration::from_millis(1));
        driver.publish();
        assert!(!admits([0xb1; 16], [0xb2; 16], [0xb3; 16]));
        driver.clear();
        driver.observe(reply(2), GrantTime::now()).unwrap();
        assert!(driver.bindings.is_empty());
        assert!(!admits([0xb1; 16], [0xb2; 16], [0xb3; 16]));
        driver.bindings.insert(
            [0xb3; 16],
            Binding {
                verified_tail: None,
                journal: None,
                generation: 3,
                term: 2,
                acquire_id: [2; 16],
                granted: GrantTime::now(),
            },
        );
        driver.publish();
        driver.invalidate([0xb3; 16]);
        assert!(!admits([0xb1; 16], [0xb2; 16], [0xb3; 16]));
    }

    #[test]
    fn f1_traffic_reply_keeps_only_guaranteed_remaining_lease() {
        let started = GrantTime::now();
        let mut driver = DeviceLease::default();
        driver.observe(reply(1), started).unwrap();
        driver.traffic(1, later(started, 30_000));
        assert_eq!(driver.expires, Some(later(started, 65_000).instant));
    }

    #[test]
    fn legacy_one_minute_grant_renews_at_twenty_seconds() {
        let started = GrantTime::now();
        let mut driver = DeviceLease::default();
        driver.observe(reply(1), started).unwrap();
        assert_eq!(driver.renew_at, Some(later(started, 20_000).instant));
        driver.traffic(1, later(started, 10_000));
        // Traffic inside the cadence cannot prove an extension. In particular
        // it must not push the next explicit renewal past a conservative expiry.
        assert_eq!(driver.renew_at, Some(later(started, 20_000).instant));
        assert_eq!(driver.expires, Some(later(started, 55_000).instant));
        driver.traffic(1, later(started, 30_000));
        assert_eq!(driver.expires, Some(later(started, 65_000).instant));
        assert_eq!(driver.renew_at, Some(later(started, 50_000).instant));
    }

    #[test]
    fn five_minute_device_grant_renews_at_two_minutes() {
        let started = GrantTime::now();
        let mut driver = DeviceLease::default();
        let mut grant = reply(1);
        grant.expires_at = 300_000;
        driver.observe(grant, started).unwrap();
        assert_eq!(driver.renew_at, Some(later(started, 120_000).instant));
        assert_eq!(driver.expires, Some(later(started, 295_000).instant));
        assert_eq!(
            driver.renewal_deadline_unix_ms(),
            Some(started.wall_ms + 295_000)
        );
        driver.traffic(1, later(started, 119_999));
        assert_eq!(driver.renew_at, Some(later(started, 120_000).instant));
        driver.traffic(1, later(started, 130_000));
        assert_eq!(driver.renew_at, Some(later(started, 250_000).instant));
        assert_eq!(driver.expires, Some(later(started, 305_000).instant));
    }

    fn later(started: GrantTime, elapsed_ms: u64) -> GrantTime {
        GrantTime {
            wall_ms: started.wall_ms + elapsed_ms,
            instant: started.instant + Duration::from_millis(elapsed_ms),
        }
    }

    struct Clock(GrantTime);

    impl Clock {
        fn start() -> Self {
            let clock = Self(GrantTime::now());
            clock.set(0, 0, 0);
            clock
        }

        fn set(&self, wall_ms: u64, monotonic_ms: u64, worker_ms: u64) {
            TEST_ADMISSION_CLOCK.set(Some((
                self.0.wall_ms + wall_ms,
                later(self.0, monotonic_ms).instant,
            )));
            crate::cloud::SESSION_TEST_NOW_MS.set(Some(self.0.wall_ms + worker_ms));
        }
    }

    impl Drop for Clock {
        fn drop(&mut self) {
            TEST_ADMISSION_CLOCK.set(None);
            crate::cloud::SESSION_TEST_NOW_MS.set(None);
        }
    }

    fn claim(key: [u8; 16]) -> engram_core::cloud::v3::session_wire::Request {
        engram_core::cloud::v3::session_wire::Request::ClaimBatch {
            client_key: Hex(key),
            claims: vec![engram_core::client_ops::PublishClaim {
                object_id: key,
                object_type: engram_core::envelope::ObjectType::Chunk as u8,
                wire_len: 128,
                wire_b3: [1; 32],
            }],
        }
    }

    fn send_mutation(
        target: &CloudTarget,
        account: [u8; 16],
        session: [u8; 16],
        term: u64,
        request: engram_core::cloud::v3::session_wire::Request,
    ) -> Result<serde_json::Value, CloudError> {
        use engram_core::cloud::v3::session_wire::Envelope;
        let body = serde_json::to_value(Envelope {
            session_ref: Hex(session),
            term,
            instance_id: Hex(instance_id()),
            request,
        })
        .unwrap();
        target.v3_session_request(account, &body)
    }

    fn with_bound_session(
        session: [u8; 16],
        test: impl FnOnce(&crate::EngramState, &CloudTarget, Clock),
    ) {
        use crate::test_support::{
            kdf, session_fix_acquire, session_fix_worker, SESSION_FIX_TESTS,
        };
        let _kdf_slot = kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((_worker, path, state, target, _)) = session_fix_worker(session) else {
            return;
        };
        let _path = super::super::TestDirectory(path);
        let clock = Clock::start();
        session_fix_acquire(&state, &target, session);
        test(&state, &target, clock);
    }

    fn assert_inactive<T: std::fmt::Debug>(reply: Result<T, CloudError>) {
        assert!(
            matches!(&reply, Err(CloudError::Rejected(409, body))
            if serde_json::from_str::<serde_json::Value>(body)
                .is_ok_and(|v| v["code"] == "device_lease_not_active")),
            "{reply:?}"
        );
    }

    fn mutation_refusal_clears_term(
        session: [u8; 16],
        request: engram_core::cloud::v3::session_wire::Request,
    ) {
        with_bound_session(session, |state, target, clock| {
            let keys = state.enrollment().unwrap();
            let account = keys.account_id;
            let runtime = target.session_runtime(account).unwrap();
            clock.set(0, 0, LEASE_TTL_MS + 1_000);
            let old = runtime.lock().unwrap().writer().unwrap().0;
            assert_inactive(send_mutation(
                target,
                account,
                session,
                old,
                request.clone(),
            ));
            assert_inactive(runtime.lock().unwrap().writer());
            assert!(!admits(account, keys.device_pseudonym, session));
            let (new, _) = runtime
                .lock()
                .unwrap()
                .bind(target, account, session, [2; 16], BindMode::Ordinary)
                .unwrap();
            assert_eq!(new, old + 1);
            assert_inactive(send_mutation(target, account, session, old, request));
            assert_eq!(
                runtime.lock().unwrap().writer().unwrap().0,
                new,
                "an old term's refusal must not clear the new lease"
            );
            send_mutation(target, account, session, new, claim([3; 16])).unwrap();
        });
    }

    #[test]
    fn claim_refusal_clears_cached_device_term() {
        mutation_refusal_clears_term(*b"lease-claim-loss", claim([4; 16]));
    }

    #[test]
    fn index_refusal_clears_cached_device_term() {
        use engram_core::cloud::v3::session_wire::Request;
        mutation_refusal_clears_term(
            *b"lease-index-loss",
            Request::IndexFinalize {
                index_id: Hex([4; 16]),
            },
        );
    }

    fn clock_step_reacquires(session: [u8; 16], elapsed: u64, expired: bool) {
        with_bound_session(session, |state, target, clock| {
            let keys = state.enrollment().unwrap();
            let account = keys.account_id;
            let before = read(target, account, session).unwrap().1.unwrap();
            let runtime = target.session_runtime(account).unwrap();
            clock.set(elapsed, 0, elapsed);
            if !expired {
                // A step detected at the door must survive the wall clock
                // correcting itself before the writer retries the bind.
                assert!(matches!(
                    check_door_grant(
                        account,
                        keys.device_pseudonym,
                        session,
                        Some(clock.0.wall_ms + 295_000)
                    ),
                    DoorGrant::ClockRefused
                ));
                clock.set(0, 0, elapsed);
            }
            let (term, _) = runtime
                .lock()
                .unwrap()
                .bind(target, account, session, [2; 16], BindMode::Ordinary)
                .unwrap();
            assert_eq!(term, before.holder_term + u64::from(expired));
            let after = read(target, account, session).unwrap().1.unwrap();
            assert_eq!(
                after.holder_lease_expires_at,
                before.holder_lease_expires_at + elapsed
            );
            assert!(admits(account, keys.device_pseudonym, session));
            send_mutation(target, account, session, term, claim([3; 16])).unwrap();
        });
    }

    #[test]
    fn sleep_past_worker_expiry_binds_at_a_new_term() {
        clock_step_reacquires(*b"lease-clock-slep", LEASE_TTL_MS + 1_000, true);
    }

    #[test]
    fn clock_step_reacquires_and_extends_a_still_live_term() {
        clock_step_reacquires(*b"lease-clock-live", 10_000, false);
    }

    #[test]
    fn local_and_persisted_deadlines_leave_five_second_margin() {
        let session = *b"lease-clock-rnew";
        with_bound_session(session, |state, target, clock| {
            let keys = state.enrollment().unwrap();
            let account = keys.account_id;
            let runtime = target.session_runtime(account).unwrap();
            let store = state.store.as_ref().unwrap();
            let row = || store.get_lease_state(session).unwrap().unwrap();
            assert_eq!(
                runtime.lock().unwrap().expires,
                Some(later(clock.0, 295_000).instant)
            );
            assert_eq!(
                row().renewal_deadline_unix_ms,
                Some(clock.0.wall_ms + 295_000)
            );

            clock.set(124_000, 120_000, 120_000);
            let outcome = state.drive_session_scheduler_tick(store, vec![row()], target, &mut None);
            assert!(matches!(
                outcome,
                crate::session::renewal::Outcome::Scheduled { .. }
            ));
            assert_eq!(
                runtime.lock().unwrap().expires,
                Some(later(clock.0, 415_000).instant)
            );
            let deadline = row().renewal_deadline_unix_ms;
            assert_eq!(deadline, Some(clock.0.wall_ms + 419_000));
        });
    }

    #[test]
    fn renewal_reanchors_the_binding_clock_check() {
        let clock = Clock::start();
        let target = CloudTarget::new("http://renewal-clock-test".into(), String::new(), None);
        let (account, device, session) = ([0xc1; 16], [0xc2; 16], [0xc3; 16]);
        bind_fixture(&target, account, device, session);
        clock.set(24_000, 20_000, 20_000);
        let runtime = runtime(&target, account, device);
        let mut lease = runtime.lock().unwrap();
        lease.observe(reply(1), GrantTime::now()).unwrap();
        let deadline = lease.renewal_deadline_unix_ms();

        // The wall clock is now eight seconds ahead of the first grant
        // but only four ahead of the renewal, so the renewed bind is live.
        clock.set(29_000, 21_000, 21_000);
        assert!(matches!(
            check_door_grant(account, device, session, deadline),
            DoorGrant::Live
        ));
    }
}
