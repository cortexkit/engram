//! Process-local authority for v3 sessions. Nothing in this cache survives a
//! daemon restart: a durable lease row alone never authorizes a local append.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use crate::cloud::{CloudError, CloudTarget};
use engram_core::cloud::v3::{
    lease_wire::DeviceLeaseReply,
    session::{Container, Head, Hex, SessionReply, SessionRequest, Uploaded},
};

type Key = (String, [u8; 16], [u8; 16], [u8; 16]);
type Registry = HashMap<Key, Arc<Mutex<DeviceLease>>>;
static LEASES: OnceLock<Mutex<Registry>> = OnceLock::new();
static INSTANCE: OnceLock<[u8; 16]> = OnceLock::new();
static ADMISSION: OnceLock<Mutex<AdmissionCache>> = OnceLock::new();

type SessionKey = ([u8; 16], [u8; 16], [u8; 16], [u8; 16]);

#[derive(Default)]
struct AdmissionCache {
    grants: HashMap<Key, Admission>,
    // Renewal can publish a new device expiry without checking the container.
    // Only a fresh bind may reopen a session refused on clock grounds.
    clock_refusals: HashSet<SessionKey>,
}

struct Admission {
    expires: Option<Instant>,
    bound: HashMap<[u8; 16], GrantTime>,
}

#[derive(Clone, Copy)]
struct GrantTime {
    wall_ms: u64,
    instant: Instant,
}

impl GrantTime {
    fn now() -> Self {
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
        wall_ms.abs_diff(elapsed_ms as i128) > 5_000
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
    lease.term = 1;
    lease.expires = Some(Instant::now() + Duration::from_secs(60));
    lease.bindings.insert(
        session,
        Binding {
            generation: 1,
            term: 1,
            acquire_id: [0; 16],
            granted: GrantTime::now(),
        },
    );
    lease.publish();
}

pub(crate) fn admits(account: [u8; 16], device: [u8; 16], session: [u8; 16]) -> bool {
    let key = (account, device, instance_id(), session);
    let cache = ADMISSION
        .get_or_init(Default::default)
        .lock()
        .expect("admission cache");
    !cache.clock_refusals.contains(&key)
        && cache
            .bindings(key)
            .any(|(expires, _)| expires.is_some_and(|at| Instant::now() < at))
}

impl AdmissionCache {
    fn bindings(
        &self,
        (account, device, instance, session): SessionKey,
    ) -> impl Iterator<Item = (Option<Instant>, GrantTime)> + '_ {
        self.grants
            .iter()
            .filter_map(move |((_, a, d, i), admission)| {
                if (*a, *d, *i) != (account, device, instance) {
                    return None;
                }
                Some((admission.expires, *admission.bound.get(&session)?))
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
    for (expires, granted) in cache.bindings(key) {
        if deadline.is_none_or(|deadline| now.wall_ms >= deadline) || granted.clock_stepped(now) {
            refused = true;
            break;
        }
        live |= expires.is_some_and(|expires| now.instant < expires);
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
    generation: u64,
    term: u64,
    acquire_id: [u8; 16],
    granted: GrantTime,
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
    expires: Option<Instant>,
    renew_at: Option<Instant>,
    renewed_at: Option<Instant>,
    bindings: HashMap<[u8; 16], Binding>,
    pub(crate) receipts: Receipts,
    pub(crate) upload_metadata: HashMap<[u8; 16], ([u8; 16], Vec<u8>)>,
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

pub(crate) fn busy(unuploaded: u64, written_at: Option<u64>, now: u64) -> bool {
    unuploaded > 0 || written_at.is_some_and(|at| now.saturating_sub(at) < 30 * 60 * 1000)
}

impl DeviceLease {
    pub(crate) fn clear_upload_metadata(&mut self, session: [u8; 16]) {
        self.upload_metadata
            .retain(|_, (owner, _)| *owner != session);
    }

    fn live(&self) -> bool {
        self.expires.is_some_and(|at| Instant::now() < at)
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
        self.bindings.get(&session).is_some_and(|b| b.term == term)
            || (self.live() && self.term == term)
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
            if let Some(session) = rebound {
                cache.clock_refusals.remove(&(key.1, key.2, key.3, session));
            }
            cache.grants.insert(
                key.clone(),
                Admission {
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

    fn observe(&mut self, reply: DeviceLeaseReply, started: Instant) -> Result<(), CloudError> {
        if reply.instance_id.0 != instance_id() {
            return Err(invalid("device lease reply names another instance"));
        }
        if self.term != reply.term || !self.live() {
            self.bindings.clear();
            self.upload_metadata.clear();
        }
        self.term = reply.term;
        let lifetime = Duration::from_millis(
            reply
                .expires_at
                .saturating_sub(reply.renewed_at)
                .min(60_000),
        );
        self.expires = Some(started + lifetime);
        self.renew_at = Some(started + lifetime / 3);
        self.renewed_at = Some(started);
        self.publish();
        Ok(())
    }

    pub(crate) fn acquire(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
    ) -> Result<(), CloudError> {
        if self.live() {
            return Ok(());
        }
        self.bindings.clear();
        self.publish();
        let started = Instant::now();
        let reply = target.v3_session_request(
            account,
            &serde_json::json!({
                "operation":"v3.device_lease", "instance_id":Hex(instance_id())
            }),
        )?;
        let reply =
            serde_json::from_value(reply).map_err(|_| invalid("invalid device lease reply"))?;
        self.observe(reply, started)
    }

    pub(crate) fn renew(
        &mut self,
        target: &CloudTarget,
        account: [u8; 16],
    ) -> Result<Duration, CloudError> {
        if !self.live() {
            self.bindings.clear();
            return Err(CloudError::Rejected(
                409,
                "{\"code\":\"device_lease_not_active\"}".into(),
            ));
        }
        if self.renew_at.is_none_or(|at| Instant::now() >= at) {
            let started = Instant::now();
            let reply = target.v3_session_request(account, &serde_json::json!({
                "operation":"v3.device_lease_renew", "term":self.term, "instance_id":Hex(instance_id())
            }))?;
            self.observe(
                serde_json::from_value(reply).map_err(|_| invalid("invalid renewal reply"))?,
                started,
            )?;
        }
        Ok(self
            .expires
            .unwrap()
            .saturating_duration_since(Instant::now()))
    }

    pub(crate) fn writer(&self) -> Result<(u64, [u8; 16]), CloudError> {
        if !self.live() {
            return Err(CloudError::Rejected(
                409,
                "{\"code\":\"device_lease_not_active\"}".into(),
            ));
        }
        Ok((self.term, instance_id()))
    }

    pub(crate) fn next_renewal(&self) -> Duration {
        self.renew_at
            .map(|at| at.saturating_duration_since(Instant::now()))
            .unwrap_or_default()
    }

    pub(crate) fn traffic(&mut self, started: Instant) {
        self.traffic_with_bind(started, None);
    }

    fn traffic_with_bind(&mut self, started: Instant, rebound: Option<[u8; 16]>) {
        if self
            .renewed_at
            .is_some_and(|at| started.saturating_duration_since(at) >= Duration::from_secs(20))
        {
            self.renewed_at = Some(started);
            // A mutation can leave an existing lease unchanged during its first
            // third. Its reply does not carry the renewal timestamp, so only
            // the remaining two thirds are guaranteed from this request's start.
            self.expires = Some(started + Duration::from_secs(40));
        }
        self.renew_at = Some(started + Duration::from_secs(20));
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
        self.bindings.get(&session).map(|b| b.acquire_id)
    }

    pub(crate) fn bind_generation(&self, session: [u8; 16]) -> Option<u64> {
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
        let granted = GrantTime::now();
        self.acquire(target, account)?;
        let (_, container) = read(target, account, session)?;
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
        let started = Instant::now();
        let response = send(target, account, request);
        let response = match response {
            Err(CloudError::Rejected(_, ref body))
                if mode == BindMode::Ordinary && body.contains("taken_over") =>
            {
                // A non-forced take is admitted only once the previous device's
                // lease expires. The caller still runs TakeoverVerify afterwards.
                send(
                    target,
                    account,
                    SessionRequest::ContainerTake {
                        session_ref: Hex(session),
                        term: self.term,
                        instance_id: Hex(instance_id()),
                        expected_seq: head.seq,
                        expected_bind_gen: generation,
                        force: false,
                    },
                )?
            }
            other => other?,
        };
        let generation = match response {
            SessionReply::ContainerBound { bind_gen, .. }
            | SessionReply::ContainerTaken { bind_gen, .. } => bind_gen,
            _ => return Err(invalid("unexpected bind reply")),
        };
        self.bindings.insert(
            session,
            Binding {
                generation,
                term: self.term,
                acquire_id,
                granted,
            },
        );
        self.traffic_with_bind(started, Some(session));
        Ok((
            self.term,
            self.expires
                .unwrap()
                .saturating_duration_since(Instant::now())
                .as_millis() as u64,
        ))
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
    let mut body = serde_json::to_value(request).map_err(|_| invalid("invalid session request"))?;
    let op = body.as_object_mut().unwrap().remove("op").unwrap();
    body["operation"] = format!("v3.{}", op.as_str().unwrap()).into();
    serde_json::from_value(target.v3_session_request(account, &body)?)
        .map_err(|_| invalid("invalid session reply"))
}

pub(crate) fn read(
    target: &CloudTarget,
    account: [u8; 16],
    session: [u8; 16],
) -> Result<(u64, Option<Container>), CloudError> {
    match send(
        target,
        account,
        SessionRequest::ContainerRead {
            session_ref: Hex(session),
        },
    )? {
        SessionReply::ContainerRead {
            now_do_ms,
            container,
        } => Ok((now_do_ms, container)),
        _ => Err(invalid("unexpected container read reply")),
    }
}

pub(crate) enum ObservedRelease {
    CurrentTermOnly,
    RebindOlderTerm,
}

/// Release an observed own binding after the caller has fenced local writes.
/// A repair may rebind at the current term, but must use the observed head and
/// generation and must not grant local write admission to the handed-off session.
pub(crate) fn release_observed(
    target: &CloudTarget,
    account: [u8; 16],
    device: [u8; 16],
    session: [u8; 16],
    binding: &Container,
    reason: &str,
    mode: ObservedRelease,
) -> Result<(), CloudError> {
    if binding.holder_device.0 != device || binding.released || !binding.holder_lease_unexpired {
        return Err(invalid("release requires a live own container binding"));
    }
    if binding.handoff_to.is_some() {
        return Err(invalid("container already has a cloud handoff recipient"));
    }
    let runtime = runtime(target, account, device);
    let mut lease = runtime
        .lock()
        .map_err(|_| invalid("device lease state unavailable"))?;
    lease.acquire(target, account)?;
    lease.renew(target, account)?;
    let (term, instance) = lease.writer()?;
    let bind_gen = if binding.holder_term == term {
        binding.bind_gen
    } else if binding.holder_term < term && matches!(mode, ObservedRelease::RebindOlderTerm) {
        // The transport retries a lost reply with the same term, instance,
        // expected head and generation. Do not refresh those values mid-attempt
        // or fall back to ContainerTake, which can transfer another device's bind.
        match send(
            target,
            account,
            SessionRequest::ContainerBind {
                session_ref: Hex(session),
                term,
                instance_id: Hex(instance),
                expected_head: binding.head.clone(),
                expected_bind_gen: binding.bind_gen,
            },
        )? {
            SessionReply::ContainerBound { bind_gen, .. } => bind_gen,
            _ => return Err(invalid("unexpected rebind reply")),
        }
    } else {
        return Err(invalid(
            "release requires a binding at the current device term",
        ));
    };
    if lease.bind_generation(session) == Some(bind_gen) {
        // A lost success reply must not leave a cached admission grant open.
        lease.invalidate(session);
        lease.receipts.clear_session(session);
        lease.clear_upload_metadata(session);
    }
    drop(lease);
    match send(
        target,
        account,
        SessionRequest::ContainerRelease {
            session_ref: Hex(session),
            term,
            instance_id: Hex(instance),
            expected_seq: binding.head.seq,
            expected_bind_gen: bind_gen,
        },
    )? {
        SessionReply::ContainerReleased { bind_gen, .. } => {
            eprintln!(
                "engram: session {} released own cloud binding: {reason} (term {term}, bind_gen {bind_gen})",
                crate::hex16(&session),
            );
            Ok(())
        }
        _ => Err(invalid("unexpected container release reply")),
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
    let (now, container) = read(target, account, session)?;
    let Some(c) = container else {
        return Ok(
            serde_json::json!({"term":0,"holder":null,"released":false,"unexpired":false,"expiryDoMs":0,"nowDoMs":now,"tokenSeq":0,"currentBlobB3":null,"headerInterval":[],"cumulativeArchiveIndex":[]}),
        );
    };
    Ok(
        serde_json::json!({"term":c.holder_term,"holder":c.holder_device,"released":c.released,"unexpired":!c.released && c.holder_lease_unexpired,"expiryDoMs":c.holder_lease_expires_at,"nowDoMs":now,"tokenSeq":c.head.seq,"currentBlobB3":c.head.token_digest,"currentObjectId":c.head.token_object_id,"currentHeaderHash":c.head.header_hash,"closureDigest":c.closure_digest,"headerInterval":c.header_interval,"cumulativeArchiveIndex":c.cumulative_archive_index,"lastCasWasFold":c.last_cas_was_fold,"plane":c.plane,"handoffTo":c.handoff_to,"cutId":c.cut_id,"parked":c.parked,"forked":c.forked}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
        driver.observe(reply(1), Instant::now()).unwrap();
        assert!(!admits([0xb1; 16], [0xb2; 16], [0xb3; 16]));
        driver.bindings.insert(
            [0xb3; 16],
            Binding {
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
        driver.observe(reply(2), Instant::now()).unwrap();
        assert!(driver.bindings.is_empty());
        assert!(!admits([0xb1; 16], [0xb2; 16], [0xb3; 16]));
        driver.bindings.insert(
            [0xb3; 16],
            Binding {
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
        let started = Instant::now();
        let mut driver = DeviceLease::default();
        driver.observe(reply(1), started).unwrap();
        driver.traffic(started + Duration::from_secs(30));
        assert_eq!(driver.expires, Some(started + Duration::from_secs(70)));
    }

    #[test]
    fn f1_renew_after_third_lifetime_without_traffic() {
        let started = Instant::now();
        let mut driver = DeviceLease::default();
        driver.observe(reply(1), started).unwrap();
        assert_eq!(driver.renew_at, Some(started + Duration::from_secs(20)));
        driver.traffic(started + Duration::from_secs(10));
        assert_eq!(driver.renew_at, Some(started + Duration::from_secs(30)));
        assert_eq!(driver.expires, Some(started + Duration::from_secs(60)));
        driver.traffic(started + Duration::from_secs(30));
        assert_eq!(driver.expires, Some(started + Duration::from_secs(70)));
        assert_eq!(driver.renew_at, Some(started + Duration::from_secs(50)));
    }
}
