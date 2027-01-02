//! A bounded transition-system check, not a second implementation of the sweep.
//! Admissions, marks, listing merges and delete claims all use production code.
//! The oracle reads the reference owners directly and remembers the last instant
//! a reader could name each key; it deliberately does not enumerate contributors.

use super::{tests::*, *};
use std::collections::HashSet;

const CLOCK_STEP_MS: u64 = if QUARANTINE_GRACE_MS > SIGHTING_GRACE_MS {
    QUARANTINE_GRACE_MS
} else {
    SIGHTING_GRACE_MS
};

#[derive(Clone, Debug)]
struct Model {
    rows: MemStore,
    objects: BTreeMap<Id, Object>,
    binds: BTreeMap<Id, BatchKey>,
    last_reference: BTreeMap<Id, u64>,
    claims: BTreeMap<Id, (Candidate, u64, Option<u64>, u64)>,
    first_seen_order: BTreeMap<Id, u64>,
    /// Which upload of each key R2 currently holds, and which upload each
    /// deletion claim was made against. An R2 delete must only ever remove the
    /// claimed upload.
    incarnations: BTreeMap<Id, u64>,
    claimed_incarnation: BTreeMap<Id, u64>,
    uploads: u64,
    /// Keys a sweep HEAD has seen absent; its transaction may run much later.
    absent_seen: BTreeSet<Id>,
    order: u64,
    mark_order: u64,
    now: u64,
    serial: u8,
    deletes: usize,
    /// Scan retries fenced, and HEAD absences recorded or refused because
    /// the key was claimed or referenced again; reported so a run shows it
    /// reached those paths.
    retries: usize,
    absences: usize,
    raced: usize,
}

impl Model {
    fn new(ids: usize) -> Self {
        let mut rows = store();
        bind(&mut rows, 10, 1, 0);
        bind(&mut rows, 11, 2, 0);
        let objects: BTreeMap<_, _> = (0..ids)
            .map(|n| {
                let id = id(20 + n as u8);
                (
                    id,
                    Object {
                        id,
                        wire_len: 1,
                        uploaded_at: 0,
                    },
                )
            })
            .collect();
        rows.registers.used_bytes = ids as u64;
        rows.registers.claimed_bytes = ids as u64;
        rows.registers.claimed_objects = ids as u64;
        let mut model = Self {
            rows,
            objects,
            binds: BTreeMap::new(),
            last_reference: BTreeMap::new(),
            claims: BTreeMap::new(),
            first_seen_order: BTreeMap::new(),
            incarnations: (0..ids).map(|n| (id(20 + n as u8), n as u64)).collect(),
            claimed_incarnation: BTreeMap::new(),
            uploads: ids as u64,
            absent_seen: BTreeSet::new(),
            order: 0,
            mark_order: 0,
            now: MAX_EDGE_UPLOAD_MS + 1,
            serial: 80,
            deletes: 0,
            retries: 0,
            absences: 0,
            raced: 0,
        };
        model.observe();
        model
    }

    // No production enumeration, closure helper, digest or mark is consulted.
    fn references(&self) -> BTreeSet<Id> {
        let mut ids = BTreeSet::new();
        for g in self.rows.generations.values() {
            match g.state {
                GenerationState::Retained => ids.extend(&g.full),
                // A restore pin may still be admitted on the whole closure.
                GenerationState::Quarantined(at) if self.now < at + QUARANTINE_GRACE_MS => {
                    ids.extend(&g.full)
                }
                GenerationState::Quarantined(_) | GenerationState::Retired
                    if !g.floors.is_empty() =>
                {
                    ids.extend(&g.generation_section);
                    for entry in &g.floors {
                        ids.extend(&g.sections[entry]);
                    }
                }
                _ => (),
            }
        }
        for p in self.rows.pins.values().filter(|p| p.expires_at > self.now) {
            ids.extend(&p.scope);
        }
        for c in self.rows.containers.values() {
            ids.extend(&c.set);
            if let Some(t) = c.head.token_object_id {
                ids.insert(t.0);
            }
            for root in &c.set {
                if let Some(index) = self.rows.indexes.get(root) {
                    ids.extend(&index.members);
                    if index.kind == IndexKind::Super {
                        for leaf in &index.members {
                            ids.extend(&self.rows.indexes[leaf].members);
                        }
                    }
                }
            }
        }
        ids
    }
    fn observe(&mut self) {
        for id in self.references() {
            self.last_reference.insert(id, self.order);
        }
    }
    fn apply(&mut self, result: Result<Vec<Effect>>) -> bool {
        let Ok(effects) = result else { return false };
        if effects.is_empty() {
            return false;
        }
        for e in &effects {
            match e {
                Effect::RemoveCandidate(id) => {
                    self.first_seen_order.remove(id);
                }
                Effect::Candidate(c) | Effect::ScanCandidate(c)
                    if !self.rows.candidates.contains_key(&c.object.id) =>
                {
                    self.first_seen_order.insert(
                        c.object.id,
                        if c.abandoned {
                            self.order
                        } else {
                            self.mark_order
                        },
                    );
                }
                _ => (),
            }
        }
        self.rows.apply(&effects).unwrap();
        true
    }
    /// `survives` models an acknowledged R2 delete that did not take.
    fn check_deleted(&mut self, deletion: &Deletion, survives: bool) {
        for member in &deletion.members {
            let id = member.object.id;
            if self.objects.contains_key(&id) {
                assert_eq!(
                    self.incarnations.get(&id),
                    self.claimed_incarnation.get(&id),
                    "R2 delete reached an upload the claim never saw: {id:?}"
                );
            }
            let (candidate, claim_at, reference_at_claim, sighting_order) = &self.claims[&id];
            assert!(
                candidate.abandoned || candidate.first_seen + SIGHTING_GRACE_MS <= *claim_at,
                "grace: {id:?}"
            );
            assert!(
                self.last_reference
                    .get(&id)
                    .is_none_or(|at| *at < *sighting_order),
                "referenced since first sighting: {id:?}, candidate={candidate:?}, last={:?}",
                self.last_reference.get(&id)
            );
            if candidate.abandoned {
                assert!(
                    !self.last_reference.contains_key(&id),
                    "abandoned key was named"
                );
            }
            assert_eq!(
                self.last_reference.get(&id),
                reference_at_claim.as_ref(),
                "reference admitted between claim and R2 delete: {id:?}"
            );
            if !survives {
                self.objects.remove(&id);
                self.binds.remove(&id);
                self.incarnations.remove(&id);
            }
            self.deletes += 1;
        }
    }

    fn step(&mut self, action: Action) -> bool {
        self.order += 1;
        let changed = match action {
            Action::Mark => {
                let changed = self.apply(mark(&self.rows, self.now));
                if changed {
                    self.mark_order = self.order;
                }
                changed
            }
            Action::Scan => {
                if self.rows.mark.is_none() {
                    return false;
                }
                let page: Vec<_> = self.objects.values().cloned().collect();
                let batch = id(self.serial);
                let Ok(merged) = scan_merge(&self.rows, &page, self.now, Some(batch)) else {
                    return false;
                };
                if merged.halt.is_some() {
                    return self.apply(Ok(merged.effects));
                }
                if !merged.retried.is_empty() {
                    // A retry is a new claim on the upload its history names:
                    // record when it was made and what was referenced then.
                    for id in &merged.retried {
                        let claim = self.claims.get_mut(id).expect("retry without a claim");
                        claim.1 = self.now;
                        claim.2 = self.last_reference.get(id).copied();
                    }
                    self.serial = self.serial.wrapping_add(1);
                    self.retries += merged.retried.len();
                }
                let mut effects = merged.effects;
                let Ok(end) = complete_scan(&self.rows) else {
                    return false;
                };
                effects.extend(end);
                self.apply(Ok(effects))
            }
            Action::Advance => {
                self.now += CLOCK_STEP_MS;
                true
            }
            Action::ClaimDelete => {
                let key = id(self.serial);
                let Ok(result) = claim_deletion(&self.rows, key, self.now) else {
                    return false;
                };
                if result.effects.is_empty() {
                    return false;
                }
                self.rows.apply(&result.effects).unwrap();
                if let Some(d) = self.rows.deletions.get(&key) {
                    for c in &d.members {
                        if let Some(n) = self.incarnations.get(&c.object.id) {
                            self.claimed_incarnation.insert(c.object.id, *n);
                        }
                        self.claims.insert(
                            c.object.id,
                            (
                                c.clone(),
                                self.now,
                                self.last_reference.get(&c.object.id).copied(),
                                self.first_seen_order[&c.object.id],
                            ),
                        );
                    }
                }
                self.serial = self.serial.wrapping_add(1);
                true
            }
            Action::Delete | Action::DeleteSurvives => {
                let Some(d) = self
                    .rows
                    .deletions
                    .values()
                    .find(|d| d.state != DeleteState::Deleted)
                    .cloned()
                else {
                    return false;
                };
                if self.rows.registers.halted {
                    return false;
                }
                self.check_deleted(&d, matches!(action, Action::DeleteSurvives));
                self.rows
                    .apply(&intent_written(&self.rows, d.batch_id).unwrap())
                    .unwrap();
                self.rows
                    .apply(&confirm_delete(&self.rows, d.batch_id, self.now).unwrap())
                    .unwrap();
                true
            }
            Action::Drop(n) => {
                let target = id(20 + n);
                let mut changed = false;
                // These are removal-only retention, floor release and pin release
                // transitions; none can create a new reference.
                for g in self.rows.generations.values_mut() {
                    if g.full.contains(&target) && g.state == GenerationState::Retained {
                        g.state = GenerationState::Quarantined(self.now);
                        changed = true;
                    }
                    if g.sections.values().any(|s| s.contains(&target)) && !g.floors.is_empty() {
                        g.floors.clear();
                        changed = true;
                    }
                }
                let before = self.rows.pins.len();
                self.rows.pins.retain(|_, p| !p.scope.contains(&target));
                changed || self.rows.pins.len() != before
            }
            Action::Pin(n) => {
                let key = GenerationKey {
                    device: id(1 + n % 2),
                    rank: n as u64 + 1,
                };
                self.apply(pin_set(
                    &self.rows,
                    id(50 + n),
                    key,
                    self.now + 100,
                    self.now,
                ))
            }
            Action::Claim(n, container) => {
                let key = session_key(10 + container, 40 + n);
                let changed = self.apply(claim_admission(
                    &self.rows,
                    ClaimRequest {
                        key,
                        batch_id: id(40 + n),
                        device: id(1 + container),
                        claims: vec![claim(id(20 + n))],
                        writer: Some(writer(1 + container)),
                    },
                    self.now,
                ));
                let target = id(20 + n);
                if changed && !self.objects.contains_key(&target) {
                    self.objects.insert(
                        target,
                        Object {
                            id: target,
                            wire_len: 1,
                            uploaded_at: self.now,
                        },
                    );
                    self.incarnations.insert(target, self.uploads);
                    self.uploads += 1;
                    self.binds.insert(target, key);
                    self.last_reference.remove(&target);
                }
                changed
            }
            Action::Cas(n, container) => {
                let target = id(20 + n);
                let key = session_key(10 + container, 40 + n);
                if !self.rows.batches.contains_key(&key) {
                    return false;
                }
                // The Worker's object PUT route writes create-if-absent, so it
                // never issues an upload receipt for a key that already exists
                // under a different bind. In this model the object's first
                // claim owns it.
                let b = &self.rows.batches[&key];
                if b.state != BatchState::Open || self.binds.get(&target) != Some(&key) {
                    return false;
                }
                let c = cas(
                    &self.rows,
                    10 + container,
                    1 + container,
                    vec![],
                    target,
                    vec![proof(&self.rows, key, target)],
                );
                self.apply(session_cas(&self.rows, c, auth(&keys()), self.now))
            }
            Action::Lose(n) => {
                // An unreferenced candidate disappears from R2 outside the
                // protocol, and a sweep HEAD then sees it absent. Losing a
                // referenced object is data loss no sweep decision causes.
                let target = id(20 + n);
                if !self.rows.candidates.contains_key(&target)
                    || self.references().contains(&target)
                    || self.objects.remove(&target).is_none()
                {
                    return false;
                }
                self.binds.remove(&target);
                self.incarnations.remove(&target);
                self.absent_seen.insert(target);
                true
            }
            Action::ConfirmMissing(n) => {
                // The transaction for an earlier absent HEAD. A claim and
                // upload may have landed in between.
                let target = id(20 + n);
                if !self.absent_seen.remove(&target) {
                    return false;
                }
                let batch = id(self.serial);
                let changed = self.apply(confirm_missing(&self.rows, target, batch, self.now));
                if changed {
                    self.serial = self.serial.wrapping_add(1);
                    self.absences += 1;
                } else if self.objects.contains_key(&target) {
                    self.raced += 1;
                }
                // The observation is spent even when nothing was recorded.
                true
            }
            Action::Expire(n, container) => {
                let key = session_key(10 + container, 40 + n);
                let Ok(effects) = expire_session_batch(&self.rows, key, self.now) else {
                    return false;
                };
                if !effects.is_empty() {
                    self.rows.apply(&effects).unwrap();
                }
                let target = id(20 + n);
                let observation = match self.objects.get(&target) {
                    None => HeadObservation::Absent,
                    Some(object) if self.binds.get(&target) == Some(&key) => {
                        HeadObservation::OwnBind {
                            uploaded_at: object.uploaded_at,
                        }
                    }
                    Some(_) => HeadObservation::ForeignBind,
                };
                self.apply(settle(&self.rows, key, &[(target, observation)], self.now))
            }
        };
        if changed {
            self.observe();
        }
        self.check_kept();
        changed
    }

    /// Accounting: the kept charge is exactly the abandoned candidates that
    /// still hold one. A candidate removed without its charge being released
    /// (or released twice) breaks the equality at the step that removed it.
    fn check_kept(&self) {
        let kept: Vec<_> = self
            .rows
            .candidates
            .values()
            .filter(|c| c.abandoned && !c.uncharged)
            .collect();
        assert_eq!(
            (
                self.rows.registers.abandoned_kept_bytes,
                self.rows.registers.abandoned_kept_objects
            ),
            (
                kept.iter().map(|c| c.object.wire_len).sum::<u64>(),
                kept.len() as u64
            ),
            "abandoned_kept_* differs from the abandoned candidates: {kept:?}"
        );
    }

    fn fingerprint(&self) -> [u8; 32] {
        // The finite clock alphabet is no passage of time, or one step long
        // enough to cross both graces. The largest grace plus the upload window
        // bounds the lookback needed by future guards.
        // Older clocks are indistinguishable; retain exact differences inside
        // that horizon. Reference order is kept as the comparisons the oracle
        // uses, not as an irrelevant count of preceding independent actions.
        const BASE: u64 = 10 * CLOCK_STEP_MS;
        let time = |t: u64| {
            if t == u64::MAX {
                t
            } else if t.saturating_add(CLOCK_STEP_MS + MAX_EDGE_UPLOAD_MS) < self.now {
                0
            } else {
                (BASE as i128 + t as i128 - self.now as i128) as u64
            }
        };
        let candidate = |c: &mut Candidate| {
            c.first_seen = time(c.first_seen);
            c.object.uploaded_at = time(c.object.uploaded_at);
        };
        let mut rows = self.rows.clone();
        for p in rows.reservations.values_mut() {
            p.expires_at = time(p.expires_at);
        }
        for b in rows.batches.values_mut() {
            b.expires_at = time(b.expires_at);
        }
        for g in rows.generations.values_mut() {
            if let GenerationState::Quarantined(at) = &mut g.state {
                *at = time(*at);
            }
        }
        for p in rows.pins.values_mut() {
            p.expires_at = time(p.expires_at);
        }
        for c in rows.candidates.values_mut() {
            candidate(c);
        }
        for c in rows.scan_candidates.values_mut() {
            candidate(c);
        }
        for d in rows.deletions.values_mut() {
            d.deleted_at = d.deleted_at.map(time);
            for c in &mut d.members {
                candidate(c);
            }
        }
        if let Some(m) = &mut rows.mark {
            m.at = time(m.at);
        }
        let objects: Vec<_> = self
            .objects
            .values()
            .map(|o| (o.id, o.wire_len, time(o.uploaded_at)))
            .collect();
        let history: Vec<_> = self
            .last_reference
            .iter()
            .map(|(id, at)| {
                let since_mark = self.rows.mark.is_some() && *at >= self.mark_order;
                let since_sighting = self
                    .first_seen_order
                    .get(id)
                    .is_some_and(|order| at >= order);
                let after_claim = self
                    .claims
                    .get(id)
                    .is_some_and(|(_, _, old, _)| old.as_ref() != Some(at));
                (*id, since_mark, since_sighting, after_claim)
            })
            .collect();
        // Upload counters only matter as "is this the upload a claim saw".
        let incarnations: Vec<_> = self
            .incarnations
            .iter()
            .map(|(id, n)| (*id, self.claimed_incarnation.get(id) == Some(n)))
            .collect();
        *blake3::hash(
            format!(
                "{rows:?}{objects:?}{history:?}{:?}{incarnations:?}{:?}",
                self.binds, self.absent_seen
            )
            .as_bytes(),
        )
        .as_bytes()
    }
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Mark,
    Scan,
    Advance,
    ClaimDelete,
    Delete,
    DeleteSurvives,
    Drop(u8),
    Pin(u8),
    Claim(u8, u8),
    Cas(u8, u8),
    Expire(u8, u8),
    Lose(u8),
    ConfirmMissing(u8),
}
fn actions(ids: u8) -> Vec<Action> {
    let mut out = vec![
        Action::Mark,
        Action::Scan,
        Action::Advance,
        Action::ClaimDelete,
        Action::Delete,
        Action::DeleteSurvives,
    ];
    for n in 0..ids {
        out.extend([
            Action::Drop(n),
            Action::Pin(n),
            Action::Lose(n),
            Action::ConfirmMissing(n),
        ]);
        for container in 0..2 {
            out.extend([
                Action::Claim(n, container),
                Action::Cas(n, container),
                Action::Expire(n, container),
            ]);
        }
    }
    out
}

fn reference_fixture(kind: ContributorKind) -> Model {
    use ContributorKind::*;
    let mut m = Model::new(3);
    let g = generation(1, 1, vec![id(20)]);
    match kind {
        C1 => {
            m.rows.generations.insert(g.key, g);
        }
        C2 => {
            let mut g = g;
            g.state = GenerationState::Retired;
            g.sections.insert(id(60), vec![id(20)]);
            g.floors.insert(id(60));
            m.rows.generations.insert(g.key, g);
        }
        C3 | E2 => {
            let mut g = g;
            g.state = GenerationState::Quarantined(m.now);
            m.rows.generations.insert(g.key, g.clone());
            m.rows
                .apply(&pin_set(&m.rows, id(50), g.key, m.now + 100, m.now).unwrap())
                .unwrap();
            if kind == E2 {
                m.observe();
                m.rows.pins.clear();
            }
        }
        C4 | C5 | C6 | E1 => {
            // The fixture stands for a successful object upload (the Worker's
            // PUT route) under this batch.
            let key = session_claim(&mut m.rows, 10, 1, 40, &[id(20), id(21), id(22)], m.now);
            for object in [id(20), id(21), id(22)] {
                m.binds.insert(object, key);
            }
            m.rows.registers.used_bytes -= 3;
            if kind != C4 {
                let set = if kind == C6 { vec![id(21)] } else { vec![] };
                if kind == C6 {
                    let p = proof(&m.rows, key, id(21));
                    m.rows
                        .apply(
                            &index_declare(
                                &m.rows,
                                id(21),
                                Index {
                                    session_ref: id(10),
                                    kind: IndexKind::Leaf,
                                    finalized: false,
                                    members: vec![],
                                },
                                writer(1),
                                &p,
                                auth(&keys()),
                                m.now,
                            )
                            .unwrap(),
                        )
                        .unwrap();
                    let p = proof(&m.rows, key, id(22));
                    m.rows
                        .apply(
                            &index_finalize(
                                &m.rows,
                                id(21),
                                vec![id(22)],
                                writer(1),
                                &[p],
                                auth(&keys()),
                                m.now,
                            )
                            .unwrap(),
                        )
                        .unwrap();
                }
                let c = cas(
                    &m.rows,
                    10,
                    1,
                    set,
                    id(20),
                    [id(20), id(21), id(22)]
                        .into_iter()
                        .map(|id| proof(&m.rows, key, id))
                        .collect(),
                );
                m.rows
                    .apply(&session_cas(&m.rows, c, auth(&keys()), m.now).unwrap())
                    .unwrap();
                if kind == E1 {
                    m.observe();
                    let c = cas(
                        &m.rows,
                        10,
                        1,
                        vec![],
                        id(21),
                        vec![proof(&m.rows, key, id(21))],
                    );
                    m.rows
                        .apply(&session_cas(&m.rows, c, auth(&keys()), m.now).unwrap())
                        .unwrap();
                }
            }
        }
        C7 | C8 => (),
    }
    m.observe();
    m
}

#[test]
fn t_i3_exhaustive_three_ids_two_devices_two_containers_eight_steps() {
    use ContributorKind::*;
    // Each contributor gets a deletion attempt through the real mark, scan and
    // claim path. A missing production source must fail the temporal oracle,
    // not merely a duplicated list of expected contributor names.
    for kind in [C1, C2, C3, C4, C5, C6, C7, C8, E1, E2] {
        let mut m = reference_fixture(kind);
        for action in [
            Action::Mark,
            Action::Scan,
            Action::Advance,
            Action::ClaimDelete,
            Action::Delete,
        ] {
            m.step(action);
        }
    }
    let alphabet = actions(3);
    let mut initial = Model::new(3);
    for n in 0..3 {
        let mut g = generation(1 + n % 2, n as u64 + 1, vec![id(20 + n)]);
        g.state = GenerationState::Quarantined(initial.now);
        initial.rows.generations.insert(g.key, g);
    }
    fn visit(
        m: &Model,
        alphabet: &[Action],
        remaining: usize,
        seen: &mut [HashSet<[u8; 32]>],
        totals: &mut [usize; 4],
    ) {
        if remaining == 0 || !seen[remaining - 1].insert(m.fingerprint()) {
            return;
        }
        for action in alphabet {
            let mut next = m.clone();
            if next.step(*action) {
                totals[0] += next.deletes - m.deletes;
                totals[1] += next.retries - m.retries;
                totals[2] += next.absences - m.absences;
                totals[3] += next.raced - m.raced;
                visit(&next, alphabet, remaining - 1, seen, totals);
            }
        }
    }
    let mut seen: Vec<_> = (0..8).map(|_| HashSet::new()).collect();
    let mut totals = [0; 4];
    visit(&initial, &alphabet, 8, &mut seen, &mut totals);
    let states: usize = seen.iter().map(|s| s.len()).sum();
    let [deletes, retries, absences, raced] = totals;
    assert!(deletes > 0, "the explorer must reach R2 deletion");
    assert!(
        retries > 0 && absences > 0 && raced > 0,
        "the explorer must reach scan retries, recorded absences and HEAD races"
    );
    eprintln!(
        "T-I3 exhaustive depth=8 total_states={states} R2_deletes={deletes} retries={retries} absences={absences} raced={raced}"
    );
}

#[test]
fn t_i3_seeded_100000_schedules_sixteen_ids_forty_steps() {
    const SEED: u64 = 0x53c1_9d7e_ab20_0042;
    eprintln!(
        "T-I3 seed={SEED:#018x}, schedules=100000, ids=16, devices=2, containers=2, steps=40"
    );
    let alphabet = actions(16);
    let mut rng = SEED;
    let mut deletes = 0;
    let (mut retries, mut absences, mut raced) = (0, 0, 0);
    for _ in 0..100_000 {
        let mut m = Model::new(16);
        for n in 0..16 {
            let mut g = generation(1 + n % 2, n as u64 + 1, vec![id(20 + n)]);
            if n % 3 != 0 {
                g.state = GenerationState::Quarantined(m.now);
            }
            m.rows.generations.insert(g.key, g);
        }
        m.observe();
        for _ in 0..40 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            // Sweep phases are deliberately common enough to exercise deletes
            // rather than spending most schedules on refused random mutations.
            let action = if rng & 3 == 0 {
                alphabet[(rng as usize >> 8) % 6]
            } else {
                alphabet[(rng as usize >> 8) % alphabet.len()]
            };
            m.step(action);
        }
        deletes += m.deletes;
        retries += m.retries;
        absences += m.absences;
        raced += m.raced;
    }
    assert!(deletes > 0);
    eprintln!(
        "T-I3 seeded R2 deletes={deletes} retries={retries} absences={absences} raced={raced}"
    );
}
