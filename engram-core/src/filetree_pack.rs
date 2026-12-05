//! Filetree packing (`FILETREE_PACKING.md`): the sizing rules and the repack
//! selection for the small files of one filetree entry.
//!
//! A filetree entry used to cost one closure object per small file. Files of
//! 1 byte up to [`PACK_MEMBER_MAX`] are now concatenated into packs: sealed
//! `ObjectType::Slab` objects each item names with one `DataRef::Slice`. This
//! module holds the arithmetic only (how many packs a set of bytes can need,
//! and which existing packs to rewrite); `staging` does the reading and
//! sealing.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use crate::reference_budget::PageDbClosureCap;

/// Largest file that is packed. Larger files keep content-defined chunking.
/// It equals the chunker's target chunk size: a cutoff at `MIN_CHUNK` would
/// leave every file between 256 KiB and 1 MiB as its own object.
pub const PACK_MEMBER_MAX: u64 = crate::chunker::TARGET_CHUNK as u64;

/// A pack is closed as soon as its plaintext reaches this size, so a closed
/// pack holds between `PACK_TARGET` and `PACK_TARGET + PACK_MEMBER_MAX` bytes
/// and only the last pack of each packing stream can be smaller.
pub const PACK_TARGET: u64 = 1024 * 1024;

/// A file modified within this window of the capture is "hot" and is packed
/// with the other hot files, so files that are still being appended to are
/// rewritten together instead of leaving a dead member in every cold pack.
pub const HOT_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// The packing stream a member belongs to. Each class is packed separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Temperature {
    Cold = 0,
    Hot = 1,
}

impl Temperature {
    pub const ALL: [Temperature; 2] = [Temperature::Cold, Temperature::Hot];

    /// Classify a file by its modification time relative to `now`. A file
    /// whose time cannot be read, or lies in the future, counts as hot: the
    /// conservative choice is to assume it may still be changing.
    pub fn of(modified: Option<SystemTime>, now: SystemTime) -> Self {
        match modified.map(|modified| now.duration_since(modified)) {
            Some(Ok(age)) if age >= HOT_WINDOW => Temperature::Cold,
            _ => Temperature::Hot,
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

/// Bytes per temperature class, indexed by [`Temperature::index`].
pub type ClassBytes = [u64; 2];

/// The most packs one packing stream can produce for `bytes` of members:
/// every closed pack holds at least `PACK_TARGET`, plus one short tail. An
/// empty stream produces none.
pub fn class_pack_bound(bytes: u64) -> u64 {
    if bytes == 0 {
        0
    } else {
        bytes / PACK_TARGET + 1
    }
}

/// [`class_pack_bound`] summed over the classes. Each class is its own stream
/// with its own short tail, so two non-empty classes can need one pack more
/// than their combined bytes alone would suggest.
pub fn pack_bound(bytes: ClassBytes) -> u64 {
    bytes.iter().copied().map(class_pack_bound).sum()
}

/// Count new packs from path-ordered members using the same threshold as
/// sealing. Reused packs are counted by the caller, not streamed here.
pub fn count_packs(members: impl IntoIterator<Item = (Temperature, u64)>) -> u64 {
    let mut pending = [0; 2];
    let mut closed = 0;
    for (class, len) in members {
        let stream = &mut pending[class.index()];
        *stream += len;
        if *stream >= PACK_TARGET {
            closed += 1;
            *stream = 0;
        }
    }
    closed + pending.iter().filter(|&&tail| tail != 0).count() as u64
}

/// One pack of the parent head that this capture would keep, with the bytes
/// of its members still referenced by unchanged files, per the class those
/// files have now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadPackLive {
    pub object_id: [u8; 16],
    pub live: ClassBytes,
}

impl HeadPackLive {
    fn total(&self) -> u64 {
        self.live[0].saturating_add(self.live[1])
    }
}

/// Which head packs this capture rewrites, and what that does to the count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepackSelection {
    /// Head packs whose live members are re-read from their files and packed
    /// again. No member row naming one of them may be reused.
    pub selected: BTreeSet<[u8; 16]>,
    /// `C`: the most packs full consolidation of all small-file bytes can
    /// need, summed per class.
    pub bound: u64,
    /// Packs the entry would hold with only the ordinary `2C` rule applied
    /// (see [`select_repack`]).
    pub unescalated_packs: u64,
    /// Packs the entry would hold with the returned selection, which includes
    /// any packs added to meet a cap.
    pub projected_packs: u64,
    /// Whether the selection was extended past the `2C` rule to fit a cap.
    pub escalated: bool,
}

/// Packs the entry would hold if `selected` were rewritten: the head packs
/// kept, plus the new packs the changed, new and moved members need.
fn projected(head: &[HeadPackLive], fresh: ClassBytes, selected: &BTreeSet<[u8; 16]>) -> u64 {
    let mut stream = fresh;
    let mut kept = 0u64;
    for pack in head {
        if selected.contains(&pack.object_id) {
            for class in Temperature::ALL {
                stream[class.index()] =
                    stream[class.index()].saturating_add(pack.live[class.index()]);
            }
        } else {
            kept += 1;
        }
    }
    kept.saturating_add(pack_bound(stream))
}

/// No tested packing plan fits the cap. `minimum` is the smallest of the exact
/// counts for these plans, not a bound over every possible selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacksOverCap {
    pub minimum: u64,
    pub limit: u64,
    pub unchanged: u64,
    pub advisory: u64,
    pub consolidated: u64,
}

/// Choose which packs of the parent head (the last published generation) to
/// rewrite.
///
/// `head` lists every head pack still referenced by an unchanged file; a pack
/// nothing references any more is simply dropped and is not listed. `fresh`
/// is the bytes of changed and new members per class. `C` below is
/// [`pack_bound`] of all the entry's small-file bytes after this capture: the
/// most packs the entry can need once fully consolidated. A `cap` is in packs:
/// `target` is what the entry should reach, `limit` the most it may take.
///
/// **The 2C rule.** When the packs the capture would keep exceed `2C`, packs
/// whose live bytes are under `PACK_TARGET / 2` are selected, emptiest first,
/// until the selection removes at least one pack more than the new packs its
/// live members need. It guarantees progress, not a post-capture bound: over
/// captures the count converges toward `2C`.
///
/// **Cap escalation.** The byte bound proposes a selection beyond the ordinary
/// rule. It is not proof that the actual path-ordered packing cannot fit.
fn advise_repack(
    head: &[HeadPackLive],
    fresh: ClassBytes,
    cap: Option<PageDbClosureCap>,
) -> RepackSelection {
    let mut total = fresh;
    for pack in head {
        for class in Temperature::ALL {
            total[class.index()] = total[class.index()].saturating_add(pack.live[class.index()]);
        }
    }
    let bound = pack_bound(total);

    // Emptiest first, ties by id so the choice is deterministic.
    let mut order: Vec<&HeadPackLive> = head.iter().collect();
    order.sort_by(|a, b| {
        a.total()
            .cmp(&b.total())
            .then(a.object_id.cmp(&b.object_id))
    });

    let mut selected = BTreeSet::new();
    if projected(head, fresh, &selected) > bound.saturating_mul(2) {
        let fresh_packs = pack_bound(fresh);
        let mut moved = [0u64; 2];
        let mut progress = false;
        for pack in order.iter().filter(|pack| pack.total() < PACK_TARGET / 2) {
            selected.insert(pack.object_id);
            for class in Temperature::ALL {
                moved[class.index()] =
                    moved[class.index()].saturating_add(pack.live[class.index()]);
            }
            let extra = pack_bound([
                fresh[0].saturating_add(moved[0]),
                fresh[1].saturating_add(moved[1]),
            ])
            .saturating_sub(fresh_packs);
            if selected.len() as u64 > extra {
                progress = true;
                break;
            }
        }
        if !progress {
            // Rewriting every under-half pack would not reduce the count, so
            // rewriting them would cost bytes for nothing.
            selected.clear();
        }
    }
    let unescalated_packs = projected(head, fresh, &selected);

    let mut projected_packs = unescalated_packs;
    let mut kept = head.len().saturating_sub(selected.len()) as u64;
    let mut streamed = fresh;
    for pack in head
        .iter()
        .filter(|pack| selected.contains(&pack.object_id))
    {
        for class in Temperature::ALL {
            streamed[class.index()] =
                streamed[class.index()].saturating_add(pack.live[class.index()]);
        }
    }
    let mut escalated = false;
    if let Some(cap) = cap {
        // Aiming lower than the bound in this approximate pass would
        // rewrite every pack even if the exact count already fits.
        let target = cap.target.max(bound);
        if projected_packs > target {
            for pack in &order {
                if projected_packs <= target {
                    break;
                }
                if selected.insert(pack.object_id) {
                    escalated = true;
                    kept = kept.saturating_sub(1);
                    for class in Temperature::ALL {
                        streamed[class.index()] =
                            streamed[class.index()].saturating_add(pack.live[class.index()]);
                    }
                    projected_packs = kept.saturating_add(pack_bound(streamed));
                }
            }
        }
    }
    RepackSelection {
        selected,
        bound,
        unescalated_packs,
        projected_packs,
        escalated,
    }
}

/// Select a repack plan without using the approximate count to refuse. The
/// caller's exact counter simulates packing the selected members in path order.
pub fn select_repack(
    head: &[HeadPackLive],
    fresh: ClassBytes,
    cap: Option<PageDbClosureCap>,
    exact_count: impl Fn(&BTreeSet<[u8; 16]>) -> u64,
) -> Result<RepackSelection, PacksOverCap> {
    let ordinary = advise_repack(head, fresh, None);
    let Some(cap) = cap else { return Ok(ordinary) };
    let target = cap.target.min(cap.limit);
    if ordinary.projected_packs <= target {
        // An upper bound can prove the plan fits; avoid sorting all of its
        // members on a capture that has plenty of room.
        return Ok(ordinary);
    }
    let none = BTreeSet::new();
    let unchanged = exact_count(&none);
    if ordinary.selected.is_empty() && unchanged <= target {
        return Ok(RepackSelection {
            projected_packs: unchanged,
            unescalated_packs: unchanged,
            ..ordinary
        });
    }

    let mut advisory = advise_repack(head, fresh, Some(cap));
    advisory.projected_packs = if advisory.selected.is_empty() {
        unchanged
    } else {
        exact_count(&advisory.selected)
    };
    if advisory.projected_packs <= target {
        return Ok(advisory);
    }

    if unchanged <= cap.limit {
        return Ok(RepackSelection {
            selected: none,
            projected_packs: unchanged,
            ..ordinary
        });
    }
    if advisory.projected_packs <= cap.limit {
        return Ok(advisory);
    }
    let full: BTreeSet<_> = head.iter().map(|pack| pack.object_id).collect();
    let consolidated = if full == advisory.selected {
        advisory.projected_packs
    } else {
        exact_count(&full)
    };
    if consolidated <= cap.limit {
        return Ok(RepackSelection {
            escalated: full != ordinary.selected,
            selected: full,
            projected_packs: consolidated,
            ..ordinary
        });
    }
    Err(PacksOverCap {
        minimum: unchanged.min(advisory.projected_packs).min(consolidated),
        limit: cap.limit,
        unchanged,
        advisory: advisory.projected_packs,
        consolidated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = PACK_TARGET;

    #[test]
    fn repack_byte_totals_do_not_overflow() {
        let head = [pack(1, u64::MAX, u64::MAX), pack(2, 1, 1)];
        let selection = advise_repack(&head, [1, 1], None);
        assert_eq!(selection.bound, pack_bound([u64::MAX, u64::MAX]));
        assert!(selection.selected.is_empty());
    }

    #[test]
    fn unreachable_target_does_not_rewrite_full_packs() {
        let head = vec![pack(1, T, 0), pack(2, T, 0)];
        let selected = advise_repack(
            &head,
            [0, 0],
            Some(PageDbClosureCap {
                target: 0,
                limit: 4,
            }),
        );
        assert!(selected.selected.is_empty());
        assert_eq!(selected.projected_packs, 2);
    }

    fn pack(id: u8, cold: u64, hot: u64) -> HeadPackLive {
        HeadPackLive {
            object_id: [id; 16],
            live: [cold, hot],
        }
    }

    #[test]
    fn the_bound_is_summed_per_non_empty_class() {
        assert_eq!(pack_bound([0, 0]), 0);
        assert_eq!(pack_bound([1, 0]), 1);
        assert_eq!(pack_bound([T - 1, 0]), 1);
        assert_eq!(pack_bound([T, 0]), 2);
        // Two short tails, one per class: the combined bytes fit one pack but
        // two streams cannot share a pack.
        assert_eq!(pack_bound([1, 1]), 2);
        assert_eq!(pack_bound([3 * T + 5, T / 2]), 5);
    }

    #[test]
    fn modification_within_a_day_is_hot() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10 * 86_400);
        let hour = Duration::from_secs(3_600);
        assert_eq!(Temperature::of(Some(now - hour), now), Temperature::Hot);
        assert_eq!(
            Temperature::of(Some(now - HOT_WINDOW - hour), now),
            Temperature::Cold
        );
        assert_eq!(Temperature::of(Some(now + hour), now), Temperature::Hot);
        assert_eq!(Temperature::of(None, now), Temperature::Hot);
    }

    #[test]
    fn nothing_is_selected_while_the_count_is_within_2c() {
        let head = vec![pack(1, T / 10, 0), pack(2, T / 10, 0)];
        let selection = advise_repack(&head, [0, 0], None);
        assert!(selection.selected.is_empty());
        assert_eq!(selection.projected_packs, 2);
        assert_eq!(selection.bound, 1);
    }

    #[test]
    fn past_2c_under_half_packs_are_selected_emptiest_first_until_one_pack_is_saved() {
        // Five cold packs with 100 KiB live each: C = 1, and 5 > 2C.
        let head: Vec<_> = (1..=5)
            .map(|id| pack(id, 100 * 1024 + id as u64, 0))
            .collect();
        let selection = advise_repack(&head, [0, 0], None);
        // Two packs moved need one new pack: net progress of one.
        assert_eq!(selection.selected, BTreeSet::from([[1u8; 16], [2u8; 16]]));
        assert_eq!(selection.projected_packs, 4);
        assert!(!selection.escalated);
    }

    #[test]
    fn packs_of_different_classes_are_not_counted_as_merging() {
        // A hot and a cold under-half pack plus fresh bytes in both classes
        // that already leave a short tail in each stream.
        let head = vec![
            pack(1, 10, 0),
            pack(2, 0, 10),
            pack(3, 20, 0),
            pack(4, 0, 20),
            pack(5, T, 0),
        ];
        let selection = advise_repack(&head, [5, 5], None);
        // Moving pack 1 (cold) joins the cold tail: saves one. The count must
        // be computed per class, so this must not claim more than it saves.
        assert_eq!(selection.selected, BTreeSet::from([[1u8; 16]]));
        assert_eq!(selection.projected_packs, 6);
    }

    #[test]
    fn repeated_application_converges_toward_2c() {
        // Simulate captures that each keep the rule's output: 40 tiny cold
        // packs converge toward 2C without new bytes.
        let mut head: Vec<_> = (1..=40).map(|id| pack(id, 1_000, 0)).collect();
        let mut next_id = 100u8;
        let mut counts = Vec::new();
        for _ in 0..40 {
            let selection = advise_repack(&head, [0, 0], None);
            let moved: u64 = head
                .iter()
                .filter(|pack| selection.selected.contains(&pack.object_id))
                .map(|pack| pack.live[0])
                .sum();
            head.retain(|pack| !selection.selected.contains(&pack.object_id));
            if moved > 0 {
                head.push(pack(next_id, moved, 0));
                next_id += 1;
            }
            counts.push(head.len() as u64);
        }
        assert!(counts.windows(2).all(|pair| pair[1] <= pair[0]));
        let bound = pack_bound([40 * 1_000, 0]);
        assert!(*counts.last().unwrap() <= 2 * bound, "{counts:?}");
    }

    #[test]
    fn escalation_selects_past_the_rule_until_the_cap_fits() {
        let head: Vec<_> = (1..=4).map(|id| pack(id, T * 6 / 10, 0)).collect();
        // C = floor(2.4) + 1 = 3; 4 <= 2C so the rule selects nothing.
        let plain = advise_repack(&head, [0, 0], None);
        assert!(plain.selected.is_empty());
        let cap = PageDbClosureCap {
            target: 3,
            limit: 3,
        };
        let escalated = advise_repack(&head, [0, 0], Some(cap));
        assert!(escalated.escalated);
        assert!(escalated.projected_packs <= 3);
        assert_eq!(escalated.unescalated_packs, 4);
    }

    #[test]
    fn a_cap_below_full_consolidation_is_refused() {
        let head: Vec<_> = (1..=5).map(|id| pack(id, T / 2, 0)).collect();
        let cap = PageDbClosureCap {
            target: 2,
            limit: 2,
        };
        let error = select_repack(&head, [0, 0], Some(cap), |selected| {
            (head.len() - selected.len() + selected.len().div_ceil(2)) as u64
        })
        .unwrap_err();
        assert_eq!(error.minimum, 3);
        assert_eq!(error.limit, 2);
        assert_eq!(error.consolidated, 3);
    }
}
