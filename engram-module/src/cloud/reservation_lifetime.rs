//! Whether a new publication can finish in the time the cloud holds its place.
//!
//! The estimate is doubled before a reservation is made, because the speed of
//! the connection isn't known. Up to 65,536 objects the doubled estimate must fit
//! in one reservation. Above that it may count on the renewals that a running
//! upload asks for, but one reservation must still hold the estimate itself.
//! Nothing guarantees a renewal: an upload that gets none has only that first
//! reservation, and starts again if it ends too early.

use super::reservation_extension::EXTEND_AFTER_MS;
use super::*;
use engram_core::cloud::v3::publish_wire::{MAX_CLOSURE, MAX_PAGES};

/// Double the whole-publication work estimate to allow for variable upload
/// throughput without making the resume admission estimate optimistic.
pub(super) const PUBLICATION_RESERVATION_SAFETY_FACTOR: u64 = 2;

/// Largest publication whose doubled estimate must fit in one reservation. A
/// publication of this many objects or fewer never counts on a renewal.
const ONE_RESERVATION_OBJECTS: u64 = 65_536;

/// Renewals that an upload of `needed_ms` relies on.
///
/// Each one sets the end to a whole reservation from the time it is asked for.
/// No upload asks before `EXTEND_AFTER_MS` of the current one is used, so each
/// renewal adds at least that much, and only a late one adds more.
const fn renewals_needed(needed_ms: u64) -> u64 {
    needed_ms
        .saturating_sub(PUBLICATION_RESERVATION_TTL_MS)
        .div_ceil(EXTEND_AFTER_MS)
}

const LARGEST_ESTIMATE_MS: u64 = publication_replay_required_ms(MAX_CLOSURE, MAX_PAGES);
const _: () = assert!(
    LARGEST_ESTIMATE_MS <= PUBLICATION_RESERVATION_TTL_MS,
    "one reservation must hold the estimate of the largest publication"
);
const _: () = assert!(
    renewals_needed(LARGEST_ESTIMATE_MS * PUBLICATION_RESERVATION_SAFETY_FACTOR) * EXTEND_AFTER_MS
        < PUBLICATION_RESERVATION_TTL_MS,
    "every renewal that is counted on must be due before the first reservation ends"
);

/// Budget the whole publication with the same pricing used to admit resume.
/// Refuse impossible estimates before writing a reservation or claiming bytes.
pub(super) fn publication_reservation_lifetime_ms(
    objects: u64,
    pages: u64,
) -> Result<u64, CloudError> {
    let estimate_ms = publication_replay_required_ms(objects, pages);
    let needed_ms = estimate_ms.saturating_mul(PUBLICATION_RESERVATION_SAFETY_FACTOR);
    let renewals = renewals_needed(needed_ms);
    let may_count_on_renewals = objects > ONE_RESERVATION_OBJECTS
        && objects <= MAX_CLOSURE
        && pages <= MAX_PAGES
        && estimate_ms <= PUBLICATION_RESERVATION_TTL_MS;
    if renewals > 0 && !may_count_on_renewals {
        return Err(CloudError::PublishRefusal(PublishRefusal {
            kind: PublishRefusalKind::Terminal,
            status: 400,
            code: "reservation_lifetime_exceeds_ceiling".into(),
            detail: format!(
                "publication requires {estimate_ms}ms for {objects} object PUTs and {pages} commit pages; lifetime {needed_ms}ms exceeds {PUBLICATION_RESERVATION_TTL_MS}ms ceiling"
            ),
            candidate_object_ids: Vec::new(),
        }));
    }
    if renewals > 0 {
        tracing::info!(
            objects,
            renewals,
            "a slow upload of this backup would need more time than one reservation"
        );
    }
    Ok(PUBLICATION_RESERVATION_TTL_MS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::cloud::v3::publication;

    /// Pages of an all-new publication whose objects each belong to one entry.
    fn pages(objects: u64) -> u64 {
        // The root is uploaded too, but is not a member of any entry.
        let declaration_bytes = 8 + 40 * 21 + (objects - 1) * 16 + objects * 89;
        declaration_bytes.div_ceil((publication::PAGE_MAX - publication::PAGE_HEADER) as u64)
    }

    fn assert_refused(objects: u64, pages: u64) {
        let error = publication_reservation_lifetime_ms(objects, pages).unwrap_err();
        let CloudError::PublishRefusal(refusal) = error else {
            panic!("expected a named refusal of {objects} objects and {pages} pages");
        };
        assert_eq!(refusal.code, "reservation_lifetime_exceeds_ceiling");
        assert_eq!(refusal.kind, PublishRefusalKind::Terminal);
    }

    #[test]
    fn near_cap_all_new_publication_budgets_the_v3_put_loop() {
        assert_eq!(pages(65_536), 7);
        let required = publication_replay_required_ms(65_536, 7);
        let lifetime = publication_reservation_lifetime_ms(65_536, 7).unwrap();
        assert_eq!(required, 59_009_181);
        assert!(lifetime >= required * PUBLICATION_RESERVATION_SAFETY_FACTOR);
    }

    #[test]
    fn the_largest_all_new_publication_keeps_its_doubled_margin_over_three_renewals() {
        assert_eq!(pages(MAX_CLOSURE), 14);
        let required = publication_replay_required_ms(MAX_CLOSURE, 14);
        assert_eq!(required, 116_175_504);
        let lifetime = publication_reservation_lifetime_ms(MAX_CLOSURE, 14).unwrap();
        assert!(lifetime >= required, "one reservation holds the estimate");
        let needed = required * PUBLICATION_RESERVATION_SAFETY_FACTOR;
        assert!(lifetime < needed, "the margin needs renewals");
        assert_eq!(renewals_needed(needed), 3);
        assert!(lifetime + 2 * EXTEND_AFTER_MS < needed);
        assert!(lifetime + 3 * EXTEND_AFTER_MS >= needed);
        assert_eq!(
            publication_reservation_lifetime_ms(MAX_CLOSURE, MAX_PAGES).unwrap(),
            lifetime
        );
    }

    #[test]
    fn renewals_are_counted_up_to_the_exact_boundary() {
        let ttl = PUBLICATION_RESERVATION_TTL_MS;
        for (needed, renewals) in [
            (0, 0),
            (ttl, 0),
            (ttl + 1, 1),
            (ttl + EXTEND_AFTER_MS, 1),
            (ttl + EXTEND_AFTER_MS + 1, 2),
        ] {
            assert_eq!(renewals_needed(needed), renewals, "{needed} ms");
        }
    }

    #[test]
    fn publications_outside_the_valid_bounds_never_count_on_renewals() {
        assert_refused(1_000_000, 800);
        assert_refused(MAX_CLOSURE + 1, 14);
        assert_refused(MAX_CLOSURE, MAX_PAGES + 1);
        // Enough pages to exceed one reservation, for as many objects as before.
        assert!(publication_reservation_lifetime_ms(65_536, 1_271).is_ok());
        assert_refused(65_536, 1_272);
        assert_refused(1, 4_000);
        assert!(publication_reservation_lifetime_ms(1, 1).is_ok());
    }
}
