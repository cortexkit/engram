use super::*;
use std::time::Duration;

const MINUTE: u64 = 60_000;

impl CloudRestorePin {
    /// Check what the coordinator's pin names without refreshing or replacing it.
    /// The coordinator is responsible for making sure it is live on the Worker.
    pub(crate) fn matches_generation(
        &self,
        target: &CloudTarget,
        account_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
    ) -> bool {
        self.account_id == account_id
            && self.device == device
            && self.rank == rank
            && self
                .released
                .target
                .as_ref()
                .is_some_and(|pinned| pinned.base_url == target.base_url)
    }

    pub(crate) fn id_for_test(&self) -> [u8; 16] {
        self.pin_id
    }
}

/// The monotonic clock may stand still during sleep, and a person or a time
/// server may set the wall clock back. Either of them alone has to be enough.
#[test]
fn a_restore_pin_is_renewed_when_one_of_the_clocks_says_so() {
    let start = PinRenewal::now();
    let after = |wall_ms: i64, monotonic: u64| PinRenewal {
        wall_ms: start.wall_ms.saturating_add_signed(wall_ms),
        monotonic: start.monotonic + Duration::from_millis(monotonic),
    };
    let due = |now| restore_pin_renew_due(Some(start), now);
    let interval = RESTORE_PIN_RENEW_AFTER_MS;
    assert!(due(after(120 * MINUTE as i64, MINUTE)), "it slept");
    assert!(due(after(-60 * MINUTE as i64, interval)), "set back");
    assert!(!due(after(interval as i64 - 1, interval - 1)));
    assert!(restore_pin_renew_due(None, start));
}

/// A pin that ran out is set again under the same ID, because the requests that
/// read the backup name it. If the cloud refuses that, reading has to stop.
#[test]
fn a_restore_pin_that_ran_out_is_set_again_under_its_id() {
    let refusal = |status, code: &str| json_step(status, serde_json::json!({"code": code}));
    for (ran_out, admitted) in [
        (refusal(409, "pin_expired_renew_refused"), true),
        (refusal(404, "pin"), true),
        (refusal(409, "pin_expired_renew_refused"), false),
    ] {
        let again = if admitted {
            json_step(200, serde_json::json!({}))
        } else {
            refusal(409, "generation_not_restorable")
        };
        let (target, server) = scripted_server(vec![ran_out, again]);
        with_cached_worker_token(&target);
        let pin = CloudRestorePin::unset(target, [2; 16], [5; 16], 7);
        let answer = pin.ensure_valid();
        if admitted {
            answer.unwrap();
            // It is fresh now, so this asks nothing.
            pin.ensure_valid().unwrap();
        } else {
            let Err(CloudError::Rejected(409, body)) = &answer else {
                panic!("the pin is gone: {answer:?}");
            };
            assert!(body.contains("generation_not_restorable"), "{body}");
        }
        let seen = server.join().unwrap();
        let requests: Vec<serde_json::Value> = seen
            .iter()
            .map(|(_, _, body)| serde_json::from_slice(body).unwrap())
            .collect();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["operation"], "pin_renew");
        assert_eq!(requests[1]["operation"], "pin_set");
        assert_eq!(requests[1]["pin_id"], requests[0]["pin_id"]);
        assert_eq!(requests[1]["rank"], 7);
    }
}

/// Any other refusal of a renewal is final.
#[test]
fn a_restore_pin_is_not_set_again_after_another_refusal() {
    let (target, server) = scripted_server(vec![json_step(
        409,
        serde_json::json!({"code": "pin_bound_differently"}),
    )]);
    with_cached_worker_token(&target);
    let pin = CloudRestorePin::unset(target, [2; 16], [5; 16], 7);
    assert!(pin.ensure_valid().is_err());
    assert_eq!(server.join().unwrap().len(), 1);
}
