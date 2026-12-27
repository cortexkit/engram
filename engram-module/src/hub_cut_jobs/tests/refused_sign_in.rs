//! A move from a computer that the cloud doesn't let sign in. The older part of
//! a long conversation is only there.

use super::{ended_backup::long_conversation, *};
use crate::{enrollment::tests::test_cloud::TestCloud, test_support};

type Answer = (u16, &'static str);

/// Answers after which the same sign-in can work later.
pub(in crate::hub_cut_jobs) const FOR_NOW: [Answer; 4] = [
    (500, "account not found"),
    (503, "try later"),
    (403, "forbidden by a server in between"),
    (403, r#"{"code":"account_not_active"}"#),
];

pub(in crate::hub_cut_jobs) const REMOVED: Answer = (403, r#"{"code":"device_not_enrolled"}"#);

/// Answers for good, with a part of what the person reads then and the detail
/// for the log.
pub(in crate::hub_cut_jobs) const FOR_GOOD: [(Answer, &str, bool); 3] = [
    (REMOVED, "Let this computer back into the backup", true),
    (
        (403, r#"{"code":"account_deleted"}"#),
        "only in the cloud backup, and that has ended",
        false,
    ),
    (
        (404, "account not found"),
        "only in the cloud backup, and that has ended",
        false,
    ),
];

/// A computer with a cloud backup, and the cloud, which gives every request the
/// same answer.
pub(in crate::hub_cut_jobs) fn computer(
    answer: Answer,
) -> (crate::session::TestDirectory, Arc<EngramState>, TestCloud) {
    let (dir, state) = test_support::ceremony_test_state();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    let cloud = TestCloud::start(Vec::new(), None);
    state.settings.test_cloud_url(&cloud.url);
    say(&cloud, answer);
    (crate::session::TestDirectory(dir), Arc::new(state), cloud)
}

pub(in crate::hub_cut_jobs) fn say(cloud: &TestCloud, answer: Answer) {
    cloud.state.lock().unwrap().answer_all = Some(answer);
}

/// Try the upload now, whatever delay an earlier attempt set.
async fn upload_now(state: &Arc<EngramState>, access: &FixtureHub) -> Value {
    let store = state.store.as_ref().unwrap();
    state.hub_cuts.retry_upload_now(ID);
    let mut driver = Driver {
        source_state: Some(Arc::clone(state)),
        ..Driver::default()
    };
    driver
        .uploads(store, access, &state.hub_cuts)
        .await
        .unwrap();
    source_status(store, ID).unwrap()
}

#[tokio::test]
async fn a_move_ends_only_when_the_cloud_refuses_this_computer_for_good() {
    let _kdf = test_support::kdf();
    for (answer, sentence, removed) in FOR_GOOD {
        let (_dir, state, cloud) = computer(FOR_NOW[0]);
        let store = state.store.as_ref().unwrap();
        let access = FixtureHub::default();
        let item = long_conversation(store);
        seal(&state, ID, &[item]).unwrap();
        for unavailable in FOR_NOW {
            say(&cloud, unavailable);
            let status = upload_now(&state, &access).await;
            assert_eq!(status["state"], "pending", "{unavailable:?}: {status}");
            assert_eq!(status["upload"]["detail"], "source read", "{status}");
        }

        say(&cloud, answer);
        let status = upload_now(&state, &access).await;
        assert_eq!(status["state"], "failed", "{answer:?}: {status}");
        let failure = &status["failure"];
        assert_eq!(failure["code"], "cut_history_lost", "{status}");
        let message = failure["message"].as_str().unwrap();
        assert!(message.contains(sentence), "{message}");
        let detail = if removed {
            "not in the backup"
        } else {
            "source read"
        };
        assert_eq!(failure["detail"], detail, "{status}");
        // Agents and Projects reads all of this from `upload`.
        for (key, member) in failure.as_object().unwrap() {
            assert_eq!(&status["upload"][key], member, "{key}: {status}");
        }
        assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
        release_objects(store, &access).await.unwrap();
        assert!(access.objects.is_empty());
    }
}

/// The sign-in from before the removal still works for a while, and only the
/// reads fail.
#[tokio::test]
async fn a_known_refusal_also_ends_a_move_whose_read_gets_no_answer() {
    use crate::{cloud::CloudError, enrollment::membership::Membership};

    let _kdf = test_support::kdf();
    let (_dir, state, _cloud) = computer(FOR_NOW[0]);
    let access = FixtureHub::default();
    let item = long_conversation(state.store.as_ref().unwrap());
    seal(&state, ID, &[item]).unwrap();
    assert_eq!(upload_now(&state, &access).await["state"], "pending");
    let device = state.enrollment().unwrap().device_pseudonym;
    let membership: &Membership = &state.membership;
    let removed = CloudError::Rejected(REMOVED.0, REMOVED.1.into());
    membership.observe(device, Some(&removed));
    let status = upload_now(&state, &access).await;
    assert_eq!(status["failure"]["detail"], "not in the backup", "{status}");
}

#[tokio::test]
async fn a_removed_computer_gives_away_a_conversation_that_is_complete_here() {
    let _kdf = test_support::kdf();
    let (_dir, state, cloud) = computer(REMOVED);
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
    assert_eq!(upload_now(&state, &access).await["state"], "sealed");
    assert!(cloud.state.lock().unwrap().requests.is_empty());
}
