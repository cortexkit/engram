use super::*;
use crate::{control_flags, handle_frame, test_support::bind_operator, EngramState, READY_CORR};
use serde_json::json;
use subc_protocol::{
    session::{ModuleControlRequest, ModuleControlResponse},
    ErrorBody, Flags, Frame, FrameType, FLAG_SUBSCRIPTION,
};
use tokio::{sync::mpsc, time::timeout};

const STATUS: &[u8] = br#"{"method":"backup.status","params":{}}"#;
const OVERVIEW_WATCH: &[u8] = br#"{"method":"backup.overview_watch","params":{}}"#;
const EPOCH: u32 = 3;
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

fn state(bytes: usize) -> Arc<EngramState> {
    Arc::new(EngramState {
        request_budget: RequestBudget::new(bytes),
        ..Default::default()
    })
}

fn request(channel: u16, corr: u64, body: &[u8]) -> Frame {
    Frame::build(
        FrameType::Request,
        control_flags(),
        channel,
        EPOCH,
        corr,
        body.to_vec(),
    )
    .unwrap()
}

fn assert_refusal(reply: Frame, channel: u16, corr: u64, code: &str) {
    assert_eq!(reply.header.ty, FrameType::Error);
    assert_eq!(
        (reply.header.channel, reply.header.epoch, reply.header.corr),
        (channel, EPOCH, corr)
    );
    let error = serde_json::from_slice::<ErrorBody>(&reply.body).unwrap();
    assert_eq!(error.code, code);
    if code == "unavailable" {
        assert_eq!(error.detail, Some(json!({"retryable": true})));
    }
}

async fn next(rx: &mut mpsc::Receiver<Frame>) -> Frame {
    timeout(DEADLINE, rx.recv()).await.unwrap().unwrap()
}

#[test]
fn exact_limit_includes_a_header_even_for_an_empty_body() {
    let budget = RequestBudget::new(128);
    assert!(budget.try_admit(108).is_none());
    let exact = budget.try_admit(107).unwrap();
    assert!(budget.try_admit(0).is_none());
    drop(exact);
    let empty = budget.try_admit(0).unwrap();
    assert!(budget.try_admit(87).is_none());
    assert!(budget.try_admit(86).is_some());
    drop(empty);
    assert!(budget.try_admit(107).is_some());
}

#[tokio::test]
async fn route_requests_share_one_budget_and_refuse_before_parsing() {
    let state = state(4 * (21 + STATUS.len()));
    let (writer, mut rx) = mpsc::channel(16);
    for channel in 1..=6 {
        bind_operator(&state, channel, EPOCH);
    }

    // The current-thread runtime won't start the handlers until this test yields.
    for channel in 1..=4 {
        handle_frame(
            request(channel, u64::from(channel), STATUS),
            &writer,
            &state,
        )
        .await
        .unwrap();
    }
    assert!(rx.try_recv().is_err());
    handle_frame(request(5, 5, STATUS), &writer, &state)
        .await
        .unwrap();
    assert_refusal(
        rx.try_recv().expect("over-budget reply must be queued"),
        5,
        5,
        "unavailable",
    );
    handle_frame(request(6, 6, b"not JSON"), &writer, &state)
        .await
        .unwrap();
    assert_refusal(rx.try_recv().unwrap(), 6, 6, "unavailable");
    handle_frame(request(7, 7, STATUS), &writer, &state)
        .await
        .unwrap();
    assert_refusal(rx.try_recv().unwrap(), 7, 7, "caller_forbidden");

    let mut replies = Vec::new();
    for _ in 1..=4 {
        let reply = next(&mut rx).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        replies.push(reply.header.channel);
    }
    replies.sort_unstable();
    assert_eq!(replies, [1, 2, 3, 4]);

    handle_frame(request(5, 8, STATUS), &writer, &state)
        .await
        .unwrap();
    let reply = next(&mut rx).await;
    assert_eq!(
        (reply.header.ty, reply.header.corr),
        (FrameType::Response, 8)
    );
}

#[tokio::test]
async fn cancellation_while_queueing_a_reply_releases_capacity() {
    let bytes = 21 + OVERVIEW_WATCH.len();
    let state = state(bytes);
    bind_operator(&state, 1, EPOCH);
    let (writer, mut rx) = mpsc::channel(1);
    writer.try_send(request(1, 0, b"")).unwrap();

    // Missing subscription flag: dispatch refuses inline, but the reply cannot
    // queue while the writer is full.
    let mut dispatch = Box::pin(handle_frame(request(1, 1, OVERVIEW_WATCH), &writer, &state));
    tokio::select! {
        biased;
        result = &mut dispatch => panic!("the reply queue was full: {result:?}"),
        () = async {} => {},
    }
    assert!(state.request_budget.try_admit(0).is_none());
    drop(dispatch);
    assert!(state
        .request_budget
        .try_admit(OVERVIEW_WATCH.len())
        .is_some());

    rx.try_recv().unwrap();
    handle_frame(request(1, 2, STATUS), &writer, &state)
        .await
        .unwrap();
    let reply = next(&mut rx).await;
    assert_eq!(
        (reply.header.ty, reply.header.corr),
        (FrameType::Response, 2)
    );
}

#[tokio::test]
async fn dropping_a_panicked_request_task_releases_capacity() {
    let budget = RequestBudget::new(21);
    let permit = budget.try_admit(0).unwrap();
    let task = tokio::spawn(async move {
        let _permit = permit;
        panic!("injected panic while processing a request");
    });
    assert!(task.await.unwrap_err().is_panic());
    assert!(budget.try_admit(0).is_some());
}

#[tokio::test]
async fn watch_releases_capacity_and_a_full_budget_does_not_block_control() {
    let state = state(21 + OVERVIEW_WATCH.len());
    bind_operator(&state, 1, EPOCH);
    let (writer, mut rx) = mpsc::channel(8);
    let mut watch = request(1, 1, OVERVIEW_WATCH);
    watch.header.flags = Flags(control_flags().0 | FLAG_SUBSCRIPTION);
    handle_frame(watch, &writer, &state).await.unwrap();
    let notice = next(&mut rx).await;
    assert_eq!(
        (notice.header.ty, notice.header.corr),
        (FrameType::StreamData, 1)
    );
    let full = state
        .request_budget
        .try_admit(OVERVIEW_WATCH.len())
        .unwrap();

    let health = Frame::build(
        FrameType::Request,
        control_flags(),
        0,
        0,
        2,
        serde_json::to_vec(&ModuleControlRequest::HealthCheck {}).unwrap(),
    )
    .unwrap();
    timeout(DEADLINE, handle_frame(health, &writer, &state))
        .await
        .unwrap()
        .unwrap();
    let reply = next(&mut rx).await;
    assert_eq!(
        (reply.header.ty, reply.header.corr),
        (FrameType::Response, 2)
    );
    assert!(matches!(
        serde_json::from_slice::<ModuleControlResponse>(&reply.body).unwrap(),
        ModuleControlResponse::HealthCheck { .. }
    ));

    *state.readiness_refusal.write().unwrap() = Some("earlier refusal".into());
    let ack = Frame::build(
        FrameType::Response,
        control_flags(),
        0,
        0,
        READY_CORR,
        vec![],
    )
    .unwrap();
    timeout(DEADLINE, handle_frame(ack, &writer, &state))
        .await
        .unwrap()
        .unwrap();
    assert!(state.readiness_refusal.read().unwrap().is_none());

    let cancel = Frame::build(FrameType::Cancel, control_flags(), 1, EPOCH, 1, vec![]).unwrap();
    timeout(DEADLINE, handle_frame(cancel, &writer, &state))
        .await
        .unwrap()
        .unwrap();
    let end = next(&mut rx).await;
    assert_eq!((end.header.ty, end.header.corr), (FrameType::StreamEnd, 1));
    drop(full);
}
