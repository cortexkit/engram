mod dial;
pub(crate) mod nats;

use std::sync::Arc;

use futures_util::StreamExt;

use super::{
    memory::{Fault, Gate, MemoryHubObjects, Operation},
    *,
};

pub(crate) const SENDER: [u8; 16] = [0xa1; 16];
pub(crate) const RECEIVER: [u8; 16] = [0xb2; 16];

/// A file of a move whose sealed key consists of `attempt`.
pub(crate) fn object(attempt: u8) -> ObjectRef {
    let mut key = [attempt; 81];
    key[0] = 1;
    let identity = CutIdentity {
        author_box: SENDER,
        cut_id: [0xc3; 16],
        receiver_box: RECEIVER,
    };
    let key = SealedKey::from_bytes(&key).unwrap();
    ObjectRef::new(&identity, &key, ObjectIndex::Stream(0))
}

pub(crate) async fn write(
    hub: &dyn HubObjects,
    object: &ObjectRef,
    chunks: &[Vec<u8>],
) -> ObjectMeta {
    let mut recorded = None;
    let mut writer = ObjectWriter::begin(hub, object.clone(), |object| {
        recorded = Some(object.clone());
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(recorded.as_ref(), Some(object));
    for chunk in chunks {
        writer.write_chunk(chunk.clone()).await.unwrap();
    }
    writer.finish().await.unwrap()
}

#[test]
fn an_object_name_round_trips_and_other_names_do_not_parse() {
    let object = object(7);
    let name = object.to_string();
    let id = &name[66..];
    let (sender, receiver) = ("a1".repeat(16), "b2".repeat(16));
    assert_eq!(id.len(), 22);
    assert_eq!(name, format!("{sender}.{receiver}.{id}"));
    assert_eq!(ObjectRef::parse(&name), Some(object));
    assert!(ObjectRef::parse(&format!("{sender}.{receiver}.-_{}", "x".repeat(20))).is_some());
    for other in [
        format!("{sender}/0"),
        format!("{sender}/manifest"),
        format!("{sender}.{receiver}"),
        format!("{name}.more"),
        format!("{sender}.{receiver}.{}", "x".repeat(21)),
        format!("{sender}.{receiver}.{}>", "x".repeat(21)),
        format!("{}.{receiver}.{id}", "A1".repeat(16)),
        format!("{sender}.*.{id}"),
    ] {
        assert_eq!(ObjectRef::parse(&other), None, "{other}");
    }
}

#[test]
fn a_refused_record_never_dispatches_any_publish() {
    let hub = MemoryHubObjects::default();
    let writer = ObjectWriter::begin(&hub, object(1), |recorded| {
        assert_eq!(*recorded, object(1));
        Err("abort requested")
    });
    assert_eq!(writer.err(), Some("abort requested"));
    assert!(hub.calls().is_empty());
}

#[tokio::test]
async fn a_release_removes_only_its_own_object() {
    let hub = MemoryHubObjects::default();
    write(&hub, &object(1), &[vec![7]]).await;
    write(&hub, &object(2), &[vec![12]]).await;
    assert_eq!(
        hub.calls(),
        [
            Operation::Chunk,
            Operation::Meta,
            Operation::Chunk,
            Operation::Meta
        ]
    );
    // The second release stands for the other computer of the same move.
    for _ in 0..2 {
        assert_eq!(hub.release(&object(1)).await, Ok(ReleaseAnswer::Released));
    }
    assert!(!hub.has_chunks(&object(1)));
    assert_eq!(hub.info(&object(1)).await, Err(HubError::NotFound));
    assert!(hub.has_chunks(&object(2)));
    assert!(hub.info(&object(2)).await.is_ok());
}

#[tokio::test]
async fn can_block_chunk_publish_and_fetch_before_their_effect() {
    let hub = MemoryHubObjects::default();
    let gate = Arc::new(Gate::default());
    hub.inject(Operation::Chunk, Fault::Block(gate.clone()));
    let other = hub.clone();
    let writer = tokio::spawn(async move { write(&other, &object(1), &[vec![7, 9]]).await });
    gate.entered().await;
    assert_eq!(hub.info(&object(1)).await, Err(HubError::NotFound));
    assert_eq!(hub.stream_info().await.unwrap().bytes_used, 0);
    gate.release();
    writer.await.unwrap();

    let gate = Arc::new(Gate::default());
    hub.inject(Operation::Get, Fault::Block(gate.clone()));
    let other = hub.clone();
    let fetch = tokio::spawn(async move { other.get(&object(1)).await });
    gate.entered().await;
    assert!(!fetch.is_finished());
    gate.release();
    let mut read = fetch.await.unwrap().unwrap();
    assert_eq!(read.chunks.next().await.unwrap().unwrap(), [7, 9]);
    assert!(read.chunks.next().await.is_none());
}

#[tokio::test]
async fn delayed_chunk_can_land_after_a_release() {
    let hub = MemoryHubObjects::default();
    let gate = Arc::new(Gate::default());
    hub.inject(Operation::Chunk, Fault::DelayEffect(gate.clone()));
    let mut writer = ObjectWriter::begin(&hub, object(1), |_| Ok::<_, ()>(())).unwrap();
    assert_eq!(
        writer.write_chunk(vec![7]).await,
        Err(HubError::Unavailable)
    );
    assert_eq!(writer.finish().await, Err(HubError::VerifyFailed));
    gate.entered().await;
    hub.release(&object(1)).await.unwrap();
    assert!(!hub.has_chunks(&object(1)));
    gate.release();
    gate.finished().await;
    assert!(hub.has_chunks(&object(1)));
    assert_eq!(hub.info(&object(1)).await, Err(HubError::NotFound));
}

#[tokio::test]
async fn a_release_with_a_lost_answer_can_be_repeated() {
    let hub = MemoryHubObjects::default();
    let meta = write(&hub, &object(1), &[vec![7]]).await;
    let gate = Arc::new(Gate::default());
    hub.inject(Operation::Release, Fault::DelayEffect(gate.clone()));
    assert_eq!(hub.release(&object(1)).await, Err(HubError::Unavailable));
    assert_eq!(hub.info(&object(1)).await.unwrap(), meta);
    assert_eq!(hub.release(&object(1)).await, Ok(ReleaseAnswer::Released));
    gate.release();
    gate.finished().await;
    assert!(hub.is_empty());
}

#[test]
fn only_a_clear_answer_ends_a_release() {
    use super::nats::check_release_answer;

    assert_eq!(
        check_release_answer(br#"{"released":true,"later":1}"#),
        Ok(ReleaseAnswer::Released)
    );
    assert_eq!(
        check_release_answer(br#"{"error":{"code":"invalid_release","message":"no"}}"#),
        Ok(ReleaseAnswer::Invalid("no".into()))
    );
    for answer in [
        &br#"{"error":{"code":"release_failed","message":"later"}}"#[..],
        br#"{"error":{"code":"something_new"}}"#,
        br#"{"released":true,"error":{"code":"invalid_release"}}"#,
        br#"{"released":false}"#,
        b"{}",
        b"not json",
        b"",
    ] {
        assert_eq!(check_release_answer(answer), Err(HubError::Unavailable));
    }
}

#[test]
fn descriptions_accept_unknown_members_and_keep_their_limits() {
    use super::nats::check_description;

    let describe = |chunks: u64, size: u64, sha256: &str| {
        serde_json::to_vec(
            &serde_json::json!({"chunks":chunks,"sha256":sha256,"size":size,"later":true}),
        )
        .unwrap()
    };
    let sha256 = "0f".repeat(32);
    let frame = FRAME_WIRE_LEN as u64;
    assert_eq!(
        check_description(&describe(2, frame + 1, &sha256)),
        Ok(ObjectMeta {
            chunks: 2,
            size: frame + 1,
            sha256: [0x0f; 32]
        })
    );
    for invalid in [
        describe(1, frame + 1, &sha256),
        describe(2, 1, &sha256),
        describe(32_769, 4 << 30, &sha256),
        describe(16_384, (4 << 30) + 1, &sha256),
        describe(1, 1, &"0F".repeat(32)),
        describe(1, 1, "0f"),
        br#"{"chunks":1,"size":1}"#.to_vec(),
        b"not json".to_vec(),
    ] {
        assert_eq!(check_description(&invalid), Err(HubError::VerifyFailed));
    }
}

#[tokio::test]
async fn malformed_metadata_is_distinct_from_missing_and_failed_calls() {
    let hub = MemoryHubObjects::default();
    let object = object(1);
    hub.inject(Operation::Info, Fault::Fail(HubError::Unavailable));
    assert_eq!(hub.info(&object).await, Err(HubError::Unavailable));
    assert_eq!(hub.info(&object).await, Err(HubError::NotFound));
    hub.set_malformed_meta(object.clone());
    assert_eq!(hub.info(&object).await, Err(HubError::VerifyFailed));
    assert_eq!(hub.get(&object).await.err(), Some(HubError::VerifyFailed));
}
