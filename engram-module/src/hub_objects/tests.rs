mod dial;
pub(crate) mod nats;

use std::sync::Arc;

use futures_util::StreamExt;

use super::{
    memory::{Fault, Gate, MemoryHubObjects, Operation},
    *,
};

const NAME: &str = "f0111122223333444455556666777700/0";

async fn write(hub: &dyn HubObjects, name: &str, chunks: &[Vec<u8>]) -> ObjectMeta {
    let mut recorded = None;
    let mut writer = ObjectWriter::begin(hub, name.into(), |name_saved, token| {
        assert_eq!(name_saved, name);
        recorded = Some(token.clone());
        Ok::<_, ()>(())
    })
    .unwrap();
    for chunk in chunks {
        writer.write_chunk(chunk.clone()).await.unwrap();
    }
    let meta = writer.finish().await.unwrap();
    assert_eq!(recorded, Some(meta.token.clone()));
    meta
}

#[test]
fn a_refused_token_record_never_dispatches_any_publish() {
    let hub = MemoryHubObjects::default();
    let writer = ObjectWriter::begin(&hub, NAME.into(), |_, token| {
        assert_eq!(ChunkToken::parse(token.as_str()).unwrap(), *token);
        Err("abort requested")
    });
    assert_eq!(writer.err(), Some("abort requested"));
    assert!(hub.calls().is_empty());
}

#[tokio::test]
async fn fresh_recorded_tokens_isolate_object_chunks() {
    let hub = MemoryHubObjects::default();
    let first = write(&hub, NAME, &[vec![7]]).await;
    let second = write(&hub, "other", &[vec![12]]).await;
    assert_ne!(first.token, second.token);
    assert_eq!(
        hub.calls(),
        [
            Operation::Chunk,
            Operation::Meta,
            Operation::Chunk,
            Operation::Meta
        ]
    );
    hub.purge_chunks(&first.token).await.unwrap();
    assert!(!hub.has_chunks(&first.token));
    assert!(hub.has_chunks(&second.token));
}

#[tokio::test]
async fn can_block_chunk_publish_and_fetch_before_their_effect() {
    let hub = MemoryHubObjects::default();
    let gate = Arc::new(Gate::default());
    hub.inject(Operation::Chunk, Fault::Block(gate.clone()));
    let other = hub.clone();
    let writer = tokio::spawn(async move { write(&other, NAME, &[vec![7, 9]]).await });
    gate.entered().await;
    assert_eq!(hub.info(NAME).await, Err(HubError::NotFound));
    assert_eq!(hub.stream_info().await.unwrap().bytes_used, 0);
    gate.release();
    writer.await.unwrap();

    let gate = Arc::new(Gate::default());
    hub.inject(Operation::Get, Fault::Block(gate.clone()));
    let other = hub.clone();
    let fetch = tokio::spawn(async move { other.get(NAME).await });
    gate.entered().await;
    assert!(!fetch.is_finished());
    gate.release();
    let mut object = fetch.await.unwrap().unwrap();
    assert_eq!(object.chunks.next().await.unwrap().unwrap(), [7, 9]);
    assert!(object.chunks.next().await.is_none());
}

#[tokio::test]
async fn delayed_chunk_can_land_after_cleanup_retries_its_purge() {
    let hub = MemoryHubObjects::default();
    let gate = Arc::new(Gate::default());
    hub.inject(Operation::Chunk, Fault::DelayEffect(gate.clone()));
    let mut recorded = None;
    let mut writer = ObjectWriter::begin(&hub, NAME.into(), |_, token| {
        recorded = Some(token.clone());
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(
        writer.write_chunk(vec![7]).await,
        Err(HubError::Unavailable)
    );
    assert_eq!(writer.finish().await, Err(HubError::VerifyFailed));
    gate.entered().await;
    let token = recorded.unwrap();
    hub.purge_chunks(&token).await.unwrap();
    assert!(!hub.has_chunks(&token));
    gate.release();
    gate.finished().await;
    assert!(hub.has_chunks(&token));
    assert_eq!(hub.info(NAME).await, Err(HubError::NotFound));
}

#[tokio::test]
async fn delayed_delete_and_disconnect_after_tombstone_are_distinct_faults() {
    let hub = MemoryHubObjects::default();
    let meta = write(&hub, NAME, &[vec![7]]).await;
    let gate = Arc::new(Gate::default());
    hub.inject(Operation::Tombstone, Fault::DelayEffect(gate.clone()));
    assert_eq!(
        hub.delete(NAME, &meta.token).await,
        Err(HubError::Unavailable)
    );
    assert_eq!(hub.info(NAME).await.unwrap(), meta);
    hub.inject(Operation::DeletePurge, Fault::Fail(HubError::Unavailable));
    assert_eq!(
        hub.delete(NAME, &meta.token).await,
        Err(HubError::Unavailable)
    );
    assert_eq!(hub.info(NAME).await, Err(HubError::NotFound));
    assert!(hub.has_chunks(&meta.token));
    gate.release();
    gate.finished().await;
    assert_eq!(hub.delete(NAME, &meta.token).await, Err(HubError::NotFound));
    assert!(!hub.has_chunks(&meta.token));
}

#[tokio::test]
async fn retry_delete_finishes_purge_after_tombstone_in_memory() {
    let hub = MemoryHubObjects::default();
    let meta = write(&hub, NAME, &[vec![7]]).await;
    hub.inject(Operation::DeletePurge, Fault::Fail(HubError::Unavailable));
    assert_eq!(
        hub.delete(NAME, &meta.token).await,
        Err(HubError::Unavailable)
    );
    assert_eq!(hub.info(NAME).await, Err(HubError::NotFound));
    assert!(hub.has_chunks(&meta.token));

    assert_eq!(hub.delete(NAME, &meta.token).await, Err(HubError::NotFound));
    assert!(!hub.has_chunks(&meta.token));
}

#[tokio::test]
async fn malformed_metadata_is_distinct_from_missing_and_failed_calls() {
    let hub = MemoryHubObjects::default();
    hub.inject(Operation::Info, Fault::Fail(HubError::Unavailable));
    assert_eq!(hub.info(NAME).await, Err(HubError::Unavailable));
    assert_eq!(hub.info(NAME).await, Err(HubError::NotFound));
    hub.set_malformed_meta(NAME);
    assert_eq!(hub.info(NAME).await, Err(HubError::VerifyFailed));
    assert_eq!(hub.get(NAME).await.err(), Some(HubError::VerifyFailed));
}
