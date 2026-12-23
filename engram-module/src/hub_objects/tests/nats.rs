mod fixture;
mod jwt;

pub(crate) use fixture::{Federation, HubRules};

use std::time::Duration;

use async_nats::jetstream::{
    self,
    stream::{Config, DiscardPolicy, StorageType, Stream},
};

use super::super::nats::NatsHubObjects;
use super::{write, *};
const PACK: &str = "commons-federation-76ed125e";

async fn launch() -> (Federation, NatsHubObjects, Stream) {
    let federation = Federation::launch().await;
    let stream = create_ready_stream(&federation, cuts_config(HubRules::SendersWrite)).await;
    let hub = federation.hub(SENDER).await;
    (federation, hub, stream)
}

pub(crate) fn cuts_config(rules: HubRules) -> Config {
    let golden = crate::hub_test_vectors::json(PACK, "hub.json");
    assert_eq!(golden["domain"], "hub");
    let spec = &golden["streams"]["cuts"];
    assert_eq!(spec["storage"], "file");
    assert_eq!(spec["discard"], "new");
    Config {
        name: spec["name"].as_str().unwrap().to_owned(),
        subjects: serde_json::from_value(spec["subjects"].clone()).unwrap(),
        max_bytes: spec["max_bytes"].as_i64().unwrap(),
        max_age: Duration::from_secs(spec["max_age_seconds"].as_u64().unwrap()),
        discard: DiscardPolicy::New,
        storage: StorageType::File,
        allow_rollup: match rules {
            HubRules::Pinned => spec["allow_rollup_hdrs"].as_bool().unwrap(),
            HubRules::SendersWrite => false,
        },
        allow_direct: spec["allow_direct"].as_bool().unwrap(),
        deny_delete: spec["deny_delete"].as_bool().unwrap(),
        ..Default::default()
    }
}

pub(crate) async fn create_ready_stream(federation: &Federation, config: Config) -> Stream {
    let stream = federation.admin.create_stream(config).await.unwrap();
    let (client, _) = federation.engram(SENDER).await;
    let leaf = jetstream::with_domain(client, "hub");
    let subject = subject("C", &object(0));
    // The stream's new chunk interest must reach the restricted leaf before
    // the first product publish. An API reply alone doesn't prove that.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let probe = async { leaf.publish(subject.clone(), vec![0].into()).await?.await };
            if matches!(
                tokio::time::timeout(Duration::from_millis(250), probe).await,
                Ok(Ok(_))
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("OBJ_cuts chunk publish did not receive an ack through the restricted leaf");
    assert!(stream.purge().filter(subject).await.unwrap().success);
    stream
}

fn subject(kind: &str, object: &ObjectRef) -> String {
    format!("$O.cuts.{kind}.{object}")
}

pub(crate) async fn message_count(stream: &Stream) -> u64 {
    stream.get_info().await.unwrap().state.messages
}

/// The number of chunks and descriptions the stream holds for one object.
pub(crate) async fn object_messages(stream: &Stream, object: &ObjectRef) -> [usize; 2] {
    let mut counts = [0; 2];
    for (count, kind) in counts.iter_mut().zip(["C", "M"]) {
        let mut info = stream
            .info_with_subjects(subject(kind, object))
            .await
            .unwrap();
        while let Some(entry) = info.next().await {
            *count += entry.unwrap().1;
        }
    }
    counts
}

async fn read_all(hub: &NatsHubObjects, object: &ObjectRef) -> Vec<u8> {
    let mut chunks = hub.get(object).await.unwrap().chunks;
    let mut read = Vec::new();
    while let Some(chunk) = chunks.next().await {
        read.extend(chunk.unwrap());
    }
    read
}

#[tokio::test]
async fn the_receiver_reads_and_releases_what_the_sender_wrote() {
    let (federation, sender, stream) = launch().await;
    let receiver = federation.hub(RECEIVER).await;
    let object = object(1);
    let chunk: Vec<_> = (0..FRAME_WIRE_LEN).map(|i| (i % 251) as u8).collect();
    let tail = vec![0, 255, 123, 12];
    let expected = [chunk.as_slice(), tail.as_slice()].concat();
    let meta = write(&sender, &object, &[chunk, tail]).await;

    let description = stream
        .get_last_raw_message_by_subject(&subject("M", &object))
        .await
        .unwrap();
    assert!(description.headers.is_empty());
    assert_eq!(
        description.payload,
        format!(
            r#"{{"chunks":2,"sha256":"{:x}","size":524292}}"#,
            Sha256::digest(&expected)
        )
    );
    assert_eq!(object_messages(&stream, &object).await, [2, 1]);
    assert_eq!(message_count(&stream).await, 3);
    assert_eq!(receiver.info(&object).await.unwrap(), meta);
    assert_eq!(read_all(&receiver, &object).await, expected);
    assert_eq!(
        receiver.stream_info().await.unwrap().max_bytes,
        crate::hub_cut_jobs::CUTS_STORE_CAP_BYTES as i64
    );

    for hub in [&receiver, &sender] {
        assert_eq!(hub.release(&object).await, Ok(ReleaseAnswer::Released));
        assert_eq!(message_count(&stream).await, 0);
    }
    assert_eq!(receiver.info(&object).await, Err(HubError::NotFound));
    assert_eq!(receiver.get(&object).await.err(), Some(HubError::NotFound));
}

#[tokio::test]
async fn a_repeated_description_changes_nothing_and_goes_with_the_release() {
    let (federation, hub, stream) = launch().await;
    let object = object(1);
    let meta = write(&hub, &object, &[vec![12, 34]]).await;
    let description = stream
        .get_last_raw_message_by_subject(&subject("M", &object))
        .await
        .unwrap();
    describe(&federation, &object, description.payload.to_vec()).await;
    assert_eq!(object_messages(&stream, &object).await, [1, 2]);
    assert_eq!(hub.info(&object).await.unwrap(), meta);
    assert_eq!(read_all(&hub, &object).await, [12, 34]);
    assert_eq!(hub.release(&object).await, Ok(ReleaseAnswer::Released));
    assert_eq!(message_count(&stream).await, 0);
}

async fn describe(federation: &Federation, object: &ObjectRef, payload: Vec<u8>) {
    federation
        .admin
        .publish(subject("M", object), payload.into())
        .await
        .unwrap()
        .await
        .unwrap();
}

#[tokio::test]
async fn a_release_leaves_the_other_files_of_the_stream_alone() {
    let (_federation, hub, stream) = launch().await;
    let neighbour = write(&hub, &object(2), &[vec![2]]).await;
    write(&hub, &object(1), &[vec![1]]).await;
    // An upload that stopped has chunks without a description.
    let mut partial = ObjectWriter::begin(&hub, object(3), |_| Ok::<_, ()>(())).unwrap();
    partial.write_chunk(vec![3]).await.unwrap();
    drop(partial);
    assert_eq!(object_messages(&stream, &object(3)).await, [1, 0]);

    for released in [1, 3] {
        assert_eq!(
            hub.release(&object(released)).await,
            Ok(ReleaseAnswer::Released)
        );
        assert_eq!(object_messages(&stream, &object(released)).await, [0, 0]);
    }
    assert_eq!(message_count(&stream).await, 2);
    assert_eq!(hub.info(&object(2)).await.unwrap(), neighbour);
    assert_eq!(read_all(&hub, &object(2)).await, [2]);
}

#[tokio::test]
async fn an_unanswered_release_waits_only_for_its_deadline() {
    // The pinned permissions refuse the request, so no reply ever comes.
    let federation = Federation::launch_pinned(1024 * 1024).await;
    let stream = create_ready_stream(&federation, cuts_config(HubRules::Pinned)).await;
    let hub = federation.hub(SENDER).await;
    write(&hub, &object(1), &[vec![1]]).await;
    let started = std::time::Instant::now();
    assert_eq!(hub.release(&object(1)).await, Err(HubError::Unavailable));
    let waited = started.elapsed();
    assert!(
        waited >= RELEASE_DEADLINE - Duration::from_secs(1),
        "{waited:?}"
    );
    assert!(
        waited < RELEASE_DEADLINE + Duration::from_secs(5),
        "{waited:?}"
    );
    assert_eq!(message_count(&stream).await, 2);
}

#[tokio::test]
async fn stream_discard_new_is_a_typed_storage_refusal() {
    let federation = Federation::launch().await;
    let mut cfg = cuts_config(HubRules::SendersWrite);
    cfg.max_bytes = 1024;
    create_ready_stream(&federation, cfg).await;
    let hub = federation.hub(SENDER).await;
    let mut writer = ObjectWriter::begin(&hub, object(1), |_| Ok::<_, ()>(())).unwrap();
    assert_eq!(
        writer.write_chunk(vec![42; 1024]).await,
        Err(HubError::StorageRefused)
    );
}

#[tokio::test]
async fn invalid_descriptions_and_short_reads_fail_verification() {
    let (federation, hub, stream) = launch().await;
    let object = object(1);
    write(&hub, &object, &[vec![12, 34]]).await;
    let original = stream
        .get_last_raw_message_by_subject(&subject("M", &object))
        .await
        .unwrap()
        .payload
        .to_vec();

    describe(&federation, &object, b"not a description".to_vec()).await;
    assert_eq!(hub.get(&object).await.err(), Some(HubError::VerifyFailed));

    let wrong_digest = format!(r#"{{"chunks":1,"sha256":"{}","size":2}}"#, "00".repeat(32));
    describe(&federation, &object, wrong_digest.into_bytes()).await;
    let mut chunks = hub.get(&object).await.unwrap().chunks;
    assert_eq!(chunks.next().await, Some(Err(HubError::VerifyFailed)));

    describe(&federation, &object, original).await;
    assert_eq!(read_all(&hub, &object).await, [12, 34]);
    let chunks = subject("C", &object);
    assert!(stream.purge().filter(chunks).await.unwrap().success);
    let mut short = hub.get(&object).await.unwrap().chunks;
    assert_eq!(short.next().await, Some(Err(HubError::VerifyFailed)));
}

#[tokio::test]
async fn a_large_object_download_requests_only_one_chunk_per_poll() {
    use std::sync::atomic::Ordering;

    let (federation, _, mut stream) = launch().await;
    let (client, _) = federation.engram(SENDER).await;
    let hub = NatsHubObjects::direct(client.clone(), SENDER);
    let object = object(1);
    let mut writer = ObjectWriter::begin(&hub, object.clone(), |_| Ok::<(), ()>(())).unwrap();
    const CHUNKS: u8 = 16;
    for index in 0..CHUNKS {
        writer
            .write_chunk(vec![index; FRAME_WIRE_LEN])
            .await
            .unwrap();
    }
    writer.finish().await.unwrap();
    let mut reader = hub.get(&object).await.unwrap().chunks;
    let stats = client.statistics();
    let baseline = stats.in_bytes.load(Ordering::Relaxed);
    for index in 0..CHUNKS {
        let chunk = reader.next().await.unwrap().unwrap();
        assert_eq!(chunk.len(), FRAME_WIRE_LEN);
        assert!(chunk.iter().all(|&value| value == index));
        if index == 0 {
            // Give any unsolicited traffic time to reach the client while the
            // caller holds the first frame and does not poll the download.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(stream.info().await.unwrap().state.consumer_count, 0);
        }
        let received = stats.in_bytes.load(Ordering::Relaxed) - baseline;
        let frames = u64::from(index + 1);
        assert!(
            (frames * FRAME_WIRE_LEN as u64..=frames * (FRAME_WIRE_LEN as u64 + 1024))
                .contains(&received)
        );
    }
    assert!(reader.next().await.is_none());
}
