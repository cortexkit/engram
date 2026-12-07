mod fixture;
mod jwt;

pub(crate) use fixture::Federation;

use std::time::Duration;

use async_nats::{
    header::NATS_ROLLUP,
    jetstream::{
        self,
        object_store::{GetErrorKind, ObjectInfo},
        stream::{Config, DiscardPolicy, LastRawMessageErrorKind, StorageType},
    },
};
use base64::{engine::general_purpose::URL_SAFE, Engine};
use tokio::io::AsyncReadExt;

use super::super::nats::NatsHubObjects;
use super::{write, *};
const PACK: &str = "commons-federation-76ed125e";

async fn launch() -> (Federation, async_nats::Client, jetstream::Context) {
    let federation = Federation::launch().await;
    let (client, _) = federation.engram().await;
    let admin = federation.admin.clone();
    (federation, client, admin)
}

pub(crate) fn cuts_config() -> Config {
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
        allow_rollup: spec["allow_rollup_hdrs"].as_bool().unwrap(),
        allow_direct: spec["allow_direct"].as_bool().unwrap(),
        deny_delete: spec["deny_delete"].as_bool().unwrap(),
        ..Default::default()
    }
}

pub(crate) async fn create_ready_stream(
    admin: &jetstream::Context,
    client: &async_nats::Client,
    config: Config,
) -> jetstream::stream::Stream {
    let stream = admin.create_stream(config).await.unwrap();
    let leaf = jetstream::with_domain(client.clone(), "hub");
    let subject = format!("$O.cuts.C.{}", nuid::next());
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

#[tokio::test]
async fn stock_and_engram_object_stores_interoperate_under_the_pinned_grant() {
    let (_server, client, admin) = launch().await;
    let stream = create_ready_stream(&admin, &client, cuts_config()).await;
    let adapter = NatsHubObjects::direct(client.clone());
    let stock = jetstream::with_domain(client, "hub")
        .get_object_store("cuts")
        .await
        .unwrap();
    let chunk: Vec<_> = (0..FRAME_WIRE_LEN).map(|i| (i % 251) as u8).collect();
    let tail = vec![0, 255, 123, 12];
    let expected = [chunk.as_slice(), tail.as_slice()].concat();
    let meta = write(&adapter, NAME, &[chunk, tail]).await;
    let stock_info = stock.info(NAME).await.unwrap();
    assert_eq!(stock_info.name, NAME);
    assert_eq!(stock_info.bucket, "cuts");
    assert_eq!(stock_info.nuid, meta.token.as_str());
    assert_eq!(stock_info.chunks, 2);
    assert_eq!(stock_info.size, expected.len());
    let raw = stream
        .get_last_raw_message_by_subject(&format!("$O.cuts.M.{}", URL_SAFE.encode(NAME)))
        .await
        .unwrap();
    assert_eq!(raw.headers.get(NATS_ROLLUP).unwrap().as_str(), "sub");
    let mut read = Vec::new();
    stock
        .get(NAME)
        .await
        .unwrap()
        .read_to_end(&mut read)
        .await
        .unwrap();
    assert_eq!(read, expected);

    const STOCK_NAME: &str = "f0111122223333444455556666777700/manifest";
    let stock_meta = stock
        .put(STOCK_NAME, &mut expected.as_slice())
        .await
        .unwrap();
    let mut object = adapter.get(STOCK_NAME).await.unwrap();
    assert_eq!(object.meta.token.as_str(), stock_meta.nuid);
    assert_eq!(object.meta.size, expected.len() as u64);
    let mut read = Vec::new();
    while let Some(chunk) = object.chunks.next().await {
        read.extend(chunk.unwrap());
    }
    assert_eq!(read, expected);
    assert_eq!(adapter.info(STOCK_NAME).await.unwrap(), object.meta);
    assert_eq!(
        adapter.stream_info().await.unwrap().max_bytes,
        crate::hub_cut_jobs::CUTS_STORE_CAP_BYTES as i64
    );

    adapter.delete(NAME, &meta.token).await.unwrap();
    let tombstone = stock.info(NAME).await.unwrap();
    assert!(tombstone.deleted);
    assert_eq!((tombstone.chunks, tombstone.size), (0, 0));
    assert_eq!(
        stock.get(NAME).await.unwrap_err().kind(),
        GetErrorKind::NotFound
    );
}

async fn replace_meta(admin: &jetstream::Context, info: &ObjectInfo) {
    replace_meta_at(admin, &info.name, info).await;
}

async fn replace_meta_at(admin: &jetstream::Context, name: &str, info: &ObjectInfo) {
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(NATS_ROLLUP, "sub");
    admin
        .publish_with_headers(
            format!("$O.cuts.M.{}", URL_SAFE.encode(name)),
            headers,
            serde_json::to_vec(info).unwrap().into(),
        )
        .await
        .unwrap()
        .await
        .unwrap();
}

#[tokio::test]
async fn retry_delete_finishes_purge_after_tombstone_on_nats() {
    let (_servers, client, admin) = launch().await;
    let stream = create_ready_stream(&admin, &client, cuts_config()).await;
    let adapter = NatsHubObjects::direct(client);
    let meta = write(&adapter, NAME, &[vec![7]]).await;
    let subject = format!("$O.cuts.C.{}", meta.token.as_str());
    adapter.fail_next_delete_after_tombstone();
    assert_eq!(
        adapter.delete(NAME, &meta.token).await,
        Err(HubError::Unavailable)
    );
    let stock = admin.get_object_store("cuts").await.unwrap();
    assert!(stock.info(NAME).await.unwrap().deleted);
    assert_eq!(
        stream
            .get_last_raw_message_by_subject(&subject)
            .await
            .unwrap()
            .payload
            .as_ref(),
        &[7]
    );

    assert_eq!(
        adapter.delete(NAME, &meta.token).await,
        Err(HubError::NotFound)
    );
    assert_eq!(
        stream
            .get_last_raw_message_by_subject(&subject)
            .await
            .unwrap_err()
            .kind(),
        LastRawMessageErrorKind::NoMessageFound
    );
    assert_eq!(
        adapter.delete(NAME, &meta.token).await,
        Err(HubError::NotFound)
    );
}

#[tokio::test]
async fn malformed_hub_token_cannot_purge_neighbouring_cut_chunks() {
    let (_server, client, admin) = launch().await;
    let stream = create_ready_stream(&admin, &client, cuts_config()).await;
    let adapter = NatsHubObjects::direct(client);
    let stock = admin.get_object_store("cuts").await.unwrap();
    let ours = write(&adapter, NAME, &[vec![1]]).await;
    let neighbour_name = "abababababababababababababababab/0";
    let neighbour = write(&adapter, neighbour_name, &[vec![2]]).await;
    let mut invalid = stock.info(NAME).await.unwrap();
    invalid.nuid = ">".into();
    replace_meta(&admin, &invalid).await;
    assert_eq!(adapter.get(NAME).await.err(), Some(HubError::VerifyFailed));
    assert_eq!(ChunkToken::parse(">"), Err(HubError::VerifyFailed));
    adapter.delete(NAME, &ours.token).await.unwrap();
    adapter.purge_chunks(&ours.token).await.unwrap();
    assert!(stock.info(NAME).await.unwrap().deleted);
    assert!(stream
        .get_last_raw_message_by_subject(&format!("$O.cuts.C.{}", ours.token.as_str()))
        .await
        .is_err());
    let raw = stream
        .get_last_raw_message_by_subject(&format!("$O.cuts.C.{}", neighbour.token.as_str()))
        .await
        .unwrap();
    assert_eq!(raw.payload.as_ref(), &[2]);
    assert_eq!(adapter.info(neighbour_name).await.unwrap(), neighbour);
}

#[tokio::test]
async fn stream_discard_new_is_a_typed_storage_refusal() {
    let (_server, client, admin) = launch().await;
    let mut cfg = cuts_config();
    cfg.max_bytes = 1024;
    create_ready_stream(&admin, &client, cfg).await;
    let adapter = NatsHubObjects::direct(client);
    let mut writer = ObjectWriter::begin(&adapter, NAME.into(), |_, _| Ok::<_, ()>(())).unwrap();
    assert_eq!(
        writer.write_chunk(vec![42; 1024]).await,
        Err(HubError::StorageRefused)
    );
}

#[tokio::test]
async fn invalid_hub_size_digest_link_and_short_reads_fail_verification() {
    let (_servers, client, admin) = launch().await;
    create_ready_stream(&admin, &client, cuts_config()).await;
    let adapter = NatsHubObjects::direct(client);
    let stock = admin.get_object_store("cuts").await.unwrap();
    let meta = write(&adapter, NAME, &[vec![12, 34]]).await;
    let original = stock.info(NAME).await.unwrap();

    let mut bad_size = original.clone();
    bad_size.size = FRAME_WIRE_LEN + 1;
    replace_meta(&admin, &bad_size).await;
    assert_eq!(adapter.get(NAME).await.err(), Some(HubError::VerifyFailed));

    let mut wrong_name = original.clone();
    wrong_name.name = "ffffffffffffffffffffffffffffffff/0".into();
    replace_meta_at(&admin, NAME, &wrong_name).await;
    assert_eq!(adapter.get(NAME).await.err(), Some(HubError::VerifyFailed));

    let mut link = original.clone();
    link.options.as_mut().unwrap().link = Some(async_nats::jetstream::object_store::ObjectLink {
        bucket: "cuts".into(),
        name: Some(NAME.into()),
    });
    replace_meta(&admin, &link).await;
    assert_eq!(adapter.get(NAME).await.err(), Some(HubError::VerifyFailed));

    let mut bad_digest = original.clone();
    bad_digest.digest = Some(format!("SHA-256={}", URL_SAFE.encode([0; 32])));
    replace_meta(&admin, &bad_digest).await;
    let mut reader = adapter.get(NAME).await.unwrap().chunks;
    assert_eq!(reader.next().await, Some(Err(HubError::VerifyFailed)));

    replace_meta(&admin, &original).await;
    adapter.purge_chunks(&meta.token).await.unwrap();
    let mut short = adapter.get(NAME).await.unwrap().chunks;
    assert_eq!(short.next().await, Some(Err(HubError::VerifyFailed)));
}

#[tokio::test]
async fn a_large_object_download_requests_only_one_chunk_per_poll() {
    use std::sync::atomic::Ordering;

    let (_server, client, admin) = launch().await;
    let mut stream = create_ready_stream(&admin, &client, cuts_config()).await;
    let adapter = NatsHubObjects::direct(client.clone());
    let mut writer =
        ObjectWriter::begin(&adapter, NAME.to_string(), |_, _| Ok::<(), ()>(())).unwrap();
    const CHUNKS: u8 = 16;
    for index in 0..CHUNKS {
        writer
            .write_chunk(vec![index; FRAME_WIRE_LEN])
            .await
            .unwrap();
    }
    writer.finish().await.unwrap();
    let mut reader = adapter.get(NAME).await.unwrap().chunks;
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
