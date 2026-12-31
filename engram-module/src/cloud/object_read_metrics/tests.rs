use super::*;
use crate::{cloud::object_test_server::Server, session};
use engram_core::{
    commit::ObjRef,
    envelope::{self, Encoding, ObjectContext, ObjectType},
};

#[test]
fn object_read_counts_isolate_every_caller_and_session_cache_hits_skip_gets() {
    let mut server = Server::new();
    server.target.isolate_object_read_metrics();
    let ks = session::state::tests::keystore();
    let (dir, _store) = session::state::tests::store();
    let cache = session::read_cache::ReadCache::new(dir.0.join("cache"), ks.account_id, [5; 16]);
    let raw = b"session object";
    let ctx = ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: [73; 16],
        object_type: ObjectType::Slab,
        key_epoch: 0,
        encoding: Encoding::Raw,
    };
    let wire = envelope::seal(&ks.bmk_for_epoch(0).unwrap(), &ctx, &[0; 24], raw).unwrap();
    let reference = ObjRef {
        object_id: ctx.object_id,
        key_epoch: ctx.key_epoch,
        encoding_id: ctx.encoding as u8,
        raw_len: raw.len() as u64,
        digest: *blake3::hash(raw).as_bytes(),
        wire_len: wire.len() as u64,
        wire_b3: *blake3::hash(&wire).as_bytes(),
    };
    let path = format!("/o/{}", crate::hex16(&ctx.object_id));
    server.objects.lock().unwrap().insert(path.clone(), wire);

    let metrics = server.target.object_read_metrics();
    let mut expected = Snapshot::default();
    let mut gets = 0;
    for (i, caller) in ObjectReadCaller::ALL.into_iter().enumerate() {
        cache.clear().unwrap();
        for again in [false, true] {
            let fetched = session::state::read_reference_cached(
                &server.target,
                &ks,
                &reference,
                ctx.object_type,
                Some(&cache),
                caller,
            )
            .unwrap();
            assert_eq!(fetched, raw);
            // A replacement is read back from the cloud every time.
            let cached = again && !matches!(caller, ObjectReadCaller::ReplacementReadback);
            let count = &mut expected[i];
            if cached {
                count.cache_hits += 1;
            } else {
                gets += 1;
                count.get_attempts += 1;
                count.bytes += reference.wire_len;
            }
            assert_eq!(metrics.snapshot(), expected, "{}", caller.name());
            assert_eq!(server.requests.lock().unwrap().len(), gets);
        }
    }
    assert!(server
        .requests
        .lock()
        .unwrap()
        .iter()
        .all(|(method, actual, _)| method == "GET" && actual == &path));
}

#[test]
fn hourly_summary_reports_deltas_without_resetting_totals() {
    let metrics = ObjectReadMetrics::new();
    metrics.get_attempt(ObjectReadCaller::ScheduledVerify);
    let previous = metrics.snapshot();
    metrics.get_attempt(ObjectReadCaller::WriterHead);
    metrics.downloaded(ObjectReadCaller::WriterHead, 123);
    metrics.cache_hit(ObjectReadCaller::WriterPublishRecheck);
    let current = metrics.snapshot();
    assert_eq!(
        hourly_summary(&previous, &current),
        "writer_head=get_attempts:1,bytes:123 writer_publish_recheck=cache_hits:1"
    );
    assert_eq!(hourly_summary(&current, &current), "no reads");
    assert_eq!(metrics.json()["scheduled_verify"]["getAttempts"], 1);
}
