use super::*;
use engram_core::session_index::encode_record_frame;

const SESSION: Id = [0x93; 16];
const CHAT: &str = "reserved:mc";
const SIBLING: &str = "reserved:notes";
const PASSWORD_KEY: [u8; 32] = [0x96; 32];

fn append(state: &EngramState, stream: &str, from: usize, payload: &[u8]) {
    state
        .store
        .as_ref()
        .unwrap()
        .append_session_record(
            SESSION,
            stream,
            Some(from as u64),
            payload.len() as u64,
            |at| encode_record_frame(stream, at, payload).map_err(|error| error.to_string()),
        )
        .unwrap();
}

fn item(stream: &str, bytes: &[u8]) -> CutItem {
    use sha2::{Digest, Sha256};
    CutItem {
        session_ref: SESSION,
        stream: stream.into(),
        end_offset: bytes.len() as u64,
        digest: Sha256::digest(bytes).into(),
    }
}

fn read_live(state: &EngramState, stream: &str) -> Vec<u8> {
    let reply = session_door::execute(
        state,
        stream,
        "session.read",
        &json!({"sessionRef":crate::hex16(&SESSION),"fromOffset":0,"limit":100_000}),
    )
    .unwrap();
    crate::hex_decode(reply["bytes"].as_str().unwrap()).unwrap()
}

fn write_and_check(
    state: &EngramState,
    dir: &TestDirectory,
    id: Id,
    items: &[CutItem],
    start: usize,
    chat: &[u8],
    sibling: &[u8],
) -> u64 {
    let ticket = issue(state, Purpose::Archive);
    assert_eq!(
        call(state, "cut.seal", &request(id, items, Some(&ticket))).unwrap()["archive"]["state"],
        "writing"
    );
    run_once(state, dir, id, File::sync_all, |_| {});
    let path = Paths::new(&dir.0, id).published;
    let size = path.metadata().unwrap().len();
    let mut opened = ArchiveReader::read_header(File::open(path).unwrap(), Some(id))
        .unwrap()
        .open(OpenKey::PasswordKey(&PASSWORD_KEY))
        .unwrap();
    opened.verify_all().unwrap();
    assert_eq!(opened.manifest().items.len(), 2);
    for (index, (bytes, live, skip)) in [(&chat[start..], chat, start), (sibling, sibling, 0)]
        .into_iter()
        .enumerate()
    {
        let actual = &opened.manifest().items[index];
        assert_eq!(actual.stream, items[index].stream);
        assert_eq!(actual.floor, skip as u64);
        assert_eq!(actual.plain_length, bytes.len() as u64);
        assert_eq!(actual.digest, items[index].digest);
        assert_eq!(actual.midstate.tail, live[skip - skip % 64..skip]);
        let mut contents = Vec::new();
        opened
            .open_stream(index, |payload| contents.extend_from_slice(payload))
            .unwrap();
        assert_eq!(contents, bytes);
        assert_eq!(read_live(state, &items[index].stream), live);
    }
    size
}

#[tokio::test]
async fn ten_growing_snapshots_compare_hinted_and_full_archive_file_sizes() {
    let (short_dir, mut shortened) = setup();
    shortened.hub_cuts.transfer_starts.enabled_for_test = true;
    let (full_dir, full) = setup();
    let mut digest_input = vec![b'p'; 4097];
    let mut sibling = Vec::new();
    for state in [&shortened, &full] {
        append(state, CHAT, 0, &digest_input);
    }
    println!("snapshot,start,end,hinted_payload,full_payload,hinted_file,full_file");
    for n in 1..=10 {
        let start = digest_input.len();
        let snapshot: Vec<u8> = (0..(1024 + n * 257))
            .map(|at| (at * 19 + n) as u8)
            .collect();
        let (first, last) = snapshot.split_at(67);
        for state in [&shortened, &full] {
            append(state, CHAT, start, first);
            append(state, SIBLING, sibling.len(), b"same notes");
            append(state, CHAT, start + first.len(), last);
        }
        digest_input.extend_from_slice(&snapshot);
        sibling.extend_from_slice(b"same notes");
        let id = [n as u8; 16];
        let items = [item(CHAT, &digest_input), item(SIBLING, &sibling)];
        let registration = session_door::execute(
            &shortened,
            CHAT,
            "session.transfer_start",
            &json!({
                "cutId":crate::hex16(&id),"sessionRef":crate::hex16(&SESSION),
                "start":start,"end":digest_input.len(),"digest":crate::hex_bytes(&items[0].digest),
            }),
        )
        .unwrap();
        assert_eq!(registration, json!({"registered":true}));
        let short_size = write_and_check(
            &shortened,
            &short_dir,
            id,
            &items,
            start,
            &digest_input,
            &sibling,
        );
        let full_size = write_and_check(&full, &full_dir, id, &items, 0, &digest_input, &sibling);
        assert!(short_size < full_size);
        println!(
            "{n},{start},{},{},{},{short_size},{full_size}",
            digest_input.len(),
            snapshot.len(),
            digest_input.len()
        );
    }
}
