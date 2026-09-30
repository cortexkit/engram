//! Measure the serialized size and parse time of a publication declaration
//! shaped like a real generation: 29,245 closure objects (a measured
//! production generation), 300 entries, and one support edge per object plus
//! a shared object for every hundredth one, so a few objects have two
//! supporting entries as in real captures.
//!
//! Prints the declaration's JSON size, bytes per record, the parse time of the
//! stored declaration (every HeadCasPage request reassembles and parses the
//! whole declaration, so this is its host-side cost), and the largest closure
//! of the same shape whose HeadCasBegin body fits under the Worker's 16 MiB +
//! 64 signed-request cap.
//!
//! Run with `cargo run --release -p engram-core --example declaration_size`.

use engram_core::client_ops::{
    PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
    PublishClaim, PublishEnvelope, PublishRequest,
};

const GENERATION_OBJECTS: usize = 29_245;
const ENTRIES: usize = 300;
/// The Worker's signed-request body cap, shared with the Worker.
const MAX_SIGNED_OP_BYTES: usize = engram_core::client_ops::MAX_SIGNED_OP_BYTES as usize;
/// Signed request framing ahead of the JSON body: length prefix plus the
/// fixed-size signed header. Generous, so the reported maximum is safe.
const FRAMING_BYTES: usize = 512;

fn pseudo(seed: u64) -> [u8; 32] {
    *blake3::hash(&seed.to_le_bytes()).as_bytes()
}

fn id16(seed: u64) -> [u8; 16] {
    pseudo(seed)[..16].try_into().unwrap()
}

fn declaration(objects: usize) -> PublicationDeclaration {
    let mut support = Vec::new();
    let mut counts = vec![0u64; ENTRIES];
    for index in 0..objects {
        let entry = index % ENTRIES;
        support.push(PublicationSupport {
            entry_pseudonym: id16(1 << 40 | entry as u64),
            object_id: id16(index as u64),
        });
        counts[entry] += 1;
        if index % 100 == 0 {
            let second = (entry + 1) % ENTRIES;
            support.push(PublicationSupport {
                entry_pseudonym: id16(1 << 40 | second as u64),
                object_id: id16(index as u64),
            });
            counts[second] += 1;
        }
    }
    PublicationDeclaration {
        entries: (0..ENTRIES)
            .map(|entry| PublicationEntry {
                entry_pseudonym: id16(1 << 40 | entry as u64),
                disposition: PublicationDisposition::Captured,
                object_count: counts[entry],
            })
            .collect(),
        closure: (0..objects)
            .map(|index| PublishClaim {
                object_id: id16(index as u64),
                object_type: 3,
                wire_len: 4_096 + (pseudo(index as u64)[0] as u64) * 1_000,
                wire_b3: pseudo(u64::MAX - index as u64),
            })
            .collect(),
        support,
    }
}

fn begin_body_len(objects: usize) -> usize {
    let envelope = PublishEnvelope {
        control_head: pseudo(7),
        request: PublishRequest::HeadCasBegin {
            declaration: declaration(objects),
            pub_id: id16(8),
            device: id16(9),
            rank: 10,
            manifest_id: id16(11),
            expected_manifest_id: Some(id16(12)),
            head_hash: pseudo(13),
        },
    };
    serde_json::to_vec(&envelope).unwrap().len() + FRAMING_BYTES
}

fn main() {
    let declaration = declaration(GENERATION_OBJECTS);
    declaration.validate().unwrap();
    let bytes = serde_json::to_vec(&declaration).unwrap();
    let object_record = serde_json::to_vec(&declaration.closure[0]).unwrap().len();
    let support_record = serde_json::to_vec(&declaration.support[0]).unwrap().len();
    println!(
        "objects={} entries={} support_edges={}",
        declaration.closure.len(),
        declaration.entries.len(),
        declaration.support.len()
    );
    println!(
        "declaration_bytes={} ({:.2} MiB) object_record~{}B support_record~{}B",
        bytes.len(),
        bytes.len() as f64 / (1024.0 * 1024.0),
        object_record,
        support_record
    );

    let runs = 5;
    let mut best = std::time::Duration::MAX;
    for _ in 0..runs {
        let started = std::time::Instant::now();
        let parsed: PublicationDeclaration = serde_json::from_slice(&bytes).unwrap();
        best = best.min(started.elapsed());
        assert_eq!(parsed.closure.len(), GENERATION_OBJECTS);
    }
    println!("parse_best_of_{runs}={best:?}");

    // Largest closure whose begin body fits, by bisection on object count.
    let (mut low, mut high) = (1usize, 1usize << 20);
    while low + 1 < high {
        let middle = (low + high) / 2;
        if begin_body_len(middle) <= MAX_SIGNED_OP_BYTES {
            low = middle;
        } else {
            high = middle;
        }
    }
    println!("largest_closure_under_signed_op_cap={low}");

    // The module serializes the HeadCasBegin body once before reserving quota
    // to check it against the cap. This is that cost at the published
    // capacity, the largest body the check ever produces.
    let objects = engram_core::client_ops::PUBLICATION_DECLARATION_OBJECT_CAPACITY;
    let envelope = PublishEnvelope {
        control_head: pseudo(7),
        request: PublishRequest::HeadCasBegin {
            declaration: self::declaration(objects),
            pub_id: id16(8),
            device: id16(9),
            rank: 10,
            manifest_id: id16(11),
            expected_manifest_id: Some(id16(12)),
            head_hash: pseudo(13),
        },
    };
    let mut best = std::time::Duration::MAX;
    let mut body_len = 0;
    for _ in 0..runs {
        let started = std::time::Instant::now();
        body_len = serde_json::to_vec(&envelope).unwrap().len();
        best = best.min(started.elapsed());
    }
    println!("head_cas_begin_serialize objects={objects} bytes={body_len} best_of_{runs}={best:?}");
}
