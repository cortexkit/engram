//! Measure the client-side cost of a paged publication declaration shaped
//! like a real generation: 300 entries, and one support edge per object plus
//! a shared object for every hundredth one, so a few objects have two
//! supporting entries as in real captures.
//!
//! Prints the declaration's JSON size and, at the declaration's object cap,
//! the time to normalise it and compute its commitment (both run once per
//! publish, before Reserve) and the largest `HeadCasPage` body, which must
//! stay under the Worker's 16 MiB + 64 signed-request cap.
//!
//! Run with `cargo run --release -p engram-core --example declaration_size`.

use engram_core::client_ops::{
    PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
    PublishClaim, PublishEnvelope, PublishRequest, PUBLICATION_OBJECT_CAP, PUBLICATION_PAGE_CAP,
};

const GENERATION_OBJECTS: usize = 29_245;
const ENTRIES: usize = 300;
/// The Worker's signed-request body cap, shared with the Worker.
const MAX_SIGNED_OP_BYTES: usize = engram_core::client_ops::MAX_SIGNED_OP_BYTES as usize;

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

    let mut declaration = self::declaration(PUBLICATION_OBJECT_CAP);
    let started = std::time::Instant::now();
    declaration.normalize();
    let normalise = started.elapsed();
    let mut best = std::time::Duration::MAX;
    for _ in 0..runs {
        let started = std::time::Instant::now();
        declaration.commitment(&id16(8), &id16(9), 10).unwrap();
        best = best.min(started.elapsed());
    }
    let mut largest_page = 0;
    let mut cursor = 0u64;
    while cursor < declaration.len() as u64 {
        let records = declaration.page(cursor).unwrap();
        cursor += records.len() as u64;
        let envelope = PublishEnvelope {
            control_head: pseudo(7),
            request: PublishRequest::HeadCasPage {
                pub_id: id16(8),
                cursor,
                records,
            },
        };
        largest_page = largest_page.max(serde_json::to_vec(&envelope).unwrap().len());
    }
    assert!(largest_page < MAX_SIGNED_OP_BYTES);
    println!(
        "objects={} records={} pages={} normalise={normalise:?} commitment_best_of_{runs}={best:?} largest_page_body={largest_page}B",
        declaration.closure.len(),
        declaration.len(),
        declaration.len().div_ceil(PUBLICATION_PAGE_CAP),
    );
}
