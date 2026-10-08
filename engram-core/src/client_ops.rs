//! Client-side builders for the §2A mutating operations: each function
//! produces the exact two-part wire body (`req_len u32 || signed_req
//! wire || op body`) the account-DO gateway decodes. One encoding,
//! defined once, used by both sides — the gateway tests already prove
//! the decode; these builders prove the encode by round-tripping
//! through it.
//!
//! Freshness material (nonce) comes from the caller's CSPRNG; expiry
//! is DO-time-relative (the caller reads its clock offset from the
//! Worker's response headers — clock plumbing is module-layer).

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::signed_req::{req_to_bytes, sign_req, Operation, SignedReq};

/// Everything an op builder needs about the account context.
pub struct OpContext {
    pub account_id: [u8; 16],
    pub control_head: [u8; 32],
    pub account_generation: u32,
    pub expiry_do_ms: u64,
}

/// One binding in a v2 publication claim batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishClaim {
    #[serde(with = "crate::wire_hex")]
    pub object_id: [u8; 16],
    pub object_type: u8,
    pub wire_len: u64,
    #[serde(with = "crate::wire_hex")]
    pub wire_b3: [u8; 32],
}

/// Server-authenticated reservation authority returned by `Reserve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationToken {
    #[serde(with = "crate::wire_hex")]
    pub account_id: [u8; 16],
    pub account_generation: u64,
    #[serde(with = "crate::wire_hex")]
    pub pub_id: [u8; 16],
    pub expires_at: u64,
    #[serde(with = "crate::wire_hex")]
    pub mac: [u8; 32],
}

/// Server-authenticated authority for one exact publication claim batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptDomain {
    Publish,
    Session,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimReceipt {
    pub domain: ReceiptDomain,
    #[serde(with = "crate::wire_hex")]
    pub account_id: [u8; 16],
    pub account_generation: u64,
    #[serde(with = "crate::wire_hex")]
    pub reservation_token_digest: [u8; 32],
    pub batch_seq: u64,
    #[serde(with = "crate::wire_hex")]
    pub claims_b3: [u8; 32],
    pub expires_at: u64,
    #[serde(with = "crate::wire_hex")]
    pub mac: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimClassification {
    #[serde(with = "crate::wire_hex")]
    pub object_id: [u8; 16],
    pub upload: bool,
}

/// Response set for the v2 `/publish` family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum PublishRouteReply {
    Reserved {
        reservation_token: ReservationToken,
    },
    Claimed {
        classifications: Vec<ClaimClassification>,
        claim_receipt: ClaimReceipt,
    },
    HeadCasBegun,
    HeadCasPageReady {
        next_cursor: u64,
    },
    HeadCasCommitted,
    JournalAppended,
}

/// Where the account Durable Object spent one HeadCas request, sent beside
/// the reply as an optional `timing` member. It is diagnostic only: a client
/// that ignores it (every client built before it existed decodes the body as
/// a bare [`PublishRouteReply`], whose decoder skips unknown members) behaves
/// exactly as before, and a missing or malformed member reads as `None`.
///
/// Every `_ms` figure is a difference of the Worker clock (`Date.now()`).
/// Deployed Workers advance that clock only across I/O, so purely
/// synchronous work, such as SQLite statements, can read as zero there; a
/// phase that reads high spent its time waiting on I/O. Two costs are in no
/// field at all, the edge Worker's own hop and CPU time the clock did not
/// see, and appear only in the client's round trip.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PublishTiming {
    /// From the object receiving the request to its reply being built.
    pub total_ms: u64,
    /// Reading the request body and decoding its JSON.
    pub decode_ms: u64,
    /// SQL before the storage transaction: the publish schema check, the
    /// control head, and the object and claim lookups for the R2 checks.
    pub sql_read_ms: u64,
    /// Total time spent awaiting R2 calls, and how many calls were made.
    pub r2_ms: u64,
    pub r2_calls: u64,
    /// Peak concurrent delayed HEAD checks in the runtime test binding.
    pub r2_max_in_flight: u64,
    /// The storage transaction: in-transaction reads (the declaration
    /// overlay and keyed lookups), effect application and the commit.
    pub transaction_ms: u64,
    /// The part of `transaction_ms` spent applying effects.
    pub apply_ms: u64,
    /// Bookkeeping after the route answered: recording the account id and
    /// the request's usage, and re-arming the object's alarm.
    pub after_ms: u64,
    /// `total_ms` minus every phase above (`apply_ms` is inside
    /// `transaction_ms` and is not subtracted twice).
    pub other_ms: u64,
    /// SQL statements the request issued through its counting wrapper.
    pub sql_statements: u64,
    /// Rows the request's route counters saw read and written.
    pub rows_read: u64,
    pub rows_written: u64,
}

/// The body shape that carries [`PublishTiming`]: only its `timing` member
/// is read, so the reply fields beside it are skipped.
#[derive(Deserialize)]
struct PublishTimingMember {
    #[serde(default)]
    timing: Option<PublishTiming>,
}

impl PublishTiming {
    /// Add `other` field by field, saturating, to total several requests.
    pub fn accumulate(&mut self, other: &Self) {
        self.total_ms = self.total_ms.saturating_add(other.total_ms);
        self.decode_ms = self.decode_ms.saturating_add(other.decode_ms);
        self.sql_read_ms = self.sql_read_ms.saturating_add(other.sql_read_ms);
        self.r2_ms = self.r2_ms.saturating_add(other.r2_ms);
        self.r2_calls = self.r2_calls.saturating_add(other.r2_calls);
        self.r2_max_in_flight = self.r2_max_in_flight.max(other.r2_max_in_flight);
        self.transaction_ms = self.transaction_ms.saturating_add(other.transaction_ms);
        self.apply_ms = self.apply_ms.saturating_add(other.apply_ms);
        self.after_ms = self.after_ms.saturating_add(other.after_ms);
        self.other_ms = self.other_ms.saturating_add(other.other_ms);
        self.sql_statements = self.sql_statements.saturating_add(other.sql_statements);
        self.rows_read = self.rows_read.saturating_add(other.rows_read);
        self.rows_written = self.rows_written.saturating_add(other.rows_written);
    }

    /// The `timing` member of a publish reply body, if it has a readable one.
    /// Never an error: timing must not be able to fail a publish.
    pub fn from_reply_body(body: &[u8]) -> Option<Self> {
        serde_json::from_slice::<PublishTimingMember>(body)
            .ok()
            .and_then(|member| member.timing)
    }

    /// `reply` serialized with this timing as its `timing` member.
    pub fn reply_body(&self, reply: &PublishRouteReply) -> serde_json::Result<serde_json::Value> {
        let mut body = serde_json::to_value(reply)?;
        if let serde_json::Value::Object(fields) = &mut body {
            fields.insert("timing".into(), serde_json::to_value(self)?);
        }
        Ok(body)
    }
}

const RESERVATION_RECEIPT_DOMAIN: &[u8] = b"engram/v2/reservation-receipt\0";
// The v2 receipt/declaration protocol pins network-order integers; the older
// object and control formats use little-endian. These byte orders are signed.
const CLAIM_RECEIPT_DOMAIN: &[u8] = b"engram/v2/claim-receipt\0";
const CLAIM_BATCH_DOMAIN: &[u8] = b"engram/v2/claim-batch\0";
const RESERVATION_TOKEN_DOMAIN: &[u8] = b"engram/v2/reservation-token\0";

fn reservation_payload(
    account_id: &[u8; 16],
    account_generation: u64,
    pub_id: &[u8; 16],
    expires_at: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(RESERVATION_RECEIPT_DOMAIN.len() + 48);
    payload.extend_from_slice(RESERVATION_RECEIPT_DOMAIN);
    payload.extend_from_slice(account_id);
    payload.extend_from_slice(&account_generation.to_be_bytes());
    payload.extend_from_slice(pub_id);
    payload.extend_from_slice(&expires_at.to_be_bytes());
    payload
}

fn claim_receipt_payload(
    domain: ReceiptDomain,
    account_id: &[u8; 16],
    account_generation: u64,
    reservation_token_digest: &[u8; 32],
    batch_seq: u64,
    claims_b3: &[u8; 32],
    expires_at: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(CLAIM_RECEIPT_DOMAIN.len() + 112);
    payload.extend_from_slice(CLAIM_RECEIPT_DOMAIN);
    payload.extend_from_slice(match domain {
        ReceiptDomain::Publish => b"publish",
        ReceiptDomain::Session => b"session",
    });
    payload.push(0);
    payload.extend_from_slice(account_id);
    payload.extend_from_slice(&account_generation.to_be_bytes());
    payload.extend_from_slice(reservation_token_digest);
    payload.extend_from_slice(&batch_seq.to_be_bytes());
    payload.extend_from_slice(claims_b3);
    payload.extend_from_slice(&expires_at.to_be_bytes());
    payload
}

fn mac_matches(actual: &[u8; 32], expected: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(actual.ct_eq(expected))
}

impl ReservationToken {
    pub fn sign(
        key: &[u8; 32],
        account_id: [u8; 16],
        account_generation: u64,
        pub_id: [u8; 16],
        expires_at: u64,
    ) -> Self {
        let payload = reservation_payload(&account_id, account_generation, &pub_id, expires_at);
        let mac = *blake3::keyed_hash(key, &payload).as_bytes();
        Self {
            account_id,
            account_generation,
            pub_id,
            expires_at,
            mac,
        }
    }

    pub fn verify(&self, key: &[u8; 32]) -> bool {
        let payload = reservation_payload(
            &self.account_id,
            self.account_generation,
            &self.pub_id,
            self.expires_at,
        );
        let expected = *blake3::keyed_hash(key, &payload).as_bytes();
        mac_matches(&self.mac, &expected)
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(RESERVATION_TOKEN_DOMAIN.len() + 80);
        payload.extend_from_slice(RESERVATION_TOKEN_DOMAIN);
        payload.extend_from_slice(&self.account_id);
        payload.extend_from_slice(&self.account_generation.to_be_bytes());
        payload.extend_from_slice(&self.pub_id);
        payload.extend_from_slice(&self.expires_at.to_be_bytes());
        payload.extend_from_slice(&self.mac);
        *blake3::hash(&payload).as_bytes()
    }
}

impl ClaimReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        key: &[u8; 32],
        domain: ReceiptDomain,
        account_id: [u8; 16],
        account_generation: u64,
        reservation_token_digest: [u8; 32],
        batch_seq: u64,
        claims_b3: [u8; 32],
        expires_at: u64,
    ) -> Self {
        let payload = claim_receipt_payload(
            domain,
            &account_id,
            account_generation,
            &reservation_token_digest,
            batch_seq,
            &claims_b3,
            expires_at,
        );
        let mac = *blake3::keyed_hash(key, &payload).as_bytes();
        Self {
            domain,
            account_id,
            account_generation,
            reservation_token_digest,
            batch_seq,
            claims_b3,
            expires_at,
            mac,
        }
    }

    pub fn verify(&self, key: &[u8; 32]) -> bool {
        let payload = claim_receipt_payload(
            self.domain,
            &self.account_id,
            self.account_generation,
            &self.reservation_token_digest,
            self.batch_seq,
            &self.claims_b3,
            self.expires_at,
        );
        let expected = *blake3::keyed_hash(key, &payload).as_bytes();
        mac_matches(&self.mac, &expected)
    }
}

/// Hash the exact ordered claim batch carried alongside an object PUT.
pub fn publish_claims_digest(claims: &[PublishClaim]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CLAIM_BATCH_DOMAIN);
    hasher.update(&(claims.len() as u32).to_be_bytes());
    for claim in claims {
        hasher.update(&claim.object_id);
        hasher.update(&[claim.object_type]);
        hasher.update(&claim.wire_len.to_be_bytes());
        hasher.update(&claim.wire_b3);
    }
    *hasher.finalize().as_bytes()
}

pub const PUBLICATION_ENTRY_CAP: usize = 4_096;
pub const PUBLICATION_OBJECT_CAP: usize = 65_536;
pub const PUBLICATION_SUPPORT_CAP: usize = 1 << 20;
pub const PUBLICATION_PAGE_CAP: usize = 256;
/// Longest skip or exclusion reason a declaration entry may carry. A page of
/// `PUBLICATION_PAGE_CAP` records then stays at a few MiB even when every
/// record carries a maximal reason, well inside one request body.
pub const PUBLICATION_REASON_CAP: usize = 32 * 1024;

/// The largest request body the Worker accepts on its signed-operation and
/// publish routes: 16 MiB plus 64 bytes, the same as the largest object PUT.
/// The Worker rejects anything larger with HTTP 413 before reading it.
pub const MAX_SIGNED_OP_BYTES: u64 = 16 * 1024 * 1024 + 64;

/// The closure size a generation can actually publish. The declaration
/// travels in pages of at most [`PUBLICATION_PAGE_CAP`] records after a
/// `HeadCasBegin` that carries only its counts and commitment, so no request
/// body grows with the closure and the declaration's object cap is the whole
/// limit. The capture gate and `backup.status.generationClosure` both use this
/// limit (through `reference_budget::GENERATION_CLOSURE_LIMIT`), so a
/// generation the gate admits is one the Worker can accept.
pub const PUBLICATION_EFFECTIVE_OBJECT_LIMIT: usize = PUBLICATION_OBJECT_CAP;

/// Capture metadata for one pseudonymous entry. Membership is declared separately
/// so a page of support edges has a bound independent of an entry's object count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationEntry {
    #[serde(with = "crate::wire_hex")]
    pub entry_pseudonym: [u8; 16],
    pub disposition: PublicationDisposition,
    pub object_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum PublicationDisposition {
    Captured,
    Skipped(String),
    Excluded(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationSupport {
    #[serde(with = "crate::wire_hex")]
    pub entry_pseudonym: [u8; 16],
    #[serde(with = "crate::wire_hex")]
    pub object_id: [u8; 16],
}

/// The complete immutable input to a staged publication. It never travels
/// whole: `HeadCasBegin` carries its counts and its commitment
/// ([`PublicationDeclaration::commitment`]), and its records follow in
/// fixed pages of the canonical stream ([`PublicationDeclaration::page`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationDeclaration {
    pub entries: Vec<PublicationEntry>,
    pub closure: Vec<PublishClaim>,
    pub support: Vec<PublicationSupport>,
}

/// Ordered row input carried by a settlement page. Entries precede objects,
/// and objects precede support edges, so every edge's endpoints already exist
/// when its page is installed under the staged generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "row", rename_all = "snake_case")]
pub enum PublicationRecord {
    Entry(PublicationEntry),
    Object(PublishClaim),
    Support(PublicationSupport),
}

/// The three sections of a declaration's canonical record stream, in stream
/// order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublicationSection {
    Entry,
    Object,
    Support,
}

impl PublicationRecord {
    pub fn section(&self) -> PublicationSection {
        match self {
            Self::Entry(_) => PublicationSection::Entry,
            Self::Object(_) => PublicationSection::Object,
            Self::Support(_) => PublicationSection::Support,
        }
    }

    /// The key that orders records within their section: an entry by
    /// pseudonym, an object by id, a support edge by (entry, object). Every
    /// field is fixed-width, so comparing the bytes compares the keys.
    pub fn order_key(&self) -> Vec<u8> {
        match self {
            Self::Entry(entry) => entry.entry_pseudonym.to_vec(),
            Self::Object(claim) => claim.object_id.to_vec(),
            Self::Support(edge) => {
                let mut key = Vec::with_capacity(32);
                key.extend_from_slice(&edge.entry_pseudonym);
                key.extend_from_slice(&edge.object_id);
                key
            }
        }
    }
}

/// Record counts per section, as `HeadCasBegin` declares them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PublicationCounts {
    pub entries: u64,
    pub objects: u64,
    pub support: u64,
}

impl PublicationCounts {
    /// Records in the whole stream, or `None` when the sum overflows.
    pub fn total(&self) -> Option<u64> {
        self.entries
            .checked_add(self.objects)?
            .checked_add(self.support)
    }

    /// The section a stream position must hold, or `None` past the end.
    pub fn section_at(&self, index: u64) -> Option<PublicationSection> {
        let objects_start = self.entries;
        let support_start = objects_start.checked_add(self.objects)?;
        let end = support_start.checked_add(self.support)?;
        if index < objects_start {
            Some(PublicationSection::Entry)
        } else if index < support_start {
            Some(PublicationSection::Object)
        } else if index < end {
            Some(PublicationSection::Support)
        } else {
            None
        }
    }

    /// Whether `index` is the first position of its section, where there is
    /// no earlier record of the same kind to be ordered after.
    pub fn starts_section(&self, index: u64) -> bool {
        index == 0 || index == self.entries || Some(index) == self.entries.checked_add(self.objects)
    }

    /// The length of the fixed page that starts at `cursor`: page `k` is
    /// records `[256k, min(256(k+1), total))`. `None` when `cursor` is not a
    /// page boundary inside the stream.
    pub fn page_len(&self, cursor: u64) -> Option<u64> {
        let total = self.total()?;
        if !cursor.is_multiple_of(PUBLICATION_PAGE_CAP as u64) || cursor >= total {
            return None;
        }
        Some((total - cursor).min(PUBLICATION_PAGE_CAP as u64))
    }

    /// The caps and the shape every valid declaration has: objects need at
    /// least one entry and at least one edge each, and edges need objects.
    pub fn validate(&self) -> Result<(), &'static str> {
        self.validate_caps()?;
        if self.objects > 0 && (self.entries == 0 || self.support < self.objects) {
            return Err("publication_counts_inconsistent");
        }
        if self.support > 0 && self.objects == 0 {
            return Err("publication_counts_inconsistent");
        }
        Ok(())
    }

    fn validate_caps(&self) -> Result<(), &'static str> {
        if self.entries > PUBLICATION_ENTRY_CAP as u64 {
            return Err("publication_entry_cap");
        }
        if self.objects > PUBLICATION_OBJECT_CAP as u64 {
            return Err("publication_object_cap");
        }
        if self.support > PUBLICATION_SUPPORT_CAP as u64 {
            return Err("publication_support_cap");
        }
        Ok(())
    }
}

const PUBLICATION_COMMITMENT_CONTEXT: &str = "engram publication declaration v1";
const PUBLICATION_PAGE_DIGEST_CONTEXT: &str = "engram publication declaration page v1";

/// Append one record's canonical binary encoding to `out`. This is the only
/// encoding the declaration commitment and the page digests are computed
/// over, on the client and on the Worker, so it is fixed byte for byte:
///
/// - a tag byte: entry 1, object 2, support 3;
/// - an entry: pseudonym (16 bytes), `object_count` (u64 big-endian), the
///   disposition as a tag byte (captured 0, skipped 1, excluded 2) and, for
///   skipped and excluded, the reason as a u32 big-endian byte length and
///   its UTF-8 bytes;
/// - an object: id (16), object type (u8), `wire_len` (u64 big-endian),
///   `wire_b3` (32);
/// - a support edge: entry pseudonym (16), object id (16).
pub fn encode_publication_record(
    record: &PublicationRecord,
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    match record {
        PublicationRecord::Entry(entry) => {
            out.push(1);
            out.extend_from_slice(&entry.entry_pseudonym);
            out.extend_from_slice(&entry.object_count.to_be_bytes());
            let (tag, reason) = match &entry.disposition {
                PublicationDisposition::Captured => (0u8, None),
                PublicationDisposition::Skipped(reason) => (1, Some(reason)),
                PublicationDisposition::Excluded(reason) => (2, Some(reason)),
            };
            out.push(tag);
            if let Some(reason) = reason {
                if reason.len() > PUBLICATION_REASON_CAP {
                    return Err("publication_reason_too_long");
                }
                let len = u32::try_from(reason.len()).map_err(|_| "publication_reason_too_long")?;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(reason.as_bytes());
            }
        }
        PublicationRecord::Object(claim) => {
            out.push(2);
            out.extend_from_slice(&claim.object_id);
            out.push(claim.object_type);
            out.extend_from_slice(&claim.wire_len.to_be_bytes());
            out.extend_from_slice(&claim.wire_b3);
        }
        PublicationRecord::Support(edge) => {
            out.push(3);
            out.extend_from_slice(&edge.entry_pseudonym);
            out.extend_from_slice(&edge.object_id);
        }
    }
    Ok(())
}

/// The commitment chain's starting value, `running_0`: a BLAKE3 key derived
/// from the publication's identity and its declared counts, so a page folded
/// under one publication or one set of counts cannot verify under another.
pub fn publication_chain_start(
    pub_id: &[u8; 16],
    device: &[u8; 16],
    rank: u64,
    counts: PublicationCounts,
) -> [u8; 32] {
    let mut material = Vec::with_capacity(16 + 16 + 8 * 4);
    material.extend_from_slice(pub_id);
    material.extend_from_slice(device);
    material.extend_from_slice(&rank.to_be_bytes());
    material.extend_from_slice(&counts.entries.to_be_bytes());
    material.extend_from_slice(&counts.objects.to_be_bytes());
    material.extend_from_slice(&counts.support.to_be_bytes());
    blake3::derive_key(PUBLICATION_COMMITMENT_CONTEXT, &material)
}

/// One page folded into the commitment chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicationPageFold {
    /// `running_{k+1} = keyed_hash(running_k, k_be || records)`.
    pub running: [u8; 32],
    /// A digest of the page alone (its index and records), independent of
    /// the chain, so the Worker can recognise a retried page without the
    /// running value it was folded into.
    pub digest: [u8; 32],
}

/// Fold page `page_index` into the chain: `running_{k+1} =
/// BLAKE3::keyed_hash(running_k, k_be || concat(canonical(r_i)))`. The same
/// bytes also give the page digest the Worker stores for replay checks.
pub fn fold_publication_page(
    running: &[u8; 32],
    page_index: u64,
    records: &[PublicationRecord],
) -> Result<PublicationPageFold, &'static str> {
    let mut bytes = Vec::with_capacity(8 + records.len() * 81);
    bytes.extend_from_slice(&page_index.to_be_bytes());
    for record in records {
        encode_publication_record(record, &mut bytes)?;
    }
    let mut digest = blake3::Hasher::new_derive_key(PUBLICATION_PAGE_DIGEST_CONTEXT);
    digest.update(&bytes);
    Ok(PublicationPageFold {
        running: *blake3::keyed_hash(running, &bytes).as_bytes(),
        digest: *digest.finalize().as_bytes(),
    })
}

impl PublicationDeclaration {
    pub fn len(&self) -> usize {
        self.entries.len() + self.closure.len() + self.support.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.closure.is_empty() && self.support.is_empty()
    }

    pub fn counts(&self) -> PublicationCounts {
        PublicationCounts {
            entries: self.entries.len() as u64,
            objects: self.closure.len() as u64,
            support: self.support.len() as u64,
        }
    }

    /// Put every section in canonical order: entries by pseudonym, objects
    /// by id, support edges by (entry, object). The builder sorts only the
    /// closure, and a plan journaled by an older binary may hold any order,
    /// so the client normalises the copy it sends, not only what it builds.
    pub fn normalize(&mut self) {
        self.entries.sort_by_key(|entry| entry.entry_pseudonym);
        self.closure.sort_by_key(|claim| claim.object_id);
        self.support
            .sort_by_key(|edge| (edge.entry_pseudonym, edge.object_id));
    }

    /// Require strictly increasing keys within every section, which is what
    /// the Worker enforces record by record. Strictness also rules out
    /// duplicates.
    pub fn check_canonical_order(&self) -> Result<(), &'static str> {
        if !self
            .entries
            .windows(2)
            .all(|w| w[0].entry_pseudonym < w[1].entry_pseudonym)
            || !self
                .closure
                .windows(2)
                .all(|w| w[0].object_id < w[1].object_id)
            || !self.support.windows(2).all(|w| {
                (w[0].entry_pseudonym, w[0].object_id) < (w[1].entry_pseudonym, w[1].object_id)
            })
        {
            return Err("publication_order_not_canonical");
        }
        Ok(())
    }

    /// The commitment `HeadCasBegin` carries: the chain over every fixed page
    /// of the stream, starting from [`publication_chain_start`]. An empty
    /// declaration has no pages and commits to `running_0`.
    pub fn commitment(
        &self,
        pub_id: &[u8; 16],
        device: &[u8; 16],
        rank: u64,
    ) -> Result<[u8; 32], &'static str> {
        let mut running = publication_chain_start(pub_id, device, rank, self.counts());
        let mut cursor = 0u64;
        while cursor < self.len() as u64 {
            let records = self.page(cursor)?;
            running =
                fold_publication_page(&running, cursor / PUBLICATION_PAGE_CAP as u64, &records)?
                    .running;
            cursor += records.len() as u64;
        }
        Ok(running)
    }

    /// Read the fixed page that starts at `cursor` without expanding the
    /// entire declaration into a second record vector. The cursor counts
    /// records, not just object ids: a high-multiplicity support graph
    /// therefore requires additional pages.
    pub fn page(&self, cursor: u64) -> Result<Vec<PublicationRecord>, &'static str> {
        let start = usize::try_from(cursor).map_err(|_| "invalid_publication_cursor")?;
        if start > self.len() {
            return Err("invalid_publication_cursor");
        }
        let end = start.saturating_add(PUBLICATION_PAGE_CAP).min(self.len());
        Ok((start..end)
            .map(|index| {
                if index < self.entries.len() {
                    PublicationRecord::Entry(self.entries[index].clone())
                } else if index < self.entries.len() + self.closure.len() {
                    PublicationRecord::Object(self.closure[index - self.entries.len()].clone())
                } else {
                    PublicationRecord::Support(
                        self.support[index - self.entries.len() - self.closure.len()].clone(),
                    )
                }
            })
            .collect())
    }

    /// Validate cardinalities and the membership graph before accepting Begin.
    /// Duplicate edges cannot inflate multiplicity, and every declared count must
    /// agree with the immutable graph used later for retirement and rescue.
    pub fn validate(&self) -> Result<(), &'static str> {
        use std::collections::{BTreeMap, BTreeSet};

        self.counts().validate_caps()?;
        let mut entries = BTreeMap::new();
        for entry in &self.entries {
            if matches!(&entry.disposition, PublicationDisposition::Skipped(reason) | PublicationDisposition::Excluded(reason) if reason.len() > PUBLICATION_REASON_CAP)
            {
                return Err("publication_reason_too_long");
            }
            if entries
                .insert(entry.entry_pseudonym, (entry, 0u64))
                .is_some()
            {
                return Err("duplicate_publication_entry");
            }
        }
        let mut objects = BTreeSet::new();
        for member in &self.closure {
            if !objects.insert(member.object_id) {
                return Err("duplicate_publication_object");
            }
        }
        let mut edges = BTreeSet::new();
        let mut supported = BTreeSet::new();
        for edge in &self.support {
            if !edges.insert((edge.entry_pseudonym, edge.object_id)) {
                return Err("duplicate_publication_support");
            }
            let Some((entry, count)) = entries.get_mut(&edge.entry_pseudonym) else {
                return Err("publication_support_entry_missing");
            };
            if !objects.contains(&edge.object_id) {
                return Err("publication_support_object_missing");
            }
            if !matches!(entry.disposition, PublicationDisposition::Captured) {
                return Err("publication_support_not_captured");
            }
            *count += 1;
            supported.insert(edge.object_id);
        }
        if entries
            .values()
            .any(|(entry, count)| entry.object_count != *count)
        {
            return Err("publication_entry_count_mismatch");
        }
        if supported != objects {
            return Err("publication_object_without_support");
        }
        Ok(())
    }
}

/// Closed request set for `POST /account/:id/publish`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PublishRequest {
    Reserve {
        #[serde(with = "crate::wire_hex")]
        pub_id: [u8; 16],
        bytes: u64,
        expires_at: u64,
    },
    ClaimBatch {
        #[serde(with = "crate::wire_hex")]
        pub_id: [u8; 16],
        batch_seq: u64,
        claims: Vec<PublishClaim>,
    },
    /// Opens a staged publication. The declaration itself follows in
    /// `HeadCasPage`s; this carries only its section counts and the
    /// commitment ([`PublicationDeclaration::commitment`]) every page is
    /// checked against at commit.
    HeadCasBegin {
        entry_count: u64,
        object_count: u64,
        support_count: u64,
        #[serde(with = "crate::wire_hex")]
        commitment: [u8; 32],
        #[serde(with = "crate::wire_hex")]
        pub_id: [u8; 16],
        #[serde(with = "crate::wire_hex")]
        device: [u8; 16],
        rank: u64,
        #[serde(with = "crate::wire_hex")]
        manifest_id: [u8; 16],
        #[serde(with = "crate::wire_hex::option")]
        expected_manifest_id: Option<[u8; 16]>,
        #[serde(with = "crate::wire_hex")]
        head_hash: [u8; 32],
    },
    HeadCasPage {
        #[serde(with = "crate::wire_hex")]
        pub_id: [u8; 16],
        cursor: u64,
        records: Vec<PublicationRecord>,
    },
    HeadCasCommit {
        #[serde(with = "crate::wire_hex")]
        pub_id: [u8; 16],
        #[serde(with = "crate::wire_hex")]
        device: [u8; 16],
        rank: u64,
        #[serde(with = "crate::wire_hex")]
        manifest_id: [u8; 16],
        #[serde(with = "crate::wire_hex")]
        head_hash: [u8; 32],
    },
    JournalAppend {
        #[serde(with = "crate::wire_hex")]
        device: [u8; 16],
        seq: u64,
        #[serde(with = "crate::wire_hex")]
        object_id: [u8; 16],
        kind: u8,
        #[serde(with = "crate::wire_hex")]
        body_hash: [u8; 32],
    },
}

impl PublishRequest {
    /// The `HeadCasBegin` for `declaration` exactly as given: its counts and
    /// its commitment under this publication's identity. The caller sends the
    /// same declaration's pages afterwards, so it must normalise it first if
    /// its order may not be canonical.
    #[allow(clippy::too_many_arguments)]
    pub fn head_cas_begin(
        declaration: &PublicationDeclaration,
        pub_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
        manifest_id: [u8; 16],
        expected_manifest_id: Option<[u8; 16]>,
        head_hash: [u8; 32],
    ) -> Result<Self, &'static str> {
        let counts = declaration.counts();
        Ok(Self::HeadCasBegin {
            entry_count: counts.entries,
            object_count: counts.objects,
            support_count: counts.support,
            commitment: declaration.commitment(&pub_id, &device, rank)?,
            pub_id,
            device,
            rank,
            manifest_id,
            expected_manifest_id,
            head_hash,
        })
    }

    pub fn signed_operation(&self) -> Operation {
        match self {
            Self::Reserve { .. } => Operation::QuotaReserve,
            Self::ClaimBatch { .. } => Operation::ObjectReserve,
            Self::HeadCasBegin { .. } | Self::HeadCasPage { .. } | Self::HeadCasCommit { .. } => {
                Operation::ManifestHeadCas
            }
            Self::JournalAppend { .. } => Operation::JournalIntentAppend,
        }
    }
}

/// A publication request bound to the exact account control head observed by
/// the device that minted its short-lived Worker token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishEnvelope {
    #[serde(with = "crate::wire_hex")]
    pub control_head: [u8; 32],
    #[serde(flatten)]
    pub request: PublishRequest,
}

/// Encode one exact-head-fenced request for the v2 publish capability route.
pub fn publish_request(request: &PublishEnvelope) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(request)
}

/// Sign the canonical publication body using the shared request framing.
/// The body contains the publication or journal identity, while the operation
/// tag prevents replaying the same signature on a different route family.
pub fn signed_publish_request(
    key: &SigningKey,
    ctx: &OpContext,
    request: &PublishEnvelope,
    nonce: [u8; 24],
) -> Result<Vec<u8>, serde_json::Error> {
    let idempotency_key = match &request.request {
        PublishRequest::Reserve { pub_id, .. }
        | PublishRequest::ClaimBatch { pub_id, .. }
        | PublishRequest::HeadCasBegin { pub_id, .. }
        | PublishRequest::HeadCasPage { pub_id, .. }
        | PublishRequest::HeadCasCommit { pub_id, .. } => *pub_id,
        PublishRequest::JournalAppend { device, .. } => *device,
    };
    Ok(build(
        key,
        ctx,
        request.request.signed_operation(),
        [0; 32],
        publish_request(request)?,
        idempotency_key,
        nonce,
    ))
}

fn assemble(req: &SignedReq, op_body: &[u8]) -> Vec<u8> {
    let req_wire = req_to_bytes(req);
    let mut b = (req_wire.len() as u32).to_le_bytes().to_vec();
    b.extend_from_slice(&req_wire);
    b.extend_from_slice(op_body);
    b
}

#[allow(clippy::too_many_arguments)]
fn build(
    key: &SigningKey,
    ctx: &OpContext,
    op: Operation,
    resource_id: [u8; 32],
    op_body: Vec<u8>,
    idempotency_key: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    let req = sign_req(
        key,
        ctx.account_id,
        op,
        resource_id,
        &op_body,
        idempotency_key,
        nonce,
        ctx.expiry_do_ms,
        ctx.control_head,
        ctx.account_generation,
    );
    assemble(&req, &op_body)
}

/// DEVICE_AUTH (§2A): body = aud_suffix_len u8 || ASCII audience suffix ||
/// requested TTL seconds as little-endian u32. The idempotency key is caller
/// chosen because a retry must be distinguishable from a fresh mint.
pub fn device_auth(
    key: &SigningKey,
    ctx: &OpContext,
    aud_suffix: &str,
    requested_ttl_s: u32,
    idempotency_key: [u8; 16],
    nonce: [u8; 24],
) -> Result<Vec<u8>, &'static str> {
    let suffix = aud_suffix.as_bytes();
    if suffix.len() > u8::MAX as usize || !suffix.is_ascii() {
        return Err("invalid_audience_suffix");
    }
    let mut body = Vec::with_capacity(1 + suffix.len() + 4);
    body.push(suffix.len() as u8);
    body.extend_from_slice(suffix);
    body.extend_from_slice(&requested_ttl_s.to_le_bytes());
    Ok(build(
        key,
        ctx,
        Operation::DeviceAuth,
        [0; 32],
        body,
        idempotency_key,
        nonce,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_auth_invalid_input_returns_error() {
        let context = OpContext {
            account_id: [0; 16],
            control_head: [0; 32],
            account_generation: 0,
            expiry_do_ms: 1,
        };
        for suffix in ["x".repeat(256), "é".into()] {
            assert!(device_auth(
                &SigningKey::from_bytes(&[1; 32]),
                &context,
                &suffix,
                900,
                [0; 16],
                [0; 24]
            )
            .is_err());
        }
    }

    #[test]
    fn security_regression_timing_retains_peak() {
        let mut total = PublishTiming {
            r2_max_in_flight: 2,
            ..Default::default()
        };
        total.accumulate(&PublishTiming {
            r2_max_in_flight: 5,
            ..Default::default()
        });
        total.accumulate(&PublishTiming {
            r2_max_in_flight: 3,
            ..Default::default()
        });
        assert_eq!(total.r2_max_in_flight, 5);
    }

    #[test]
    fn security_regression_reason_is_bounded() {
        let record = PublicationRecord::Entry(PublicationEntry {
            entry_pseudonym: [0; 16],
            object_count: 0,
            disposition: PublicationDisposition::Skipped("x".repeat(PUBLICATION_REASON_CAP + 1)),
        });
        assert!(encode_publication_record(&record, &mut Vec::new()).is_err());
    }

    /// A HeadCas reply with timing beside it still decodes, unchanged, as the
    /// bare reply every older client expects, and the timing reads back.
    #[test]
    fn head_cas_replies_carry_optional_timing_that_older_decoders_ignore() {
        let timing = PublishTiming {
            total_ms: 9,
            r2_ms: 4,
            r2_calls: 2,
            sql_statements: 17,
            ..PublishTiming::default()
        };
        for reply in [
            PublishRouteReply::HeadCasBegun,
            PublishRouteReply::HeadCasPageReady { next_cursor: 256 },
            PublishRouteReply::HeadCasCommitted,
        ] {
            let body = serde_json::to_vec(&timing.reply_body(&reply).unwrap()).unwrap();
            assert_eq!(
                serde_json::from_slice::<PublishRouteReply>(&body).unwrap(),
                reply,
                "{}",
                String::from_utf8_lossy(&body)
            );
            assert_eq!(PublishTiming::from_reply_body(&body), Some(timing));
            let bare = serde_json::to_vec(&reply).unwrap();
            assert_eq!(PublishTiming::from_reply_body(&bare), None);
        }
        // A timing with fields this build does not know, or missing ones,
        // still reads; one of the wrong shape reads as absent.
        let newer = br#"{"ok":"head_cas_begun","timing":{"total_ms":3,"later_field":1}}"#;
        assert_eq!(
            PublishTiming::from_reply_body(newer),
            Some(PublishTiming {
                total_ms: 3,
                ..PublishTiming::default()
            })
        );
        let malformed = br#"{"ok":"head_cas_begun","timing":"slow"}"#;
        assert_eq!(PublishTiming::from_reply_body(malformed), None);
        assert_eq!(
            serde_json::from_slice::<PublishRouteReply>(malformed).unwrap(),
            PublishRouteReply::HeadCasBegun
        );
    }

    #[test]
    fn receipt_macs_bind_reservation_and_exact_ordered_claim_batch() {
        let key = [0x41; 32];
        let reservation = ReservationToken::sign(&key, [1; 16], 2, [3; 16], 4);
        assert!(reservation.verify(&key));
        let mut forged_reservation = reservation.clone();
        forged_reservation.expires_at += 1;
        assert!(!forged_reservation.verify(&key));

        let claims = vec![PublishClaim {
            object_id: [5; 16],
            object_type: 1,
            wire_len: 6,
            wire_b3: [7; 32],
        }];
        let receipt = ClaimReceipt::sign(
            &key,
            ReceiptDomain::Publish,
            reservation.account_id,
            reservation.account_generation,
            reservation.digest(),
            8,
            publish_claims_digest(&claims),
            reservation.expires_at,
        );
        assert!(receipt.verify(&key));
        let mut changed_claims = claims;
        changed_claims[0].wire_len += 1;
        assert_ne!(receipt.claims_b3, publish_claims_digest(&changed_claims));
        let mut forged_receipt = receipt.clone();
        forged_receipt.batch_seq += 1;
        assert!(!forged_receipt.verify(&key));
        let mut cross_domain = receipt;
        cross_domain.domain = ReceiptDomain::Session;
        assert!(!cross_domain.verify(&key));
    }

    /// Every fixed-size byte field on the publish wire travels as lowercase
    /// hex and decodes back to the same bytes, so a receipt MAC or claim
    /// digest recomputed from the decoded value matches the sender's.
    #[test]
    fn publish_wire_byte_fields_are_lowercase_hex_and_round_trip() {
        let key = [0x41; 32];
        let claim = PublishClaim {
            object_id: [0xa1; 16],
            object_type: 3,
            wire_len: 9,
            wire_b3: [0xb2; 32],
        };
        let json = serde_json::to_value(&claim).unwrap();
        assert_eq!(json["object_id"], "a1".repeat(16));
        assert_eq!(json["wire_b3"], "b2".repeat(32));
        let decoded: PublishClaim = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, claim);
        assert_eq!(
            publish_claims_digest(std::slice::from_ref(&decoded)),
            publish_claims_digest(std::slice::from_ref(&claim))
        );

        let token = ReservationToken::sign(&key, [0xc3; 16], 2, [0xd4; 16], 5);
        let json = serde_json::to_value(&token).unwrap();
        assert_eq!(json["mac"], hex(&token.mac));
        let decoded: ReservationToken = serde_json::from_value(json).unwrap();
        assert!(decoded.verify(&key));
        assert_eq!(decoded.digest(), token.digest());

        let receipt = ClaimReceipt::sign(
            &key,
            ReceiptDomain::Publish,
            [0xc3; 16],
            2,
            token.digest(),
            0,
            publish_claims_digest(std::slice::from_ref(&claim)),
            5,
        );
        let json = serde_json::to_value(&receipt).unwrap();
        assert_eq!(json["claims_b3"], hex(&receipt.claims_b3));
        assert_eq!(json["reservation_token_digest"], hex(&token.digest()));
        let decoded: ClaimReceipt = serde_json::from_value(json).unwrap();
        assert!(decoded.verify(&key));

        let envelope = PublishEnvelope {
            control_head: [0xe5; 32],
            request: PublishRequest::head_cas_begin(
                &PublicationDeclaration {
                    entries: vec![PublicationEntry {
                        entry_pseudonym: [0xf6; 16],
                        disposition: PublicationDisposition::Captured,
                        object_count: 1,
                    }],
                    closure: vec![claim.clone()],
                    support: vec![PublicationSupport {
                        entry_pseudonym: [0xf6; 16],
                        object_id: claim.object_id,
                    }],
                },
                [0x17; 16],
                [0x28; 16],
                1,
                [0x39; 16],
                None,
                [0x4a; 32],
            )
            .unwrap(),
        };
        let begin = serde_json::to_value(&envelope).unwrap();
        assert_eq!(begin["entry_count"], 1);
        assert_eq!(begin["object_count"], 1);
        assert_eq!(begin["support_count"], 1);
        assert!(begin.get("declaration").is_none(), "{begin}");
        let wire = publish_request(&envelope).unwrap();
        let text = std::str::from_utf8(&wire).unwrap();
        // No byte field is left in the number-array spelling.
        assert!(
            !text
                .as_bytes()
                .windows(2)
                .any(|pair| pair[0] == b'[' && pair[1].is_ascii_digit()),
            "{text}"
        );
        assert!(text.contains(&format!("\"head_hash\":\"{}\"", "4a".repeat(32))));
        assert_eq!(
            serde_json::from_slice::<PublishEnvelope>(&wire).unwrap(),
            envelope
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
