//! Background partitions for the real-Worker publication cost comparison.
use super::*;
use crate::rows_sql::AccountRows;

const DAY: u64 = 86_400_000;
const RECENT_COMMIT: Id = [0x91; 16];
const RECENT_EXPIRY: Id = [0x92; 16];
const OPEN_PUBLICATION: Id = [0x93; 16];
const PAGE_ENTRIES: u32 = 2_500;

fn id_at(n: u32) -> Id {
    (n as u128).to_be_bytes()
}

pub(in crate::v3) fn seed<B: SqlBackend>(
    rows: &SqlRows<B>,
    history: bool,
    device: Id,
    minimum: u64,
    successor: u64,
) -> worker::Result<worker::Response> {
    let seed = || -> Result<()> {
        let store = SqlStore::new(rows)?;
        let now = rows.request_time();
        let resolving_at = now - 60_000;
        let open_at = now + 1_800_000;
        let reservation = |pub_id, state, expires_at| {
            Effect::Reservation(Reservation {
                pub_id,
                device,
                state,
                expires_at,
                unspent: 0,
                sources: vec![],
            })
        };
        store.transaction(|| {
            let mut effects = vec![
                reservation(RECENT_COMMIT, ReservationState::Committed, resolving_at),
                reservation(RECENT_EXPIRY, ReservationState::Expired, resolving_at),
                reservation(OPEN_PUBLICATION, ReservationState::Open, open_at),
            ];
            for i in 0..if history { 4_000 } else { 1 } {
                effects.extend([
                    reservation(
                        id_at(100_000 + i),
                        ReservationState::Committed,
                        now - 8 * DAY,
                    ),
                    reservation(id_at(200_000 + i), ReservationState::Expired, now - 8 * DAY),
                ]);
            }
            let batch = |n, domain, owner, seq_key, state, expires_at| Batch {
                key: BatchKey {
                    domain,
                    owner,
                    seq_key,
                },
                batch_id: id_at(300_000 + n),
                device,
                expires_at,
                claims: vec![PublishClaim {
                    object_id: id_at(400_000 + n),
                    object_type: 0,
                    wire_len: 64,
                    wire_b3: [0; 32],
                }],
                settlements: vec![Settlement::Pending],
                state,
                named_seq: 0,
            };
            let mut put = vec![
                batch(
                    0,
                    Domain::Publish,
                    OPEN_PUBLICATION,
                    SeqKey::BatchSeq(0),
                    BatchState::Open,
                    open_at,
                ),
                batch(
                    1,
                    Domain::Session,
                    [0x94; 16],
                    SeqKey::ClientKey([0x95; 16]),
                    BatchState::Open,
                    now + 900_000,
                ),
            ];
            put.extend([
                batch(
                    2,
                    Domain::Publish,
                    RECENT_COMMIT,
                    SeqKey::BatchSeq(0),
                    BatchState::Resolving,
                    resolving_at,
                ),
                batch(
                    3,
                    Domain::Session,
                    id_at(500_000),
                    SeqKey::ClientKey([0x95; 16]),
                    BatchState::Resolving,
                    resolving_at,
                ),
            ]);
            let mut registers = store.registers()?;
            let claimed_objects = put.len() as u64;
            let claimed_bytes = put.iter().map(|b| b.claims[0].wire_len).sum::<u64>();
            registers.used_bytes += claimed_bytes;
            registers.claimed_bytes += claimed_bytes;
            registers.pending_claim_bytes += claimed_bytes;
            registers.claimed_objects += claimed_objects;
            registers.pending_claim_objects += claimed_objects;
            effects.push(Effect::Registers(registers));
            let open = put.iter().map(|b| b.key).collect();
            // Resolving uploads are live work that must block overlapping claims.
            // Grow only terminal batch history so both fixtures have the same live work.
            if history {
                for i in 0..29 {
                    for (domain, seq_key, n) in [
                        (Domain::Publish, SeqKey::BatchSeq(0), 4 + 2 * i),
                        (Domain::Session, SeqKey::ClientKey([0x95; 16]), 5 + 2 * i),
                    ] {
                        let mut terminal = batch(
                            n,
                            domain,
                            id_at(600_000 + i),
                            seq_key,
                            BatchState::Resolved,
                            resolving_at,
                        );
                        terminal.settlements = vec![Settlement::Refunded];
                        put.push(terminal);
                    }
                }
            }
            effects.push(Effect::Batches {
                open,
                put,
                remove: vec![],
            });
            store.apply(&effects)?;

            // Put the global successor in the next chunk only when there is
            // history. Both fixtures leave entries in the probed chunk after
            // the minimum is removed, so they run the same write path.
            for chunk in 0..if history { 4 } else { 1 } {
                let entries: Vec<_> = (0..PAGE_ENTRIES)
                    .map(|i| {
                        let at = match (chunk, i) {
                            (0, 0) => minimum,
                            (0, 1) if !history => successor,
                            (1, 0) => successor,
                            _ => successor + 60_000,
                        };
                        (
                            id_at(1_000 + 2 * (chunk * PAGE_ENTRIES + i)),
                            at - UNCHARGED_RETAIN_MS,
                        )
                    })
                    .collect();
                let deadline = if chunk == 0 {
                    minimum
                } else if chunk == 1 {
                    successor
                } else {
                    successor + 60_000
                };
                store.exec(
                    "INSERT INTO v3_uncharged(chunk,first_id,bytes,min_deadline) VALUES(?,?,?,?)",
                    &[
                        number(u64::from(chunk))?,
                        blob(entries[0].0),
                        blob(encode(&entries)),
                        number(deadline)?,
                    ],
                )?;
            }
            store.exec(
                "UPDATE v2_registers SET uncharged_deadline=? WHERE id=1",
                &[number(minimum)?],
            )
        })
    };
    seed().map_err(|error| worker::Error::RustError(error.code().into()))?;
    worker::Response::ok("seeded request cost partitions")
}
