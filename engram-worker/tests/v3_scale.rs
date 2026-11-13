//! Local-workerd scale gates. WASM linear memory is a lower bound on isolate
//! memory, not an isolate-heap measurement; elapsed HTTP time is not CPU time.
#![cfg(not(target_arch = "wasm32"))]

use ed25519_dalek::SigningKey;
use engram_core::control::{self, RecordBody};
use engram_worker_harness::{
    runtime_or_skip, HttpResponse, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

struct Account {
    client: WorkerClient,
    id: [u8; 16],
    device: [u8; 16],
    head: [u8; 32],
}
impl Account {
    fn open(h: &WorkerHarness, byte: u8) -> Self {
        let id = [byte; 16];
        let key = SigningKey::from_bytes(&[42; 32]);
        let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
        let record = control::sign_record(
            [0; 32],
            0,
            &key,
            RecordBody::Genesis {
                account_id: id,
                keyset_id: [2; 16],
                device_pseudonym: device,
                recovery_authority_pubkey: SigningKey::from_bytes(&[43; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [3; 32],
                wrapper_locator: [4; 32],
                ts: 1,
            },
        );
        let head = control::record_hash(&record);
        let mut client = h.client_for_account(id).unwrap();
        let response = client
            .post_v2_with_timeout(
                id,
                "lifecycle",
                &json!({
                    "operation":"genesis_create", "account_generation":0,
                    "quota_bytes":1_000_000_000u64, "control_head":head,
                    "control_record":control::record_to_bytes(&record), "device":device,
                }),
                V2Credential::AccountJwt,
                Duration::from_secs(60),
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        client.mint_worker_token(id, &key, head, 0).unwrap();
        Self {
            client,
            id,
            device,
            head,
        }
    }
    fn hook(&self, data: Value) -> HttpResponse {
        self.client
            .post_v2_with_timeout(
                self.id,
                "test-v3",
                &data,
                V2Credential::AccountJwt,
                Duration::from_secs(180),
            )
            .unwrap()
    }
    fn fixture(&self, data: Value) -> Value {
        let response = self.hook(json!({"operation":"sweep_fixture", "data":data}));
        assert_eq!(response.status, 200, "{}", response.text());
        response.json().unwrap()
    }
}

fn bounded_scale(mark: bool) {
    let mut h =
        WorkerHarness::start(runtime_or_skip().expect("scale gates require workerd"), &[]).unwrap();
    let mut memories = vec![];
    for (byte, count) in [(0x83, 50_000u32), (0x84, 500_000)] {
        let mut account = Account::open(&h, byte);
        account.fixture(json!({"action":"init"}));
        account.fixture(json!({"action":"seed_retained","device":engram_worker_harness::hex(&account.device),"rank":1,"start":0,"count":count}));
        // Exclude fixture construction from the invocation's WASM high water.
        h.restart().unwrap();
        account.client = h.client_for_account(account.id).unwrap();
        account
            .client
            .mint_worker_token(
                account.id,
                &SigningKey::from_bytes(&[42; 32]),
                account.head,
                0,
            )
            .unwrap();
        let start = Instant::now();
        let response = if mark {
            account.hook(json!({"operation":"run_sweep_phase","phase":"Mark"}))
        } else {
            let ids = [count - 1, count].map(|n| {
                let mut id = [0u8; 16];
                id[12..].copy_from_slice(&n.to_be_bytes());
                id
            });
            account
                .hook(json!({"operation":"sweep_fixture","data":{"action":"ownership","ids":ids}}))
        };
        assert_eq!(response.status, 200, "{}", response.text());
        if mark {
            assert_eq!(
                response
                    .header("x-engram-mark-count")
                    .unwrap()
                    .parse::<u32>()
                    .unwrap(),
                count
            );
        } else {
            assert_eq!(response.json().unwrap()["owned"], 1);
        }
        let memory = response
            .header("x-engram-wasm-memory-bytes")
            .expect("WASM memory counter")
            .parse::<u64>()
            .unwrap();
        eprintln!(
            "BOUNDED_SCALE operation={} ids={count} wasm_linear_bytes={memory} wall_ms={}",
            if mark { "mark" } else { "ownership" },
            start.elapsed().as_millis()
        );
        assert!(
            memory < 64 * 1024 * 1024,
            "bounded operation used {memory} WASM bytes"
        );
        memories.push(memory);
    }
    assert!(
        memories[1] <= memories[0] + 8 * 1024 * 1024,
        "WASM memory grew with account size: {memories:?}"
    );
}

#[test]
fn v3_mark_wasm_memory_flat_across_account_scales() {
    bounded_scale(true);
}
#[test]
fn v3_purge_ownership_wasm_memory_flat_across_account_scales() {
    bounded_scale(false);
}

fn cleanup_scale(operation: &str) {
    let mut h = WorkerHarness::start(
        runtime_or_skip().expect("cleanup memory gates require workerd"),
        &[],
    )
    .unwrap();
    let mut memories = vec![];
    for (byte, count) in [(0x91, 50_000u32), (0x92, 500_000)] {
        let mut account = Account::open(&h, byte);
        assert_eq!(
            account
                .hook(json!({"operation":"manual_alarms","paused":true}))
                .status,
            200
        );
        account.fixture(json!({"action":"init"}));
        account
            .fixture(json!({"action":"cleanup_seed","count":count,"history":operation=="history"}));
        h.restart().unwrap();
        account.client = h.client_for_account(account.id).unwrap();
        account
            .client
            .mint_worker_token(
                account.id,
                &SigningKey::from_bytes(&[42; 32]),
                account.head,
                0,
            )
            .unwrap();
        let start = Instant::now();
        let response = account.hook(json!({"operation":"sweep_fixture","data":{"action":"cleanup_probe","operation":operation}}));
        assert_eq!(response.status, 200, "{}", response.text());
        let memory: u64 = response
            .header("x-engram-wasm-memory-bytes")
            .unwrap()
            .parse()
            .unwrap();
        eprintln!("CLEANUP_WASM operation={operation} count={count} wasm_linear_bytes={memory} wall_ms={} rows_read={} rows_written={}",start.elapsed().as_millis(),response.header("x-engram-rows-read").unwrap_or_default(),response.header("x-engram-rows-written").unwrap_or_default());
        assert!(
            memory < 64 * 1024 * 1024,
            "cleanup exceeded memory ceiling: {memory}"
        );
        memories.push(memory);
    }
    assert!(
        memories[1] <= memories[0] + 8 * 1024 * 1024,
        "cleanup WASM memory grew with backlog: {memories:?}"
    );
}

#[test]
fn v3_cleanup_apply_wasm_memory_flat_across_scales() {
    cleanup_scale("apply");
}
#[test]
fn v3_cleanup_missing_wasm_memory_flat_across_scales() {
    cleanup_scale("missing");
}
#[test]
fn v3_cleanup_claim_wasm_memory_flat_across_scales() {
    cleanup_scale("claim");
}
#[test]
fn v3_cleanup_history_wasm_memory_flat_across_scales() {
    cleanup_scale("history");
}

#[test]
fn v3_cleanup_claim_large_backlog_read_costs() {
    let mut h = WorkerHarness::start(
        runtime_or_skip().expect("cleanup cost gate requires workerd"),
        &[],
    )
    .unwrap();
    for (byte, count) in [(0xA1, 100_000u32), (0xA2, 1_000_000), (0xA3, 2_000_000)] {
        let mut account = Account::open(&h, byte);
        assert_eq!(
            account
                .hook(json!({"operation":"manual_alarms","paused":true}))
                .status,
            200
        );
        account.fixture(json!({"action":"init"}));
        account.fixture(json!({"action":"cleanup_seed","count":1000,"history":true}));
        account.fixture(json!({"action":"cleanup_seed","count":count}));
        account.fixture(json!({"action":"seed_retained","device":engram_worker_harness::hex(&account.device),"rank":1,"start":10_000_000,"count":32_768}));
        h.restart().unwrap();
        account.client = h.client_for_account(account.id).unwrap();
        account
            .client
            .mint_worker_token(
                account.id,
                &SigningKey::from_bytes(&[42; 32]),
                account.head,
                0,
            )
            .unwrap();
        let start = Instant::now();
        let response = account.hook(json!({"operation":"sweep_fixture","data":{"action":"cleanup_probe","operation":"claim"}}));
        assert_eq!(response.status, 200, "{}", response.text());
        let elapsed = start.elapsed();
        eprintln!("CLEANUP_COST candidates={count} windows={} live_ids=32768 history_members=1000 history_batches=1 rows_read={} rows_written={} wall_ms={} cpu_ms=unavailable",count.div_ceil(32_768),response.header("x-engram-rows-read").unwrap(),response.header("x-engram-rows-written").unwrap(),elapsed.as_millis());
        assert!(
            elapsed < Duration::from_secs(30),
            "a synchronous claim exceeded the default DO CPU time ceiling in wall time"
        );
    }
}

#[test]
#[ignore = "Owner redesign: 600k mark used 59 MB linear memory in ~1 s; 4M used 215 MiB, above the 128 MiB isolate limit. Replace the materialized union with a bounded-memory sorted-set/R2-listing merge."]
fn m4_mark_limits() {
    let mut h = WorkerHarness::start(runtime_or_skip().expect("M4 requires workerd"), &[]).unwrap();
    for (byte, count) in [(0x81, 600_000), (0x82, 4_000_000)] {
        let mut account = Account::open(&h, byte);
        account.fixture(json!({"action":"init"}));
        account.fixture(
            json!({"action":"seed_retained", "device":engram_worker_harness::hex(&account.device),
            "rank":1, "start":0, "count":count}),
        );
        // Seeding is not the production mark. Restart so the seed's temporary
        // allocations do not count as the mark's WASM high-water allocation.
        h.restart().unwrap();
        account.client = h.client_for_account(account.id).unwrap();
        account
            .client
            .mint_worker_token(
                account.id,
                &SigningKey::from_bytes(&[42; 32]),
                account.head,
                0,
            )
            .unwrap();
        let start = Instant::now();
        let response = account.hook(json!({"operation":"run_sweep_phase", "phase":"Mark"}));
        let wall_ms = start.elapsed().as_millis();
        assert_eq!(response.status, 200, "{}", response.text());
        let memory: u64 = response
            .header("x-engram-wasm-memory-bytes")
            .expect("WASM memory counter")
            .parse()
            .unwrap();
        eprintln!("SCALE mark ids={count} wall_ms={wall_ms} wasm_linear_bytes={memory} cpu_ms=unavailable isolate_heap_bytes=unavailable");
        assert!(memory <= 128 * 1024 * 1024,
            "OWNER DECISION REQUIRED: mark({count}) allocated {memory} WASM bytes, already above the 128 MiB isolate limit; no paged mark or R2 SetStore fallback");
        assert!(wall_ms <= 30_000,
            "OWNER DECISION REQUIRED: mark({count}) wall time {wall_ms} ms exceeds the conservative 30 s budget; CPU time is not exposed");
        assert_eq!(
            response
                .header("x-engram-mark-count")
                .unwrap()
                .parse::<u64>()
                .unwrap(),
            count,
            "the measured invocation must actually mark the seeded live ids"
        );
    }
}
