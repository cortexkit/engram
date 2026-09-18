#[allow(dead_code)]
#[path = "support/real_worker.rs"]
mod real_worker;

use ed25519_dalek::SigningKey;
use libtest_mimic::{Arguments, Failed, Trial};
use real_worker::{runtime_availability, RuntimeAvailability, V2Credential, WorkerHarness};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

type Scenario = fn(&Mutex<WorkerHarness>) -> Result<(), String>;

enum SuiteFixture {
    Available(Box<Mutex<WorkerHarness>>),
    Missing(String),
    Failed(String),
}

pub const REQUIRED_RUNTIME_ENV: &str = "ENGRAM_REQUIRE_WORKER_RUNTIME";

pub fn is_required_runtime_active() -> bool {
    std::env::var(REQUIRED_RUNTIME_ENV).is_ok_and(|value| !value.is_empty() && value != "0")
}

pub fn evaluate_runtime_entry(
    require_env_set: bool,
    availability: &RuntimeAvailability,
) -> Result<(), String> {
    if require_env_set {
        if let RuntimeAvailability::Missing(reason) = availability {
            return Err(reason.clone());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let arguments = Arguments::from_args();
    let availability = runtime_availability();
    if let Err(reason) = evaluate_runtime_entry(is_required_runtime_active(), &availability) {
        eprintln!("{reason}");
        return ExitCode::FAILURE;
    }
    let fixture = Arc::new(match availability {
        RuntimeAvailability::Missing(reason) => SuiteFixture::Missing(reason),
        RuntimeAvailability::Available(wrangler) => match WorkerHarness::start(wrangler, &[]) {
            Ok(harness) => SuiteFixture::Available(Box::new(Mutex::new(harness))),
            Err(error) => SuiteFixture::Failed(format!(
                "real Worker runtime was present but failed to start: {error}"
            )),
        },
    });
    let trials = vec![
        trial(
            "lifecycle_write_is_observed_by_state_and_has_bidirectional_fences",
            Arc::clone(&fixture),
            lifecycle_write_is_observed_by_state_and_has_bidirectional_fences,
        ),
        trial(
            "roster_write_is_observed_by_chain_and_has_bidirectional_fences",
            Arc::clone(&fixture),
            roster_write_is_observed_by_chain_and_has_bidirectional_fences,
        ),
    ];
    let conclusion = libtest_mimic::run(&arguments, trials);
    conclusion.exit_code()
}

fn trial(name: &'static str, fixture: Arc<SuiteFixture>, scenario: Scenario) -> Trial {
    Trial::test(name, move || match fixture.as_ref() {
        SuiteFixture::Available(harness) => scenario(harness).map_err(Failed::from),
        SuiteFixture::Missing(reason) => Err(Failed::from(format!(
            "real Worker runtime unavailable: {reason}"
        ))),
        SuiteFixture::Failed(reason) => Err(Failed::from(reason.clone())),
    })
}

fn lifecycle_write_is_observed_by_state_and_has_bidirectional_fences(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let account = [0x31; 16];
    let device = SigningKey::from_bytes(&[0x32; 32]);
    let device_pseudonym =
        engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let record = b"v2-genesis-control-record".to_vec();
    let control_head = *blake3::hash(&record).as_bytes();
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut client = harness.client_for_account(account)?;
    let request = serde_json::json!({
        "operation": "genesis_create",
        "account_generation": 1,
        "quota_bytes": 1_000_000,
        "control_head": control_head,
        "control_record": record,
        "device": device_pseudonym,
    });
    let created = client.post_v2(account, "lifecycle", &request, V2Credential::AccountJwt)?;
    assert_status(created.status, 200, "lifecycle genesis")?;
    assert_bounded(created.row_counters(), 32, 128, "lifecycle genesis")?;

    let state = client.state(account)?;
    assert_status(state.status, 200, "state after genesis")?;
    let state_json = state.json()?;
    assert_equal(
        state_json["quota_bytes"].as_u64(),
        Some(1_000_000),
        "state observes quota",
    )?;
    assert_equal(
        state_json["control_head"].as_str(),
        Some(real_worker::hex(&control_head).as_str()),
        "state observes control head",
    )?;

    client.mint_worker_token(account, &device, control_head, 1)?;
    let denied = client.post_v2(account, "lifecycle", &request, V2Credential::WorkerToken)?;
    assert_status(denied.status, 403, "worker token lifecycle denial")?;
    Ok(())
}

fn roster_write_is_observed_by_chain_and_has_bidirectional_fences(
    harness: &Mutex<WorkerHarness>,
) -> Result<(), String> {
    let account = [0x41; 16];
    let device = SigningKey::from_bytes(&[0x42; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let genesis_record = b"v2-roster-genesis".to_vec();
    let genesis_head = *blake3::hash(&genesis_record).as_bytes();
    let harness = harness.lock().map_err(|_| "harness lock poisoned")?;
    let mut client = harness.client_for_account(account)?;
    let genesis = serde_json::json!({
        "operation": "genesis_create",
        "account_generation": 1,
        "quota_bytes": 1_000_000,
        "control_head": genesis_head,
        "control_record": genesis_record,
        "device": pseudonym,
    });
    assert_status(
        client
            .post_v2(account, "lifecycle", &genesis, V2Credential::AccountJwt)?
            .status,
        200,
        "roster account genesis",
    )?;
    client.mint_worker_token(account, &device, genesis_head, 1)?;

    let roster_record = b"v2-roster-control-cas".to_vec();
    let roster_head = *blake3::hash(&roster_record).as_bytes();
    let second_device = [0x43u8; 16];
    let request = serde_json::json!({
        "operation": "control_head_cas",
        "expected_head": genesis_head,
        "new_head": roster_head,
        "seq": 1,
        "record": roster_record,
        "devices": [pseudonym, second_device],
    });
    let account_denied = client.post_v2(account, "roster", &request, V2Credential::AccountJwt)?;
    assert_status(account_denied.status, 403, "account JWT roster denial")?;
    let updated = client.post_v2(account, "roster", &request, V2Credential::WorkerToken)?;
    assert_status(updated.status, 200, "worker roster update")?;
    assert_bounded(updated.row_counters(), 32, 128, "roster update")?;

    let chain_denied = client.get_v2(account, "chain?from=0", V2Credential::AccountJwt)?;
    assert_status(chain_denied.status, 403, "account JWT chain denial")?;
    let chain = client.get_v2(account, "chain?from=0", V2Credential::WorkerToken)?;
    assert_status(chain.status, 200, "worker chain read")?;
    if chain.body.len() <= 8 {
        return Err("chain read did not expose both committed control records".into());
    }
    if chain.header("x-engram-gc-alert").is_some()
        || chain.header("x-engram-quarantine-count").is_some()
    {
        return Err("retired v1 GC headers appeared on /chain".into());
    }
    Ok(())
}

fn assert_bounded(
    counters: Option<real_worker::ResponseRowCounters>,
    read_max: u64,
    write_max: u64,
    label: &str,
) -> Result<(), String> {
    let counters = counters.ok_or_else(|| format!("{label}: missing row counters"))?;
    if counters.rows_read > read_max || counters.rows_written > write_max {
        return Err(format!(
            "{label}: rows exceeded bound: read={} write={}",
            counters.rows_read, counters.rows_written
        ));
    }
    Ok(())
}

fn assert_status(actual: u16, expected: u16, label: &str) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected HTTP {expected}, got {actual}"))
    }
}

fn assert_equal<T: std::fmt::Debug + PartialEq>(
    actual: T,
    expected: T,
    label: &str,
) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected {expected:?}, got {actual:?}"))
    }
}
