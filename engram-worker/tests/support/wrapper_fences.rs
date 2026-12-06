use super::{assert_equal, assert_refusal, Account};
use ed25519_dalek::{Signer, SigningKey};
use engram_worker_harness::{assert_response, ScenarioMutex, V2Credential, WorkerHarness};

pub(super) fn wrapper_write_is_observed_by_get_and_has_bidirectional_fences(
    harness: &ScenarioMutex<WorkerHarness>,
) -> Result<(), String> {
    let harness = harness.lock()?;
    let account = Account::create(&harness, 0x5e, 1_000_000)?;
    let locator = [0x98; 32];
    let mut wire = vec![0x99; 96];
    wire[..4].copy_from_slice(b"ENGW");
    let denied = account
        .client
        .put_wrapper(&locator, &wire, V2Credential::WorkerToken)?;
    assert_refusal(
        &denied,
        400,
        "wrapper_header_invalid",
        "unsigned worker token wrapper PUT",
    )?;

    // A separate locator, so the account sign-in refusal below is a fresh PUT.
    let signed_locator = [0x97; 32];
    let epoch = 1;
    let message = engram_core::wrapper_put::signing_message(
        &account.id,
        &signed_locator,
        blake3::hash(&wire).as_bytes(),
        epoch,
    );
    let other_device = SigningKey::from_bytes(&[0x96; 32]);
    let wrong_signature = other_device.sign(&message).to_bytes();
    let denied =
        account
            .client
            .put_signed_wrapper(&signed_locator, &wire, epoch, &wrong_signature)?;
    assert_refusal(
        &denied,
        403,
        "wrapper_signature_invalid",
        "worker token wrapper PUT signed by another device",
    )?;
    let signature = account.device.sign(&message).to_bytes();
    let signed = account
        .client
        .put_signed_wrapper(&signed_locator, &wire, epoch, &signature)?;
    assert_response(&signed, 200, "device-signed worker token wrapper PUT")?;

    // The account has a control head, so the account sign-in's unsigned
    // upload is refused and only the device-signed copy is stored.
    let refused = account
        .client
        .put_wrapper(&locator, &wire, V2Credential::AccountJwt)?;
    assert_refusal(
        &refused,
        403,
        "wrapper_signature_required",
        "account sign-in wrapper PUT after genesis",
    )?;
    let observed = account
        .client
        .get_wrapper(&signed_locator, V2Credential::AccountJwt)?;
    assert_response(&observed, 200, "wrapper GET observes PUT")?;
    assert_equal(observed.body, wire, "wrapper GET exact bytes")
}
