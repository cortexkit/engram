use super::*;

#[test]
fn peer_keys_decodes_vendored_bare_reply() {
    #[derive(Deserialize)]
    struct Pack<'a> {
        #[serde(borrow)]
        cases: Vec<Case<'a>>,
    }

    #[derive(Deserialize)]
    struct Case<'a> {
        name: &'a str,
        reply: &'a serde_json::value::RawValue,
    }

    let bytes = crate::hub_test_vectors::bytes("callosum-peer-keys-v3.1", "cases.json");
    let pack: Pack<'_> = serde_json::from_slice(&bytes).unwrap();
    for name in [
        "engram_sees_bus_and_verification_keys",
        "engram_sees_bus_only_record",
    ] {
        let case = pack.cases.iter().find(|case| case.name == name).unwrap();
        // The reply is valid but contains no entry for this machine ID.
        assert_eq!(
            decode_peer_reply(Ok(case.reply.get().as_bytes().to_vec()), [4; 16]),
            Err(PeerKeyError::Missing),
            "{name}"
        );
    }
}

#[test]
fn peer_keys_vectors_select_machine_id_and_bus_kind() {
    let pack = crate::hub_test_vectors::json("callosum-peer-keys-v3.1", "cases.json");
    let cases = pack["cases"].as_array().unwrap();
    for name in [
        "engram_sees_bus_and_verification_keys",
        "engram_sees_bus_only_record",
    ] {
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        assert_eq!(case["caller"], "reserved:engram");
        assert_eq!(peer_request(), case["request"]);
        let mut reply = case["reply"].clone();
        let receiver = wire_hex::decode("853ecdb6e1681c3dc8c1c578d14c23a2").unwrap();
        // Another peer's fingerprint can be the requested machine ID; only
        // machine_id selects a peer, regardless of array order.
        reply["peers"].as_array_mut().unwrap().insert(
            0,
            json!({
                "fingerprint": "853ecdb6e1681c3dc8c1c578d14c23a2",
                "machine_id": "34343434343434343434343434343434",
                "key_record": {"keys": {"bus_seal_x25519": {"pub": "cafe", "version": "17"}}}
            }),
        );
        assert_eq!(select_peer_key(&reply, receiver).unwrap(), "ff06");
        // The projection vectors use shortened placeholder public keys;
        // production must refuse those rather than treating them as X25519 keys.
        let decode =
            |reply: &Value| decode_peer_reply(Ok(reply.to_string().into_bytes()), receiver);
        assert_eq!(
            decode(&reply),
            Err(PeerKeyError::InvalidReply("expected a 32-byte hex bus key"))
        );
        reply["peers"][1]["key_record"]["keys"]["bus_seal_x25519"]["pub"] = json!("fa".repeat(32));
        assert_eq!(decode(&reply).unwrap(), [0xfa; 32]);
        reply["peers"][1]["key_record"]["keys"]
            .as_object_mut()
            .unwrap()
            .remove("bus_seal_x25519");
        assert_eq!(decode(&reply), Err(PeerKeyError::Missing));
        reply["peers"].as_array_mut().unwrap().pop();
        assert_eq!(decode(&reply), Err(PeerKeyError::Missing));
    }
}

#[test]
fn callosum_route_errors_are_classified_by_code() {
    for (code, expected) in [
        ("fed_not_ready", PeerKeyError::NotReady),
        ("fed_internal", PeerKeyError::Internal),
        ("op_failed", PeerKeyError::Refused),
    ] {
        let error = CallError::Module(subc_protocol::ErrorBody::new(code, "unavailable"));
        assert_eq!(decode_peer_reply(Err(error), [4; 16]), Err(expected));
    }
    assert_eq!(
        decode_peer_reply(Ok(br#"{"result":{"peers":[]}}"#.to_vec()), [4; 16]),
        Err(PeerKeyError::InvalidReply("missing peers array"))
    );
}

#[test]
fn credential_open_refusals_follow_class_and_preserve_the_vault_code() {
    for (class, expected) in [
        ("transient", "unavailable"),
        ("transport", "unavailable"),
        ("auth_required", "unavailable"),
        ("invalid_response", "unavailable"),
        ("context_overflow", "unavailable"),
        ("unauthorized", "unavailable"),
        ("credential_absent", "receiver_key_unavailable"),
        ("permanent", "verify_failed"),
        ("a_new_class", "unavailable"),
    ] {
        let body = json!({"result":{"error":{"code":"unknown_to_engram","class":class}}});
        let failure = decode_open_reply(body.to_string().as_bytes()).unwrap_err();
        assert_eq!(failure.code, expected, "{class}");
        assert_eq!(
            failure.detail,
            Some(json!({"vaultCode":"unknown_to_engram"}))
        );
    }
}

#[test]
fn credential_open_requires_exactly_32_plaintext_bytes() {
    let decode = |size| {
        let body =
            json!({"result":{"key_id":"aa11", "plaintext_b64":STANDARD.encode(vec![42; size])}});
        decode_open_reply(body.to_string().as_bytes())
    };
    assert_eq!(decode(31), Err(KeyFailure::VERIFY_FAILED));
    assert_eq!(*decode(32).unwrap(), [42; 32]);
    assert_eq!(decode(33), Err(KeyFailure::VERIFY_FAILED));
}
