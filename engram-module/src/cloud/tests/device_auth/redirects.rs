use super::super::{json_step, read_http_request_parts, scripted_server, CloudError, CloudTarget};
use ed25519_dalek::SigningKey;
use engram_core::{control, jwt::b64url_encode, restore_preview::TOKEN_TYP};
use serde_json::json;
use std::{io::Write, net::TcpListener};

#[test]
fn a_restore_token_does_not_forward_a_signed_reset_on_redirect() {
    let account = [0x51; 16];
    let signer = SigningKey::from_bytes(&[0x52; 32]);
    let reset = control::sign_record(
        [0x53; 32],
        1,
        &signer,
        control::RecordBody::RecoveryReset {
            new_device_pubkey: SigningKey::from_bytes(&[0x54; 32])
                .verifying_key()
                .to_bytes(),
            device_pseudonym: [0x55; 16],
            recovery_authority_pubkey: signer.verifying_key().to_bytes(),
            wrapper_epoch: 0,
            ts: 1,
        },
    );
    let wire = control::record_to_bytes(&reset);
    for (typ, restore) in [(TOKEN_TYP, true), ("JWT", false)] {
        let (destination, redirected) =
            scripted_server(vec![json_step(200, json!({"applied": true}))]);
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let source = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let seen = read_http_request_parts(&mut stream);
            write!(
                stream,
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                destination.base_url,
            )
            .unwrap();
            seen
        });
        // The loopback servers only exercise client policy; they do not admit tokens.
        let header = b64url_encode(json!({"typ":typ}).to_string().as_bytes());
        let target = CloudTarget::new(
            format!("http://{address}"),
            format!("{header}.e30.fixture"),
            None,
        );
        let reply = target.recovery_reset_append(&account, &wire);
        if restore {
            assert!(
                matches!(reply, Err(CloudError::Rejected(307, _))),
                "{reply:?}"
            );
        } else {
            assert_eq!(reply.unwrap(), json!({"applied":true}));
        }
        let (method, path, body) = source.join().unwrap();
        assert_eq!(method, "POST");
        assert_eq!(path, format!("/a/{}/recovery", crate::hex16(&account)));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            json!({"record": wire})
        );
        let seen = redirected.join().unwrap();
        if restore {
            assert!(seen.is_empty(), "the redirect target received a request");
        } else {
            assert_eq!(seen, vec![(method, "/redirected".into(), body)]);
        }
    }
}
