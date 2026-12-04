//! Dev tool: mint a test-only JWKS fixture + signed account JWTs for
//! smoke-testing a deployed engram-worker BEFORE account.cortexkit.io
//! serves the real JWKS. The keypair here is generated fresh per
//! invocation unless a seed file is supplied — nothing in this file is
//! a production secret, and the fixture must be REPLACED (not merged)
//! when the real account service goes live.
//!
//! Usage:
//!   cargo run -p engram-core --example mint_test_jwt -- keygen <seed-file>
//!   cargo run -p engram-core --example mint_test_jwt -- jwks <seed-file>
//!   cargo run -p engram-core --example mint_test_jwt -- token <seed-file> <account-hex-or-ulid> [ttl-secs]

use ed25519_dalek::{Signer, SigningKey};

#[path = "support/cli.rs"]
mod cli;

fn b64url(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut buf = [0u8; 3];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]);
        let chars = (chunk.len() * 8).div_ceil(6);
        for i in 0..chars {
            let shift = 18 - 6 * i;
            out.push(T[((n >> shift) & 0x3F) as usize] as char);
        }
    }
    out
}

const KID: &str = "engram-test-1";
const ISS: &str = "https://account.cortexkit.io";
const AUD: &str = "cortexkit-fed";

fn main() {
    const USAGE: &str = "usage: mint_test_jwt [--help] keygen <seed-file>\n       mint_test_jwt jwks <seed-file>\n       mint_test_jwt token <seed-file> <account-hex-or-ulid> [ttl-secs]";
    let args: Vec<String> = std::env::args().skip(1).collect();
    cli::check_help(&args, USAGE);
    for arg in &args {
        if arg.starts_with('-') {
            cli::refuse_unknown(arg);
        }
    }
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let path = args.get(1).expect("seed file path");
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).expect("OS CSPRNG");
            std::fs::write(path, seed).expect("write seed");
            eprintln!("seed written to {path} (0600 it yourself if it outlives this test)");
        }
        Some("jwks") => {
            let key = load(&args);
            let pk = key.verifying_key().to_bytes();
            println!(
                "{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"{KID}\",\"x\":\"{}\"}}]}}",
                b64url(&pk)
            );
        }
        Some("token") => {
            let key = load(&args);
            let sub = args.get(2).expect("account id (sub)");
            let ttl: u64 = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(3600);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let header = format!("{{\"alg\":\"EdDSA\",\"kid\":\"{KID}\"}}");
            let payload = format!(
                "{{\"iss\":\"{ISS}\",\"aud\":\"{AUD}\",\"sub\":\"{sub}\",\"exp\":{}}}",
                now + ttl
            );
            let signing_input = format!(
                "{}.{}",
                b64url(header.as_bytes()),
                b64url(payload.as_bytes())
            );
            let sig = key.sign(signing_input.as_bytes());
            println!("{signing_input}.{}", b64url(&sig.to_bytes()));
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

fn load(args: &[String]) -> SigningKey {
    let path = args.get(1).expect("seed file path");
    let seed: [u8; 32] = std::fs::read(path)
        .expect("read seed")
        .try_into()
        .expect("seed is 32 bytes");
    SigningKey::from_bytes(&seed)
}
