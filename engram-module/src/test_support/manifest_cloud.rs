use std::collections::BTreeMap;
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener};
use std::time::{Duration, Instant};

use crate::cloud::CloudTarget;
use engram_core::backup_source::HEADER_NAME;

pub(crate) type SeenRequest = (String, String, Vec<u8>, BTreeMap<String, String>);

/// A loopback edge that returns a body and source header on the same connection.
/// An unused last reply lets a test detect a request that should not be sent.
pub(crate) fn serve(
    replies: Vec<(u16, Vec<u8>, Option<String>)>,
) -> (CloudTarget, std::thread::JoinHandle<Vec<SeenRequest>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for (status, body, source) in replies {
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return requests;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("manifest server accept: {error}"),
                }
            };
            requests.push(super::mock_read_request_with_headers(&mut stream));
            write!(
                stream,
                "HTTP/1.1 {status} Scripted\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len(),
            )
            .unwrap();
            if let Some(source) = source {
                write!(stream, "{HEADER_NAME}: {source}\r\n").unwrap();
            }
            stream.write_all(b"\r\n").unwrap();
            stream.write_all(&body).unwrap();
        }
        requests
    });
    (CloudTarget::new(url, String::new(), None), server)
}
