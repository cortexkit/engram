//! Management-surface calls from Engram to another module on this computer.
//!
//! Capture holds and repo enumeration ask the module that owns some data to
//! act on it. Each call opens its own route and gives up at a deadline, so an
//! owner that stops answering cannot stall the caller.

use std::{future::Future, path::Path, time::Duration};

use serde_json::{json, Value};
use subc_protocol::{BindIdentity, ErrorBody, RouteTarget};

/// The longest one owner call may take, connect to reply. Callers also bound
/// the whole call with their own, usually shorter, deadline through
/// [`block_on_bounded`].
const OWNER_CALL_DEADLINE: Duration = Duration::from_secs(10 * 60);

#[derive(Debug)]
pub(crate) enum OwnerWireError {
    Transport(String),
}

/// Drive one owner call from blocking code, giving up after `deadline`.
///
/// Every owner call connects, authenticates, and then reads until the owner
/// answers, and only the handshake carries its own bound; an owner that takes
/// the request and goes quiet would block the caller forever. `Err` carries
/// the deadline that ran out.
///
/// The callers run on the blocking pool, inside the module's runtime. Without
/// one (a tool or test driving the module directly) a private single-threaded
/// runtime runs the call rather than panicking.
pub(crate) fn block_on_bounded<F: Future>(
    deadline: Duration,
    future: F,
) -> Result<F::Output, Duration> {
    let bounded = async move { tokio::time::timeout(deadline, future).await };
    let outcome = match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle.block_on(bounded),
        Err(_) => match tokio::runtime::Builder::new_current_thread()
            .on_thread_start(|| {
                crate::thread_protection::protect_current_thread("owner call runtime")
            })
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime.block_on(bounded),
            Err(error) => {
                tracing::warn!(error = %error, "could not start a call to another module");
                return Err(Duration::ZERO);
            }
        },
    };
    outcome.map_err(|_| deadline)
}

/// One management-surface call over a fresh self-claim connection. Routing
/// failures remain transport errors; only the owner's typed error is returned
/// as `Ok(Err(error))`.
///
/// Opens its own connection per call, and must keep doing so. A socket killed
/// without a TCP close or reset (host sleep/wake is the common cause) reports nothing:
/// writes vanish and the reader blocks, so the only symptom is a request
/// timeout. Caching this stream across calls would let one dead socket
/// silently swallow every later owner call.
pub(crate) async fn call_owner_method(
    connection_file_path: &Path,
    module: &str,
    identity: BindIdentity,
    method: &str,
    params: Value,
) -> Result<Result<Value, ErrorBody>, OwnerWireError> {
    use subc_client_rs::{CallError, CallOptions, ConsumerOptions, SubcConsumer};

    let transport = |error: &dyn std::fmt::Display| OwnerWireError::Transport(error.to_string());
    let consumer = SubcConsumer::connect(connection_file_path, ConsumerOptions::default())
        .await
        .map_err(|error| transport(&error))?;
    let result = async {
        let options = CallOptions {
            timeout: OWNER_CALL_DEADLINE,
            ..CallOptions::default()
        };
        let route = consumer
            .open_route(
                RouteTarget::ManagementSurface {
                    module_id: module.into(),
                },
                identity,
                options.clone(),
            )
            .await
            .map_err(|error| transport(&error))?;
        let request = serde_json::to_vec(&json!({"method": method, "params": params}))
            .map_err(|error| transport(&error))?;
        let response = match consumer.request(&route, request, options).await {
            Ok(body) => body,
            Err(CallError::Module(error)) => return Ok(Err(error)),
            Err(error) => return Err(transport(&error)),
        };
        let mut body: Value = serde_json::from_slice(&response).map_err(|error| {
            OwnerWireError::Transport(format!("owner response is malformed: {error}"))
        })?;
        // Management replies carry a result envelope; accepting a bare body
        // would conceal a provider contract mismatch.
        let result = body.get_mut("result").map(Value::take).ok_or_else(|| {
            OwnerWireError::Transport("owner response has no result envelope".into())
        })?;
        Ok(Ok(result))
    }
    .await;
    consumer.close().await;
    result
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf};

    use subc_protocol::{Flags, Frame, FrameType, Priority};
    use subc_transport::{read_frame, write_frame};

    use super::*;

    /// Complete the real handshake and optionally answer each route-open.
    /// Count routed requests to distinguish a route that never opened from an
    /// owner that never answered.
    fn test_owner_daemon(
        route_open: Option<Value>,
    ) -> (PathBuf, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use subc_transport::{authenticate_server, ConnectionInfo, Endpoint, SCHEMA_VERSION};
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-silent-owner-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        engram_core::private_fs::create_dir_all(&dir).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let key = vec![0x5A; 32];
        let daemon_id = [7u8; 16];
        let info = ConnectionInfo {
            schema: SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: key.clone(),
            daemon_id,
            pid: std::process::id(),
            daemon_ver: "0.50.3".into(),
        };
        let path = dir.join("connection.json");
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write as _;
        options
            .open(&path)
            .unwrap()
            .write_all(&serde_json::to_vec(&info).unwrap())
            .unwrap();
        let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = requests.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (mut stream, _) = listener.accept().await.unwrap();
                authenticate_server(
                    &mut stream,
                    &key,
                    &daemon_id,
                    "0.50.3",
                    std::time::Duration::from_secs(5),
                )
                .await
                .unwrap();
                while let Ok(Some(frame)) = read_frame(&mut stream).await {
                    if frame.header.channel != 0 {
                        observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        continue;
                    }
                    let body: Value = serde_json::from_slice(&frame.body).unwrap();
                    let reply = match body["op"].as_str() {
                        Some("server.describe") => {
                            json!({"op":"server.describe", "capabilities":[]})
                        }
                        Some("route.open") => {
                            let Some(reply) = route_open.as_ref() else {
                                continue;
                            };
                            let mut reply = reply.clone();
                            reply["op"] = json!("route.open");
                            reply
                        }
                        _ => continue,
                    };
                    let response = Frame::build(
                        FrameType::Response,
                        Flags::new(false, Priority::Passive, false),
                        0,
                        0,
                        frame.header.corr,
                        serde_json::to_vec(&reply).unwrap(),
                    )
                    .unwrap();
                    write_frame(&mut stream, &response).await.unwrap();
                }
            });
        });
        (path, requests)
    }

    /// Run one owner call on its own thread and return its transport error,
    /// failing (rather than hanging the suite) if it never returns.
    fn call_error_within(connection: PathBuf, deadline: Duration) -> String {
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let reply = block_on_bounded(
                deadline,
                call_owner_method(
                    &connection,
                    "subconscious-broca",
                    BindIdentity::new("engram-owner-call-test", "s-1"),
                    "import_unit",
                    json!({"id": "s-1"}),
                ),
            );
            let text = match reply {
                Err(elapsed) => format!("owner did not answer within {elapsed:?}"),
                Ok(Err(OwnerWireError::Transport(text))) => text,
                Ok(Ok(answer)) => panic!("the test owner never answers: {answer:?}"),
            };
            let _ = sent.send(text);
        });
        received
            .recv_timeout(Duration::from_secs(20))
            .expect("the owner call must return on its own deadline, not hang")
    }

    /// The short deadline covers the handshake too, even without a Tokio runtime.
    #[test]
    fn a_silent_route_open_is_cut_off_without_a_runtime() {
        let (connection, requests) = test_owner_daemon(None);
        let error = call_error_within(connection, Duration::from_millis(300));
        assert_eq!(error, "owner did not answer within 300ms");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Drive the handshake separately so a busy runner cannot spend the whole
    /// deadline opening the route instead of waiting for the silent owner.
    #[test]
    fn a_silent_owner_is_cut_off_at_the_call_deadline() {
        let (connection, requests) =
            test_owner_daemon(Some(json!({"route_channel": 3, "route_epoch": 1})));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let mut call = Box::pin(call_owner_method(
            &connection,
            "subconscious-broca",
            BindIdentity::new("engram-owner-call-test", "s-1"),
            "import_unit",
            json!({"id": "s-1"}),
        ));
        runtime.block_on(async {
            tokio::select! {
                result = &mut call => panic!("unexpected owner reply: {result:?}"),
                () = tokio::time::sleep(Duration::from_secs(10)) => panic!("request not received"),
                () = async {
                    while requests.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                } => {}
            }
        });
        let _entered = runtime.enter();
        let deadline = Duration::from_millis(300);
        let guarded = async { tokio::time::timeout(Duration::from_secs(20), call).await };
        assert_eq!(block_on_bounded(deadline, guarded).unwrap_err(), deadline);
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A route channel or epoch outside its wire width is refused, not
    /// truncated into some other route's address.
    #[test]
    fn an_out_of_range_route_channel_is_refused_not_truncated() {
        let (connection, requests) =
            test_owner_daemon(Some(json!({"route_channel": 65_536 + 3, "route_epoch": 1})));
        let error = call_error_within(connection, Duration::from_secs(5));
        assert!(
            error.contains("failed to decode route.open response") && error.contains("u16"),
            "{error}"
        );
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
        let (connection, requests) = test_owner_daemon(Some(
            json!({"route_channel": 3, "route_epoch": u64::from(u32::MAX) + 1}),
        ));
        let error = call_error_within(connection, Duration::from_secs(5));
        assert!(
            error.contains("failed to decode route.open response") && error.contains("u32"),
            "{error}"
        );
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
