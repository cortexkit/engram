//! Sends an upload's requests so that they can be cut off.
//!
//! An upload that has to stop lets the requests on their way finish for a
//! while. On a slow line one object can take many minutes, and the blocking
//! client can't give a request up before its timeout. Here every request is a
//! future instead: dropping it closes its connection, so nothing more is sent.
//!
//! A request that was cut off may or may not have reached the edge. That is the
//! same as a crash at this point: an object is sent again with the next
//! attempt, and the edge answers an identical stored object with its receipt.

use super::*;
use std::future::Future;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// How long requests on their way may still finish after an upload was asked to
/// stop. The run ends within a minute, together with what it saves afterwards.
const FINISH_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 30 });

/// Says since when an upload has been asked to stop, if it has been.
pub(crate) type StepAside<'a> = &'a dyn Fn() -> Option<Instant>;

/// Whether an upload asked to stop at `since` has used up its time.
pub(super) fn cut_off_due(since: Option<Instant>) -> bool {
    since.is_some_and(|since| since.elapsed() >= FINISH_LIMIT)
}

/// A client for the requests of one upload. Its connections live on its own
/// small runtime, because every thread of the upload uses them.
pub(super) struct CutOffClient {
    requests: reqwest::Client,
    background: Option<http::UploadClient>,
    /// `None` only while this is dropped.
    runtime: Option<tokio::runtime::Runtime>,
    /// Cuts off all requests that `send` waits for.
    cut: CancellationToken,
}

impl CutOffClient {
    pub(super) fn new() -> Result<Self, CloudError> {
        Self::start(true).map_err(CloudError::Http)
    }

    pub(super) fn start(background: bool) -> Result<Self, String> {
        let failed =
            |error: &dyn std::fmt::Display| format!("the upload client could not start: {error}");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("engram-upload")
            .enable_all()
            .build()
            .map_err(|error| failed(&error))?;
        let requests = if background {
            // Reqwest builds the request; only Hyper sends it in this mode.
            reqwest::Client::builder()
                .use_preconfigured_tls(crate::https::client_config())
                .no_proxy()
        } else {
            // Even a small save needs to be cancellable during a backup.
            crate::https::client_builder()
                .connect_timeout(http::CONNECT_TIMEOUT)
                .timeout(Duration::from_millis(CLOUD_REQUEST_TIMEOUT_MS))
        }
        .build()
        .map_err(|error| failed(&error))?;
        let cut = CancellationToken::new();
        let background = background.then(|| {
            let _runtime = runtime.enter();
            http::upload_client(&cut)
        });
        Ok(Self {
            requests,
            background,
            runtime: Some(runtime),
            cut,
        })
    }

    pub(super) fn client(&self) -> &reqwest::Client {
        &self.requests
    }

    pub(super) fn lane_ceiling(&self) -> usize {
        self.background
            .as_ref()
            .map_or(usize::MAX, http::UploadClient::lane_ceiling)
    }

    #[cfg(test)]
    pub(super) fn uses_background_transport(&self) -> bool {
        self.background.is_some()
    }

    #[cfg(test)]
    pub(super) fn refuse_priority_for_test(&self) {
        self.background.as_ref().unwrap().refuse_priority_for_test();
    }

    /// Cut off every request sent with `send`, now and from now on.
    pub(super) fn cut_off(&self) {
        self.cut.cancel();
    }

    /// Send one request and read its whole reply. `None` if it was cut off.
    pub(super) fn send(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Option<Result<HttpReply, AttemptError>> {
        self.send_until(request, self.cut.cancelled())
    }

    /// The same for a request of the thread that is told about a stop: it asks
    /// `step_aside` while it waits, instead of being cut off by another thread.
    pub(super) fn send_unless_stopped(
        &self,
        request: reqwest::RequestBuilder,
        step_aside: impl Fn() -> Option<Instant>,
    ) -> Option<Result<HttpReply, AttemptError>> {
        self.send_until(request, async {
            while !cut_off_due(step_aside()) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
    }

    fn send_until(
        &self,
        request: reqwest::RequestBuilder,
        cut: impl Future<Output = ()>,
    ) -> Option<Result<HttpReply, AttemptError>> {
        let runtime = self.runtime.as_ref()?;
        runtime.block_on(async {
            tokio::select! {
                biased;
                () = cut => {
                    // This path also runs when the requesting thread observes
                    // the end of the grace period itself.
                    #[cfg(windows)]
                    self.cut.cancel();
                    None
                },
                reply = self.read(request) => Some(reply),
            }
        })
    }

    async fn read(&self, request: reqwest::RequestBuilder) -> Result<HttpReply, AttemptError> {
        if let Some(client) = &self.background {
            return client.read(request).await;
        }
        let response = request
            .send()
            .await
            .map_err(|error| http::classify_send_error_with_fault(error, &mut None))?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = response.bytes().await.map(|body| body.to_vec());
        read_reply(status, headers, body)
    }
}

impl Drop for CutOffClient {
    fn drop(&mut self) {
        // Closing idle connections needs no wait, and this may run on a thread
        // that must not block.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{Ipv4Addr, TcpListener};

    /// An edge that takes connections and never answers.
    fn silent_edge() -> (TcpListener, String) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        (listener, url)
    }

    #[test]
    fn a_request_of_a_stopped_upload_ends_soon_and_not_at_once() {
        let (_edge, url) = silent_edge();
        let wire = CutOffClient::new().unwrap();
        // Far more than the connection takes in without a reader.
        let body = vec![0u8; 64 * 1024 * 1024];
        let stopped = Instant::now();
        let reply = wire.send_unless_stopped(wire.client().put(&url).body(body), || Some(stopped));
        assert!(reply.is_none(), "it was cut off");
        assert!(stopped.elapsed() >= FINISH_LIMIT, "it had time to finish");
        assert!(stopped.elapsed() < FINISH_LIMIT + Duration::from_secs(5));
    }

    #[test]
    fn cutting_off_ends_the_requests_of_every_lane() {
        let (_edge, url) = silent_edge();
        let wire = CutOffClient::new().unwrap();
        std::thread::scope(|scope| {
            let lanes: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| wire.send(wire.client().put(&url).body("object"))))
                .collect();
            std::thread::sleep(Duration::from_millis(200));
            assert!(lanes.iter().all(|lane| !lane.is_finished()));
            let cut = Instant::now();
            wire.cut_off();
            for lane in lanes {
                assert!(lane.join().unwrap().is_none());
            }
            assert!(cut.elapsed() < Duration::from_secs(5));
        });
    }

    #[test]
    fn cutting_off_discards_bytes_that_are_still_queued_to_send() {
        check_cut_off_discards_queued_bytes(false);
    }

    #[cfg(windows)]
    #[test]
    fn stopping_after_the_grace_period_discards_queued_bytes() {
        check_cut_off_discards_queued_bytes(true);
    }

    fn check_cut_off_discards_queued_bytes(stop_in_request: bool) {
        const RECEIVE_WINDOW: u32 = 16 * 1024;
        let edge = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let socket = tokio::net::TcpSocket::new_v4().unwrap();
                socket.set_recv_buffer_size(RECEIVE_WINDOW).unwrap();
                socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
                socket.listen(1).unwrap().into_std().unwrap()
            });
        let url = format!("http://{}", edge.local_addr().unwrap());
        let wire = CutOffClient::new().unwrap();
        let stopped = std::sync::OnceLock::new();
        std::thread::scope(|scope| {
            let upload = scope.spawn(|| {
                let request = wire.client().put(&url).body(vec![42u8; 32 * 1024 * 1024]);
                if stop_in_request {
                    wire.send_unless_stopped(request, || stopped.get().copied())
                } else {
                    wire.send(request)
                }
            });
            let stream = accept_test_connection(&edge);
            let socket = socket2::SockRef::from(&stream);
            socket
                .set_recv_buffer_size(RECEIVE_WINDOW as usize)
                .unwrap();
            let receive_window = socket.recv_buffer_size().unwrap();
            assert!(
                receive_window <= 2 * RECEIVE_WINDOW as usize,
                "the fixture kept a {receive_window}-byte receive buffer"
            );
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let mut first_byte = [0];
            reader.read_exact(&mut first_byte).unwrap();
            assert_eq!(first_byte, [42]);

            // Stop reading until the receive window has filled, so there is
            // queued send data a graceful close could still deliver.
            std::thread::sleep(Duration::from_millis(100));
            let mut peek = vec![0; 1024 * 1024];
            reader.get_ref().set_nonblocking(true).unwrap();
            let queued = match reader.get_ref().peek(&mut peek) {
                Ok(queued) => queued,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => 0,
                Err(error) => panic!("could not peek at the receiver's backlog: {error}"),
            };
            reader.get_ref().set_nonblocking(false).unwrap();
            assert!(
                queued < peek.len(),
                "the peek must cover the entire receiver backlog"
            );
            let already_received = queued + reader.buffer().len();
            if stop_in_request {
                stopped.set(Instant::now() - FINISH_LIMIT).unwrap();
            } else {
                wire.cut_off();
            }
            assert!(upload.join().unwrap().is_none());
            let mut buffered = Vec::new();
            let reset = reader.read_to_end(&mut buffered).unwrap_err();
            assert_eq!(reset.kind(), std::io::ErrorKind::ConnectionReset);
            let extra = buffered.len().saturating_sub(already_received);
            eprintln!("cut-off receive buffer: {receive_window} bytes, already received: {already_received} bytes, extra: {extra} bytes");
            // The connection sends on until the thread that closes it gets its
            // turn. Within one computer a few milliseconds are megabytes, so
            // this only shows that the body wasn't sent to its end. That nothing
            // queued follows is what the reset above proves.
            assert!(
                extra <= 8 * 1024 * 1024,
                "the cut connection sent {extra} more bytes beyond the {already_received} already received"
            );
        });
    }

    #[test]
    fn an_early_refusal_does_not_wait_for_the_whole_object() {
        let (edge, url) = silent_edge();
        std::thread::scope(|scope| {
            let (answered, leave_open) = std::sync::mpsc::channel();
            let server = scope.spawn(move || {
                let mut stream = BufReader::new(accept_test_connection(&edge));
                let mut line = String::new();
                loop {
                    line.clear();
                    assert_ne!(stream.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" { break; }
                }
                let mut first_byte = [0];
                stream.read_exact(&mut first_byte).unwrap();
                assert_eq!(first_byte, [42]);
                stream.get_mut().write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                // Don't close the socket to unblock an uploader that insists
                // on writing the full body before reading the answer.
                let _ = leave_open.recv_timeout(Duration::from_secs(8));
            });
            let wire = CutOffClient::new().unwrap();
            let request = wire
                .client()
                .put(&url)
                .timeout(Duration::from_secs(5))
                .body(vec![42u8; 32 * 1024 * 1024]);
            let reply = wire.send(request);
            answered.send(()).unwrap();
            assert_eq!(reply.unwrap().unwrap().status, 413);
            server.join().unwrap();
        });
    }

    #[test]
    fn the_next_object_reuses_the_connection() {
        let (edge, url) = silent_edge();
        std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                let mut stream = accept_test_connection(&edge);
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                for expected in [b"first".as_slice(), b"second".as_slice()] {
                    let (_, _, body) = crate::test_support::mock_read_request(&mut stream);
                    assert_eq!(body, expected);
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .unwrap();
                }
            });
            let wire = CutOffClient::new().unwrap();
            for body in ["first", "second"] {
                let request = wire
                    .client()
                    .put(&url)
                    .timeout(Duration::from_secs(5))
                    .body(body);
                assert_eq!(wire.send(request).unwrap().unwrap().body, b"ok");
            }
            server.join().unwrap();
        });
    }

    #[test]
    fn a_redirect_does_not_resend_the_body_or_its_credentials() {
        let (edge, url) = silent_edge();
        let redirected = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let location = format!("http://{}/redirected", redirected.local_addr().unwrap());
        std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                let mut stream = accept_test_connection(&edge);
                assert_eq!(crate::test_support::mock_read_request(&mut stream).2, b"object");
                write!(stream, "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            });
            let wire = CutOffClient::new().unwrap();
            let request = wire
                .client()
                .put(&url)
                .bearer_auth("worker-token")
                .timeout(Duration::from_secs(3))
                .body("object");
            assert_eq!(wire.send(request).unwrap().unwrap().status, 307);
            redirected.set_nonblocking(true).unwrap();
            assert!(
                matches!(redirected.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
            );
            server.join().unwrap();
        });
    }

    #[test]
    fn refused_priority_logs_once_and_allows_only_two_parallel_uploads() {
        let (edge, url) = silent_edge();
        let wire = CutOffClient::new().unwrap();
        let log = crate::test_support::captured_log(|| {
            wire.refuse_priority_for_test();
            wire.refuse_priority_for_test();
        });
        assert_eq!(
            log.iter()
                .filter(|line| line
                    .contains("the system did not let uploads give way to other traffic"))
                .count(),
            1
        );
        assert_eq!(wire.lane_ceiling(), 2);

        let ready = std::sync::Barrier::new(5);
        std::thread::scope(|scope| {
            let lanes: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        ready.wait();
                        let request = wire
                            .client()
                            .put(&url)
                            .timeout(Duration::from_secs(8))
                            .body("object");
                        wire.send(request).unwrap().unwrap().status
                    })
                })
                .collect();
            ready.wait();
            let mut active = [accept_test_connection(&edge), accept_test_connection(&edge)];
            edge.set_nonblocking(true).unwrap();
            let until = Instant::now() + Duration::from_millis(300);
            while Instant::now() < until {
                assert!(
                    matches!(edge.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            edge.set_nonblocking(false).unwrap();
            for stream in &mut active {
                assert_eq!(crate::test_support::mock_read_request(stream).2, b"object");
                crate::test_support::mock_respond(stream, "text/plain", b"ok");
            }
            for _ in 0..2 {
                let mut stream = accept_test_connection(&edge);
                assert_eq!(
                    crate::test_support::mock_read_request(&mut stream).2,
                    b"object"
                );
                crate::test_support::mock_respond(&mut stream, "text/plain", b"ok");
            }
            for lane in lanes {
                assert_eq!(lane.join().unwrap(), 200);
            }
        });
    }
}
