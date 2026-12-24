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
    client: reqwest::Client,
    /// `None` only while this is dropped.
    runtime: Option<tokio::runtime::Runtime>,
    /// Cuts off all requests that `send` waits for.
    cut: CancellationToken,
}

impl CutOffClient {
    pub(super) fn new() -> Result<Self, CloudError> {
        let failed = |error: &dyn std::fmt::Display| {
            CloudError::Http(format!("the upload client could not start: {error}"))
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("engram-upload")
            .enable_all()
            .build()
            .map_err(|error| failed(&error))?;
        let client = http::upload_client().map_err(|error| failed(&error))?;
        Ok(Self {
            client,
            runtime: Some(runtime),
            cut: CancellationToken::new(),
        })
    }

    pub(super) fn client(&self) -> &reqwest::Client {
        &self.client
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
                () = cut => None,
                reply = read(request) => Some(reply),
            }
        })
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

async fn read(request: reqwest::RequestBuilder) -> Result<HttpReply, AttemptError> {
    let response = request.send().await.map_err(classify_send_error)?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response.bytes().await.map(|body| body.to_vec());
    read_reply(status, headers, body)
}

#[cfg(test)]
mod tests {
    use super::*;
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
                .map(|_| scope.spawn(|| wire.send(wire.client().get(&url))))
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
}
