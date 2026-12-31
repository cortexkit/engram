use std::time::Duration;

use http_body_util::BodyExt;
use hyper::{header, Request};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use tokio::sync::Semaphore;
use tokio::time::{timeout_at, Instant};

use super::upload_priority::{Priority, FALLBACK_LANES};
use super::{classify_error, read_reply, AttemptError, HttpReply, CLOUD_REQUEST_TIMEOUT_MS};

mod connect;

pub(in crate::cloud) struct UploadClient {
    client: Client<connect::Connector, reqwest::Body>,
    priority: std::sync::Arc<Priority>,
}

impl UploadClient {
    pub(super) fn new(cut: &tokio_util::sync::CancellationToken) -> Self {
        let priority = Priority::start();
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .build(connect::Connector::new(priority.clone(), cut));
        Self { client, priority }
    }

    pub(in crate::cloud) fn lane_ceiling(&self) -> usize {
        if self.priority.unavailable() {
            FALLBACK_LANES
        } else {
            usize::MAX
        }
    }

    #[cfg(test)]
    pub(in crate::cloud) fn refuse_priority_for_test(&self) {
        self.priority
            .refused(&std::io::ErrorKind::PermissionDenied.into());
    }

    pub(in crate::cloud) async fn read(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<HttpReply, AttemptError> {
        let request = request
            .build()
            .map_err(|error| super::classify_send_error_with_fault(error, &mut None))?;
        let deadline = Instant::now()
            + request
                .timeout()
                .copied()
                .unwrap_or(Duration::from_millis(CLOUD_REQUEST_TIMEOUT_MS));
        let url = request.url().clone();
        let mut request: Request<reqwest::Body> = request
            .try_into()
            .map_err(|error| super::classify_send_error_with_fault(error, &mut None))?;
        request
            .headers_mut()
            .entry(header::ACCEPT)
            .or_insert(header::HeaderValue::from_static("*/*"));
        // A platform without background transport must not replace an eight
        // lane backup with eight unrestricted connections. This also covers
        // simultaneous chat saves, which don't use the backup coordinator.
        // If a later socket refuses the priority setting, requests already on
        // their way finish and the cap applies to new requests.
        static FALLBACK: Semaphore = Semaphore::const_new(FALLBACK_LANES);
        let _fallback = if self.priority.unavailable() {
            Some(
                timeout_at(deadline, FALLBACK.acquire())
                    .await
                    .map_err(timed_out)?
                    .expect("the upload semaphore is never closed"),
            )
        } else {
            None
        };
        let reply = timeout_at(deadline, self.client.request(request))
            .await
            .map_err(timed_out)?
            .map_err(|error| classify_error(&error, Some(&url), false, &mut None))?;
        let (parts, body) = reply.into_parts();
        let body = match timeout_at(deadline, body.collect()).await {
            Ok(body) => body
                .map(|body| body.to_bytes().to_vec())
                .map_err(|e| e.to_string()),
            Err(error) => Err(error.to_string()),
        };
        read_reply(parts.status.as_u16(), parts.headers, body)
    }
}

fn timed_out(error: tokio::time::error::Elapsed) -> AttemptError {
    AttemptError::Transport(error.to_string())
}
