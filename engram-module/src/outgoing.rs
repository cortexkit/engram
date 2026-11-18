//! Outgoing consumers authenticate as engram using claims minted on its registration stream.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use subc_client_rs::{
    registration::{self, ClaimMinter},
    ClaimError, ModuleStream,
};
use subc_protocol::{
    claim::{ClaimMintReply, ClaimMintRequest, ClaimRateLimitedDetail},
    ErrorBody, Frame, FrameType,
};
use tokio::{
    sync::{mpsc, oneshot},
    time::{timeout_at, Instant},
};

use crate::{control_flags, ModuleError};

const MINT_TIMEOUT: Duration = Duration::from_secs(5);
static CONNECTION: OnceLock<Arc<Connection>> = OnceLock::new();
/// Set once the registration frame loop reads replies. A self claim minted
/// before then would wait out its whole deadline, because nothing reads its
/// reply.
static SERVING: AtomicBool = AtomicBool::new(false);

/// Record that the frame loop now reads every registration reply.
pub(crate) fn mark_serving() {
    SERVING.store(true, Ordering::Release);
}

/// Whether a self claim can be minted now. Without an adopted registration
/// connection (protocol tests that drive the loop over an in-memory stream)
/// nothing waits on the loop, so this is true.
pub(crate) fn serving() -> bool {
    CONNECTION.get().is_none() || SERVING.load(Ordering::Acquire)
}

/// Wait up to `limit` for [`serving`], for blocking startup work that runs
/// beside the frame loop's first moments and needs outgoing calls.
pub(crate) fn wait_until_serving(limit: Duration) -> bool {
    let deadline = std::time::Instant::now() + limit;
    while !serving() {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

pub(crate) fn adopt() -> Result<Box<dyn ModuleStream>, ModuleError> {
    let stream = registration::adopt_channel()
        .map_err(|error| ModuleError::Message(format!("registration channel: {error}")))?
        .ok_or(ModuleError::MissingRegistrationChannel)?;
    CONNECTION
        .set(Arc::new(Connection::default()))
        .map_err(|_| ModuleError::Message("registration channel already adopted".into()))?;
    Ok(stream)
}

pub(crate) fn install(writer: mpsc::Sender<Frame>) -> Result<(), ModuleError> {
    // Protocol tests drive module_loop over an in-memory stream. Production
    // instead takes ownership of the daemon's inherited registration stream
    // through the SDK before sending HELLO.
    let Some(connection) = CONNECTION.get() else {
        #[cfg(test)]
        return Ok(());
        #[cfg(not(test))]
        return Err(ModuleError::MissingRegistrationChannel);
    };
    connection.pending.lock().unwrap().writer = Some(writer);
    registration::install_claim_minter(connection.clone())
        .map_err(|error| ModuleError::Message(format!("registration claim minter: {error}")))
}

pub(crate) fn reply(frame: &Frame) -> bool {
    CONNECTION
        .get()
        .is_some_and(|connection| connection.reply(frame))
}

pub(crate) fn close() {
    if let Some(connection) = CONNECTION.get() {
        connection.close();
    }
}

#[derive(Default)]
struct Connection {
    pending: Mutex<Pending>,
}

#[derive(Default)]
struct Pending {
    next: u64,
    writer: Option<mpsc::Sender<Frame>>,
    calls: BTreeMap<u64, oneshot::Sender<Frame>>,
}

impl Connection {
    fn reply(&self, frame: &Frame) -> bool {
        if frame.header.channel != 0
            || frame.header.epoch != 0
            || !matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return false;
        }
        let sender = self
            .pending
            .lock()
            .unwrap()
            .calls
            .remove(&frame.header.corr);
        if let Some(sender) = sender {
            let _ = sender.send(frame.clone());
            true
        } else {
            false
        }
    }

    fn close(&self) {
        let mut pending = self.pending.lock().unwrap();
        pending.writer = None;
        pending.calls.clear();
    }

    async fn call(&self, request: &ClaimMintRequest) -> Result<Frame, ClaimError> {
        let (corr, writer, receiver) = {
            let mut pending = self.pending.lock().unwrap();
            let writer = pending.writer.clone().ok_or(ClaimError::Unavailable)?;
            // HELLO/readiness use 1/2; operator confirmations use multiples of
            // three. Claim calls use 4, 7, 10, ... and never wrap or reuse ids.
            let corr = pending
                .next
                .max(1)
                .checked_add(3)
                .ok_or(ClaimError::Unavailable)?;
            pending.next = corr;
            let (sender, receiver) = oneshot::channel();
            pending.calls.insert(corr, sender);
            (corr, writer, receiver)
        };
        let _guard = PendingCall {
            connection: self,
            corr,
        };
        let frame = Frame::build(
            FrameType::Request,
            control_flags(),
            0,
            0,
            corr,
            serde_json::to_vec(request).map_err(|_| ClaimError::Protocol)?,
        )
        .map_err(|_| ClaimError::Protocol)?;
        writer
            .send(frame)
            .await
            .map_err(|_| ClaimError::Unavailable)?;
        receiver.await.map_err(|_| ClaimError::Unavailable)
    }
}

struct PendingCall<'a> {
    connection: &'a Connection,
    corr: u64,
}

impl Drop for PendingCall<'_> {
    fn drop(&mut self) {
        self.connection
            .pending
            .lock()
            .unwrap()
            .calls
            .remove(&self.corr);
    }
}

#[subc_client_rs::async_trait]
impl ClaimMinter for Connection {
    async fn mint(&self, request: ClaimMintRequest) -> Result<ClaimMintReply, ClaimError> {
        let deadline = Instant::now() + MINT_TIMEOUT;
        loop {
            let reply = timeout_at(deadline, self.call(&request))
                .await
                .map_err(|_| ClaimError::Timeout)??;
            if reply.header.ty == FrameType::Error {
                let error: ErrorBody =
                    serde_json::from_slice(&reply.body).map_err(|_| ClaimError::Protocol)?;
                if error.code == subc_protocol::error_codes::CLAIM_RATE_LIMITED {
                    let detail: ClaimRateLimitedDetail =
                        serde_json::from_value(error.detail.ok_or(ClaimError::Protocol)?)
                            .map_err(|_| ClaimError::Protocol)?;
                    timeout_at(
                        deadline,
                        tokio::time::sleep(Duration::from_millis(detail.retry_after_ms)),
                    )
                    .await
                    .map_err(|_| ClaimError::Timeout)?;
                    continue;
                }
                return Err(ClaimError::Refused { code: error.code });
            }
            return serde_json::from_slice(&reply.body).map_err(|_| ClaimError::Protocol);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use subc_protocol::claim::{Claim, ClaimPurpose};

    fn connection() -> (Arc<Connection>, mpsc::Receiver<Frame>) {
        let (writer, receiver) = mpsc::channel(8);
        let connection = Arc::new(Connection::default());
        connection.pending.lock().unwrap().writer = Some(writer);
        (connection, receiver)
    }

    fn mint(
        connection: &Arc<Connection>,
    ) -> tokio::task::JoinHandle<Result<ClaimMintReply, ClaimError>> {
        let connection = Arc::clone(connection);
        tokio::spawn(async move {
            connection
                .mint(ClaimMintRequest::new(ClaimPurpose::SelfConnection))
                .await
        })
    }

    fn response(request: &Frame, ty: FrameType, body: impl serde::Serialize) -> Frame {
        Frame::build(
            ty,
            control_flags(),
            0,
            0,
            request.header.corr,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn mint_replies_are_multiplexed_on_disjoint_correlations() {
        let (connection, mut receiver) = connection();
        for expected in [4, 7] {
            let task = mint(&connection);
            let request = receiver.recv().await.unwrap();
            assert_eq!(request.header.corr, expected);
            assert_ne!(expected, crate::READY_CORR);
            assert_ne!(expected % 3, 0);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&request.body).unwrap(),
                json!({"op":"claim.mint", "purpose":"self"})
            );
            let reply = response(
                &request,
                FrameType::Response,
                ClaimMintReply::new(Claim::new("opaque"), 0),
            );
            let mut unrelated = reply.clone();
            for corr in [crate::HELLO_CORR, crate::READY_CORR, 3, 6] {
                unrelated.header.corr = corr;
                assert!(!connection.reply(&unrelated));
            }
            unrelated = reply.clone();
            unrelated.header.channel = 1;
            assert!(!connection.reply(&unrelated));
            unrelated = reply.clone();
            unrelated.header.epoch = 1;
            assert!(!connection.reply(&unrelated));
            unrelated = reply.clone();
            unrelated.header.ty = FrameType::Request;
            assert!(!connection.reply(&unrelated));
            assert!(connection.reply(&reply));
            assert!(!connection.reply(&reply));
            assert_eq!(task.await.unwrap().unwrap().claim, Claim::new("opaque"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rate_limits_retry_within_a_bounded_budget_and_remove_waiters() {
        let (connection, mut receiver) = connection();
        let task = mint(&connection);
        let request = receiver.recv().await.unwrap();
        assert!(connection.reply(&response(
            &request,
            FrameType::Error,
            json!({
                "code":"claim_rate_limited", "message":"wait", "detail":{"retry_after_ms":1}
            })
        )));
        let retry = receiver.recv().await.unwrap();
        assert_ne!(retry.header.corr, request.header.corr);
        assert_eq!(retry.body, request.body);
        assert!(connection.reply(&response(
            &retry,
            FrameType::Error,
            json!({
                "code":"claim_rate_limited", "message":"wait", "detail":{"retry_after_ms":60000}
            })
        )));
        assert!(matches!(task.await.unwrap(), Err(ClaimError::Timeout)));
        assert!(connection.pending.lock().unwrap().calls.is_empty());
    }

    #[tokio::test]
    async fn malformed_replies_refusals_and_closed_registration_fail_closed() {
        let (connection, mut receiver) = connection();
        let task = mint(&connection);
        let request = receiver.recv().await.unwrap();
        assert!(connection.reply(&response(
            &request,
            FrameType::Response,
            json!({"op":"other", "claim":"opaque", "expires_at_ms":0})
        )));
        assert!(matches!(task.await.unwrap(), Err(ClaimError::Protocol)));
        let task = mint(&connection);
        let request = receiver.recv().await.unwrap();
        assert!(connection.reply(&response(
            &request,
            FrameType::Error,
            json!({"code":"not_registered", "message":"closed"})
        )));
        assert!(
            matches!(task.await.unwrap(), Err(ClaimError::Refused { code }) if code == "not_registered")
        );
        let task = mint(&connection);
        let _request = receiver.recv().await.unwrap();
        connection.close();
        assert!(matches!(task.await.unwrap(), Err(ClaimError::Unavailable)));
        assert!(matches!(
            mint(&connection).await.unwrap(),
            Err(ClaimError::Unavailable)
        ));
        assert!(connection.pending.lock().unwrap().calls.is_empty());
    }
}
