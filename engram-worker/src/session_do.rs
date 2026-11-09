//! Row-backed SESSION Durable Object.
//!
//! Besides the lease and token rows, this object owns the settlement outbox:
//! every accepted token CAS stores its request, and this object's alarm
//! delivers each stored request to the account Durable Object, which makes
//! the session's claimed tails `Live` (`CLOUD_PLANE_V2.md` §5, step 7). The
//! alarm is this object's own scheduler, separate from the account's.

use crate::account_do::rows_sql::{CountingSql, InstanceGauge, RequestCounters, SqlBackend};
use crate::decode_hex as hex_to_array;
use crate::session_sql_state::{
    drain_outbox, lease_status, outbox_plan, process_session_request, AlarmNext, DeliveryOutcome,
    SessionEffect, SessionIdentity, SessionRequest, SessionRows, SessionRowsError, SettleDelivery,
    SqlSessionRows,
};
use std::sync::Arc;
use worker::*;

fn session_alarm_test_hook(path: &str, test_binding: bool) -> bool {
    test_binding && (path.ends_with("/test-alarm") || path.ends_with("/test-alarm-release"))
}

#[cfg(test)]
#[test]
fn session_alarm_hold_and_release_are_refused_without_test_binding() {
    for path in ["/test-alarm", "/test-alarm-release"] {
        assert!(!session_alarm_test_hook(path, false));
        assert!(session_alarm_test_hook(path, true));
    }
    assert!(!session_alarm_test_hook("/lease", true));
}

#[durable_object]
pub struct EngramSessionDo {
    #[cfg(target_arch = "wasm32")]
    worker_sql: crate::account_do::rows_sql::WorkerSqlBackend,
    state: State,
    env: Env,
    meter_account: std::cell::RefCell<Option<String>>,
}

impl DurableObject for EngramSessionDo {
    fn new(state: State, env: Env) -> Self {
        #[cfg(target_arch = "wasm32")]
        let (state, worker_sql) = crate::account_do::rows_sql::WorkerSqlBackend::split_state(state);
        Self {
            state,
            env,
            meter_account: std::cell::RefCell::new(None),
            #[cfg(target_arch = "wasm32")]
            worker_sql,
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        crate::do_rows::invocation(
            "session",
            "fetch",
            crate::do_rows::fetch_route(&req.path()),
            self.fetch_observed(req),
        )
        .await
    }

    async fn alarm(&self) -> Result<Response> {
        crate::do_rows::invocation("session", "alarm", "outbox", self.alarm_observed()).await
    }
}

impl EngramSessionDo {
    async fn fetch_observed(&self, req: Request) -> Result<Response> {
        if session_alarm_test_hook(&req.path(), crate::test_hooks_enabled(&self.env)) {
            if req.method() == Method::Post {
                if req.path().ends_with("/test-alarm-release") {
                    // Release an existing alarm without running its handler
                    // inline, preserving the runtime's real delivery path.
                    if crate::do_rows::storage(&self.state)
                        .get_alarm()
                        .await?
                        .is_some()
                    {
                        crate::do_rows::storage(&self.state).set_alarm(1i64).await?;
                    }
                } else {
                    crate::do_rows::storage(&self.state)
                        .set_alarm(600_000i64)
                        .await?;
                }
            }
            return Response::from_json(
                &serde_json::json!({"alarm":crate::do_rows::storage(&self.state).get_alarm().await?}),
            );
        }
        if req.method() == Method::Delete && req.path().ends_with("/purge") {
            let outcome: Result<Response> = async {
                let path = req.path();
                let account = path.split('/').nth(2).unwrap_or_default();
                crate::record_session_meter(
                    &self.env,
                    account,
                    crate::metering::MeterDelta {
                        do_requests: 1,
                        ..Default::default()
                    },
                )
                .await?;
                crate::do_rows::storage(&self.state).delete_alarm().await?;
                // Deleting this store cannot recall a settlement request this
                // object already sent to the account. The account refuses it if
                // its account incarnation no longer matches. When a reply comes
                // back, the outbox row is acknowledged only if it is still the
                // same entry that was sent.
                crate::do_rows::storage(&self.state).delete_all().await?;
                self.meter_account.borrow_mut().take();
                crate::do_rows::storage(&self.state).delete_alarm().await?;
                Response::ok("session purged")
            }
            .await;
            return match outcome {
                Ok(response) => Ok(response),
                Err(error) => crate::internal_error("session purge", &error),
            };
        }
        let counters = RequestCounters::new(Arc::new(InstanceGauge::new("session".into())));
        let account = identity_from_path(&req.path()).map(|identity| identity.account);
        if let Some(account) = &account {
            let cached = self.meter_account.borrow().as_ref() == Some(account);
            if !cached {
                if crate::do_rows::storage(&self.state)
                    .get::<String>("meter_account")
                    .await?
                    .as_ref()
                    != Some(account)
                {
                    crate::do_rows::storage(&self.state)
                        .put("meter_account", account)
                        .await?;
                }
                *self.meter_account.borrow_mut() = Some(account.clone());
            }
        }
        let response = self.fetch_inner(req, counters.clone()).await;
        let mut response = match response {
            Ok(response) => response,
            Err(error) => crate::internal_error("session", &error)?,
        };
        // The account is awaiting this reply. Return its session usage with the
        // result instead of re-entering that same object with a meter request.
        let mut usage = counters.metered_usage();
        usage.do_requests += 1;
        response
            .headers_mut()
            .set(crate::SESSION_USAGE_HEADER, &serde_json::to_string(&usage)?)?;
        Ok(response)
    }

    async fn alarm_observed(&self) -> Result<Response> {
        let counters = RequestCounters::new(Arc::new(InstanceGauge::new("session".into())));
        let response = self.alarm_inner(counters.clone()).await;
        if let Some(account) = crate::do_rows::storage(&self.state)
            .get::<String>("meter_account")
            .await?
        {
            self.report_usage(&account, &counters).await;
        }
        response
    }
}

impl EngramSessionDo {
    async fn report_usage(&self, account: &str, counters: &RequestCounters) {
        let mut usage = counters.metered_usage();
        usage.do_requests += 1;
        if let Err(error) = crate::record_session_meter(&self.env, account, usage).await {
            console_error!("session usage not recorded for {account}: {error}");
        }
    }

    async fn fetch_inner(&self, mut req: Request, counters: RequestCounters) -> Result<Response> {
        if req.method() != Method::Post || !req.path().ends_with("/rows-op") {
            return Response::error("not found", 404);
        }
        let identity = identity_from_path(&req.path());
        let request = match req.json::<SessionRequest>().await {
            Ok(request) => request,
            Err(_) => return Response::error("malformed_session_request", 400),
        };
        crate::do_rows::route(match &request {
            SessionRequest::CancelCandidate { .. } => "cancel-candidate",
            SessionRequest::IndexMembership { .. } => "index-membership",
            SessionRequest::LeaseAcquire { .. } => "lease-acquire",
            SessionRequest::LeaseRead { .. } => "lease-read",
            SessionRequest::LeaseRenew { .. } => "lease-renew",
            SessionRequest::LeaseRelease { .. } => "lease-release",
            SessionRequest::TokenHeadCas { .. } => "token-head-cas",
            SessionRequest::SessionRootsAttest { .. } => "session-roots-attest",
            SessionRequest::OutboxRead => "outbox-read",
        });
        let membership_update = matches!(&request, SessionRequest::IndexMembership { .. });
        let token_cas = matches!(&request, SessionRequest::TokenHeadCas { .. });
        let (roots_device, include_pending_outbox) = match &request {
            SessionRequest::LeaseRead { device } => (*device, false),
            SessionRequest::OutboxRead => (None, true),
            _ => (None, false),
        };
        let now = if crate::test_hooks_enabled(&self.env) {
            crate::request_now(&req, &self.env)?
        } else {
            Date::now().as_millis()
        };
        let backend = Arc::new(CountingSql::new(self.backend(), counters));
        let lease_mutation = matches!(
            &request,
            SessionRequest::LeaseAcquire { .. }
                | SessionRequest::LeaseRenew { .. }
                | SessionRequest::LeaseRelease { .. }
        );
        if lease_mutation {
            console_log!(
                "session lease request path={} now={} request={:?} row={:?}",
                req.path(),
                now,
                request,
                SqlSessionRows::new(Arc::clone(&backend)).and_then(|rows| rows.lease())
            );
        }
        let result = self
            .apply_request(std::sync::Arc::clone(&backend), request, now, identity)
            .await;
        if result == Ok((true, None))
            && crate::test_hooks_enabled(&self.env)
            && req
                .headers()
                .get("x-engram-test-session-crash-before-arm")?
                .as_deref()
                == Some("yes")
        {
            return crate::typed_error(503, "session_crash_before_arm");
        }
        // A crash can commit the outbox before its alarm is armed. Repair that
        // missing wake on every contact, including replays and lease renewals,
        // without shortening a delivery retry that already has an alarm.
        if !SqlSessionRows::new(Arc::clone(&backend))
            .and_then(|rows| rows.pending_outbox(1))
            .map_err(rows_error)?
            .is_empty()
        {
            self.arm_delivery().await?;
        }
        let result = match result {
            Ok((_, cancelled)) => {
                if let Some(outcome) = cancelled {
                    return Response::from_json(&serde_json::json!({"outcome": outcome}));
                }
                if membership_update {
                    return Response::from_json(&serde_json::json!({"applied": true}));
                }
                SqlSessionRows::new(Arc::clone(&backend))
                    .and_then(|rows| lease_status(&rows, now, roots_device, include_pending_outbox))
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(status) => {
                if lease_mutation {
                    console_log!("session lease reply path={} now={} reply_at={} term={} acquire_id={} expiry={} unexpired={}", req.path(), now, Date::now().as_millis(), status["term"], status["currentAcquireId"], status["expiryDoMs"], status["unexpired"]);
                }
                Response::from_json(&status)
            }
            Err(SessionRowsError::Conflict(code)) => {
                console_log!(
                    "session lease refusal path={} now={} reply_at={} code={} row={:?}",
                    req.path(),
                    now,
                    Date::now().as_millis(),
                    code,
                    SqlSessionRows::new(Arc::clone(&backend)).and_then(|rows| rows.lease())
                );
                let mut body = serde_json::json!({"code": code});
                if token_cas {
                    body["head"] = serde_json::to_value(
                        SqlSessionRows::new(Arc::clone(&backend))
                            .and_then(|rows| rows.token_head())
                            .map_err(rows_error)?,
                    )?;
                }
                Ok(Response::from_json(&body)?.with_status(409))
            }
            Err(SessionRowsError::NotFound(code)) => {
                let head = SqlSessionRows::new(Arc::clone(&backend))
                    .and_then(|rows| rows.token_head())
                    .map_err(rows_error)?;
                Ok(
                    Response::from_json(&serde_json::json!({"code":code,"head":head}))?
                        .with_status(404),
                )
            }
            Err(SessionRowsError::BatchFloor { retry_after_do_ms }) => {
                let head = SqlSessionRows::new(Arc::clone(&backend))
                    .and_then(|rows| rows.token_head())
                    .map_err(rows_error)?;
                Ok(Response::from_json(&serde_json::json!({"code":"batch_floor", "retryAfterDoMs":retry_after_do_ms,"head":head}))?.with_status(429))
            }
            Err(error) if token_cas => {
                let head = SqlSessionRows::new(Arc::clone(&backend))
                    .and_then(|rows| rows.token_head())
                    .map_err(rows_error)?;
                console_log!("session CAS failed: {}", error);
                Ok(
                    Response::from_json(&serde_json::json!({"code":"internal_error","head":head}))?
                        .with_status(500),
                )
            }
            Err(error) => crate::internal_error("session rows-op", &error),
        }
    }

    async fn alarm_inner(&self, counters: RequestCounters) -> Result<Response> {
        let backend = Arc::new(CountingSql::new(self.backend(), counters));
        let rows = SqlSessionRows::new(Arc::clone(&backend)).map_err(rows_error)?;
        let Some(identity) = rows.identity().map_err(rows_error)? else {
            crate::do_rows::storage(&self.state).delete_alarm().await?;
            return Response::ok("no session outbox");
        };
        let plan = outbox_plan(&rows, &identity).map_err(rows_error)?;
        if plan.entries.is_empty() {
            crate::do_rows::storage(&self.state).delete_alarm().await?;
            return Response::ok("session outbox empty");
        }
        let receipt_key = crate::receipt_key(&self.env)?;
        let drained = drain_outbox(
            plan,
            async |delivery: &SettleDelivery| self.deliver(&identity, &receipt_key, delivery).await,
            async |effects: Vec<SessionEffect>| {
                self.in_transaction(Arc::clone(&backend), move |rows| rows.apply(&effects))
                    .await
            },
        )
        .await;
        match drained {
            Ok(AlarmNext::RetryAfter(delay)) => {
                crate::do_rows::outcome("retry");
                // workers-rs interprets integer alarm times as delays.
                crate::do_rows::storage(&self.state)
                    .set_alarm(delay as i64)
                    .await?;
            }
            Ok(AlarmNext::PageDone) => {
                if rows.pending_outbox(1).map_err(rows_error)?.is_empty() {
                    crate::do_rows::storage(&self.state).delete_alarm().await?;
                } else {
                    crate::do_rows::page(false);
                    crate::do_rows::storage(&self.state).set_alarm(1i64).await?;
                }
            }
            Err(error) => {
                // This object's own storage failed. Retry later rather than
                // throwing, which the runtime would retry at its own pace.
                console_error!("session outbox delivery could not record its outcome: {error}");
                crate::do_rows::outcome("retry");
                let failures = rows.delivery_failures().unwrap_or(0).saturating_add(1);
                crate::do_rows::storage(&self.state)
                    .set_alarm(crate::session_sql_state::delivery_retry_delay(failures) as i64)
                    .await?;
            }
        }
        Response::ok("session outbox delivered")
    }
}

/// The request path is `/session/<account>/<session_ref hex>/rows-op`, as the
/// account object's session route builds it.
fn identity_from_path(path: &str) -> Option<SessionIdentity> {
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    let ["session", account, session_ref, "rows-op"] = segments.as_slice() else {
        return None;
    };
    let session_ref = hex_to_array::<16>(session_ref)?;
    hex_to_array::<16>(account)?;
    Some(SessionIdentity {
        account: (*account).to_string(),
        session_ref,
    })
}

fn rows_error(error: SessionRowsError) -> Error {
    Error::RustError(error.to_string())
}

impl EngramSessionDo {
    #[cfg(target_arch = "wasm32")]
    fn backend(&self) -> std::sync::Arc<crate::account_do::rows_sql::WorkerSqlBackend> {
        std::sync::Arc::new(self.worker_sql.clone())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn backend(&self) -> std::sync::Arc<crate::account_do::rows_sql::MockSqlBackend> {
        std::sync::Arc::new(crate::account_do::rows_sql::MockSqlBackend::new())
    }

    /// Arm the delivery alarm unless one is already set. An alarm already
    /// set may be a backoff after a failed delivery; a new token CAS does
    /// not cut it short.
    async fn arm_delivery(&self) -> Result<()> {
        if crate::do_rows::storage(&self.state)
            .get_alarm()
            .await?
            .is_none()
        {
            crate::do_rows::storage(&self.state).set_alarm(1i64).await?;
        }
        Ok(())
    }

    /// Send one outbox entry to the account object's internal settlement
    /// route and classify the answer. Only a 200 carrying the account's
    /// committed report for this exact entry counts as decided. A refusal
    /// because the account was re-created (incarnation mismatch) or because no
    /// current hold covers this token update is terminal. Transport and
    /// storage failures retry.
    async fn deliver(
        &self,
        identity: &SessionIdentity,
        receipt_key: &[u8; 32],
        delivery: &SettleDelivery,
    ) -> DeliveryOutcome {
        let attempt = async {
            let body = serde_json::to_vec(delivery)?;
            let mac = crate::session_settle_mac(receipt_key, &identity.account, &body);
            let stub = self
                .env
                .durable_object("ENGRAM_ACCOUNT")?
                .id_from_name(&identity.account)?
                .get_stub()?;
            let headers = Headers::new();
            headers.set(crate::SESSION_SETTLE_MAC_HEADER, &mac)?;
            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_headers(headers)
                .with_body(Some(body.into()));
            let request =
                Request::new_with_init(&crate::session_settle_url(&identity.account), &init)?;
            let mut response = stub.fetch_with_request(request).await?;
            let status = response.status_code();
            let text = response.text().await?;
            Ok::<_, Error>((status, text))
        };
        match attempt.await {
            Ok((200, text)) => {
                match serde_json::from_str::<crate::session_sql_state::SettleAcknowledgement>(&text)
                {
                    Ok(ack)
                        if ack.account_incarnation == delivery.account_incarnation
                            && ack.seq == delivery.seq
                            && ack.blob_b3 == delivery.blob_b3 =>
                    {
                        DeliveryOutcome::Settled(ack.report)
                    }
                    Ok(_) => DeliveryOutcome::Transient(
                        "settlement acknowledgement identity mismatch".into(),
                    ),
                    Err(error) => {
                        DeliveryOutcome::Transient(format!("settlement report unreadable: {error}"))
                    }
                }
            }
            Ok((409, text))
                if serde_json::from_str::<serde_json::Value>(&text)
                    .ok()
                    .and_then(|body| body["code"].as_str().map(str::to_owned))
                    .is_some_and(|code| {
                        matches!(
                            code.as_str(),
                            "session_settle_incarnation_mismatch"
                                | "session_settle_candidate_mismatch"
                        )
                    }) =>
            {
                let body: serde_json::Value = serde_json::from_str(&text).unwrap();
                DeliveryOutcome::Refused(body["code"].as_str().unwrap().to_owned())
            }
            Ok((status, text)) => {
                console_error!("session settlement answered {status}: {text}");
                DeliveryOutcome::Transient(format!("{status}: {text}"))
            }
            Err(error) => {
                console_error!("session settlement unreachable: {error}");
                DeliveryOutcome::Transient(error.to_string())
            }
        }
    }

    /// Decide and write one request inside a single storage transaction.
    /// A request writes several fact rows (a token CAS sets the head and adds
    /// an outbox row), so they must commit together or not at all. Returns
    /// whether the request wrote an outbox row, which the alarm must deliver.
    async fn apply_request<B: SqlBackend + 'static>(
        &self,
        backend: std::sync::Arc<B>,
        request: SessionRequest,
        now: u64,
        identity: Option<SessionIdentity>,
    ) -> std::result::Result<(bool, Option<&'static str>), SessionRowsError> {
        self.in_transaction(backend, move |rows| {
            // Return the cancellation decision from the same transaction that
            // fences late delivery, not from a later read of a moving head.
            let cancelled = match &request {
                SessionRequest::CancelCandidate { seq, blob_b3, .. } => Some(
                    crate::session_sql_state::cancel_outcome(&*rows, *seq, *blob_b3)?,
                ),
                _ => None,
            };
            let mut effects = process_session_request(&*rows, request, now)?;
            let outbox_written = effects
                .iter()
                .any(|effect| matches!(effect, SessionEffect::SetOutbox(_)));
            if outbox_written {
                // The alarm needs to know which account to deliver to. A
                // request without the identity in its path cannot write an
                // outbox row the alarm could never deliver.
                let identity =
                    identity.ok_or(SessionRowsError::Conflict("session_identity_missing"))?;
                if rows.identity()?.as_ref() != Some(&identity) {
                    effects.push(SessionEffect::SetIdentity(identity));
                }
            }
            rows.apply(&effects)?;
            Ok((outbox_written, cancelled))
        })
        .await
    }

    /// Run row work in one storage transaction: all of its writes commit, or
    /// none do.
    async fn in_transaction<B, T, F>(
        &self,
        backend: std::sync::Arc<B>,
        work: F,
    ) -> std::result::Result<T, SessionRowsError>
    where
        B: SqlBackend + 'static,
        T: 'static,
        F: FnOnce(&mut SqlSessionRows<B>) -> std::result::Result<T, SessionRowsError> + 'static,
    {
        let work = move || {
            let mut rows = SqlSessionRows::new(backend)?;
            work(&mut rows)
        };
        #[cfg(target_arch = "wasm32")]
        {
            let outcome = std::rc::Rc::new(std::cell::RefCell::new(None));
            let captured = std::rc::Rc::clone(&outcome);
            let transaction = crate::do_rows::storage(&self.state)
                .transaction(move |_txn| async move {
                    let result = work();
                    let refused = result.is_err();
                    *captured.borrow_mut() = Some(result);
                    if refused {
                        // Returning an error rolls back every row written so far.
                        Err(Error::RustError("session request refused".into()))
                    } else {
                        Ok(())
                    }
                })
                .await;
            let result = outcome.borrow_mut().take();
            match (result, transaction) {
                (Some(Err(error)), _) => Err(error),
                (Some(Ok(value)), Ok(())) => Ok(value),
                (Some(Ok(_)), Err(error)) | (None, Err(error)) => {
                    Err(SessionRowsError::Storage(error.to_string()))
                }
                (None, Ok(())) => Err(SessionRowsError::Storage(
                    "session transaction did not run".into(),
                )),
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = &self.state;
            work()
        }
    }
}
