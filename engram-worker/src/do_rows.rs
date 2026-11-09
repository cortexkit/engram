//! Storage diagnostics scoped to one Durable Object invocation, never persisted.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::rc::Rc;

#[derive(Default)]
struct Counters {
    reads: Cell<u64>,
    writes: Cell<u64>,
    stmts: Cell<u64>,
    kv_ops: Cell<u64>,
    kv_list_entries: Cell<u64>,
    route: Cell<&'static str>,
    outcome: Cell<&'static str>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Rc<Counters>>> = const { RefCell::new(None) };
}

fn with_active(work: impl FnOnce(&Counters)) {
    // Diagnostics must not turn a successful storage operation into an error.
    let _ = ACTIVE.try_with(|active| {
        if let Ok(active) = active.try_borrow() {
            if let Some(counters) = active.as_ref() {
                work(counters);
            }
        }
    });
}

fn add(counter: &Cell<u64>, value: u64) {
    counter.set(counter.get().saturating_add(value));
}

#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) fn sql(reads: u64, writes: u64) {
    with_active(|c| {
        add(&c.reads, reads);
        add(&c.writes, writes);
        add(&c.stmts, 1);
    });
}

pub(crate) fn kv() {
    with_active(|c| add(&c.kv_ops, 1));
}

pub(crate) fn list_entries(entries: u64) {
    with_active(|c| add(&c.kv_list_entries, entries));
}

pub(crate) fn route(route: &'static str) {
    with_active(|c| c.route.set(route));
}

pub(crate) fn outcome(outcome: &'static str) {
    with_active(|c| c.outcome.set(outcome));
}

pub(crate) fn page(complete: bool) {
    outcome(if complete { "complete" } else { "continuation" });
}

struct Restore(Option<Rc<Counters>>);

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = ACTIVE.try_with(|active| {
            if let Ok(mut active) = active.try_borrow_mut() {
                *active = self.0.take();
            }
        });
    }
}

async fn scoped<T>(counters: Option<Rc<Counters>>, work: impl Future<Output = T>) -> T {
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|cx| {
        // Install only for this poll, not across an await: another invocation
        // can run on the same isolate while this one is waiting for I/O.
        let previous = ACTIVE
            .try_with(|active| {
                active
                    .try_borrow_mut()
                    .ok()
                    .map(|mut active| std::mem::replace(&mut *active, counters.clone()))
            })
            .ok()
            .flatten();
        let _restore = previous.map(Restore);
        work.as_mut().poll(cx)
    })
    .await
}

pub(crate) async fn invocation<T>(
    class: &'static str,
    kind: &'static str,
    route: &'static str,
    work: impl Future<Output = worker::Result<T>>,
) -> worker::Result<T> {
    let counters = Rc::new(Counters {
        route: Cell::new(route),
        outcome: Cell::new("complete"),
        ..Default::default()
    });
    let started = crate::rows_sql::wall_clock_ms();
    let result = scoped(Some(Rc::clone(&counters)), work).await;
    let elapsed = crate::rows_sql::wall_clock_ms().saturating_sub(started);
    let outcome = if result.is_err() {
        "error"
    } else {
        counters.outcome.get()
    };
    // Every string is a static label. Paths, keys, identities and payloads are
    // deliberately excluded, including on unknown routes and error paths.
    let line = format!(
        "{{\"engram_do_rows\":1,\"class\":\"{class}\",\"kind\":\"{kind}\",\"route\":\"{}\",\"outcome\":\"{outcome}\",\"reads\":{},\"writes\":{},\"stmts\":{},\"kv_ops\":{},\"kv_list_entries\":{},\"ms\":{elapsed}}}",
        counters.route.get(), counters.reads.get(), counters.writes.get(),
        counters.stmts.get(), counters.kv_ops.get(), counters.kv_list_entries.get(),
    );
    log_line(&line);
    result
}

pub(crate) fn log_line(line: &str) {
    #[cfg(test)]
    TEST_LOGS.with(|logs| {
        if let Some(logs) = logs.borrow_mut().as_mut() {
            logs.push(line.to_owned());
        }
    });
    #[cfg(target_arch = "wasm32")]
    {
        // Call the console through a fallible bridge: a logging failure must
        // never replace the invocation's response or alarm retry result.
        use worker::{
            js_sys,
            wasm_bindgen::{JsCast, JsValue},
        };
        let _ = (|| -> Result<(), JsValue> {
            let console = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("console"))?;
            let log = js_sys::Reflect::get(&console, &JsValue::from_str("log"))?
                .dyn_into::<js_sys::Function>()?;
            log.call1(&console, &JsValue::from_str(line))?;
            Ok(())
        })();
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = line;
}

#[cfg(test)]
thread_local! {
    static TEST_LOGS: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn capture_logs<T>(work: impl FnOnce() -> T) -> (T, Vec<String>) {
    struct RestoreLogs(Option<Vec<String>>);
    impl Drop for RestoreLogs {
        fn drop(&mut self) {
            TEST_LOGS.with(|logs| *logs.borrow_mut() = self.0.take());
        }
    }
    let _restore = RestoreLogs(TEST_LOGS.with(|logs| logs.replace(Some(Vec::new()))));
    let result = work();
    let lines = TEST_LOGS.with(|logs| logs.take().unwrap_or_default());
    (result, lines)
}

pub(crate) fn fetch_route(path: &str) -> &'static str {
    // The account prefix contains an identity; only return known literals.
    let family = path
        .split('/')
        .nth(if path.starts_with("/session/") { 4 } else { 3 });
    match family.unwrap_or_default() {
        "session" => "session",
        "session-index" => "session-index",
        "session-settle" => "session-settle",
        "rows-op" => "rows-op",
        "state" => "state",
        "publish" => "publish",
        "restore" => "restore",
        "reclamation" => "reclamation",
        "lifecycle" => "lifecycle",
        "wrapper-bind" => "wrapper-bind",
        "purge" => "purge",
        "sync" => "sync",
        "sync-challenge" => "sync-challenge",
        "auth" => "auth",
        "chain" => "chain",
        "cut" => "cut",
        "generations" => "generations",
        "identity-log" => "identity-log",
        "meter" => "meter",
        "recovery" => "recovery",
        "record" => "record",
        "roster" => "roster",
        "session-meter" => "session-meter",
        "stream" => "stream",
        "stream-heads" => "stream-heads",
        _ => "other",
    }
}

pub(crate) struct Storage(worker::Storage);

pub(crate) fn storage(state: &worker::State) -> Storage {
    Storage(state.storage())
}

impl Storage {
    pub(crate) async fn get<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> worker::Result<Option<T>> {
        kv();
        self.0.get(key).await
    }

    pub(crate) async fn put<T: serde::Serialize>(&self, key: &str, value: T) -> worker::Result<()> {
        kv();
        self.0.put(key, value).await
    }

    pub(crate) async fn delete(&self, key: &str) -> worker::Result<bool> {
        kv();
        self.0.delete(key).await
    }

    pub(crate) async fn get_alarm(&self) -> worker::Result<Option<i64>> {
        kv();
        self.0.get_alarm().await
    }

    pub(crate) async fn set_alarm(
        &self,
        time: impl Into<worker::ScheduledTime>,
    ) -> worker::Result<()> {
        kv();
        self.0.set_alarm(time).await
    }

    pub(crate) async fn delete_alarm(&self) -> worker::Result<()> {
        kv();
        self.0.delete_alarm().await
    }

    pub(crate) async fn delete_all(&self) -> worker::Result<()> {
        kv();
        self.0.delete_all().await
    }

    pub(crate) async fn transaction<F, Fut>(&self, work: F) -> worker::Result<()>
    where
        F: FnOnce(Transaction) -> Fut + 'static,
        Fut: Future<Output = worker::Result<()>> + 'static,
    {
        let counters = ACTIVE
            .try_with(|active| active.try_borrow().ok().and_then(|active| active.clone()))
            .ok()
            .flatten();
        // workers-rs polls transaction callbacks through a separate JS promise,
        // outside the parent future's poll. Carry its invocation scope along.
        self.0
            .transaction(move |txn| scoped(counters, work(Transaction(txn))))
            .await
    }
}

pub(crate) struct Transaction(worker::Transaction);

impl Transaction {
    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn get<T: serde::de::DeserializeOwned>(&self, key: &str) -> worker::Result<T> {
        kv();
        self.0.get(key).await
    }

    pub(crate) async fn put<T: serde::Serialize>(&self, key: &str, value: T) -> worker::Result<()> {
        kv();
        self.0.put(key, value).await
    }

    pub(crate) async fn list_with_options(
        &self,
        options: worker::ListOptions<'_>,
    ) -> worker::Result<worker::js_sys::Map> {
        kv();
        let result = self.0.list_with_options(options).await;
        if let Ok(entries) = &result {
            list_entries(u64::from(entries.size()));
        }
        result
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn get_multiple(
        &self,
        keys: Vec<impl std::ops::Deref<Target = str>>,
    ) -> worker::Result<worker::js_sys::Map> {
        kv();
        self.0.get_multiple(keys).await
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn delete_multiple(
        &self,
        keys: Vec<impl std::ops::Deref<Target = str>>,
    ) -> worker::Result<usize> {
        kv();
        self.0.delete_multiple(keys).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows_sql::{
        consume_observed_cursor, CountingSql, InstanceGauge, RequestCounters, SqlBackend, SqlParam,
    };
    use std::sync::Arc;
    use std::task::Poll;

    #[test]
    fn log_capture_restores_outer_sink() {
        let (_, outer) = capture_logs(|| {
            log_line("outer before");
            let (_, inner) = capture_logs(|| log_line("inner"));
            assert_eq!(inner, ["inner"]);
            log_line("outer after");
        });
        assert_eq!(outer, ["outer before", "outer after"]);
    }

    struct CursorBackend;

    impl SqlBackend for CursorBackend {
        fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
            self.execute_with_reads(sql, params)
                .map(|(writes, _)| writes)
        }

        fn execute_with_reads(&self, _: &str, _: &[SqlParam]) -> Result<(u64, u64), String> {
            let consumed = Cell::new(false);
            let (_, reads, writes) = consume_observed_cursor::<()>(
                || {
                    consumed.set(true);
                    Ok(Vec::new())
                },
                || if consumed.get() { (7, 2) } else { (0, 0) },
            )?;
            Ok((writes, reads))
        }

        fn query_rows(&self, _: &str, _: &[SqlParam]) -> Result<Vec<Vec<u8>>, String> {
            unreachable!("typed queries only")
        }

        fn query_typed<T: serde::de::DeserializeOwned>(
            &self,
            _: &str,
            _: &[SqlParam],
        ) -> Result<(Vec<T>, usize), String> {
            let consumed = Cell::new(false);
            let (rows, reads, _) = consume_observed_cursor(
                || {
                    consumed.set(true);
                    Ok(vec![
                        serde_json::from_value(1.into()).map_err(|e| e.to_string())?
                    ])
                },
                || if consumed.get() { (3, 0) } else { (0, 0) },
            )?;
            Ok((rows, reads as usize))
        }
    }

    #[test]
    fn invocation_rows_include_write_reads_and_usage() {
        let observed = Rc::new(Counters::default());
        let request = RequestCounters::new(Arc::new(InstanceGauge::new("test".into())));
        let sql = CountingSql::new(Arc::new(CursorBackend), request.clone());
        futures_executor::block_on(scoped(Some(Rc::clone(&observed)), async {
            assert_eq!(
                *sql.query_typed::<u64>("SELECT value FROM data", &[])
                    .unwrap()[0],
                1
            );
            sql.exec_direct("UPDATE data SET value = 2", &[]).unwrap();
            sql.exec_usage("UPDATE usage SET value = 2", &[]).unwrap();
            sql.query_usage::<u64>("SELECT value FROM usage", &[])
                .unwrap();
        }));
        assert_eq!(
            observed.reads.get(),
            20,
            "3 SELECT + 7 UPDATE + 7 usage UPDATE + 3 usage SELECT"
        );
        assert_eq!(observed.writes.get(), 4);
        assert_eq!(observed.stmts.get(), 4);
        assert_eq!(
            request.snapshot().rows_read,
            3,
            "response budgets remain separate"
        );
        assert_eq!(request.snapshot().rows_written, 2);
        super::sql(100, 100);
        assert_eq!(
            observed.reads.get(),
            20,
            "no invocation scope leaks after completion"
        );
    }

    #[test]
    fn invocation_scopes_survive_interleaving_and_transaction_callbacks() {
        let first = Rc::new(Counters::default());
        let second = Rc::new(Counters::default());
        let first_work = scoped(Some(Rc::clone(&first)), async {
            sql(1, 2);
            let mut yielded = false;
            std::future::poll_fn(|cx| {
                if std::mem::replace(&mut yielded, true) {
                    Poll::Ready(())
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            kv();
            list_entries(5);
            Rc::clone(&first)
        });
        let second_work = scoped(Some(Rc::clone(&second)), async {
            sql(20, 30);
            kv();
        });
        let (callback, ()) =
            futures_executor::block_on(async { futures_util::join!(first_work, second_work) });
        // Like the workers-rs promise callback, this future is polled
        // separately, after its parent's poll has returned.
        futures_executor::block_on(scoped(Some(callback), async {
            sql(3, 4);
        }));
        assert_eq!(
            (first.reads.get(), first.writes.get(), first.stmts.get()),
            (4, 6, 2)
        );
        assert_eq!(
            (second.reads.get(), second.writes.get(), second.stmts.get()),
            (20, 30, 1)
        );
        assert_eq!((first.kv_ops.get(), first.kv_list_entries.get()), (1, 5));
        assert_eq!((second.kv_ops.get(), second.kv_list_entries.get()), (1, 0));
    }

    #[test]
    fn invocation_records_consumed_cost_on_decode_error() {
        let observed = Rc::new(Counters::default());
        futures_executor::block_on(scoped(Some(Rc::clone(&observed)), async {
            let result = consume_observed_cursor::<()>(|| Err("decode".into()), || (9, 1));
            assert_eq!(result.unwrap_err(), "decode");
        }));
        assert_eq!(
            (
                observed.reads.get(),
                observed.writes.get(),
                observed.stmts.get()
            ),
            (9, 1, 1)
        );
    }

    #[test]
    fn invocation_routes_never_include_identities_or_unknown_path_data() {
        assert_eq!(fetch_route("/a/private-account/state"), "state");
        assert_eq!(
            fetch_route("/a/private-account/session-index/private-object"),
            "session-index"
        );
        assert_eq!(fetch_route("/a/private-account/private-token"), "other");
        assert_eq!(
            fetch_route("/session/private-account/private-session/purge"),
            "purge"
        );
    }

    #[test]
    fn invocation_keeps_result_when_counter_scope_is_unavailable() {
        ACTIVE.with(|active| {
            let _borrowed = active.borrow_mut();
            let result =
                futures_executor::block_on(invocation("account", "fetch", "state", async {
                    sql(1, 2);
                    kv();
                    Ok(42)
                }));
            assert_eq!(result.unwrap(), 42);
        });
    }
}
