use std::{path::Path, sync::mpsc, thread, time::Duration};

use serde_json::{json, Value};
use subc_protocol::{Flags, Frame, FrameType, PROTOCOL_VERSION};
use subc_transport::{
    authenticate_server, read_frame, write_atomic, write_frame, ConnectionInfo, Endpoint,
    SCHEMA_VERSION,
};
use tokio::{net::TcpStream, sync::oneshot};

pub(crate) struct Daemon {
    calls: mpsc::Receiver<Question>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

pub(super) struct Question {
    pub request: Value,
    pub answer: oneshot::Sender<Option<Value>>,
}

impl Daemon {
    pub fn start(connection: &Path) -> Self {
        cortexkit_lease::create_private_dir(connection.parent().unwrap()).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let info = ConnectionInfo {
            schema: SCHEMA_VERSION,
            wire_version: Some(PROTOCOL_VERSION),
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: vec![5; 32],
            daemon_id: [7; 16],
            pid: std::process::id(),
            daemon_ver: "1.0.0".into(),
        };
        write_atomic(connection, &info).unwrap();
        let (reported, calls) = mpsc::channel();
        let (stop, mut shutdown) = oneshot::channel();
        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let mut sockets = tokio::task::JoinSet::new();
                    loop {
                        tokio::select! {
                            _ = &mut shutdown => break,
                            socket = listener.accept() => {
                                let (socket, _) = socket.unwrap();
                                sockets.spawn(handle(socket, info.clone(), reported.clone()));
                            }
                            joined = sockets.join_next(), if !sockets.is_empty() => {
                                joined.unwrap().unwrap();
                            }
                        }
                    }
                });
        });
        Self {
            calls,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    pub(super) fn question(&self, agent: &str) -> Question {
        let call = self
            .calls
            .recv_timeout(Duration::from_secs(8))
            .expect("agent.where call");
        assert_eq!(
            call.request,
            json!({"method":"agent.where","params":{"agent_id":agent}})
        );
        call
    }

    pub fn answer(&self, agent: &str, body: Option<Value>) {
        self.question(agent).answer.send(body).unwrap();
    }

    pub fn expect_no_question(&self) {
        assert!(matches!(
            self.calls.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.stop.take().unwrap().send(());
        let joined = self.thread.take().unwrap().join();
        if !thread::panicking() {
            joined.unwrap();
        }
    }
}

async fn handle(mut stream: TcpStream, info: ConnectionInfo, reports: mpsc::Sender<Question>) {
    if authenticate_server(
        &mut stream,
        &info.key,
        &info.daemon_id,
        &info.daemon_ver,
        Duration::from_secs(5),
    )
    .await
    .is_err()
    {
        // A dropped request can leave a second socket that closes before it
        // finishes connecting. It never carried an agent.where question.
        return;
    }
    let Ok(Some(frame)) = read_frame(&mut stream).await else {
        // Somebody who didn't wait for the connection, such as the vault's reader.
        return;
    };
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["op"], "server.describe");
    respond(&mut stream, &frame, json!({"op":"server.describe","protocol_ver":PROTOCOL_VERSION,"subc_ops":["route.open"],"capabilities":[],"connected_clients":1})).await;
    let Ok(Some(frame)) = read_frame(&mut stream).await else {
        return;
    };
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["op"], "route.open");
    if body["target"]["module_id"] == "claustrum" {
        // The sign-in of a backup asks the vault for an account token first. It goes
        // on without one when nobody answers.
        return;
    }
    assert!(body.to_string().contains("entorhinal"), "{body}");
    respond(
        &mut stream,
        &frame,
        json!({"op":"route.open","route_channel":1,"route_epoch":1}),
    )
    .await;
    let frame = read_frame(&mut stream).await.unwrap().unwrap();
    assert_eq!(frame.header.channel, 1);
    let request = serde_json::from_slice(&frame.body).unwrap();
    let (answer, sent) = oneshot::channel();
    reports.send(Question { request, answer }).unwrap();
    if let Ok(Some(body)) = sent.await {
        respond(&mut stream, &frame, body).await;
        // Let the client close the route after it reads the answer.
        let _ = read_frame(&mut stream).await;
    }
}

async fn respond(stream: &mut TcpStream, request: &Frame, body: Value) {
    let ty = if body.get("code").is_some() {
        FrameType::Error
    } else {
        FrameType::Response
    };
    let response = Frame::build(
        ty,
        Flags(0),
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &response).await.unwrap();
}
