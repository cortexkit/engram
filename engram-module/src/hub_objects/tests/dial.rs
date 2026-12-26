use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cortexkit_test_support::ScratchDir;
use serde_json::{json, Value};
use subc_client_rs::SubcConsumer;
use subc_protocol::{Flags, Frame, FrameType, PROTOCOL_VERSION};
use subc_transport::{
    authenticate_server, generate_daemon_id, generate_key, read_frame, write_atomic, write_frame,
    ConnectionInfo, Endpoint, SCHEMA_VERSION,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::hub_objects::{nats::NatsHubObjects, HubError};

#[tokio::test]
async fn unreachable_hub_dial_returns_without_waiting_for_startup_retries() {
    let root = ScratchDir::new("engram-unreachable-hub");
    // The connection file must live in an owner-only directory.
    let run = root.path().join("run");
    cortexkit_lease::create_private_dir(&run).unwrap();
    let daemon = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let info = ConnectionInfo {
        schema: SCHEMA_VERSION,
        endpoints: vec![Endpoint {
            host: "127.0.0.1".into(),
            port: daemon.local_addr().unwrap().port(),
        }],
        key: generate_key().unwrap(),
        daemon_id: generate_daemon_id().unwrap(),
        pid: std::process::id(),
        daemon_ver: "1.0.0".into(),
        wire_version: Some(PROTOCOL_VERSION),
    };
    let path = run.join("connection.json");
    write_atomic(&path, &info).unwrap();
    let url = format!("nats://{}", broker.local_addr().unwrap());

    let result = timeout(Duration::from_secs(12), async {
        let (_daemon_stream, (), result) = tokio::join!(
            issue_hub_credential(daemon, info, url),
            async {
                // Accept the real NATS dial but never send INFO, so it times out.
                let (mut socket, _) = broker.accept().await.unwrap();
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            },
            async {
                let consumer = SubcConsumer::connect(&path, Default::default())
                    .await
                    .unwrap();
                NatsHubObjects::connect(Arc::new(consumer)).await
            },
        );
        result
    })
    .await
    .expect("one unreachable NATS dial must return before the bus startup grace");
    assert!(matches!(result, Err(HubError::Unavailable)));
}

async fn issue_hub_credential(daemon: TcpListener, info: ConnectionInfo, url: String) -> TcpStream {
    let (mut stream, _) = daemon.accept().await.unwrap();
    authenticate_server(
        &mut stream,
        &info.key,
        &info.daemon_id,
        &info.daemon_ver,
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let describe = read_frame(&mut stream).await.unwrap().unwrap();
    let body: Value = serde_json::from_slice(&describe.body).unwrap();
    assert_eq!(body["op"], "server.describe");
    respond(
        &mut stream,
        &describe,
        json!({
            "op": "server.describe",
            "protocol_ver": PROTOCOL_VERSION,
            "subc_ops": ["route.open"],
            "capabilities": [],
            "connected_clients": 1,
        }),
    )
    .await;

    let open = read_frame(&mut stream).await.unwrap().unwrap();
    let body: Value = serde_json::from_slice(&open.body).unwrap();
    assert_eq!(body["op"], "route.open");
    respond(
        &mut stream,
        &open,
        json!({"op":"route.open","route_channel":1,"route_epoch":1}),
    )
    .await;

    let request = read_frame(&mut stream).await.unwrap().unwrap();
    assert_eq!(request.header.channel, 1);
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body["method"], "ckbus.hub_credential");
    const BOX_ID: &str = "0123456789abcdef0123456789abcdef";
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 900;
    respond(
        &mut stream,
        &request,
        json!({"result": {
            "jwt": "test-jwt",
            "credential_public": "UHUBTEST",
            "exp": exp,
            "acct": format!("fed_{BOX_ID}"),
            "domain": "hub",
            "box_id": BOX_ID,
            "inbox_prefix": format!("ckdel.{BOX_ID}.engram"),
            "server_url": url,
        }}),
    )
    .await;
    stream
}

async fn respond(stream: &mut TcpStream, request: &Frame, body: Value) {
    let reply = Frame::build(
        FrameType::Response,
        Flags(0),
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &reply).await.unwrap();
}
