//! Operator client for engram management ops on a live fleet daemon.
//!
//! The consumer route is the sanctioned invocation path for
//! ManagementSurface ops (the same pattern the ck CLI uses internally
//! for its own management domains); subc-probe's --tool flag serves the
//! tool plane only. Until a git-style `ck engram <verb>` dispatch
//! exists, this binary is the operator surface:
//!
//!   cargo run -p engram-module --example fleet_op -- \
//!     <connection-file> <method> [<params-json>]
//!
//! Prints the op's result JSON on stdout; errors go to stderr with a
//! non-zero exit.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use subc_protocol::{BindIdentity, Flags, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::net::TcpStream;
use tokio::time::timeout;

// Operator confirmation can take 290 seconds before the operation begins;
// leave at least 300 seconds, plus room for a long purge or restore.
const READ_TIMEOUT: Duration = Duration::from_secs(3600);

type OpResult<T> = Result<T, String>;

async fn connect(path: &Path) -> OpResult<TcpStream> {
    let connection =
        connection_file::read(path).map_err(|error| format!("read connection file: {error}"))?;
    let endpoint = connection
        .endpoints
        .first()
        .ok_or_else(|| "connection file has no endpoint".to_string())?;
    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|error| format!("connect: {error}"))?;
    authenticate_client(&mut stream, &connection, Duration::from_secs(2))
        .await
        .map_err(|error| format!("authenticate: {error}"))?;
    Ok(stream)
}

async fn read_frame_timeout(stream: &mut TcpStream) -> OpResult<subc_protocol::Frame> {
    timeout(READ_TIMEOUT, async {
        read_frame(stream)
            .await
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "subc connection closed".to_string())
    })
    .await
    .map_err(|_| format!("timed out waiting for subc frame ({READ_TIMEOUT:?})"))?
}

async fn control_rpc(
    stream: &mut TcpStream,
    corr: u64,
    body: Value,
) -> OpResult<subc_protocol::Frame> {
    let frame = subc_protocol::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    write_frame(stream, &frame)
        .await
        .map_err(|error| error.to_string())?;
    loop {
        let frame = read_frame_timeout(stream).await?;
        if frame.header.channel == 0
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            && frame.header.corr == corr
        {
            return Ok(frame);
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    const USAGE: &str = "usage: fleet_op [--help] <connection-file> <method> [<params-json>]\nOperator client for engram management ops on a live fleet daemon.";
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        std::process::exit(0);
    }
    for arg in &args {
        if arg.starts_with('-') {
            eprintln!("unknown option `{arg}`");
            std::process::exit(2);
        }
    }
    if args.len() < 2 {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    let connection_path = PathBuf::from(&args[0]);
    let method = args[1].clone();
    let params: Value = match args.get(2) {
        Some(raw) => match serde_json::from_str(raw) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("params are not valid JSON: {error}");
                std::process::exit(2);
            }
        },
        None => json!({}),
    };
    match run(&connection_path, &method, params).await {
        Ok(result) => {
            println!("{}", serde_json::to_string_pretty(&result).unwrap());
        }
        Err(error) => {
            eprintln!("fleet_op failed: {error}");
            std::process::exit(1);
        }
    }
}

async fn run(connection_path: &Path, method: &str, params: Value) -> OpResult<Value> {
    let mut stream = connect(connection_path).await?;
    let frame = control_rpc(
        &mut stream,
        1,
        json!({
            "op": "route.open",
            // FLEET_OP_SERVICE=<service_id> opens one of engram's internal
            // services (for example session-door) instead of the management surface.
            "target": match std::env::var("FLEET_OP_SERVICE") {
                Ok(service_id) => RouteTarget::InternalService {
                    module_id: "engram".into(),
                    service_id,
                },
                Err(_) => RouteTarget::ManagementSurface { module_id: "engram".into() },
            },
            "identity": BindIdentity::new(
                "engram-fleet-op",
                format!("op-{}", std::process::id()),
            )
        }),
    )
    .await?;
    if frame.header.ty != FrameType::Response {
        return Err(format!(
            "route.open failed: {}",
            String::from_utf8_lossy(&frame.body)
        ));
    }
    let value: Value = serde_json::from_slice(&frame.body).map_err(|error| error.to_string())?;
    let route = (
        value["route_channel"]
            .as_u64()
            .ok_or_else(|| format!("route.open missing channel: {value}"))? as u16,
        value["route_epoch"].as_u64().unwrap_or_default() as u32,
    );

    let request = subc_protocol::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route.0,
        route.1,
        2,
        serde_json::to_vec(&json!({"method": method, "params": params}))
            .map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    write_frame(&mut stream, &request)
        .await
        .map_err(|error| error.to_string())?;
    loop {
        let frame = read_frame_timeout(&mut stream).await?;
        if frame.header.corr != 2
            || !matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            continue;
        }
        let value: Value =
            serde_json::from_slice(&frame.body).map_err(|error| error.to_string())?;
        if frame.header.ty == FrameType::Error {
            return Err(value.to_string());
        }
        return value
            .get("result")
            .cloned()
            .ok_or_else(|| format!("management response has no result: {value}"));
    }
}
