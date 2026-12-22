use crate::support;
use serde_json::{json, Value};
use std::{future::Future, path::Path};
use subc_protocol::{
    manifest::{
        CapabilityDeclarations, Concurrency, ManagementOperation, ManagementOperationKind,
        ModuleManifest, ProviderRole,
    },
    scope::ScopeRecord,
    session::{
        HealthStatus, ModuleControlRequest, ModuleControlRequestFromModule, ModuleControlResponse,
    },
    Flags, Frame, FrameType, ModuleHelloBody, Priority, PROTOCOL_VERSION,
};
use subc_transport::{read_frame, write_frame};

pub(super) struct Provider(tokio::task::JoinHandle<()>);

impl Drop for Provider {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn serve<Handler, FutureReply>(
    connection: &Path,
    module: &str,
    nonce: Option<&str>,
    capabilities: &[&str],
    methods: &[(&str, ManagementOperationKind)],
    scopes: Vec<ScopeRecord>,
    handler: Handler,
) -> Provider
where
    Handler: Fn(Value) -> FutureReply + Send + Sync + 'static,
    FutureReply: Future<Output = (FrameType, Value)> + Send + 'static,
{
    let mut stream = support::connect_consumer(connection).await;
    let manifest = ModuleManifest::builder(module, "0.0.0")
        .protocol_ver(PROTOCOL_VERSION)
        .capabilities(Some(CapabilityDeclarations {
            provides: capabilities.iter().map(|name| (*name).into()).collect(),
            requires: Vec::new(),
            must_never_reach: Vec::new(),
        }))
        .provides(vec![ProviderRole::ManagementSurface {
            concurrency: Concurrency::ModuleManaged,
            operations: methods
                .iter()
                .map(|(name, kind)| ManagementOperation {
                    name: (*name).into(),
                    kind: kind.clone(),
                    description: None,
                })
                .collect(),
            config_schema: json!({"type":"object"}),
            observability: Vec::new(),
            identity_scope: Vec::new(),
        }])
        .build();
    let hello = ModuleHelloBody {
        manifest,
        protocol_ver: PROTOCOL_VERSION,
        control_ops: None,
        launch_nonce: nonce.map(str::to_owned),
        module_capabilities: None,
        resume_token: None,
    };
    let frame = Frame::build(
        FrameType::Hello,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        1,
        serde_json::to_vec(&hello).unwrap(),
    )
    .unwrap();
    write_frame(&mut stream, &frame).await.unwrap();
    let ack = support::read_frame_timeout_with(&mut stream, super::WAIT).await;
    assert_eq!(
        ack.header.ty,
        FrameType::HelloAck,
        "registration refused for {module}"
    );
    if !scopes.is_empty() {
        let body = serde_json::to_value(ModuleControlRequestFromModule::ScopeSync {
            generation: 1,
            scopes,
        })
        .unwrap();
        let reply = support::control_rpc(&mut stream, 2, body).await;
        assert_eq!(
            reply.header.ty,
            FrameType::Response,
            "scope registration: {}",
            String::from_utf8_lossy(&reply.body)
        );
    }
    Provider(tokio::spawn(async move {
        while let Ok(Some(frame)) = read_frame(&mut stream).await {
            if frame.header.ty != FrameType::Request {
                continue;
            }
            let (ty, reply) = if frame.header.channel == 0 {
                let control = serde_json::from_slice::<ModuleControlRequest>(&frame.body).unwrap();
                let reply = match control {
                    ModuleControlRequest::RouteBind { .. } => {
                        ModuleControlResponse::RouteBindAck {}
                    }
                    ModuleControlRequest::HealthCheck {} => ModuleControlResponse::HealthCheck {
                        status: HealthStatus::Ok,
                        detail: None,
                        metrics: None,
                        summary: None,
                    },
                };
                (FrameType::Response, serde_json::to_value(reply).unwrap())
            } else {
                handler(serde_json::from_slice(&frame.body).unwrap()).await
            };
            let reply = Frame::build_with_version(
                frame.header.ver,
                ty,
                frame.header.flags,
                frame.header.channel,
                frame.header.epoch,
                frame.header.corr,
                serde_json::to_vec(&reply).unwrap(),
            )
            .unwrap();
            if write_frame(&mut stream, &reply).await.is_err() {
                break;
            }
        }
    }))
}

pub(super) fn answer(result: Value) -> (FrameType, Value) {
    (FrameType::Response, json!({"result":result}))
}

pub(super) fn refuse(code: &str) -> (FrameType, Value) {
    (
        FrameType::Error,
        json!({"code":code,"message":"Scripted peer refusal"}),
    )
}
