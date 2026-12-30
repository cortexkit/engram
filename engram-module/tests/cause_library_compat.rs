use cortexkit_causes::Causes;
use cortexkit_tls::Fault;
use serde_json::json;
use subc_protocol::{
    session::{HealthAnswer, HealthStatus, ModuleControlRequest, ModuleControlResponse},
    BindIdentity, RouteTarget,
};

#[test]
fn tls_cause_can_omit_host_and_carry_the_operation_stage() {
    for (fault, host) in [
        (Fault::ProxyUnreachable, "proxy.example:8080"),
        (Fault::ProxyRefused, "proxy.example:8080"),
        (Fault::ProxyWantsSignIn, "proxy.example:8080"),
        (Fault::Expired, "server.example"),
    ] {
        let mut expected = fault.cause(Some(host)).to_json_value();
        assert_eq!(expected["module"], "cortexkit-tls");
        assert_eq!(
            expected.as_object_mut().unwrap().remove("values"),
            Some(json!({ "host": host })),
            "{fault:?}"
        );
        assert!(expected.get("started").is_none());

        let hostless = fault.cause(None);
        hostless.check().unwrap();
        assert_eq!(hostless.to_json_value(), expected, "{fault:?}");

        for stage in ["no", "unknown", "yes"] {
            let staged = fault.cause(None).with_started(stage);
            staged.check().unwrap();
            expected["started"] = json!(stage);
            assert_eq!(staged.to_json_value(), expected, "{fault:?}: {stage}");
        }
    }
}

#[test]
fn protocol_health_answer_adds_only_optional_causes() {
    let legacy = ModuleControlResponse::HealthCheck {
        status: HealthStatus::Degraded,
        detail: Some("A connection failed".into()),
        metrics: Some(json!({ "backupProblem": "cloud_proxy_refused" })),
        summary: Some("Backups delayed".into()),
    };
    let answer = HealthAnswer::new(legacy.health_report().unwrap());
    let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
    assert_eq!(serde_json::to_vec(&answer).unwrap(), legacy_bytes);

    let causes = Causes::new(vec![Fault::ProxyRefused.cause(None)]).unwrap();
    let mut expected = serde_json::to_value(legacy).unwrap();
    expected["causes"] = serde_json::to_value(&causes).unwrap();
    let enriched = answer.with_causes(Some(causes.clone()));
    let wire = serde_json::to_value(enriched).unwrap();
    assert_eq!(wire, expected);
    assert_eq!(
        serde_json::from_value::<HealthAnswer>(wire)
            .unwrap()
            .causes(),
        Some(&causes)
    );
}

#[test]
fn protocol_bind_decodes_the_openers_causes_capability() {
    let mut wire = json!({
        "op": "route.bind",
        "route_channel": 7,
        "epoch": 2,
        "target": RouteTarget::ManagementSurface { module_id: "engram".into() },
        "identity": BindIdentity::new("app", "backup")
    });
    let legacy = serde_json::from_value::<ModuleControlRequest>(wire.clone()).unwrap();
    assert!(matches!(
        legacy,
        ModuleControlRequest::RouteBind {
            consumer_capabilities: None,
            ..
        }
    ));

    wire["consumer_capabilities"] = json!(["causes/v1"]);
    let bind = serde_json::from_value::<ModuleControlRequest>(wire).unwrap();
    let ModuleControlRequest::RouteBind {
        consumer_capabilities,
        ..
    } = bind
    else {
        panic!("expected a route.bind, got {bind:?}");
    };
    assert_eq!(consumer_capabilities.unwrap(), ["causes/v1"]);
}
