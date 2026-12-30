use super::*;
use crate::restore_runtime::damaged::{DamagedDatabase, REFUSED};

#[tokio::test]
async fn restore_damage_refusal_keeps_row_order_caps_the_aggregate_and_ignores_unsafe_owners() {
    let (_path, state) = ceremony_test_state();
    bind_operator(&state, 9, 3);
    let header = call(3, RESTORE_RUN_OP, json!({})).header;
    let app = app_causes::AppContext::for_request(
        &header,
        Some(RESTORE_RUN_OP),
        state.management_routes.lock().unwrap().get(&9),
    )
    .unwrap()
    .with_stage(Some(started::Stage::Uncertain));
    let owners = [
        ("notes/database", Some("notes")),
        ("notes/another-database", Some("notes")),
        ("Unsafe/database", None),
        ("/unknown", None),
        ("mail-2/state", Some("mail-2")),
        ("graph/state", Some("graph")),
        ("repos/state", Some("repos")),
        ("inbox/state", Some("inbox")),
        ("ninth/state", Some("ninth")),
    ];
    let rows = owners
        .iter()
        .enumerate()
        .map(|(i, (entry_id, _))| {
            let mut row = json!({
                "entryId": entry_id, "path": "/database/path", "detail": "database diagnostic",
                "sentence": "Not restored."
            });
            if i >= 2 && i % 2 == 0 {
                row["checked"] = json!(false);
            }
            row
        })
        .collect::<Vec<_>>();
    let observations: Vec<DamagedDatabase> = serde_json::from_value(json!(rows)).unwrap();
    let message = json!({"message":"Not restored.", "damaged":rows}).to_string();
    let (writer, mut reader) = mpsc::channel(1);
    app_causes::send_shaped_refusal(
        &writer,
        &header,
        REFUSED,
        &message,
        Some(app.classify(REFUSED).with_restore_damage(&observations)),
    )
    .await
    .unwrap();
    let mut reply = decode_error(&reader.recv().await.unwrap());
    let mut aggregate = Vec::new();
    for (i, (_, owner)) in owners.iter().enumerate() {
        let code = if i >= 2 && i % 2 == 0 {
            "restore_database_unchecked"
        } else {
            REFUSED
        };
        let mut expected = json!({"code":code,"group":"other"});
        if let Some(owner) = owner {
            expected["values"] = json!({"module":{"id":owner}});
        }
        let row = reply["detail"]["damaged"][i].as_object_mut().unwrap();
        assert_eq!(row.get("causes"), Some(&json!([expected])));
        row.remove("causes");
        if i < 8 {
            expected["started"] = json!("unknown");
            aggregate.push(expected);
        }
    }
    assert_eq!(reply["detail"]["causes"], json!(aggregate));
    assert_eq!(reply["detail"]["damaged"], json!(rows));
    assert_eq!(reply["code"], REFUSED);

    // A row-looking message is not a typed restore finding, and an aggregate
    // without findings must not claim any database was checked.
    for message in [message.as_str(), "Database check problem."] {
        app_causes::send_shaped_refusal(
            &writer,
            &header,
            REFUSED,
            message,
            Some(app.classify(REFUSED)),
        )
        .await
        .unwrap();
        let reply = reader.recv().await.unwrap();
        assert_eq!(reply.header.ty, FrameType::Error);
        assert_eq!(
            reply.body,
            serde_json::to_vec(&route_error_body(REFUSED, message).unwrap()).unwrap()
        );
    }

    let (code, message) = crate::restore_runtime::restore_install_refusal(
        "notes/database",
        engram_core::restore::RestoreError::PreparedExpectationMissing {
            entry_id: "notes/database".into(),
        },
        &[],
    );
    assert_eq!(code, "restore_prepared_expectation_missing");
    app_causes::send_shaped_refusal(&writer, &header, &code, &message, Some(app.classify(&code)))
        .await
        .unwrap();
    let reply = reader.recv().await.unwrap();
    assert_eq!(reply.header.ty, FrameType::Error);
    assert_eq!(
        reply.body,
        serde_json::to_vec(&route_error_body(&code, &message).unwrap()).unwrap()
    );
}
