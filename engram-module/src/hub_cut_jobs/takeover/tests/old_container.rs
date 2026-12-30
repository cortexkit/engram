use super::*;

#[test]
fn staged_old_container_ignores_an_active_lease_offline_and_after_restart() {
    let (dir, descriptor, mut state) = setup();
    state.keystore = Some(crate::keystore::KeystoreFile::new(&dir.0));
    crate::test_support::enroll_local_only(&state);
    crate::test_support::mark_cloud_enrollment(&state);
    let account = state.enrollment().unwrap().account_id;

    let store = state.store.as_ref().unwrap();
    let head = [17; 16];
    store
        .put_session_protected_union(SESSION, head, 1, &[head])
        .unwrap();
    store.put_writer_uploaded_through(SESSION, 7).unwrap();
    let sql = db(&descriptor);
    let put_old_lease =
        || {
            sql.execute(
        "INSERT OR REPLACE INTO lease_state(session_ref,state,classification_term,updated_at)
         VALUES(?1,'active',1,0)", [SESSION],
    ).unwrap()
        };
    put_old_lease();
    sql.execute(
        "INSERT INTO session_container_removals(session_ref,pending,token_object_id,floors)
         VALUES(?1,1,?2,'{}')",
        rusqlite::params![SESSION, head],
    )
    .unwrap();
    let params = request(ID, [3; 32]);
    command(&state, "cut.takeover", &params).unwrap();
    sql.execute("DELETE FROM session_in_place_takeovers", [])
        .unwrap();
    let incoming = HubImportItem {
        index: 0,
        session_ref: SESSION,
        stream: A,
        end_offset: 3,
        digest: Sha256::digest(b"new").into(),
        floor: 0,
        chaining: RunningSha256::new().chaining_value(),
        tail: &[],
        records: &[(11, 3)],
        seq_head: 11,
    };
    assert_eq!(
        store
            .install_hub_manifest(
                ID,
                std::slice::from_ref(&incoming),
                object(ID, ObjectIndex::Manifest).to_string().as_str()
            )
            .unwrap(),
        HubManifestInstall::Ready
    );
    assert!(store
        .import_hub_takeover_stream(
            ID,
            &incoming,
            &object(ID, ObjectIndex::Stream(0)).to_string(),
            1024,
            || Ok(b"new".as_slice())
        )
        .unwrap());
    store.finish_hub_takeover_parts(ID).unwrap();
    assert_eq!(
        store.hub_takeover(ID).unwrap().unwrap().phase,
        HubTakeoverPhase::Taken
    );
    sql.execute(
        "INSERT INTO writer_fold_state(session_ref,pending_fold) VALUES(?1,?2)",
        rusqlite::params![SESSION, br#"{"Plan":{"last_seq":7}}"#.as_slice()],
    )
    .unwrap();
    assert_eq!(
        command(&state, "cut.accept", &params).unwrap(),
        json!({"lifted":[]})
    );
    assert_eq!(store.writer_uploaded_through(SESSION).unwrap(), Some(7));
    assert!(store.pending_writer_fold_plan(SESSION).unwrap().is_none());
    assert!(!store.container_replacement_pending(SESSION).unwrap());
    assert_eq!(
        store.get_lease_state(SESSION).unwrap().unwrap().state,
        engram_store::LeaseState::Active
    );
    let saved: (Vec<u8>, Vec<u8>) = sql.query_row(
        "SELECT saved_head,saved_head_account FROM session_container_records WHERE session_ref=?1",
        [SESSION], |r| Ok((r.get(0)?, r.get(1)?)),
    ).unwrap();
    assert_eq!(saved, (head.to_vec(), account.to_vec()));

    let call = |state: &EngramState, method, params| {
        crate::session_door::execute(state, A, method, &params)
    };
    let id = crate::hex16(&SESSION);
    let session = json!({"sessionRef":id});
    for (offset, bytes, aside) in [(3, "21", false), (4, "3f", true)] {
        if aside {
            sql.execute(
                "UPDATE session_container_records SET state='set_aside' WHERE session_ref=?1",
                [SESSION],
            )
            .unwrap();
        }
        assert_eq!(
            call(
                &state,
                "session.admit",
                json!({"sessionRef":id,"fromOffset":offset,"bytes":bytes})
            )
            .unwrap()["durableOffset"],
            offset + 1
        );
        assert_eq!(
            call(&state, "session.offsets", session.clone()).unwrap(),
            json!({"durableOffset":offset + 1,"cloudOffset":0,"cloudBackup":false})
        );
        assert_eq!(
            call(
                &state,
                "session.checkpoint",
                json!({"sessionRef":id,"start":0,"end":offset + 1})
            )
            .unwrap_err()["error"],
            "cloud_backup_off"
        );
        assert_eq!(
            call(
                &state,
                "session.read",
                json!({"sessionRef":id,"fromOffset":20,"limit":3})
            )
            .unwrap_err(),
            json!({"error":"offset_out_of_range","streamEnd":offset + 1})
        );
        assert_eq!(
            state
                .session_force_take(&json!({"sessionRef":id,"confirm":true}))
                .unwrap_err()
                .0,
            "lease_unavailable"
        );
        assert_eq!(
            state.session_handoff(&session).unwrap_err().0,
            "lease_unavailable"
        );
        assert_eq!(
            state.session_backup_status().not_backed_up.get(&SESSION),
            Some(&aside)
        );
        let status = call(&state, "session.status", session.clone()).unwrap();
        assert_eq!(status["cloudBackup"], false);
        assert_eq!(status["olderCopyInBackup"], aside);

        drop(state.store.take());
        state.store = Some(EngramStore::open(&descriptor).unwrap());
        put_old_lease();
    }
    assert_eq!(
        call(
            &state,
            "session.read",
            json!({"sessionRef":id,"fromOffset":0,"limit":5})
        )
        .unwrap(),
        json!({"bytes":"6e6577213f","fromOffset":0,"endOffset":5,"streamEnd":5})
    );
    let mut digest = RunningSha256::new();
    digest.update(b"new!?");
    assert_eq!(
        call(&state, "session.digest", session).unwrap()["digest"],
        crate::hex_bytes(&digest.finish())
    );
}
