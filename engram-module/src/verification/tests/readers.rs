use crate::test_support::*;
use crate::*;
use engram_core::restore::ObjectReadSource;

mod module_reader_tests {
    use super::*;

    fn two_groups() -> (PathBuf, EngramState, engram_store::GenerationRow) {
        let (home, state) = fleet_backup_test_fixture();
        write_fleet_module(&home, "alpha", "alpha/state", 0x11);
        write_fleet_module(&home, "beta", "beta/state", 0x22);
        let (_, row) = capture_and_mark_published(&state, &json!({"captureOnly": true}));
        assert_eq!(pieced_root_for_row(&state, &row).pieces.len(), 2);
        (home, state, row)
    }

    fn install_cloud(
        state: &EngramState,
        row: &engram_store::GenerationRow,
    ) -> Arc<DirectoryCloud> {
        let staging = staging_dir_of(state, row);
        let dir = state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("cloud-copy");
        std::fs::create_dir_all(&dir).unwrap();
        for file in std::fs::read_dir(staging).unwrap() {
            let file = file.unwrap();
            if file.file_type().unwrap().is_file() {
                std::fs::copy(file.path(), dir.join(file.file_name())).unwrap();
            }
        }
        let cloud = Arc::new(DirectoryCloud {
            dir,
            reads: Default::default(),
        });
        *state.verify_cloud_override.lock().unwrap() = Some(cloud.clone());
        cloud
    }

    #[test]
    fn restore_small_unit_loads_only_participant_pieces() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, mut state, row) = two_groups();
        let root = pieced_root_for_row(&state, &row);
        let beta = root
            .entries
            .iter()
            .find(|entry| entry.entry_id == "beta/state")
            .unwrap();
        let beta_piece = &root.pieces[beta.spans[0].piece as usize];
        std::fs::remove_file(staging_dir_of(&state, &row).join(hex16(&beta_piece.object_id)))
            .unwrap();
        let config_path = home.join("unit-config.json");
        std::fs::write(
            &config_path,
            json!({"restoreKinds": [{"kind": "fixture", "participants": [
                {"module": "alpha", "paths": ["data.bin"], "source": "deliberately-absent"}
            ]}]})
            .to_string(),
        )
        .unwrap();
        state.settings = settings::Current::for_test(config::load(&config_path).unwrap().unwrap());
        // Reaching the configured source check proves alpha authenticated and
        // materialized without needing beta's missing piece or a live owner.
        let error = state
            .restore_unit(&json!({"generation": row.device_seq, "kind": "fixture", "id": "test"}))
            .unwrap_err();
        assert_eq!(error.0, "materialization_failed", "{error:?}");
        assert!(error.1.contains("source path is absent"), "{error:?}");
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn restore_run_fetches_only_selected_pieces_and_resolves_paths_before_loading() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, state, row) = two_groups();
        let root = pieced_root_for_row(&state, &row);
        let beta_piece = root
            .entries
            .iter()
            .find(|entry| entry.entry_id == "beta/state")
            .unwrap()
            .spans[0]
            .piece;
        let piece_path =
            staging_dir_of(&state, &row).join(hex16(&root.pieces[beta_piece as usize].object_id));
        // An unreadable unselected piece detects even an attempted local
        // read; an absent one also proves that no full load is required.
        let wire = std::fs::read(&piece_path).unwrap();
        std::fs::remove_file(&piece_path).unwrap();
        for unreadable in [false, true] {
            if unreadable {
                std::fs::create_dir(&piece_path).unwrap();
            }
            for selector in [
                json!({"paths": ["alpha/state"]}),
                json!({"entry": "alpha/state"}),
            ] {
                let target = home.join(format!(
                    "selected-{unreadable}-{}",
                    selector.get("entry").is_some()
                ));
                let mut params = json!({"generation": row.device_seq, "targetRoot": target});
                params
                    .as_object_mut()
                    .unwrap()
                    .extend(selector.as_object().unwrap().clone());
                state.restore_run(&params).unwrap();
                assert_eq!(
                    std::fs::read(target.join("alpha_state/data.bin")).unwrap(),
                    vec![0x11; 96_000]
                );
                assert!(!target.join("beta_state").exists());
            }
            let error = state
                .restore_run(&json!({"generation": row.device_seq, "paths": ["missing/state"]}))
                .unwrap_err();
            assert_eq!(error.0, "restore_paths_unmatched");
            let error = state
                .restore_run(&json!({"generation": row.device_seq, "entry": "missing/state"}))
                .unwrap_err();
            assert_eq!(error.0, "not_found");
        }
        std::fs::remove_dir(&piece_path).unwrap();
        std::fs::write(piece_path, wire).unwrap();
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn restore_run_checks_state_root_with_no_selector_and_all_entries_named() {
        use ed25519_dalek::Signer;
        let _kdf_slot = crate::test_support::kdf();
        let (home, state, row) = two_groups();
        let root = pieced_root_for_row(&state, &row);
        let mut commit = staged_manifest_commit(&state, &row);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        let reservation = store.reserve_generation().unwrap();
        let seq = reservation.device_seq();
        commit.header.writer_device_seq = seq;
        commit.header.state_root[0] ^= 1;
        commit.sig = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
            .sign(&commit.commit_hash())
            .to_bytes();
        let manifest_id = [0xa1; 16];
        let pub_id = [0xa2; 16];
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: manifest_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: row.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
        let wire = engram_core::envelope::seal(
            &ks.bmk_for_epoch(row.key_epoch).unwrap(),
            &context,
            &[0xa3; 24],
            &plaintext,
        )
        .unwrap();
        let staging = state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&pub_id));
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join(hex16(&manifest_id)), &wire).unwrap();
        store
            .record_generation_full(
                reservation,
                pub_id,
                commit.commit_hash(),
                manifest_id,
                row.key_epoch,
                engram_store::ChunkPolicy::ContentDefined,
                2,
                wire.len() as u64,
                &[],
                None,
            )
            .unwrap();
        let authenticated = engram_core::commit::verify_manifest_root_object(
            manifest_id,
            &plaintext,
            &engram_core::commit::CommitRef {
                object_id: manifest_id,
                commit_hash: commit.commit_hash(),
                key_epoch: row.key_epoch,
                encoding_id: context.encoding as u8,
            },
            None,
            &[ed25519_dalek::SigningKey::from_bytes(&ks.device_seed).verifying_key()],
        )
        .unwrap();
        assert_eq!(authenticated.entry_ids(), vec!["alpha/state", "beta/state"]);
        for paths in [None, Some(json!(["alpha/state", "beta/state"]))] {
            let target = home.join(format!("wrong-root-{}", paths.is_some()));
            let mut params = json!({"generation": seq, "targetRoot": target});
            if let Some(paths) = paths {
                params["paths"] = paths;
            }
            let error = state.restore_run(&params).unwrap_err();
            assert_eq!(error.0, "object_corrupt");
            assert!(
                error
                    .1
                    .contains("manifest state root does not match its body"),
                "{error:?}"
            );
            assert!(!target.exists());
            assert_eq!(
                restore_journal_row_count(&state.keystore.as_ref().unwrap().data_dir()),
                0
            );
        }
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn cloud_verify_full_and_sampled_ignore_staged_index_pieces() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, state, row) = two_groups();
        let root = pieced_root_for_row(&state, &row);
        let cloud = install_cloud(&state, &row);
        let name = hex16(&root.pieces[0].object_id);
        let cloud_piece = cloud.dir.join(&name);
        let wire = std::fs::read(&cloud_piece).unwrap();
        for sample in [None, Some(1)] {
            let mut params = json!({"generation": row.device_seq, "source": "cloud"});
            if let Some(sample) = sample {
                params["sample"] = json!(sample);
            }
            std::fs::remove_file(&cloud_piece).unwrap();
            let error = state.backup_verify(&params).unwrap_err();
            assert!(error.1.contains("index piece is missing"), "{error:?}");
            std::fs::write(&cloud_piece, &wire).unwrap();
            let staged = staging_dir_of(&state, &row).join(&name);
            std::fs::write(&staged, b"corrupt staged index").unwrap();
            let before = cloud.reads();
            let report = state.backup_verify(&params).unwrap();
            assert_eq!(report["ok"], true, "{report}");
            assert_eq!(report["reads"]["local"], 0);
            assert_eq!(
                report["reads"]["cloud"].as_u64().unwrap(),
                cloud.reads() - before
            );
            assert!(report["reads"]["cloud"].as_u64().unwrap() >= 3);
            std::fs::write(staged, &wire).unwrap();
        }
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    struct PieceFailureCloud {
        directory: Arc<DirectoryCloud>,
        piece: [u8; 16],
        reply: Result<Option<Vec<u8>>, String>,
    }

    impl CloudObjectReader for PieceFailureCloud {
        fn read_object(&self, id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError> {
            if *id == self.piece {
                self.reply.clone().map_err(CloudReadError)
            } else {
                self.directory.read_object(id)
            }
        }
    }

    #[test]
    fn local_and_cloud_verify_report_piece_404_separately_from_transport_failure() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, state, row) = two_groups();
        let cloud = install_cloud(&state, &row);
        let piece = pieced_root_for_row(&state, &row).pieces[0].object_id;
        std::fs::remove_file(staging_dir_of(&state, &row).join(hex16(&piece))).unwrap();
        for source in ["local", "cloud"] {
            for (reply, code, expected) in [
                (Ok(None), "object_corrupt", "index piece is missing"),
                (
                    Err("transport unavailable".into()),
                    "cloud_read_error",
                    "index piece fetch failed: cloud read failed: transport unavailable",
                ),
            ] {
                *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(PieceFailureCloud {
                    directory: cloud.clone(),
                    piece,
                    reply,
                }));
                let error = state
                    .backup_verify(&json!({"generation": row.device_seq, "source": source}))
                    .unwrap_err();
                assert_eq!(error.0, code);
                assert!(error.1.contains(expected), "{source}: {error:?}");
            }
        }
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn local_manifest_and_piece_read_errors_keep_their_class() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, state, row) = two_groups();
        install_cloud(&state, &row);
        let piece = pieced_root_for_row(&state, &row).pieces[0].object_id;
        for id in [row.manifest_object_id, piece] {
            let path = staging_dir_of(&state, &row).join(hex16(&id));
            let wire = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
            let error = state
                .backup_verify(&json!({"generation": row.device_seq}))
                .unwrap_err();
            assert_eq!(error.0, "local_read_error");
            assert!(error.1.contains(&hex16(&id)), "{error:?}");
            assert_eq!(
                state
                    .backup_verify(&json!({"generation": row.device_seq, "source": "cloud"}))
                    .unwrap()["ok"],
                true
            );
            std::fs::remove_dir(&path).unwrap();
            std::fs::write(&path, wire).unwrap();
        }
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    /// A staged object that cannot be read is a read failure for restore too,
    /// not damage: `restore.run` and `restore.unit` name the source, the
    /// object and that the call can be retried.
    #[test]
    fn restore_reports_unreadable_staged_objects_as_retryable_read_errors() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, mut state, row) = two_groups();
        let root = pieced_root_for_row(&state, &row);
        let staging = staging_dir_of(&state, &row);
        let alpha_piece = root
            .entries
            .iter()
            .find(|entry| entry.entry_id == "alpha/state")
            .map(|entry| root.pieces[entry.spans[0].piece as usize].object_id)
            .unwrap();
        let index_objects: Vec<_> = root
            .pieces
            .iter()
            .map(|piece| piece.object_id)
            .chain([row.manifest_object_id])
            .collect();
        let data_objects: Vec<_> = std::fs::read_dir(&staging)
            .unwrap()
            .map(|file| file.unwrap())
            .filter(|file| file.file_type().unwrap().is_file())
            .filter_map(|file| hex_to_16(file.file_name().to_str()?))
            .filter(|id| !index_objects.contains(id))
            .collect();
        assert!(!data_objects.is_empty());
        // A directory where a staged object should be is an I/O failure that
        // is not absence, on every platform.
        let make_unreadable = |ids: &[[u8; 16]]| {
            ids.iter()
                .map(|id| {
                    let path = staging.join(hex16(id));
                    let wire = std::fs::read(&path).unwrap();
                    std::fs::remove_file(&path).unwrap();
                    std::fs::create_dir(&path).unwrap();
                    (path, wire)
                })
                .collect::<Vec<_>>()
        };
        let make_readable = |saved: Vec<(PathBuf, Vec<u8>)>| {
            for (path, wire) in saved {
                std::fs::remove_dir(&path).unwrap();
                std::fs::write(&path, wire).unwrap();
            }
        };
        let assert_read_error = |error: (String, String), object: [u8; 16]| {
            assert_eq!(error.0, "local_read_error", "{error:?}");
            let body: serde_json::Value = serde_json::from_str(&error.1).unwrap();
            assert_eq!(body["retryable"], true, "{body}");
            assert!(
                !body["message"]
                    .as_str()
                    .unwrap()
                    .contains("must be writable"),
                "{body}"
            );
            if object != [0; 16] {
                assert_eq!(body["object"], hex16(&object), "{body}");
            } else {
                assert!(data_objects.iter().any(|id| body["object"] == hex16(id)));
            }
        };
        let target = home.join("read-error-target");
        let params =
            json!({"generation": row.device_seq, "targetRoot": target, "paths": ["alpha/state"]});

        let saved = make_unreadable(&[alpha_piece]);
        assert_read_error(state.restore_run(&params).unwrap_err(), alpha_piece);
        make_readable(saved);

        let saved = make_unreadable(&data_objects);
        assert_read_error(state.restore_run(&params).unwrap_err(), [0; 16]);
        assert!(!target.join("alpha_state").exists());

        let config_path = home.join("unit-config.json");
        std::fs::write(
            &config_path,
            json!({"restoreKinds": [{"kind": "fixture", "participants": [
                {"module": "alpha", "paths": ["data.bin"]}
            ]}]})
            .to_string(),
        )
        .unwrap();
        state.settings = settings::Current::for_test(config::load(&config_path).unwrap().unwrap());
        let error = state
            .restore_unit(&json!({"generation": row.device_seq, "kind": "fixture", "id": "test"}))
            .unwrap_err();
        assert_read_error(error, [0; 16]);
        make_readable(saved);
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    /// With a reachable cloud and an owner still to import, `restore.unit`
    /// pins the generation before reading any object, as `restore.run` does.
    /// A pin the cloud does not grant refuses the call before plaintext is
    /// materialized or an owner is called.
    #[test]
    fn restore_unit_pins_the_generation_before_reading_objects() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, mut state, row) = two_groups();
        let config_path = home.join("unit-config.json");
        std::fs::write(
            &config_path,
            json!({"restoreKinds": [{"kind": "fixture", "participants": [
                {"module": "alpha", "paths": ["data.bin"]}
            ]}]})
            .to_string(),
        )
        .unwrap();
        state.settings = settings::Current::for_test(config::load(&config_path).unwrap().unwrap());
        let ks = state.enrollment().unwrap();
        // The server serves the chain, so the cloud is reachable, and refuses
        // everything else, including the pin and worker-token minting.
        let server = ChainOnlyServer::start(vec![ks.genesis_wire.clone()]);
        let error = state
            .restore_unit(&json!({
                "generation": row.device_seq,
                "kind": "fixture",
                "id": "test",
                "workerUrl": server.url,
            }))
            .unwrap_err();
        assert_eq!(error.0, "restore_pin_failed", "{error:?}");
        let requests = server.requests.lock().unwrap().clone();
        assert!(
            requests.iter().all(|request| !request.contains("/o/")),
            "no object may be read before the pin: {requests:?}"
        );
        let handoff = state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging/restore-unit");
        assert!(!handoff.exists(), "nothing was materialized");
        drop(server);
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn shared_generation_decoder_uses_caller_selection_and_piece_source() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, state, row) = two_groups();
        let ks = state.enrollment().unwrap();
        let root = pieced_root_for_row(&state, &row);
        let staging = staging_dir_of(&state, &row);
        let wire = std::fs::read(staging.join(hex16(&row.manifest_object_id))).unwrap();
        let alpha = root
            .entries
            .iter()
            .find(|entry| entry.entry_id == "alpha/state")
            .unwrap();
        let piece = root.pieces[alpha.spans[0].piece as usize].object_id;
        let mut calls = Vec::new();
        let entries = decode_generation_manifest_with_chain(
            &row,
            &ks,
            &wire,
            &|| Ok(None),
            &mut |id| {
                calls.push(id);
                assert_eq!(id, piece);
                read_staged_file_optional(&staging.join(hex16(&id)))
            },
            engram_core::commit::Selection::Subset(["alpha/state".to_string()].into()),
        )
        .unwrap();
        assert_eq!(calls, vec![piece]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].entry_id, "alpha/state");
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    fn stage_legacy_generation(
        fixture: &MixedGeneration,
        entries: &[engram_core::commit::Entry],
    ) -> (u64, PathBuf) {
        let state = &fixture.state;
        let ks = state.enrollment().unwrap();
        let kf = state.keystore.as_ref().unwrap();
        let store = state.store.as_ref().unwrap();
        let reservation = store.reserve_generation().unwrap();
        let seq = reservation.device_seq();
        let mut header = staged_manifest_commit(state, &fixture.row).header;
        header.fmt_features = 0;
        header.writer_device_seq = seq;
        let commit = engram_core::commit::SignedCommit::build(
            header,
            entries,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
        )
        .unwrap();
        let manifest_id = [0xa4; 16];
        let pub_id = [0xa5; 16];
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: manifest_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: fixture.row.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let wire = engram_core::envelope::seal(
            &ks.bmk_for_epoch(context.key_epoch).unwrap(),
            &context,
            &[0xa6; 24],
            &commit.to_manifest_plaintext(entries).unwrap(),
        )
        .unwrap();
        let staging = kf.data_dir().join("staging").join(hex16(&pub_id));
        std::fs::create_dir_all(&staging).unwrap();
        for file in std::fs::read_dir(staging_dir_of(state, &fixture.row)).unwrap() {
            let file = file.unwrap();
            if file.file_type().unwrap().is_file() {
                std::fs::copy(file.path(), staging.join(file.file_name())).unwrap();
            }
        }
        std::fs::write(staging.join(hex16(&manifest_id)), &wire).unwrap();
        store
            .record_generation_full(
                reservation,
                pub_id,
                commit.commit_hash(),
                manifest_id,
                context.key_epoch,
                engram_store::ChunkPolicy::ContentDefined,
                entries.len() as u64,
                wire.len() as u64,
                &[],
                None,
            )
            .unwrap();
        (seq, staging)
    }

    #[test]
    fn restore_catalog_renames_a_page_db_with_a_recorded_basename() {
        let _kdf_slot = kdf();
        let fixture = MixedGeneration::new();
        let state = &fixture.state;
        let kf = state.keystore.as_ref().unwrap();
        let ks = state.enrollment().unwrap();
        let mut page = local_generation_manifest_entries(&fixture.row, kf, &ks)
            .unwrap()
            .into_iter()
            .find(|entry| entry.entry_id == "mixed/pages")
            .unwrap();
        // Define the recorded spelling in the signed manifest rather than
        // changing capture, which records an entry-id path for page-db.
        page.items[0].path = "context.db".into();
        let (generation, _) = stage_legacy_generation(&fixture, &[page]);

        let module = fixture.data_home.join("mixed");
        std::fs::create_dir(&module).unwrap();
        let catalog = module.join("engram-catalog.json");
        std::fs::write(
            &catalog,
            r#"{"schema_version":1,"module_id":"mixed","entries":[
            {"entry_id":"mixed/pages","class":"portable","mechanism":"page-db",
             "writer_interaction":"read-transaction-live","path":"stores/mc.db"}
        ]}"#,
        )
        .unwrap();

        for (root, name, restored) in [
            ("renamed", "mc.db", "mixed/pages/mc.db"),
            ("fallback", "context.db", "mixed/pages"),
        ] {
            let target = fixture.data_home.join(root);
            let result = state
                .restore_run(&json!({"generation": generation, "targetRoot": target}))
                .unwrap();
            assert_eq!(result["restored"], json!([restored]));
            let entry = target.join("mixed_pages");
            assert_eq!(
                std::fs::read_dir(entry)
                    .unwrap()
                    .map(|item| item.unwrap().file_name())
                    .collect::<Vec<_>>(),
                [name]
            );
            if root == "renamed" {
                std::fs::remove_file(&catalog).unwrap();
            }
        }
    }

    #[test]
    fn full_cloud_whole_db_verification_fetches_each_chunk_once() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, state) = fleet_backup_test_fixture();
        let source = home.join("whole-source");
        std::fs::create_dir(&source).unwrap();
        let database = rusqlite::Connection::open(source.join("db.sqlite")).unwrap();
        database.execute_batch(
            "CREATE TABLE t(v BLOB); WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<1600) INSERT INTO t SELECT randomblob(3750) FROM n;",
        ).unwrap();
        drop(database);
        let descriptor = home.join("whole.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"whole","entries":[{"entry_id":"whole/store","class":"portable","mechanism":"whole-db","path":"db.sqlite","writer_interaction":"backup-api-live"}]}"#).unwrap();
        let (_, row) = capture_and_mark_published(
            &state,
            &json!({"captureOnly": true, "descriptorPath": descriptor, "sourceRoot": source}),
        );
        let manifest_pieces = pieced_root_for_row(&state, &row).pieces.len() as u64;
        let cloud = install_cloud(&state, &row);
        let report = state
            .backup_verify(&json!({"generation": row.device_seq, "source": "cloud"}))
            .unwrap();
        assert_eq!(report["ok"], true, "{report}");
        let chunks = report["chunksChecked"].as_u64().unwrap();
        assert!(chunks > 1, "the fixture must force chunk reassembly");
        assert_eq!(
            cloud.reads(),
            1 + manifest_pieces + chunks,
            "each data chunk must be downloaded once"
        );
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn restore_small_full_verify_checks_multi_reference_item_in_manifest_order() {
        let _kdf_slot = crate::test_support::kdf();
        for wrong_length in [false, true] {
            // FastCDC can leave a file above its target size in one chunk,
            // depending on the account key. Exceed its maximum to force a split.
            let fixture =
                MixedGeneration::with_first_tree_file_len(engram_core::chunker::MAX_CHUNK + 1);
            let state = &fixture.state;
            let ks = state.enrollment().unwrap();
            let kf = state.keystore.as_ref().unwrap();
            let mut entries = local_generation_manifest_entries(&fixture.row, kf, &ks).unwrap();
            let item = entries
                .iter_mut()
                .find(|entry| entry.entry_id == "mixed/tree")
                .expect("fixture contains the filetree entry")
                .items
                .iter_mut()
                .find(|item| item.path == "file-0.bin")
                .expect("fixture contains the oversized file");
            assert!(
                item.data.len() > 1,
                "oversized file must have multiple references"
            );
            if wrong_length {
                item.raw_len += 1;
            } else {
                item.data.swap(0, 1);
            }
            let item_path = item.path.clone();
            let (generation, _) = stage_legacy_generation(&fixture, &entries);
            let sample = state
                .backup_verify(&json!({"generation": generation, "sample": 1000}))
                .unwrap();
            assert_eq!(sample["ok"], true, "{sample}");
            let full = state
                .backup_verify(&json!({"generation": generation}))
                .unwrap();
            assert_eq!(full["ok"], false, "{full}");
            assert_eq!(full["chunksChecked"], sample["chunksChecked"]);
            let failures = full["failures"].as_array().unwrap();
            assert_eq!(failures.len(), 1, "{full}");
            assert_eq!(failures[0]["path"], item_path);
            assert_eq!(failures[0]["kind"], "integrity");
        }
    }

    #[test]
    fn legacy_unpieced_generation_still_verifies_restores_exports_and_serves_head_readers() {
        let _kdf_slot = crate::test_support::kdf();
        let fixture = MixedGeneration::new();
        let state = &fixture.state;
        let ks = state.enrollment().unwrap();
        let kf = state.keystore.as_ref().unwrap();
        let store = state.store.as_ref().unwrap();
        let entries = local_generation_manifest_entries(&fixture.row, kf, &ks).unwrap();
        let (seq, _) = stage_legacy_generation(&fixture, &entries);
        let row = store.generation(Some(seq)).unwrap().unwrap();
        assert_eq!(
            state.backup_verify(&json!({"generation": seq})).unwrap()["ok"],
            true
        );
        let target = fixture.data_home.join("legacy-restore");
        state
            .restore_run(&json!({"generation": seq, "targetRoot": target}))
            .unwrap();
        assert_eq!(
            std::fs::read(target.join("mixed_tree/file-0.bin")).unwrap(),
            noise(0, 1100 * 1024)
        );
        let output = fixture.data_home.join("legacy-export");
        let exported =
            export::export_generation(store, kf, &ks, &ExportObjectReader::default(), seq, &output)
                .unwrap();
        assert!(exported.missing.is_empty());
        let DedupRebuildOutcome::Resolved { tips, .. } =
            state.rebuild_dedup_map_from_published(store, kf, &ks, &row, None, false)
        else {
            panic!("the legacy head must resolve reusable rows and PageDb tips");
        };
        assert_eq!(tips.len(), 1);
        assert!(tips.contains_key("mixed/pages"));
    }

    struct ReplyCloud(Result<Option<Vec<u8>>, String>);

    impl CloudObjectReader for ReplyCloud {
        fn read_object(&self, _: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError> {
            self.0.clone().map_err(CloudReadError)
        }
    }

    fn verify_source(
        state: &EngramState,
        mode: VerifyReadSource,
        cloud: Option<Arc<dyn CloudObjectReader>>,
    ) -> VerifySource {
        let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
        VerifySource {
            read_source: mode,
            staging_dir: staging_root.join("preferred"),
            staging_root: staging_root.into(),
            cloud,
            keystore: Arc::new(state.enrollment().unwrap()),
            local_reads: Default::default(),
            cloud_reads: Default::default(),
        }
    }

    #[test]
    fn optional_verify_read_distinguishes_absence_transport_and_unconfigured_cloud() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, state) = ceremony_test_state();
        enroll_local_only(&state);
        for mode in [VerifyReadSource::Local, VerifyReadSource::Cloud] {
            let source = verify_source(&state, mode, Some(Arc::new(ReplyCloud(Ok(None)))));
            assert_eq!(source.read_wire_optional(&[1; 16]), Ok(None));
            let source = verify_source(
                &state,
                mode,
                Some(Arc::new(ReplyCloud(Err("transport unavailable".into())))),
            );
            let failure = source.read_wire_optional(&[2; 16]).unwrap_err();
            assert!(failure.detail.contains("transport unavailable"));
            assert_eq!(failure.from, ObjectReadSource::Cloud);
            assert_eq!(failure.object_id, [2; 16]);
            let source = verify_source(&state, mode, None);
            assert!(source
                .read_wire_optional(&[1; 16])
                .unwrap_err()
                .detail
                .contains("no cloud target"));
        }
        // Windows refuses to delete a folder while the store is still open.
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn optional_verify_read_stops_on_local_io_error_and_preserves_source_order() {
        let _kdf_slot = crate::test_support::kdf();
        let (home, state) = ceremony_test_state();
        enroll_local_only(&state);
        let source = verify_source(
            &state,
            VerifyReadSource::Local,
            Some(Arc::new(ReplyCloud(Ok(Some(b"cloud".to_vec()))))),
        );
        let name = hex16(&[1; 16]);
        let sibling = source.staging_root.root.join("sibling");
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(sibling.join(&name), b"sibling").unwrap();
        std::fs::create_dir_all(&source.staging_dir).unwrap();
        std::fs::write(source.staging_dir.join(&name), b"preferred").unwrap();
        assert_eq!(
            source.read_wire_optional(&[1; 16]),
            Ok(Some(b"preferred".to_vec()))
        );
        std::fs::remove_file(source.staging_dir.join(&name)).unwrap();
        assert_eq!(
            source.read_wire_optional(&[1; 16]),
            Ok(Some(b"sibling".to_vec()))
        );
        std::fs::create_dir(source.staging_dir.join(&name)).unwrap();
        assert_eq!(
            source.read_wire_optional(&[1; 16]).unwrap_err().from,
            ObjectReadSource::Local
        );
        assert_eq!(source.reads_json(), json!({"local": 2, "cloud": 0}));
        let source = verify_source(
            &state,
            VerifyReadSource::Cloud,
            Some(Arc::new(ReplyCloud(Ok(Some(b"cloud".to_vec()))))),
        );
        assert_eq!(
            source.read_wire_optional(&[1; 16]),
            Ok(Some(b"cloud".to_vec()))
        );
        assert_eq!(source.reads_json(), json!({"local": 0, "cloud": 1}));
        // Windows refuses to delete a folder while the store is still open.
        drop(source);
        drop(state);
        std::fs::remove_dir_all(home).unwrap();
    }
}
