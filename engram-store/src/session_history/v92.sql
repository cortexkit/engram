-- A version-92 store with a pending archive restore and an ordinary stream.
INSERT INTO session_cuts(cut_id,data,route,receiver) VALUES(
    X'03030303030303030303030303030303',
    CAST('{
        "cut_id":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],
        "items":[],
        "digest":[227,176,196,66,152,252,28,20,154,251,244,200,153,111,185,36,39,174,65,228,100,155,147,76,164,149,153,27,120,82,184,85],
        "author":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
        "local":false,"state":"pending","publish_sent":false,"fenced":false,
        "abort_requested":false,"failure":null,"handoff":{},"takeover":{}
    }' AS BLOB), 'hub', X'06060606060606060606060606060606'
);
INSERT INTO session_hub_takeover_jobs(cut_id,author,manifest_sha256,sealed_key,phase,job_state)
    VALUES(X'03030303030303030303030303030303',zeroblob(16),zeroblob(32),zeroblob(80),'importing','running');
INSERT INTO session_archive_restore_links(cut_id,archive_id,protection,agent_id,participants_json)
    VALUES(X'03030303030303030303030303030303',X'04040404040404040404040404040404','account_keys','agent','[]');

INSERT INTO session_wal_records(session_ref,seq,bytes)
    VALUES(X'05050505050505050505050505050505',1,X'455352310473696465000000000000000003000000616263');
INSERT INTO session_record_index(session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail)
    VALUES(X'05050505050505050505050505050505',1,'side',0,3,
           X'6A09E667BB67AE853C6EF372A54FF53A510E527F9B05688C1F83D9AB5BE0CD19',X'616263');
INSERT INTO session_stream_offsets(session_ref,stream,end_offset)
    VALUES(X'05050505050505050505050505050505','side',3);
INSERT INTO session_stream_floors(session_ref,stream,floor,sha_chaining,sha_tail)
    VALUES(X'05050505050505050505050505050505','side',0,
           X'6A09E667BB67AE853C6EF372A54FF53A510E527F9B05688C1F83D9AB5BE0CD19',X'');
