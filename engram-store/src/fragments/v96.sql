CREATE TABLE session_fragment_binds (
    id INTEGER PRIMARY KEY,
    session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
    stream TEXT NOT NULL,
    lifetime TEXT NOT NULL CHECK(length(lifetime) BETWEEN 1 AND 64),
    header TEXT NOT NULL,
    deletion_key BLOB NOT NULL CHECK(length(deletion_key)=32),
    bound_at_ms INTEGER NOT NULL,
    alive_since_ms INTEGER NOT NULL CHECK(alive_since_ms>=0),
    current INTEGER NOT NULL DEFAULT 1 CHECK(current IN (0,1))
) STRICT;
CREATE UNIQUE INDEX session_fragment_current ON session_fragment_binds(session_ref,stream) WHERE current=1;
CREATE INDEX session_fragment_bind_key ON session_fragment_binds(deletion_key);

CREATE TABLE fragment_deletion_keys (
    key BLOB PRIMARY KEY CHECK(length(key)=32),
    owed INTEGER NOT NULL CHECK(owed IN (0,1))
) STRICT;
CREATE INDEX fragment_owed_keys ON fragment_deletion_keys(key) WHERE owed=1;
CREATE TABLE fragment_seeded_hub (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    hub_id TEXT NOT NULL
) STRICT;
CREATE TABLE fragment_computer_boxes (
    fingerprint TEXT PRIMARY KEY,
    box_id TEXT
) STRICT;

ALTER TABLE session_held_ranges ADD COLUMN fragment_bind INTEGER REFERENCES session_fragment_binds(id);
ALTER TABLE session_unexplained_prefix_records ADD COLUMN fragment_bind INTEGER REFERENCES session_fragment_binds(id);
ALTER TABLE session_held_ranges ADD COLUMN fragment_part BLOB CHECK(length(fragment_part)=16);
ALTER TABLE session_unexplained_prefix_records ADD COLUMN fragment_part BLOB CHECK(length(fragment_part)=16);
ALTER TABLE session_unexplained_prefix_records ADD COLUMN fragment_missing_to INTEGER;
CREATE INDEX session_held_fragment_bind ON session_held_ranges(fragment_bind) WHERE fragment_bind IS NOT NULL;
CREATE INDEX session_unexplained_fragment_bind ON session_unexplained_prefix_records(fragment_bind) WHERE fragment_bind IS NOT NULL;
CREATE UNIQUE INDEX session_held_fragment_part ON session_held_ranges(fragment_part);
CREATE INDEX session_unexplained_fragment_part ON session_unexplained_prefix_records(fragment_part,end_offset);

UPDATE session_held_ranges SET fragment_part=randomblob(16);
WITH parts AS MATERIALIZED (
    SELECT session_ref,stream,held_since_ms,randomblob(16) AS part
    FROM session_unexplained_prefix_records GROUP BY session_ref,stream,held_since_ms
)
UPDATE session_unexplained_prefix_records AS p
SET fragment_part=parts.part, fragment_missing_to=(SELECT l.lost_through FROM session_lost_prefixes l
    WHERE l.session_ref=p.session_ref AND l.stream=p.stream AND l.cause='cloud_floor_adopted')
FROM parts WHERE parts.session_ref=p.session_ref AND parts.stream=p.stream AND parts.held_since_ms=p.held_since_ms;

-- Cache export metadata separately from the original held payloads.
CREATE TABLE session_fragment_parts (
    part BLOB PRIMARY KEY CHECK(length(part)=16),
    session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
    stream TEXT NOT NULL,
    generation_id INTEGER,
    held_since_ms INTEGER,
    live_floor INTEGER,
    arrived_end INTEGER,
    missing_end INTEGER,
    trim_floor INTEGER NOT NULL DEFAULT 0,
    epoch INTEGER NOT NULL DEFAULT 0,
    computed INTEGER NOT NULL DEFAULT 0 CHECK(computed IN (0,1)),
    start_offset INTEGER,
    end_offset INTEGER,
    digest BLOB CHECK(length(digest)=32)
) STRICT;
CREATE INDEX session_fragment_part_stream ON session_fragment_parts(stream,part);
CREATE INDEX session_fragment_part_trim ON session_fragment_parts(session_ref,stream);

CREATE TABLE session_fragment_checkpoints (
    part BLOB NOT NULL REFERENCES session_fragment_parts(part) ON DELETE CASCADE,
    start_offset INTEGER NOT NULL,
    PRIMARY KEY (part,start_offset)
) STRICT, WITHOUT ROWID;

CREATE TABLE session_fragment_move_records (
    part BLOB NOT NULL REFERENCES session_fragment_parts(part) ON DELETE CASCADE,
    end_offset INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    PRIMARY KEY (part,end_offset)
) STRICT, WITHOUT ROWID;

INSERT INTO session_fragment_parts(part,session_ref,stream,generation_id,held_since_ms,live_floor,arrived_end,missing_end)
SELECT fragment_part,session_ref,stream,generation_id,held_since_ms,live_floor,arrived_end,missing_end
FROM session_active_held_ranges;
INSERT INTO session_fragment_parts(part,session_ref,stream,held_since_ms,missing_end)
SELECT fragment_part,session_ref,stream,held_since_ms,fragment_missing_to
FROM session_unexplained_prefix_records GROUP BY fragment_part;

UPDATE session_fragment_parts AS p SET trim_floor=COALESCE((SELECT t.floor FROM session_module_trims t
    WHERE t.session_ref=p.session_ref AND t.stream=p.stream),0);
INSERT INTO session_fragment_checkpoints(part,start_offset)
SELECT p.part,c.start_offset FROM session_fragment_parts p JOIN session_checkpoints c
    ON c.session_ref=p.session_ref AND c.stream=p.stream
    AND c.start_offset>=COALESCE(p.live_floor,0) AND (p.arrived_end IS NULL OR c.start_offset<p.arrived_end);

-- Take the binding and checkpoint declarations when records leave live history.
CREATE TRIGGER session_held_fragment_bind_insert AFTER INSERT ON session_held_ranges
BEGIN
    UPDATE session_held_ranges SET fragment_part=COALESCE(NEW.fragment_part,randomblob(16)), fragment_bind=(SELECT id FROM session_fragment_binds
        WHERE session_ref=NEW.session_ref AND stream=NEW.stream AND current=1 AND alive_since_ms<=NEW.held_since_ms)
    WHERE generation_id=NEW.generation_id AND session_ref=NEW.session_ref AND stream=NEW.stream;
    INSERT INTO session_fragment_parts(part,session_ref,stream,generation_id,held_since_ms,live_floor,arrived_end,missing_end,trim_floor)
    SELECT fragment_part,session_ref,stream,generation_id,held_since_ms,live_floor,arrived_end,missing_end,
           COALESCE((SELECT floor FROM session_module_trims WHERE session_ref=NEW.session_ref AND stream=NEW.stream),0)
    FROM session_active_held_ranges WHERE generation_id=NEW.generation_id AND session_ref=NEW.session_ref AND stream=NEW.stream;
    INSERT INTO session_fragment_checkpoints(part,start_offset)
    SELECT r.fragment_part,c.start_offset FROM session_active_held_ranges r JOIN session_checkpoints c
        ON c.session_ref=r.session_ref AND c.stream=r.stream AND c.start_offset>=r.live_floor AND c.start_offset<r.arrived_end
    WHERE r.generation_id=NEW.generation_id AND r.session_ref=NEW.session_ref AND r.stream=NEW.stream;
END;

CREATE TRIGGER session_fragment_move_retired AFTER UPDATE OF retired ON session_held_ranges WHEN NEW.retired=1
BEGIN
    DELETE FROM session_fragment_parts WHERE part=NEW.fragment_part;
END;

CREATE TRIGGER session_fragment_move_removed AFTER DELETE ON session_held_ranges
BEGIN
    DELETE FROM session_fragment_parts WHERE part=OLD.fragment_part;
END;

CREATE TRIGGER session_fragment_cloud_removed AFTER DELETE ON session_unexplained_prefix_records WHEN OLD.fragment_part IS NOT NULL
BEGIN
    DELETE FROM session_fragment_parts WHERE part=OLD.fragment_part AND NOT EXISTS(
        SELECT 1 FROM session_unexplained_prefix_records WHERE fragment_part=OLD.fragment_part);
    UPDATE session_fragment_parts SET epoch=epoch+1,computed=0,start_offset=NULL,end_offset=NULL,digest=NULL WHERE part=OLD.fragment_part;
END;

CREATE TRIGGER session_fragment_trim_insert AFTER INSERT ON session_module_trims
BEGIN
    DELETE FROM session_fragment_move_records WHERE part IN (SELECT part FROM session_fragment_parts
        WHERE session_ref=NEW.session_ref AND stream=NEW.stream AND trim_floor<NEW.floor);
    UPDATE session_fragment_parts SET trim_floor=NEW.floor,epoch=epoch+1,computed=0,start_offset=NULL,end_offset=NULL,digest=NULL
    WHERE session_ref=NEW.session_ref AND stream=NEW.stream AND trim_floor<NEW.floor;
END;

CREATE TRIGGER session_fragment_trim_update AFTER UPDATE OF floor ON session_module_trims WHEN NEW.floor>OLD.floor
BEGIN
    DELETE FROM session_fragment_move_records WHERE part IN (SELECT part FROM session_fragment_parts
        WHERE session_ref=NEW.session_ref AND stream=NEW.stream AND trim_floor<NEW.floor);
    UPDATE session_fragment_parts SET trim_floor=NEW.floor,epoch=epoch+1,computed=0,start_offset=NULL,end_offset=NULL,digest=NULL
    WHERE session_ref=NEW.session_ref AND stream=NEW.stream AND trim_floor<NEW.floor;
END;

-- The two sources have different physical keys. Keep the source identity even
-- when the visible start and lifetime are the same; that isn't proof of equality.
CREATE VIEW session_fragment_sources AS
SELECT p.*, CASE WHEN p.generation_id IS NULL THEN
    (SELECT fragment_bind FROM session_unexplained_prefix_records WHERE fragment_part=p.part ORDER BY end_offset LIMIT 1)
ELSE
    (SELECT fragment_bind FROM session_held_ranges WHERE fragment_part=p.part AND retired=0)
END AS fragment_bind
FROM session_fragment_parts p;
