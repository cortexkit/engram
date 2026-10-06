CREATE TABLE published_history_summary (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    sample_count INTEGER NOT NULL CHECK(sample_count >= 0),
    invalid_intervals INTEGER NOT NULL CHECK(invalid_intervals >= 0)
) STRICT;
INSERT INTO published_history_summary
SELECT 1, COUNT(*), COALESCE(SUM(created_at <= previous), 0)
FROM (SELECT created_at, LAG(created_at) OVER (ORDER BY device_seq) AS previous
      FROM generations WHERE published = 1);

-- Removing a row removes its two adjacent intervals and creates the bridge
-- between its neighbors. Missing neighbors contribute no invalid interval.
CREATE TRIGGER published_history_delete BEFORE DELETE ON generations
WHEN OLD.published = 1 BEGIN
    UPDATE published_history_summary SET sample_count = sample_count - 1,
        invalid_intervals = invalid_intervals
        - COALESCE(OLD.created_at <= (SELECT created_at FROM generations WHERE published = 1 AND device_seq < OLD.device_seq ORDER BY device_seq DESC LIMIT 1), 0)
        - COALESCE((SELECT created_at FROM generations WHERE published = 1 AND device_seq > OLD.device_seq ORDER BY device_seq LIMIT 1) <= OLD.created_at, 0)
        + COALESCE((SELECT created_at FROM generations WHERE published = 1 AND device_seq > OLD.device_seq ORDER BY device_seq LIMIT 1) <= (SELECT created_at FROM generations WHERE published = 1 AND device_seq < OLD.device_seq ORDER BY device_seq DESC LIMIT 1), 0)
    WHERE singleton = 1;
END;
CREATE TRIGGER published_history_update_old BEFORE UPDATE OF published, created_at, device_seq ON generations
WHEN OLD.published = 1 BEGIN
    UPDATE published_history_summary SET sample_count = sample_count - 1,
        invalid_intervals = invalid_intervals
        - COALESCE(OLD.created_at <= (SELECT created_at FROM generations WHERE published = 1 AND device_seq < OLD.device_seq ORDER BY device_seq DESC LIMIT 1), 0)
        - COALESCE((SELECT created_at FROM generations WHERE published = 1 AND device_seq > OLD.device_seq ORDER BY device_seq LIMIT 1) <= OLD.created_at, 0)
        + COALESCE((SELECT created_at FROM generations WHERE published = 1 AND device_seq > OLD.device_seq ORDER BY device_seq LIMIT 1) <= (SELECT created_at FROM generations WHERE published = 1 AND device_seq < OLD.device_seq ORDER BY device_seq DESC LIMIT 1), 0)
    WHERE singleton = 1;
END;

-- Inserting a published row replaces the bridge with its adjacent intervals.
-- Triggers keep publication, retirement and timestamp repairs transactional.
CREATE TRIGGER published_history_insert AFTER INSERT ON generations
WHEN NEW.published = 1 BEGIN
    -- Unenrollment clears the aggregate along with generations.
    INSERT OR IGNORE INTO published_history_summary VALUES(1, 0, 0);
    UPDATE published_history_summary SET sample_count = sample_count + 1,
        invalid_intervals = invalid_intervals
        + COALESCE(NEW.created_at <= (SELECT created_at FROM generations WHERE published = 1 AND device_seq < NEW.device_seq ORDER BY device_seq DESC LIMIT 1), 0)
        + COALESCE((SELECT created_at FROM generations WHERE published = 1 AND device_seq > NEW.device_seq ORDER BY device_seq LIMIT 1) <= NEW.created_at, 0)
        - COALESCE((SELECT created_at FROM generations WHERE published = 1 AND device_seq > NEW.device_seq ORDER BY device_seq LIMIT 1) <= (SELECT created_at FROM generations WHERE published = 1 AND device_seq < NEW.device_seq ORDER BY device_seq DESC LIMIT 1), 0)
    WHERE singleton = 1;
END;
CREATE TRIGGER published_history_update_new AFTER UPDATE OF published, created_at, device_seq ON generations
WHEN NEW.published = 1 BEGIN
    -- Unenrollment clears the aggregate along with generations.
    INSERT OR IGNORE INTO published_history_summary VALUES(1, 0, 0);
    UPDATE published_history_summary SET sample_count = sample_count + 1,
        invalid_intervals = invalid_intervals
        + COALESCE(NEW.created_at <= (SELECT created_at FROM generations WHERE published = 1 AND device_seq < NEW.device_seq ORDER BY device_seq DESC LIMIT 1), 0)
        + COALESCE((SELECT created_at FROM generations WHERE published = 1 AND device_seq > NEW.device_seq ORDER BY device_seq LIMIT 1) <= NEW.created_at, 0)
        - COALESCE((SELECT created_at FROM generations WHERE published = 1 AND device_seq > NEW.device_seq ORDER BY device_seq LIMIT 1) <= (SELECT created_at FROM generations WHERE published = 1 AND device_seq < NEW.device_seq ORDER BY device_seq DESC LIMIT 1), 0)
    WHERE singleton = 1;
END;
