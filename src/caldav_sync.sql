-- A calendar's seed row gives even an empty/re-created collection a new token.
-- AUTOINCREMENT prevents token reuse after a collection and its history are removed.
CREATE TABLE IF NOT EXISTS dav_changes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    owner INTEGER NOT NULL,
    calendar TEXT NOT NULL,
    href TEXT NOT NULL,
    deleted INTEGER NOT NULL CHECK (deleted IN (0, 1))
);
CREATE INDEX IF NOT EXISTS dav_changes_lookup ON dav_changes(owner, calendar, seq);
CREATE TRIGGER IF NOT EXISTS calendar_sync_created AFTER INSERT ON calendars BEGIN
    INSERT INTO dav_changes(owner, calendar, href, deleted)
    VALUES (NEW.owner, substr(NEW.path, 2), '', 1);
END;
CREATE TRIGGER IF NOT EXISTS calendar_sync_deleted AFTER DELETE ON calendars BEGIN
    DELETE FROM dav_changes WHERE owner=OLD.owner AND calendar=substr(OLD.path, 2);
END;
CREATE TRIGGER IF NOT EXISTS calendar_sync_moved AFTER UPDATE OF path ON calendars
WHEN OLD.path <> NEW.path BEGIN
    DELETE FROM dav_changes WHERE owner=OLD.owner AND calendar=substr(OLD.path, 2);
    INSERT INTO dav_changes(owner, calendar, href, deleted)
    VALUES (NEW.owner, substr(NEW.path, 2), '', 1);
END;
CREATE TRIGGER IF NOT EXISTS calendar_dir_deleted AFTER DELETE ON dirs BEGIN
    DELETE FROM calendars WHERE owner=OLD.owner AND path=OLD.path;
    DELETE FROM dav_props WHERE owner=OLD.owner AND path=OLD.path;
END;
CREATE TRIGGER IF NOT EXISTS calendar_dir_moved AFTER UPDATE OF path ON dirs
WHEN OLD.path <> NEW.path BEGIN
    UPDATE calendars SET path=NEW.path WHERE owner=OLD.owner AND path=OLD.path;
    UPDATE dav_props SET path=NEW.path WHERE owner=OLD.owner AND path=OLD.path;
END;
CREATE TRIGGER IF NOT EXISTS calendar_member_created AFTER INSERT ON files BEGIN
    INSERT INTO dav_changes(owner, calendar, href, deleted)
    SELECT NEW.owner, substr(c.path, 2), substr(NEW.path, length(c.path)+2), 0
    FROM calendars c WHERE c.owner=NEW.owner
      AND substr(NEW.path, 1, length(c.path)+1)=c.path || '/'
      AND instr(substr(NEW.path, length(c.path)+2), '/')=0;
END;
CREATE TRIGGER IF NOT EXISTS calendar_member_deleted AFTER DELETE ON files BEGIN
    INSERT INTO dav_changes(owner, calendar, href, deleted)
    SELECT OLD.owner, substr(c.path, 2), substr(OLD.path, length(c.path)+2), 1
    FROM calendars c WHERE c.owner=OLD.owner
      AND substr(OLD.path, 1, length(c.path)+1)=c.path || '/'
      AND instr(substr(OLD.path, length(c.path)+2), '/')=0;
END;
CREATE TRIGGER IF NOT EXISTS calendar_member_updated AFTER UPDATE ON files
WHEN OLD.path<>NEW.path OR OLD.obj_id<>NEW.obj_id OR OLD.version<>NEW.version BEGIN
    INSERT INTO dav_changes(owner, calendar, href, deleted)
    SELECT OLD.owner, substr(c.path, 2), substr(OLD.path, length(c.path)+2), 1
    FROM calendars c WHERE c.owner=OLD.owner AND OLD.path<>NEW.path
      AND substr(OLD.path, 1, length(c.path)+1)=c.path || '/'
      AND instr(substr(OLD.path, length(c.path)+2), '/')=0;
    INSERT INTO dav_changes(owner, calendar, href, deleted)
    SELECT NEW.owner, substr(c.path, 2), substr(NEW.path, length(c.path)+2), 0
    FROM calendars c WHERE c.owner=NEW.owner
      AND substr(NEW.path, 1, length(c.path)+1)=c.path || '/'
      AND instr(substr(NEW.path, length(c.path)+2), '/')=0;
END;
-- Upgrade calendars that predate M7b without inventing member changes.
INSERT INTO dav_changes(owner, calendar, href, deleted)
SELECT c.owner, substr(c.path, 2), '', 1 FROM calendars c
WHERE NOT EXISTS (SELECT 1 FROM dav_changes d WHERE d.owner=c.owner AND d.calendar=substr(c.path, 2));
