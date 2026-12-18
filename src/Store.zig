//! What the client keeps between runs, in one SQLite database: the session,
//! the sync token, the rooms with their state, and their events in chunks.
//!
//! A chunk is a run of events with no gap between them. A sync appends to
//! the room's newest chunk, and a sync that the server cut short (a
//! `limited` timeline) starts a new one whose `prev_token` pages back over
//! the gap. Paging back prepends to the chunk with smaller indices, and when
//! it reaches an event an older chunk holds, the two chunks become one.
//!
//! With end-to-end encryption on, the store also keeps the device's Olm
//! account, its Olm sessions, the Megolm sessions of rooms with the
//! fingerprints of the events each decrypted, the devices of the users it
//! shares keys with, what each encrypted event decrypted to and from which
//! device, and the sessions that events wait for. Each session is a libolm
//! pickle, encrypted with the key the caller gives.
//!
//! The event table has the same columns with encryption as without, since
//! each column costs every event, and most events come in the clear. What
//! an event decrypted to is a row of its own in `event_clear`. An event
//! that waits for a session costs no row and no index entry: the store
//! keeps one row for each room and session that events wait for, with the
//! first and the last row of those events, and looks between them only
//! when that session comes. A room key from a device the client did not
//! know yet is kept the same way, with the first and the last row of the
//! events it decrypted, until the keys of its sender's devices come and
//! name the device or refuse the key. It is a row of `value`, keyed by its
//! sender and session, and not a table of its own, since SQLite reads the
//! schema of every table at each open, and few keys wait so.
//!
//! Each statement is prepared the first time it runs and kept until the
//! store closes, so that opening costs only the statements that run, and
//! each sync writes in one transaction. Modelled on zig-sqlite3's `Database` and
//! `Statement`, which it wraps, and on `std.enums.EnumArray` for the table
//! of statements.

const Store = @This();

const std = @import("std");
const sqlite = @import("sqlite");

db: sqlite.Database,
/// What SQLite said about the latest failure.
diagnostics: sqlite.Diagnostics,
/// The statements prepared so far, by name.
statements: std.enums.EnumArray(Query, ?sqlite.Statement) = .initFill(null),
/// Where `getWithheld` copies the code it read.
code_buffer: [64]u8 = undefined,

pub const Error = sqlite.Error || sqlite.Statement.ColumnError;

/// How sure a commit is to survive a crash of the system.
pub const Durability = enum {
    /// SQLite syncs the log at every commit, as its own default and
    /// matrix-rust-sdk's store do.
    full,
    /// SQLite syncs at checkpoints only. A crash of the system may lose the
    /// latest syncs, and never leaves the store half written; the next sync
    /// fetches what was lost again.
    normal,
};

pub const Options = struct {
    durability: Durability = .full,
};

const schema =
    \\CREATE TABLE IF NOT EXISTS value (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS room (
    \\  id INTEGER PRIMARY KEY,
    \\  room_id TEXT NOT NULL UNIQUE,
    \\  membership INTEGER NOT NULL,
    \\  name TEXT, topic TEXT, avatar_url TEXT, canonical_alias TEXT, encryption TEXT,
    \\  heroes TEXT NOT NULL,
    \\  joined INTEGER NOT NULL, invited INTEGER NOT NULL,
    \\  notifications INTEGER NOT NULL, highlights INTEGER NOT NULL,
    \\  latest_ts INTEGER NOT NULL, latest_event TEXT,
    \\  chunk INTEGER NOT NULL, next_index INTEGER NOT NULL
    \\);
    \\CREATE TABLE IF NOT EXISTS state (
    \\  room INTEGER NOT NULL, type TEXT NOT NULL, state_key TEXT NOT NULL, json TEXT NOT NULL,
    \\  PRIMARY KEY (room, type, state_key)
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS chunk (id INTEGER PRIMARY KEY, room INTEGER NOT NULL, prev_token TEXT);
    \\CREATE TABLE IF NOT EXISTS event (
    \\  id INTEGER PRIMARY KEY,
    \\  room INTEGER NOT NULL, chunk INTEGER NOT NULL, idx INTEGER NOT NULL,
    \\  event_id TEXT NOT NULL, json TEXT NOT NULL
    \\);
    \\CREATE UNIQUE INDEX IF NOT EXISTS event_by_id ON event (room, event_id);
    \\CREATE INDEX IF NOT EXISTS event_by_position ON event (chunk, idx);
    \\CREATE TABLE IF NOT EXISTS receipt (
    \\  room INTEGER NOT NULL, user TEXT NOT NULL, type TEXT NOT NULL, event_id TEXT NOT NULL, ts INTEGER NOT NULL,
    \\  PRIMARY KEY (room, user, type)
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS account_data (
    \\  room INTEGER NOT NULL, type TEXT NOT NULL, json TEXT NOT NULL,
    \\  PRIMARY KEY (room, type)
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS olm_session (
    \\  sender_key TEXT NOT NULL, session_id TEXT NOT NULL, pickle TEXT NOT NULL, last_used INTEGER NOT NULL,
    \\  PRIMARY KEY (sender_key, session_id)
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS inbound_group_session (
    \\  session_id TEXT PRIMARY KEY, room_id TEXT NOT NULL, sender_user TEXT NOT NULL,
    \\  sender_key TEXT NOT NULL, signing_key TEXT NOT NULL, is_imported INTEGER NOT NULL, pickle TEXT NOT NULL
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS outbound_group_session (
    \\  room_id TEXT PRIMARY KEY, pickle TEXT NOT NULL, created_ms INTEGER NOT NULL
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS outbound_share (
    \\  room_id TEXT NOT NULL, user_id TEXT NOT NULL, device_id TEXT NOT NULL, curve25519 TEXT NOT NULL,
    \\  PRIMARY KEY (room_id, user_id, device_id)
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS device (
    \\  user_id TEXT NOT NULL, device_id TEXT NOT NULL, curve25519 TEXT NOT NULL, ed25519 TEXT NOT NULL,
    \\  PRIMARY KEY (user_id, device_id)
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS tracked_user (user_id TEXT PRIMARY KEY, is_outdated INTEGER NOT NULL) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS event_clear (
    \\  event INTEGER PRIMARY KEY, decrypted TEXT NOT NULL, sender_device TEXT
    \\);
    \\CREATE TABLE IF NOT EXISTS waiting_session (
    \\  room INTEGER NOT NULL, session_id TEXT NOT NULL,
    \\  first_event INTEGER NOT NULL, last_event INTEGER NOT NULL,
    \\  PRIMARY KEY (room, session_id)
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS megolm_seen (
    \\  session_id TEXT NOT NULL, batch INTEGER NOT NULL, entries BLOB NOT NULL,
    \\  PRIMARY KEY (session_id, batch)
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS withheld (
    \\  session_id TEXT NOT NULL, sender_key TEXT NOT NULL, room_id TEXT NOT NULL, sender_user TEXT NOT NULL, code TEXT NOT NULL,
    \\  PRIMARY KEY (session_id, sender_key)
    \\) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS told_no_olm (curve25519 TEXT PRIMARY KEY) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS olm_unwedged (sender_key TEXT PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID;
    \\CREATE TABLE IF NOT EXISTS olm_account (id INTEGER PRIMARY KEY CHECK (id = 0), pickle TEXT NOT NULL);
;

/// The version of the schema in `PRAGMA user_version`, and the steps that
/// bring an older store to it, one for each version. A store of version 0
/// that has an event table was written before encryption; a new one gets
/// every table from `schema` and needs no step. The steps run after
/// `schema`, so the tables it adds are there for them.
const schema_version = 3;
const migrations = [schema_version][:0]const u8{
    // 0 to 1: what an encrypted event decrypted to, or the session it
    // waits for.
    \\ALTER TABLE event ADD COLUMN decrypted TEXT;
    \\ALTER TABLE event ADD COLUMN missing_session TEXT;
    ,
    // 1 to 2: what an event decrypted to moves to a table of its own, and
    // one row for each session that events wait for takes the place of a
    // column and an index entry for each event.
    \\DROP INDEX IF EXISTS event_by_missing_session;
    \\INSERT INTO event_clear (event, decrypted)
    \\  SELECT id, decrypted FROM event WHERE decrypted IS NOT NULL;
    \\INSERT INTO waiting_session (room, session_id, first_event, last_event)
    \\  SELECT room, missing_session, min(id), max(id) FROM event
    \\  WHERE missing_session IS NOT NULL GROUP BY room, missing_session;
    \\ALTER TABLE event DROP COLUMN decrypted;
    \\ALTER TABLE event DROP COLUMN missing_session;
    ,
    // 2 to 3: the pickled Olm account leaves the value table for one of
    // its own, as `getOlmAccount` says why.
    \\INSERT INTO olm_account (id, pickle) SELECT 0, value FROM value WHERE key = 'olm_account';
    \\DELETE FROM value WHERE key = 'olm_account';
    ,
};

/// The statements the store runs, by name.
pub const Query = enum {
    begin,
    commit,
    rollback,
    get_value,
    put_value,
    delete_value,
    put_room,
    load_rooms,
    put_state,
    add_state,
    load_members,
    new_chunk,
    set_chunk_token,
    get_chunk_token,
    delete_chunk,
    chunk_bounds,
    move_chunk,
    put_event,
    put_clear,
    find_event,
    set_event_json,
    delete_clear,
    load_events,
    put_receipt,
    load_receipts,
    put_account_data,
    load_account_data,
    get_state,
    set_event_decrypted,
    load_missing,
    put_waiting,
    get_waiting,
    delete_waiting,
    load_waiting_sessions,
    put_unchecked,
    load_unchecked,
    delete_unchecked,
    has_unchecked,
    set_session_device,
    delete_session_clears,
    load_seen,
    put_seen,
    delete_seen,
    put_withheld,
    get_withheld,
    has_told_no_olm,
    put_told_no_olm,
    get_unwedged,
    put_unwedged,
    get_olm_account,
    put_olm_account,
    put_olm_session,
    load_olm_sessions,
    put_inbound_group_session,
    get_inbound_group_session,
    put_outbound_group_session,
    get_outbound_group_session,
    delete_outbound_group_session,
    put_outbound_share,
    load_outbound_shares,
    delete_outbound_shares,
    put_device,
    delete_devices,
    load_devices,
    put_tracked_user,
    get_tracked_user,
    load_unbacked,
    count_unbacked,
    put_backed_up,
    delete_backed_up,
    delete_every_backed_up,
    delete_room,
    delete_room_state,
    delete_room_chunks,
    delete_room_clears,
    delete_room_events,
    delete_room_receipts,
    delete_room_account_data,
    delete_room_waiting,
    delete_room_unchecked,
};

const sql: std.enums.EnumArray(Query, []const u8) = .init(.{
    .begin = "BEGIN IMMEDIATE",
    .commit = "COMMIT",
    .rollback = "ROLLBACK",
    .get_value = "SELECT value FROM value WHERE key = ?1",
    .put_value = "INSERT INTO value (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    .delete_value = "DELETE FROM value WHERE key = ?1",
    .put_room =
    \\INSERT INTO room (id, room_id, membership, name, topic, avatar_url, canonical_alias, encryption, heroes,
    \\  joined, invited, notifications, highlights, latest_ts, latest_event, chunk, next_index)
    \\VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
    \\ON CONFLICT (id) DO UPDATE SET membership = excluded.membership, name = excluded.name,
    \\  topic = excluded.topic, avatar_url = excluded.avatar_url, canonical_alias = excluded.canonical_alias,
    \\  encryption = excluded.encryption, heroes = excluded.heroes, joined = excluded.joined,
    \\  invited = excluded.invited, notifications = excluded.notifications, highlights = excluded.highlights,
    \\  latest_ts = excluded.latest_ts, latest_event = coalesce(excluded.latest_event, room.latest_event),
    \\  chunk = excluded.chunk, next_index = excluded.next_index
    ,
    .load_rooms =
    \\SELECT id, room_id, membership, name, topic, avatar_url, canonical_alias, encryption, heroes,
    \\  joined, invited, notifications, highlights, latest_ts, chunk, next_index FROM room ORDER BY id
    ,
    .put_state =
    \\INSERT INTO state (room, type, state_key, json) VALUES (?1, ?2, ?3, ?4)
    \\ON CONFLICT (room, type, state_key) DO UPDATE SET json = excluded.json
    ,
    .add_state = "INSERT INTO state (room, type, state_key, json) VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
    .load_members = "SELECT state_key, json FROM state WHERE room = ?1 AND type = 'm.room.member'",
    .new_chunk = "INSERT INTO chunk (room, prev_token) VALUES (?1, ?2) RETURNING id",
    .set_chunk_token = "UPDATE chunk SET prev_token = ?2 WHERE id = ?1",
    .get_chunk_token = "SELECT prev_token FROM chunk WHERE id = ?1",
    .delete_chunk = "DELETE FROM chunk WHERE id = ?1",
    .chunk_bounds = "SELECT min(idx), max(idx) FROM event WHERE chunk = ?1",
    .move_chunk = "UPDATE event SET chunk = ?2, idx = idx + ?3 WHERE chunk = ?1",
    .put_event = "INSERT INTO event (room, chunk, idx, event_id, json) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
    .put_clear = "INSERT INTO event_clear (event, decrypted, sender_device) VALUES (?1, ?2, ?3)",
    .find_event = "SELECT chunk, idx, json FROM event WHERE room = ?1 AND event_id = ?2",
    .set_event_json = "UPDATE event SET json = ?3 WHERE room = ?1 AND event_id = ?2",
    .delete_clear = "DELETE FROM event_clear WHERE event IN (SELECT id FROM event WHERE room = ?1 AND event_id = ?2)",
    .load_events =
    \\SELECT e.id, e.idx, e.json, c.decrypted, c.sender_device FROM event e LEFT JOIN event_clear c ON c.event = e.id
    \\WHERE e.chunk = ?1 AND e.idx < ?2 ORDER BY e.idx DESC LIMIT ?3
    ,
    .put_receipt =
    \\INSERT INTO receipt (room, user, type, event_id, ts) VALUES (?1, ?2, ?3, ?4, ?5)
    \\ON CONFLICT (room, user, type) DO UPDATE SET event_id = excluded.event_id, ts = excluded.ts
    ,
    .load_receipts = "SELECT user, type, event_id, ts FROM receipt WHERE room = ?1",
    .put_account_data =
    \\INSERT INTO account_data (room, type, json) VALUES (?1, ?2, ?3)
    \\ON CONFLICT (room, type) DO UPDATE SET json = excluded.json
    ,
    .load_account_data = "SELECT type, json FROM account_data WHERE room = ?1",
    .get_state = "SELECT json FROM state WHERE room = ?1 AND type = ?2 AND state_key = ?3",
    .set_event_decrypted =
    \\INSERT INTO event_clear (event, decrypted, sender_device)
    \\  SELECT id, ?3, ?4 FROM event WHERE room = ?1 AND event_id = ?2
    \\ON CONFLICT (event) DO UPDATE SET decrypted = excluded.decrypted, sender_device = excluded.sender_device
    ,
    // The rows between the first and the last waiting event, in the order
    // of the table, which `+` keeps SQLite from taking the room's index
    // for, and of those the room's that decrypted to nothing yet.
    .load_missing =
    \\SELECT e.id, e.event_id, e.json FROM event e
    \\WHERE e.id BETWEEN ?2 AND ?3 AND +e.room = ?1
    \\  AND NOT EXISTS (SELECT 1 FROM event_clear c WHERE c.event = e.id)
    ,
    .put_waiting =
    \\INSERT INTO waiting_session (room, session_id, first_event, last_event) VALUES (?1, ?2, ?3, ?4)
    \\ON CONFLICT (room, session_id) DO UPDATE SET first_event = min(first_event, excluded.first_event),
    \\  last_event = max(last_event, excluded.last_event)
    ,
    .get_waiting = "SELECT first_event, last_event FROM waiting_session WHERE room = ?1 AND session_id = ?2",
    .delete_waiting = "DELETE FROM waiting_session WHERE room = ?1 AND session_id = ?2",
    .load_waiting_sessions = "SELECT room, session_id FROM waiting_session",
    // A room key from a device not known yet is the row of `value` whose
    // key is "unchecked:", its sender, a unit separator and its session,
    // and whose value is the room and the first and the last row of its
    // events as a JSON array. The keys of one sender lie between its
    // prefix ending in the separator and the same ending in a space, which
    // SQLite searches by the table's key; one whose session holds a
    // separator is another sender's whose id holds one.
    .put_unchecked =
    \\INSERT INTO value (key, value) VALUES ('unchecked:' || ?1 || char(31) || ?2, json_array(?3, ?4, ?5))
    \\ON CONFLICT (key) DO UPDATE SET value = json_array(?3, min(value ->> '$[1]', ?4), max(value ->> '$[2]', ?5))
    ,
    .load_unchecked =
    \\SELECT substr(key, length(?1) + 12), value ->> '$[0]', value ->> '$[1]', value ->> '$[2]' FROM value
    \\WHERE key > 'unchecked:' || ?1 || char(31) AND key < 'unchecked:' || ?1 || char(32)
    \\  AND instr(substr(key, length(?1) + 12), char(31)) = 0
    ,
    .delete_unchecked = "DELETE FROM value WHERE key = 'unchecked:' || ?1 || char(31) || ?2",
    .has_unchecked =
    \\SELECT 1 FROM value WHERE key > 'unchecked:' || ?1 || char(31) AND key < 'unchecked:' || ?1 || char(32)
    \\  AND instr(substr(key, length(?1) + 12), char(31)) = 0 LIMIT 1
    ,
    // The events of a Megolm session between two rows, in the order of the
    // table as for `load_missing`, which SQLite's JSON functions pick out
    // without a round trip for each event. An event may pad the id.
    .set_session_device =
    \\UPDATE event_clear SET sender_device = ?2 WHERE event IN (
    \\  SELECT e.id FROM event e WHERE e.id BETWEEN ?4 AND ?5 AND +e.room = ?3
    \\    AND rtrim(json_extract(e.json, '$.content.session_id'), '=') = ?1)
    ,
    .delete_session_clears =
    \\DELETE FROM event_clear WHERE event IN (
    \\  SELECT e.id FROM event e WHERE e.id BETWEEN ?2 AND ?3 AND +e.room = ?1
    \\    AND rtrim(json_extract(e.json, '$.content.session_id'), '=') = ?4)
    ,
    .load_seen = "SELECT batch, entries FROM megolm_seen WHERE session_id = ?1",
    .put_seen =
    \\INSERT INTO megolm_seen (session_id, batch, entries) VALUES (?1, ?2, ?3)
    \\ON CONFLICT (session_id, batch) DO UPDATE SET entries = excluded.entries
    ,
    .delete_seen = "DELETE FROM megolm_seen WHERE session_id = ?1",
    .put_withheld =
    \\INSERT INTO withheld (session_id, sender_key, room_id, sender_user, code) VALUES (?1, ?2, ?3, ?4, ?5)
    \\ON CONFLICT (session_id, sender_key) DO UPDATE SET room_id = excluded.room_id,
    \\  sender_user = excluded.sender_user, code = excluded.code
    ,
    // A notice for the session comes before one for every session of its
    // device, whose session id is empty.
    .get_withheld =
    \\SELECT code FROM withheld WHERE session_id = ?1 OR (session_id = '' AND sender_key = ?2)
    \\ORDER BY session_id DESC LIMIT 1
    ,
    .has_told_no_olm = "SELECT 1 FROM told_no_olm WHERE curve25519 = ?1",
    .put_told_no_olm = "INSERT INTO told_no_olm (curve25519) VALUES (?1) ON CONFLICT DO NOTHING",
    .get_unwedged = "SELECT at FROM olm_unwedged WHERE sender_key = ?1",
    .put_unwedged = "INSERT INTO olm_unwedged (sender_key, at) VALUES (?1, ?2) ON CONFLICT (sender_key) DO UPDATE SET at = excluded.at",
    .get_olm_account = "SELECT pickle FROM olm_account WHERE id = 0",
    .put_olm_account = "INSERT INTO olm_account (id, pickle) VALUES (0, ?1) ON CONFLICT (id) DO UPDATE SET pickle = excluded.pickle",
    .put_olm_session =
    \\INSERT INTO olm_session (sender_key, session_id, pickle, last_used) VALUES (?1, ?2, ?3, ?4)
    \\ON CONFLICT (sender_key, session_id) DO UPDATE SET pickle = excluded.pickle, last_used = excluded.last_used
    ,
    .load_olm_sessions = "SELECT session_id, pickle, last_used FROM olm_session WHERE sender_key = ?1",
    .put_inbound_group_session =
    \\INSERT INTO inbound_group_session (session_id, room_id, sender_user, sender_key, signing_key, is_imported, pickle)
    \\VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
    \\ON CONFLICT (session_id) DO UPDATE SET room_id = excluded.room_id, sender_user = excluded.sender_user,
    \\  sender_key = excluded.sender_key, signing_key = excluded.signing_key, is_imported = excluded.is_imported,
    \\  pickle = excluded.pickle
    ,
    .get_inbound_group_session =
    \\SELECT room_id, sender_user, sender_key, signing_key, is_imported, pickle FROM inbound_group_session WHERE session_id = ?1
    ,
    .put_outbound_group_session =
    \\INSERT INTO outbound_group_session (room_id, pickle, created_ms) VALUES (?1, ?2, ?3)
    \\ON CONFLICT (room_id) DO UPDATE SET pickle = excluded.pickle, created_ms = excluded.created_ms
    ,
    .get_outbound_group_session = "SELECT pickle, created_ms FROM outbound_group_session WHERE room_id = ?1",
    .delete_outbound_group_session = "DELETE FROM outbound_group_session WHERE room_id = ?1",
    .put_outbound_share =
    \\INSERT INTO outbound_share (room_id, user_id, device_id, curve25519) VALUES (?1, ?2, ?3, ?4)
    \\ON CONFLICT (room_id, user_id, device_id) DO UPDATE SET curve25519 = excluded.curve25519
    ,
    .load_outbound_shares = "SELECT user_id, device_id, curve25519 FROM outbound_share WHERE room_id = ?1",
    .delete_outbound_shares = "DELETE FROM outbound_share WHERE room_id = ?1",
    .put_device =
    \\INSERT INTO device (user_id, device_id, curve25519, ed25519) VALUES (?1, ?2, ?3, ?4)
    \\ON CONFLICT (user_id, device_id) DO UPDATE SET curve25519 = excluded.curve25519, ed25519 = excluded.ed25519
    ,
    .delete_devices = "DELETE FROM device WHERE user_id = ?1",
    .load_devices = "SELECT device_id, curve25519, ed25519 FROM device WHERE user_id = ?1",
    .put_tracked_user =
    \\INSERT INTO tracked_user (user_id, is_outdated) VALUES (?1, ?2)
    \\ON CONFLICT (user_id) DO UPDATE SET is_outdated = excluded.is_outdated
    ,
    .get_tracked_user = "SELECT is_outdated FROM tracked_user WHERE user_id = ?1",
    // A room key that went to the key backup is the row of `value` whose
    // key is 'backed_up:' and its session id, so that trust adds no table.
    .load_unbacked =
    \\SELECT session_id, room_id, sender_key, signing_key, is_imported, pickle FROM inbound_group_session
    \\WHERE NOT EXISTS (SELECT 1 FROM value WHERE key = 'backed_up:' || session_id) ORDER BY room_id LIMIT ?1
    ,
    .count_unbacked =
    \\SELECT count(*) FROM inbound_group_session
    \\WHERE NOT EXISTS (SELECT 1 FROM value WHERE key = 'backed_up:' || session_id)
    ,
    .put_backed_up = "INSERT OR REPLACE INTO value (key, value) VALUES ('backed_up:' || ?1, '1')",
    .delete_backed_up = "DELETE FROM value WHERE key = 'backed_up:' || ?1",
    .delete_every_backed_up = "DELETE FROM value WHERE key >= 'backed_up:' AND key < 'backed_up;'",
    // A forgotten room's rows, each table by the room's column, which
    // leads its key or its index where it has one.
    .delete_room = "DELETE FROM room WHERE id = ?1",
    .delete_room_state = "DELETE FROM state WHERE room = ?1",
    .delete_room_chunks = "DELETE FROM chunk WHERE room = ?1",
    .delete_room_clears = "DELETE FROM event_clear WHERE event IN (SELECT id FROM event WHERE room = ?1)",
    .delete_room_events = "DELETE FROM event WHERE room = ?1",
    .delete_room_receipts = "DELETE FROM receipt WHERE room = ?1",
    .delete_room_account_data = "DELETE FROM account_data WHERE room = ?1",
    .delete_room_waiting = "DELETE FROM waiting_session WHERE room = ?1",
    .delete_room_unchecked = "DELETE FROM value WHERE key > 'unchecked:' AND key < 'unchecked;' AND value ->> '$[0]' = ?1",
});

/// Opens the store in the file at `path`, or a new one, or a store in
/// memory for ":memory:".
pub fn open(path: [:0]const u8, options: Options) Error!Store {
    var store: Store = .{ .db = undefined, .diagnostics = .{} };
    errdefer store.diagnostics.deinit();
    store.db = try .open(path, .{}, &store.diagnostics);
    errdefer store.db.close();
    try store.db.exec("PRAGMA journal_mode = WAL", &store.diagnostics);
    try store.db.exec(switch (options.durability) {
        .full => "PRAGMA synchronous = FULL",
        .normal => "PRAGMA synchronous = NORMAL",
    }, &store.diagnostics);
    try store.migrate();
    return store;
}

/// The prepared statement of `query`, which it prepares the first time.
fn statement(store: *Store, query: Query) Error!sqlite.Statement {
    const slot = store.statements.getPtr(query);
    if (slot.*) |s| return s;
    const s = try store.db.prepare(sql.get(query), .{ .persistent = true }, &store.diagnostics);
    slot.* = s;
    return s;
}

/// Brings the schema to `schema_version`: creates what is missing, and
/// runs the migrations of a store an older version wrote.
fn migrate(store: *Store) Error!void {
    const version = try store.db.getUserVersion(&store.diagnostics);
    if (version > schema_version) return error.Corrupt;
    if (version == schema_version) return;
    try store.db.exec("BEGIN IMMEDIATE", &store.diagnostics);
    errdefer store.db.exec("ROLLBACK", null) catch {};
    // A store with an event table but no version was written before the
    // first migration; one without is new, and `schema` makes it whole.
    const is_new = blk: {
        const s = try store.db.prepare("SELECT count(*) FROM sqlite_master WHERE name = 'event'", .{}, &store.diagnostics);
        defer s.finalize();
        _ = try s.step(&store.diagnostics);
        break :blk s.getColumnInt(0) == 0;
    };
    try store.db.exec(schema, &store.diagnostics);
    if (!is_new) {
        for (migrations[@intCast(version)..]) |step| try store.db.exec(step, &store.diagnostics);
    }
    try store.db.setUserVersion(schema_version, &store.diagnostics);
    try store.db.exec("COMMIT", &store.diagnostics);
}

pub fn close(store: *Store) void {
    for (store.statements.values) |prepared| if (prepared) |s| s.finalize();
    store.db.close();
    store.diagnostics.deinit();
    store.* = undefined;
}

/// Runs `query` with `values` to its end. For statements that return no
/// rows.
fn run(store: *Store, query: Query, values: anytype) Error!void {
    const s = try store.statement(query);
    defer s.reset();
    try s.bindAll(values);
    while (try s.step(&store.diagnostics)) {}
}

/// Binds `values` to `query` and returns it at its first row, or null when
/// it has none. The caller resets the statement once it has read the row.
fn first(store: *Store, query: Query, values: anytype) Error!?sqlite.Statement {
    const s = try store.statement(query);
    errdefer s.reset();
    try s.bindAll(values);
    if (try s.step(&store.diagnostics)) return s;
    s.reset();
    return null;
}

/// Starts a transaction. Every write until `commit` lands together or not
/// at all.
pub fn begin(store: *Store) Error!void {
    return store.run(.begin, .{});
}

pub fn commit(store: *Store) Error!void {
    return store.run(.commit, .{});
}

/// Undoes the writes since `begin`. It cannot fail in a way the caller can
/// act on, so it reports nothing.
pub fn rollback(store: *Store) void {
    store.run(.rollback, .{}) catch {};
}

/// Copies the value of `key` into `buffer` and returns it, or null when the
/// store has none.
pub fn getValue(store: *Store, gpa: std.mem.Allocator, key: []const u8) (Error || std.mem.Allocator.Error)!?[]u8 {
    const s = (try store.first(.get_value, .{key})) orelse return null;
    defer s.reset();
    return try gpa.dupe(u8, try s.getColumn([]const u8, 0));
}

pub fn putValue(store: *Store, key: []const u8, value: []const u8) Error!void {
    return store.run(.put_value, .{ key, value });
}

pub fn deleteValue(store: *Store, key: []const u8) Error!void {
    return store.run(.delete_value, .{key});
}

/// A room's row, as `putRoom` writes it and `loadRooms` reads it.
pub const RoomRow = struct {
    room_id: []const u8,
    membership: i64,
    name: ?[]const u8,
    topic: ?[]const u8,
    avatar_url: ?[]const u8,
    canonical_alias: ?[]const u8,
    encryption: ?[]const u8,
    /// The heroes as a JSON array of user ids.
    heroes: []const u8,
    joined: i64,
    invited: i64,
    notifications: i64,
    highlights: i64,
    latest_ts: i64,
    chunk: i64,
    next_index: i64,
};

/// Writes the row of the room `id`. The client numbers its rooms, so that
/// a new room needs no read back. `latest_event` replaces the stored one
/// when it is not null.
pub fn putRoom(store: *Store, id: i64, row: RoomRow, latest_event: ?[]const u8) Error!void {
    return store.run(.put_room, .{
        id,             row.room_id,    row.membership,      row.name,
        row.topic,      row.avatar_url, row.canonical_alias, row.encryption,
        row.heroes,     row.joined,     row.invited,         row.notifications,
        row.highlights, row.latest_ts,  latest_event,        row.chunk,
        row.next_index,
    });
}

/// Calls `visitor.room(id, row)` for each stored room. The row's slices
/// are valid during the call only.
pub fn loadRooms(store: *Store, visitor: anytype) !void {
    const s = try store.statement(.load_rooms);
    defer s.reset();
    while (try s.step(&store.diagnostics)) {
        const id = try s.getColumn(i64, 0);
        try visitor.room(id, RoomRow{
            .room_id = try s.getColumn([]const u8, 1),
            .membership = try s.getColumn(i64, 2),
            .name = try s.getColumn(?[]const u8, 3),
            .topic = try s.getColumn(?[]const u8, 4),
            .avatar_url = try s.getColumn(?[]const u8, 5),
            .canonical_alias = try s.getColumn(?[]const u8, 6),
            .encryption = try s.getColumn(?[]const u8, 7),
            .heroes = try s.getColumn([]const u8, 8),
            .joined = try s.getColumn(i64, 9),
            .invited = try s.getColumn(i64, 10),
            .notifications = try s.getColumn(i64, 11),
            .highlights = try s.getColumn(i64, 12),
            .latest_ts = try s.getColumn(i64, 13),
            .chunk = try s.getColumn(i64, 14),
            .next_index = try s.getColumn(i64, 15),
        });
    }
}

/// Forgets the room `room` and all the store holds of it: its row, its
/// state, its chunks and events with what they decrypted to, its receipts
/// and account data, and the room keys from unknown devices and the
/// sessions that its events wait for. The device's Megolm sessions stay,
/// as matrix-rust-sdk keeps them when it forgets a room, so that the
/// room's history reads again should the user come back to it.
pub fn deleteRoom(store: *Store, room: i64) Error!void {
    // What an event decrypted to goes before the event that names it.
    const queries = [_]Query{
        .delete_room_clears,  .delete_room_events,    .delete_room_chunks,
        .delete_room_state,   .delete_room_receipts,  .delete_room_account_data,
        .delete_room_waiting, .delete_room_unchecked, .delete_room,
    };
    for (queries) |query| try store.run(query, .{room});
}

/// Writes the current state event of `event_type` and `state_key`.
pub fn putState(store: *Store, room: i64, event_type: []const u8, state_key: []const u8, json: []const u8) Error!void {
    return store.run(.put_state, .{ room, event_type, state_key, json });
}

/// Writes a state event unless the store has one for its type and key, as
/// for the members that `/messages` lazy-loads, which may be older than
/// what a sync gave.
pub fn addState(store: *Store, room: i64, event_type: []const u8, state_key: []const u8, json: []const u8) Error!void {
    return store.run(.add_state, .{ room, event_type, state_key, json });
}

/// Calls `visitor.member(user_id, json)` for each stored member event of
/// `room`.
pub fn loadMembers(store: *Store, room: i64, visitor: anytype) !void {
    const s = try store.statement(.load_members);
    defer s.reset();
    try s.bindAll(.{room});
    while (try s.step(&store.diagnostics)) {
        try visitor.member(try s.getColumn([]const u8, 0), try s.getColumn([]const u8, 1));
    }
}

/// Starts a chunk of `room`, which pages back with `prev_token`.
pub fn newChunk(store: *Store, room: i64, prev_token: ?[]const u8) Error!i64 {
    const s = (try store.first(.new_chunk, .{ room, prev_token })) orelse return error.ConstraintFailed;
    defer s.reset();
    const id = try s.getColumn(i64, 0);
    while (try s.step(&store.diagnostics)) {}
    return id;
}

pub fn setChunkToken(store: *Store, chunk: i64, prev_token: ?[]const u8) Error!void {
    return store.run(.set_chunk_token, .{ chunk, prev_token });
}

/// Copies the token that pages back from the start of `chunk`, or returns
/// null when the chunk starts at the room's creation.
pub fn getChunkToken(store: *Store, gpa: std.mem.Allocator, chunk: i64) (Error || std.mem.Allocator.Error)!?[]u8 {
    const s = (try store.first(.get_chunk_token, .{chunk})) orelse return null;
    defer s.reset();
    const token = (try s.getColumn(?[]const u8, 0)) orelse return null;
    return try gpa.dupe(u8, token);
}

/// Moves every event of the chunk `older` to the start of `newer`, takes
/// over `older`'s token, and deletes `older`.
pub fn mergeChunks(store: *Store, gpa: std.mem.Allocator, older: i64, newer: i64) (Error || std.mem.Allocator.Error)!void {
    const older_bounds = try store.chunkBounds(older);
    const newer_bounds = try store.chunkBounds(newer);
    if (older_bounds) |o| {
        const newer_min = if (newer_bounds) |n| n.min else 0;
        try store.run(.move_chunk, .{ older, newer, newer_min - 1 - o.max });
    }
    const token = try store.getChunkToken(gpa, older);
    defer if (token) |t| gpa.free(t);
    try store.setChunkToken(newer, token);
    try store.run(.delete_chunk, .{older});
}

const Bounds = struct { min: i64, max: i64 };

fn chunkBounds(store: *Store, chunk: i64) Error!?Bounds {
    const s = (try store.first(.chunk_bounds, .{chunk})) orelse return null;
    defer s.reset();
    const min = (try s.getColumn(?i64, 0)) orelse return null;
    return .{ .min = min, .max = (try s.getColumn(?i64, 1)).? };
}

/// What an encrypted event decrypted to, and the id of the device it came
/// from, when known.
pub const Decryption = struct {
    decrypted: ?[]const u8 = null,
    sender_device: ?[]const u8 = null,
};

/// Writes an event at `index` of `chunk`, and what it decrypted to.
/// Returns the event's row, which `putWaiting` takes, or null when the
/// store already has an event with its id in the room, and writes nothing
/// then.
pub fn putEvent(store: *Store, room: i64, chunk: i64, index: i64, event_id: []const u8, json: []const u8, decryption: Decryption) Error!?i64 {
    try store.run(.put_event, .{ room, chunk, index, event_id, json });
    if (store.db.getChanges() != 1) return null;
    const row = store.db.getLastInsertRowId();
    if (decryption.decrypted) |decrypted| try store.run(.put_clear, .{ row, decrypted, decryption.sender_device });
    return row;
}

/// Records what the encrypted event `event_id` decrypted to, and the
/// device it came from when known, once the session it waited for came.
pub fn setEventDecrypted(store: *Store, room: i64, event_id: []const u8, decrypted: []const u8, sender_device: ?[]const u8) Error!void {
    return store.run(.set_event_decrypted, .{ room, event_id, decrypted, sender_device });
}

/// The rows of the first and the last event of a room that wait for a
/// Megolm session, as `putEvent` returned them.
pub const Waiting = struct { first_event: i64, last_event: i64 };

/// Records that events of `room` between the rows `waiting` names wait for
/// the Megolm session `session_id`, beside those recorded before.
pub fn putWaiting(store: *Store, room: i64, session_id: []const u8, waiting: Waiting) Error!void {
    return store.run(.put_waiting, .{ room, session_id, waiting.first_event, waiting.last_event });
}

/// Where the events of `room` that wait for the Megolm session
/// `session_id` are, or null when none waits.
pub fn getWaiting(store: *Store, room: i64, session_id: []const u8) Error!?Waiting {
    const s = (try store.first(.get_waiting, .{ room, session_id })) orelse return null;
    defer s.reset();
    return .{ .first_event = try s.getColumn(i64, 0), .last_event = try s.getColumn(i64, 1) };
}

pub fn deleteWaiting(store: *Store, room: i64, session_id: []const u8) Error!void {
    return store.run(.delete_waiting, .{ room, session_id });
}

/// Calls `visitor.session(room, session_id)` for each Megolm session that
/// events wait for, once for each room.
pub fn loadWaitingSessions(store: *Store, visitor: anytype) !void {
    const s = try store.statement(.load_waiting_sessions);
    defer s.reset();
    while (try s.step(&store.diagnostics)) {
        try visitor.session(try s.getColumn(i64, 0), try s.getColumn([]const u8, 1));
    }
}

/// Calls `visitor.event(row, event_id, json)` for each event of `room`
/// between the rows `waiting` names that decrypted to nothing yet,
/// whichever session it waits for.
pub fn loadMissing(store: *Store, room: i64, waiting: Waiting, visitor: anytype) !void {
    const s = try store.statement(.load_missing);
    defer s.reset();
    try s.bindAll(.{ room, waiting.first_event, waiting.last_event });
    while (try s.step(&store.diagnostics)) {
        try visitor.event(try s.getColumn(i64, 0), try s.getColumn([]const u8, 1), try s.getColumn([]const u8, 2));
    }
}

/// A room key from a device the client did not know when it decrypted the
/// events between `first_event` and `last_event` of `room`.
pub const Unchecked = struct { room: i64, first_event: i64, last_event: i64 };

/// Records that the Megolm session `session_id`, which `sender_user`
/// shared from a device the client did not know, decrypted events of
/// `unchecked.room` between the rows it names, beside those recorded
/// before.
pub fn putUnchecked(store: *Store, sender_user: []const u8, session_id: []const u8, unchecked: Unchecked) Error!void {
    return store.run(.put_unchecked, .{ sender_user, session_id, unchecked.room, unchecked.first_event, unchecked.last_event });
}

/// Calls `visitor.session(session_id, unchecked)` for each room key from a
/// device of `sender_user` that the client did not know.
pub fn loadUnchecked(store: *Store, sender_user: []const u8, visitor: anytype) !void {
    const s = try store.statement(.load_unchecked);
    defer s.reset();
    try s.bindAll(.{sender_user});
    while (try s.step(&store.diagnostics)) {
        try visitor.session(try s.getColumn([]const u8, 0), Unchecked{
            .room = try s.getColumn(i64, 1),
            .first_event = try s.getColumn(i64, 2),
            .last_event = try s.getColumn(i64, 3),
        });
    }
}

pub fn deleteUnchecked(store: *Store, sender_user: []const u8, session_id: []const u8) Error!void {
    return store.run(.delete_unchecked, .{ sender_user, session_id });
}

/// Whether a room key from a device of `sender_user` waits for the keys of
/// the user's devices.
pub fn hasUnchecked(store: *Store, sender_user: []const u8) Error!bool {
    const s = (try store.first(.has_unchecked, .{sender_user})) orelse return false;
    s.reset();
    return true;
}

/// Records that the events the Megolm session `session_id` decrypted
/// between the rows `unchecked` names came from `device_id`. Returns how
/// many.
pub fn setSessionDevice(store: *Store, session_id: []const u8, unchecked: Unchecked, device_id: []const u8) Error!usize {
    // The values bind in another order than `putEvent`'s, of the same
    // types, so that each call has its own `run` and the one that runs for
    // every event a sync brings stays inline.
    try store.run(.set_session_device, .{ session_id, device_id, unchecked.room, unchecked.first_event, unchecked.last_event });
    return @intCast(store.db.getChanges());
}

/// Forgets what the events the Megolm session `session_id` decrypted
/// between the rows `unchecked` names decrypted to, since the key was
/// refused. Returns how many.
pub fn deleteSessionClears(store: *Store, session_id: []const u8, unchecked: Unchecked) Error!usize {
    try store.run(.delete_session_clears, .{ unchecked.room, unchecked.first_event, unchecked.last_event, session_id });
    return @intCast(store.db.getChanges());
}

/// Where the store keeps an event.
pub const Found = struct { chunk: i64, index: i64 };

/// Finds the event `event_id` of `room`, and copies its JSON into `json`
/// when that is not null.
pub fn findEvent(store: *Store, room: i64, event_id: []const u8, gpa: std.mem.Allocator, json: ?*std.ArrayList(u8)) (Error || std.mem.Allocator.Error)!?Found {
    const s = (try store.first(.find_event, .{ room, event_id })) orelse return null;
    defer s.reset();
    if (json) |out| {
        out.clearRetainingCapacity();
        try out.appendSlice(gpa, try s.getColumn([]const u8, 2));
    }
    return .{ .chunk = try s.getColumn(i64, 0), .index = try s.getColumn(i64, 1) };
}

/// Replaces the JSON of the event `event_id` of `room`, as a redaction
/// does, and forgets what it decrypted to.
pub fn setEventJson(store: *Store, room: i64, event_id: []const u8, json: []const u8) Error!void {
    try store.run(.delete_clear, .{ room, event_id });
    return store.run(.set_event_json, .{ room, event_id, json });
}

/// Calls `visitor.event(row, index, json, decrypted, sender_device)` for
/// at most `limit` events of `chunk` before `before`, newest first. `row`
/// is the event's row, as `putEvent` returned it, `decrypted` what an
/// encrypted event decrypted to, or null, and `sender_device` the device
/// it came from, or null when unknown.
pub fn loadEvents(store: *Store, chunk: i64, before: i64, limit: usize, visitor: anytype) !void {
    const s = try store.statement(.load_events);
    defer s.reset();
    try s.bindAll(.{ chunk, before, @as(i64, @intCast(limit)) });
    while (try s.step(&store.diagnostics)) {
        try visitor.event(
            try s.getColumn(i64, 0),
            try s.getColumn(i64, 1),
            try s.getColumn([]const u8, 2),
            try s.getColumn(?[]const u8, 3),
            try s.getColumn(?[]const u8, 4),
        );
    }
}

pub fn putReceipt(store: *Store, room: i64, user_id: []const u8, receipt_type: []const u8, event_id: []const u8, ts: i64) Error!void {
    return store.run(.put_receipt, .{ room, user_id, receipt_type, event_id, ts });
}

/// Calls `visitor.receipt(user_id, type, event_id, ts)` for each stored
/// receipt of `room`.
pub fn loadReceipts(store: *Store, room: i64, visitor: anytype) !void {
    const s = try store.statement(.load_receipts);
    defer s.reset();
    try s.bindAll(.{room});
    while (try s.step(&store.diagnostics)) {
        try visitor.receipt(
            try s.getColumn([]const u8, 0),
            try s.getColumn([]const u8, 1),
            try s.getColumn([]const u8, 2),
            try s.getColumn(i64, 3),
        );
    }
}

/// Writes account data of `event_type`. Room 0 holds the global account
/// data.
pub fn putAccountData(store: *Store, room: i64, event_type: []const u8, json: []const u8) Error!void {
    return store.run(.put_account_data, .{ room, event_type, json });
}

/// Calls `visitor.accountData(type, json)` for each stored account data
/// event of `room`, or the global ones for room 0.
pub fn loadAccountData(store: *Store, room: i64, visitor: anytype) !void {
    const s = try store.statement(.load_account_data);
    defer s.reset();
    try s.bindAll(.{room});
    while (try s.step(&store.diagnostics)) {
        try visitor.accountData(try s.getColumn([]const u8, 0), try s.getColumn([]const u8, 1));
    }
}

/// Copies the JSON of the current state event of `event_type` and
/// `state_key` into `out`, and returns whether the store has one.
pub fn getState(store: *Store, room: i64, event_type: []const u8, state_key: []const u8, gpa: std.mem.Allocator, out: *std.ArrayList(u8)) (Error || std.mem.Allocator.Error)!bool {
    const s = (try store.first(.get_state, .{ room, event_type, state_key })) orelse return false;
    defer s.reset();
    out.clearRetainingCapacity();
    try out.appendSlice(gpa, try s.getColumn([]const u8, 0));
    return true;
}

// End-to-end encryption.

/// Writes the pickle of the Olm session `session_id` with the device whose
/// identity key is `sender_key`.
/// Copies the pickled Olm account into memory from `gpa` and returns it,
/// or null when the store has none. It has a table of its own: at near
/// 5 KiB it runs onto overflow pages, and in the value table, which keeps
/// each row in the tree its lookups search, SQLite read all of it whenever
/// a lookup of another key compared against it, as SQLite's page on
/// tables without a rowid warns of large rows.
pub fn getOlmAccount(store: *Store, gpa: std.mem.Allocator) (Error || std.mem.Allocator.Error)!?[]u8 {
    const s = (try store.first(.get_olm_account, .{})) orelse return null;
    defer s.reset();
    return try gpa.dupe(u8, try s.getColumn([]const u8, 0));
}

pub fn putOlmAccount(store: *Store, pickle: []const u8) Error!void {
    return store.run(.put_olm_account, .{pickle});
}

pub fn putOlmSession(store: *Store, sender_key: []const u8, session_id: []const u8, pickle: []const u8, last_used: i64) Error!void {
    return store.run(.put_olm_session, .{ sender_key, session_id, pickle, last_used });
}

/// Calls `visitor.session(session_id, pickle, last_used)` for each Olm
/// session with the device whose identity key is `sender_key`.
pub fn loadOlmSessions(store: *Store, sender_key: []const u8, visitor: anytype) !void {
    const s = try store.statement(.load_olm_sessions);
    defer s.reset();
    try s.bindAll(.{sender_key});
    while (try s.step(&store.diagnostics)) {
        try visitor.session(try s.getColumn([]const u8, 0), try s.getColumn([]const u8, 1), try s.getColumn(i64, 2));
    }
}

/// The row of a Megolm session that decrypts a room's events.
pub const InboundGroupSessionRow = struct {
    room_id: []const u8,
    /// The user whose device shared the session over Olm.
    sender_user: []const u8,
    /// The Curve25519 key of that device, which the Olm session proved.
    sender_key: []const u8,
    /// The Ed25519 key that device claimed in the Olm message.
    signing_key: []const u8,
    /// Whether it came forwarded, unsigned, rather than from its sender.
    is_imported: bool,
    pickle: []const u8,
};

pub fn putInboundGroupSession(store: *Store, session_id: []const u8, row: InboundGroupSessionRow) Error!void {
    return store.run(.put_inbound_group_session, .{
        session_id, row.room_id, row.sender_user, row.sender_key, row.signing_key, row.is_imported, row.pickle,
    });
}

/// Calls `visitor.groupSession(row)` with the Megolm session `session_id`,
/// and returns whether the store has it. The row's slices are valid during
/// the call only.
pub fn getInboundGroupSession(store: *Store, session_id: []const u8, visitor: anytype) !bool {
    const s = (try store.first(.get_inbound_group_session, .{session_id})) orelse return false;
    defer s.reset();
    try visitor.groupSession(InboundGroupSessionRow{
        .room_id = try s.getColumn([]const u8, 0),
        .sender_user = try s.getColumn([]const u8, 1),
        .sender_key = try s.getColumn([]const u8, 2),
        .signing_key = try s.getColumn([]const u8, 3),
        .is_imported = try s.getColumn(bool, 4),
        .pickle = try s.getColumn([]const u8, 5),
    });
    return true;
}

pub fn putOutboundGroupSession(store: *Store, room_id: []const u8, pickle: []const u8, created_ms: i64) Error!void {
    return store.run(.put_outbound_group_session, .{ room_id, pickle, created_ms });
}

/// Calls `visitor.outbound(pickle, created_ms)` with the room's Megolm
/// session for sending, and returns whether the store has one.
pub fn getOutboundGroupSession(store: *Store, room_id: []const u8, visitor: anytype) !bool {
    const s = (try store.first(.get_outbound_group_session, .{room_id})) orelse return false;
    defer s.reset();
    try visitor.outbound(try s.getColumn([]const u8, 0), try s.getColumn(i64, 1));
    return true;
}

/// Forgets the room's Megolm session for sending and whom it went to.
pub fn deleteOutboundGroupSession(store: *Store, room_id: []const u8) Error!void {
    try store.run(.delete_outbound_group_session, .{room_id});
    try store.run(.delete_outbound_shares, .{room_id});
}

/// Records that the room's Megolm session went to a device.
pub fn putOutboundShare(store: *Store, room_id: []const u8, user_id: []const u8, device_id: []const u8, curve25519: []const u8) Error!void {
    return store.run(.put_outbound_share, .{ room_id, user_id, device_id, curve25519 });
}

/// Calls `visitor.share(user_id, device_id, curve25519)` for each device
/// the room's Megolm session went to.
pub fn loadOutboundShares(store: *Store, room_id: []const u8, visitor: anytype) !void {
    const s = try store.statement(.load_outbound_shares);
    defer s.reset();
    try s.bindAll(.{room_id});
    while (try s.step(&store.diagnostics)) {
        try visitor.share(try s.getColumn([]const u8, 0), try s.getColumn([]const u8, 1), try s.getColumn([]const u8, 2));
    }
}

/// A room key that has not gone to the key backup, as `loadUnbacked`
/// reads it.
pub const UnbackedRow = struct {
    session_id: []const u8,
    room_id: []const u8,
    sender_key: []const u8,
    signing_key: []const u8,
    is_imported: bool,
    pickle: []const u8,
};

/// Calls `visitor.session(row)` for each of at most `limit` room keys that
/// have not gone to the key backup, by room. The row's slices are valid
/// during the call only.
pub fn loadUnbacked(store: *Store, limit: usize, visitor: anytype) !void {
    const s = try store.statement(.load_unbacked);
    defer s.reset();
    try s.bindAll(.{@as(i64, @intCast(limit))});
    while (try s.step(&store.diagnostics)) {
        try visitor.session(UnbackedRow{
            .session_id = try s.getColumn([]const u8, 0),
            .room_id = try s.getColumn([]const u8, 1),
            .sender_key = try s.getColumn([]const u8, 2),
            .signing_key = try s.getColumn([]const u8, 3),
            .is_imported = try s.getColumn(bool, 4),
            .pickle = try s.getColumn([]const u8, 5),
        });
    }
}

/// How many room keys have not gone to the key backup.
pub fn countUnbacked(store: *Store) Error!u64 {
    const s = try store.statement(.count_unbacked);
    defer s.reset();
    if (!try s.step(&store.diagnostics)) return 0;
    return @intCast(try s.getColumn(i64, 0));
}

/// Records that the room key `session_id` went to the key backup.
pub fn putBackedUp(store: *Store, session_id: []const u8) Error!void {
    return store.run(.put_backed_up, .{session_id});
}

/// Forgets that the room key `session_id` went to the key backup, as when
/// a better copy of it came.
pub fn deleteBackedUp(store: *Store, session_id: []const u8) Error!void {
    return store.run(.delete_backed_up, .{session_id});
}

/// Forgets which room keys went to the key backup, as when it changes.
pub fn deleteEveryBackedUp(store: *Store) Error!void {
    return store.run(.delete_every_backed_up, .{});
}

pub fn putDevice(store: *Store, user_id: []const u8, device_id: []const u8, curve25519: []const u8, ed25519: []const u8) Error!void {
    return store.run(.put_device, .{ user_id, device_id, curve25519, ed25519 });
}

pub fn deleteDevices(store: *Store, user_id: []const u8) Error!void {
    return store.run(.delete_devices, .{user_id});
}

/// Calls `visitor.device(device_id, curve25519, ed25519)` for each device
/// of `user_id`.
pub fn loadDevices(store: *Store, user_id: []const u8, visitor: anytype) !void {
    const s = try store.statement(.load_devices);
    defer s.reset();
    try s.bindAll(.{user_id});
    while (try s.step(&store.diagnostics)) {
        try visitor.device(try s.getColumn([]const u8, 0), try s.getColumn([]const u8, 1), try s.getColumn([]const u8, 2));
    }
}

/// Records that the client follows the devices of `user_id`, and whether
/// its list is out of date.
pub fn putTrackedUser(store: *Store, user_id: []const u8, is_outdated: bool) Error!void {
    return store.run(.put_tracked_user, .{ user_id, is_outdated });
}

/// Whether the device list of `user_id` is out of date, or null when the
/// client does not follow it.
pub fn getTrackedUser(store: *Store, user_id: []const u8) Error!?bool {
    const s = (try store.first(.get_tracked_user, .{user_id})) orelse return null;
    defer s.reset();
    return try s.getColumn(bool, 0);
}

/// Calls `visitor.batch(number, entries)` for each batch of fingerprints
/// of the Megolm session `session_id`.
pub fn loadSeen(store: *Store, session_id: []const u8, visitor: anytype) !void {
    const s = try store.statement(.load_seen);
    defer s.reset();
    try s.bindAll(.{session_id});
    while (try s.step(&store.diagnostics)) {
        try visitor.batch(try s.getColumn(i64, 0), (try s.getColumn(sqlite.Blob, 1)).bytes);
    }
}

/// Writes a batch of fingerprints of the Megolm session `session_id`.
pub fn putSeen(store: *Store, session_id: []const u8, batch: u32, entries: []const u8) Error!void {
    return store.run(.put_seen, .{ session_id, @as(i64, batch), sqlite.Blob{ .bytes = entries } });
}

/// Forgets every batch of fingerprints of the Megolm session `session_id`,
/// before they are written again as one.
pub fn deleteSeen(store: *Store, session_id: []const u8) Error!void {
    return store.run(.delete_seen, .{session_id});
}

/// Records an `m.room_key.withheld` notice: for the session `session_id`,
/// or for every session of the device `sender_key` when it is empty.
pub fn putWithheld(store: *Store, session_id: []const u8, sender_key: []const u8, room_id: []const u8, sender_user: []const u8, code: []const u8) Error!void {
    return store.run(.put_withheld, .{ session_id, sender_key, room_id, sender_user, code });
}

/// The code of the notice that withheld the session `session_id`, or every
/// session of the device `sender_key`, or null. Valid until the next call.
pub fn getWithheld(store: *Store, session_id: []const u8, sender_key: []const u8) Error!?[]const u8 {
    const s = (try store.first(.get_withheld, .{ session_id, sender_key })) orelse return null;
    defer s.reset();
    // The statement keeps the text until the reset, so it is copied out.
    const code = try s.getColumn([]const u8, 0);
    const n = @min(code.len, store.code_buffer.len);
    @memcpy(store.code_buffer[0..n], code[0..n]);
    return store.code_buffer[0..n];
}

/// Whether the device with the identity key `curve25519` was told that it
/// gets no keys for want of an Olm session.
pub fn hasToldNoOlm(store: *Store, curve25519: []const u8) Error!bool {
    const s = (try store.first(.has_told_no_olm, .{curve25519})) orelse return false;
    s.reset();
    return true;
}

pub fn putToldNoOlm(store: *Store, curve25519: []const u8) Error!void {
    return store.run(.put_told_no_olm, .{curve25519});
}

/// When the device last mended its Olm session with the device whose
/// identity key is `sender_key`, in milliseconds, or null.
pub fn getUnwedged(store: *Store, sender_key: []const u8) Error!?i64 {
    const s = (try store.first(.get_unwedged, .{sender_key})) orelse return null;
    defer s.reset();
    return try s.getColumn(i64, 0);
}

pub fn putUnwedged(store: *Store, sender_key: []const u8, at: i64) Error!void {
    return store.run(.put_unwedged, .{ sender_key, at });
}

/// Forgets the Olm sessions and the Megolm sessions for sending, which
/// belong to an account the device no longer has.
pub fn deleteCryptoSessions(store: *Store) Error!void {
    try store.db.exec("DELETE FROM olm_session; DELETE FROM outbound_group_session; DELETE FROM outbound_share", &store.diagnostics);
}

test Store {
    const gpa = std.testing.allocator;
    var store: Store = try .open(":memory:", .{});
    defer store.close();

    try store.putValue("next_batch", "s1");
    const token = (try store.getValue(gpa, "next_batch")).?;
    defer gpa.free(token);
    try std.testing.expectEqualStrings("s1", token);

    try store.begin();
    const room: i64 = 1;
    try store.putRoom(room, .{
        .room_id = "!r:x",
        .membership = 0,
        .name = "Garden",
        .topic = null,
        .avatar_url = null,
        .canonical_alias = null,
        .encryption = null,
        .heroes = "[]",
        .joined = 2,
        .invited = 0,
        .notifications = 1,
        .highlights = 0,
        .latest_ts = 5,
        .chunk = 0,
        .next_index = 0,
    }, null);
    const older = try store.newChunk(room, "p1");
    try std.testing.expect(try store.putEvent(room, older, 0, "$a", "{\"event_id\":\"$a\"}", .{}) != null);
    const b = (try store.putEvent(room, older, 1, "$b", "{\"event_id\":\"$b\"}", .{ .decrypted = "{\"type\":\"m.room.message\"}", .sender_device = "D" })).?;
    try std.testing.expectEqual(null, try store.putEvent(room, older, 2, "$b", "{}", .{}));
    const newer = try store.newChunk(room, "p2");
    const c = (try store.putEvent(room, newer, 0, "$c", "{\"event_id\":\"$c\"}", .{})).?;
    try std.testing.expect(c > b);
    // Events wait between the first and the last row recorded.
    try store.putWaiting(room, "S", .{ .first_event = c, .last_event = c });
    try store.putWaiting(room, "S", .{ .first_event = b, .last_event = b });
    try std.testing.expectEqual(Waiting{ .first_event = b, .last_event = c }, (try store.getWaiting(room, "S")).?);
    try std.testing.expectEqual(null, try store.getWaiting(room, "T"));
    try store.mergeChunks(gpa, older, newer);
    try store.commit();

    const found = (try store.findEvent(room, "$a", gpa, null)).?;
    try std.testing.expectEqual(newer, found.chunk);
    try std.testing.expectEqual(@as(i64, -2), found.index);
    const merged_token = (try store.getChunkToken(gpa, newer)).?;
    defer gpa.free(merged_token);
    try std.testing.expectEqualStrings("p1", merged_token);

    var seen: std.ArrayList(i64) = .empty;
    defer seen.deinit(gpa);
    const Visitor = struct {
        list: *std.ArrayList(i64),
        fn event(v: @This(), row: i64, index: i64, json: []const u8, decrypted: ?[]const u8, sender_device: ?[]const u8) !void {
            _ = row;
            _ = json;
            // Only $b, now at -1, decrypted, and from device D.
            try std.testing.expectEqual(index == -1, decrypted != null);
            if (sender_device) |device| try std.testing.expectEqualStrings("D", device);
            try v.list.append(std.testing.allocator, index);
        }
    };
    try store.loadEvents(newer, 1, 10, Visitor{ .list = &seen });
    try std.testing.expectEqualSlices(i64, &.{ 0, -1, -2 }, seen.items);

    // A redaction forgets what the event decrypted to.
    try store.setEventJson(room, "$b", "{\"event_id\":\"$b\",\"content\":{}}");
    const Plain = struct {
        fn event(_: @This(), _: i64, _: i64, _: []const u8, decrypted: ?[]const u8, sender_device: ?[]const u8) !void {
            try std.testing.expectEqual(null, decrypted);
            try std.testing.expectEqual(null, sender_device);
        }
    };
    try store.loadEvents(newer, 1, 10, Plain{});
}

test deleteRoom {
    var store: Store = try .open(":memory:", .{});
    defer store.close();
    const row: RoomRow = .{
        .room_id = undefined,
        .membership = 2,
        .name = null,
        .topic = null,
        .avatar_url = null,
        .canonical_alias = null,
        .encryption = null,
        .heroes = "[]",
        .joined = 0,
        .invited = 0,
        .notifications = 0,
        .highlights = 0,
        .latest_ts = 0,
        .chunk = 0,
        .next_index = 0,
    };
    try store.begin();
    for ([_]i64{ 1, 2 }, [_][]const u8{ "!gone:x", "!kept:x" }) |room, room_id| {
        var r = row;
        r.room_id = room_id;
        try store.putRoom(room, r, null);
        try store.putState(room, "m.room.member", "@a:x", "{}");
        try store.putReceipt(room, "@a:x", "m.read", "$e", 1);
        try store.putAccountData(room, "m.tag", "{}");
        const chunk = try store.newChunk(room, "p");
        const event = (try store.putEvent(room, chunk, 0, "$e", "{}", .{ .decrypted = "{}" })).?;
        try store.putWaiting(room, "S", .{ .first_event = event, .last_event = event });
        try store.putUnchecked("@a:x", room_id, .{ .room = room, .first_event = event, .last_event = event });
    }
    try store.putAccountData(0, "m.direct", "{}");
    try store.deleteRoom(1);
    try store.commit();

    const Rooms = struct {
        ids: *std.ArrayList(i64),
        pub fn room(v: @This(), id: i64, _: RoomRow) !void {
            try v.ids.append(std.testing.allocator, id);
        }
    };
    var ids: std.ArrayList(i64) = .empty;
    defer ids.deinit(std.testing.allocator);
    try store.loadRooms(Rooms{ .ids = &ids });
    try std.testing.expectEqualSlices(i64, &.{2}, ids.items);
    var json: std.ArrayList(u8) = .empty;
    defer json.deinit(std.testing.allocator);
    try std.testing.expect(!try store.getState(1, "m.room.member", "@a:x", std.testing.allocator, &json));
    try std.testing.expect(try store.getState(2, "m.room.member", "@a:x", std.testing.allocator, &json));
    try std.testing.expectEqual(null, try store.findEvent(1, "$e", std.testing.allocator, null));
    try std.testing.expect(try store.findEvent(2, "$e", std.testing.allocator, null) != null);
    try std.testing.expectEqual(null, try store.getWaiting(1, "S"));
    try std.testing.expect(try store.getWaiting(2, "S") != null);
    // One unchecked key is left, the kept room's, and the global account
    // data stays.
    var count: usize = 0;
    try store.loadUnchecked("@a:x", struct {
        count: *usize,
        pub fn session(v: @This(), session_id: []const u8, unchecked: Unchecked) !void {
            try std.testing.expectEqualStrings("!kept:x", session_id);
            try std.testing.expectEqual(@as(i64, 2), unchecked.room);
            v.count.* += 1;
        }
    }{ .count = &count });
    try std.testing.expectEqual(1, count);
    const Data = struct {
        count: *usize,
        pub fn accountData(v: @This(), _: []const u8, _: []const u8) !void {
            v.count.* += 1;
        }
    };
    count = 0;
    try store.loadAccountData(0, Data{ .count = &count });
    try std.testing.expectEqual(1, count);
    count = 0;
    try store.loadAccountData(1, Data{ .count = &count });
    try std.testing.expectEqual(0, count);
}

test "a key from a device not known yet names it on the events it decrypted, or loses them" {
    var store: Store = try .open(":memory:", .{});
    defer store.close();
    const room: i64 = 1;
    const chunk = try store.newChunk(room, null);
    var rows: [4]i64 = undefined;
    const events = [_][]const u8{
        \\{"content":{"session_id":"S"}}
        ,
        \\{"content":{"session_id":"T"}}
        ,
        \\{"content":{"session_id":"S=="}}
        ,
        \\{"content":{"session_id":"T"}}
        ,
    };
    for (events, &rows, 0..) |json, *row, i| {
        const id: [2]u8 = .{ '$', 'a' + @as(u8, @intCast(i)) };
        row.* = (try store.putEvent(room, chunk, @intCast(i), &id, json, .{ .decrypted = "{}" })).?;
    }
    try store.putUnchecked("@a:x", "S", .{ .room = room, .first_event = rows[2], .last_event = rows[2] });
    try store.putUnchecked("@a:x", "S", .{ .room = room, .first_event = rows[0], .last_event = rows[0] });
    try store.putUnchecked("@a:x", "T", .{ .room = room, .first_event = rows[1], .last_event = rows[3] });
    try std.testing.expect(try store.hasUnchecked("@a:x"));
    try std.testing.expect(!try store.hasUnchecked("@b:x"));
    // Neither a sender whose id starts with another's nor one whose id
    // holds the separator shows among the other's keys.
    try store.putUnchecked("@a:xy", "S", .{ .room = room, .first_event = rows[0], .last_event = rows[0] });
    try store.putUnchecked("@a:x\x1fT", "S", .{ .room = room, .first_event = rows[0], .last_event = rows[0] });
    try std.testing.expect(!try store.hasUnchecked("@a:"));

    var found: [2]Unchecked = undefined;
    var count: usize = 0;
    try store.loadUnchecked("@a:x", struct {
        found: *[2]Unchecked,
        count: *usize,
        pub fn session(v: @This(), session_id: []const u8, unchecked: Unchecked) !void {
            const at: usize = if (std.mem.eql(u8, session_id, "S")) 0 else 1;
            v.found[at] = unchecked;
            v.count.* += 1;
        }
    }{ .found = &found, .count = &count });
    try std.testing.expectEqual(2, count);
    try std.testing.expectEqual(Unchecked{ .room = room, .first_event = rows[0], .last_event = rows[2] }, found[0]);
    // S's events take the device, padded id or not, and T's lose what
    // they decrypted to.
    try std.testing.expectEqual(2, try store.setSessionDevice("S", found[0], "DEV"));
    try std.testing.expectEqual(2, try store.deleteSessionClears("T", found[1]));
    try store.deleteUnchecked("@a:x", "S");
    try store.deleteUnchecked("@a:x", "T");
    try std.testing.expect(!try store.hasUnchecked("@a:x"));
    const Visitor = struct {
        rows: *const [4]i64,
        fn event(v: @This(), row: i64, _: i64, _: []const u8, decrypted: ?[]const u8, sender_device: ?[]const u8) !void {
            const is_s = row == v.rows[0] or row == v.rows[2];
            try std.testing.expectEqual(is_s, decrypted != null);
            if (is_s) try std.testing.expectEqualStrings("DEV", sender_device.?);
        }
    };
    try store.loadEvents(chunk, 10, 10, Visitor{ .rows = &rows });
}

test "a store of version 1 moves what events decrypted to out of the event table" {
    var store: Store = try .open(":memory:", .{});
    defer store.close();
    // What version 1 wrote: decryption in columns of the event table, and
    // an index entry for each waiting event.
    try store.db.exec(
        \\DROP TABLE event; DROP TABLE event_clear; DROP TABLE waiting_session;
        \\CREATE TABLE event (
        \\  id INTEGER PRIMARY KEY,
        \\  room INTEGER NOT NULL, chunk INTEGER NOT NULL, idx INTEGER NOT NULL,
        \\  event_id TEXT NOT NULL, json TEXT NOT NULL,
        \\  decrypted TEXT, missing_session TEXT
        \\);
        \\CREATE UNIQUE INDEX event_by_id ON event (room, event_id);
        \\CREATE INDEX event_by_position ON event (chunk, idx);
        \\CREATE INDEX event_by_missing_session ON event (room, missing_session) WHERE missing_session IS NOT NULL;
        \\INSERT INTO event VALUES
        \\  (1, 7, 1, 0, '$a', '{}', NULL, NULL), (2, 7, 1, 1, '$b', '{}', '{"type":"x"}', NULL),
        \\  (3, 7, 1, 2, '$c', '{}', NULL, 'S'), (4, 7, 1, 3, '$d', '{}', NULL, 'T'),
        \\  (5, 7, 1, 4, '$e', '{}', NULL, 'S');
        \\PRAGMA user_version = 1;
    , &store.diagnostics);
    try store.migrate();
    try std.testing.expectEqual(Waiting{ .first_event = 3, .last_event = 5 }, (try store.getWaiting(7, "S")).?);
    try std.testing.expectEqual(Waiting{ .first_event = 4, .last_event = 4 }, (try store.getWaiting(7, "T")).?);
    const Visitor = struct {
        fn event(_: @This(), _: i64, index: i64, _: []const u8, decrypted: ?[]const u8, _: ?[]const u8) !void {
            if (index == 1) try std.testing.expectEqualStrings("{\"type\":\"x\"}", decrypted.?) else try std.testing.expectEqual(null, decrypted);
        }
    };
    try store.loadEvents(1, 10, 10, Visitor{});
    // The columns are gone, and with them their cost to each event.
    try std.testing.expectError(error.SqlLogic, store.db.exec("SELECT missing_session FROM event", null));
    try std.testing.expectEqual(@as(i32, schema_version), try store.db.getUserVersion(&store.diagnostics));
}

test "a store of version 2 moves the Olm account out of the value table" {
    const gpa = std.testing.allocator;
    var store: Store = try .open(":memory:", .{});
    defer store.close();
    // What version 2 wrote: the account among the values, too large for a
    // page of them.
    try store.db.exec(
        \\DROP TABLE olm_account;
        \\INSERT INTO value VALUES ('next_batch', 's1'), ('olm_account', printf('%.5000c', 'a'));
        \\PRAGMA user_version = 2;
    , &store.diagnostics);
    try store.migrate();
    const account = try store.getOlmAccount(gpa);
    defer if (account) |a| gpa.free(a);
    try std.testing.expectEqual(@as(?usize, 5000), if (account) |a| a.len else null);
    try std.testing.expectEqual(null, try store.getValue(gpa, "olm_account"));
    const next_batch = (try store.getValue(gpa, "next_batch")).?;
    defer gpa.free(next_batch);
    try std.testing.expectEqualStrings("s1", next_batch);
    // A new pickle takes the old one's place.
    try store.putOlmAccount("b");
    const replaced = (try store.getOlmAccount(gpa)).?;
    defer gpa.free(replaced);
    try std.testing.expectEqualStrings("b", replaced);
    try std.testing.expectEqual(@as(i32, schema_version), try store.db.getUserVersion(&store.diagnostics));
}
