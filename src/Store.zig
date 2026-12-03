//! What the client keeps between runs, in one SQLite database: the session,
//! the sync token, the rooms with their state, and their events in chunks.
//!
//! A chunk is a run of events with no gap between them. A sync appends to
//! the room's newest chunk, and a sync that the server cut short (a
//! `limited` timeline) starts a new one whose `prev_token` pages back over
//! the gap. Paging back prepends to the chunk with smaller indices, and when
//! it reaches an event an older chunk holds, the two chunks become one.
//!
//! Every statement is prepared once, when the store opens, and each sync
//! writes in one transaction. Modelled on zig-sqlite3's `Database` and
//! `Statement`, which it wraps, and on `std.enums.EnumArray` for the table
//! of statements.

const Store = @This();

const std = @import("std");
const sqlite = @import("sqlite");

db: sqlite.Database,
/// What SQLite said about the latest failure.
diagnostics: sqlite.Diagnostics,
statements: std.enums.EnumArray(Query, sqlite.Statement),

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
;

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
    find_event,
    set_event_json,
    load_events,
    put_receipt,
    load_receipts,
    put_account_data,
    load_account_data,
};

const sql: std.enums.EnumArray(Query, []const u8) = .init(.{
    .begin = "BEGIN IMMEDIATE",
    .commit = "COMMIT",
    .rollback = "ROLLBACK",
    .get_value = "SELECT value FROM value WHERE key = ?1",
    .put_value = "INSERT INTO value (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    .delete_value = "DELETE FROM value WHERE key = ?1",
    .put_room =
    \\INSERT INTO room (room_id, membership, name, topic, avatar_url, canonical_alias, encryption, heroes,
    \\  joined, invited, notifications, highlights, latest_ts, latest_event, chunk, next_index)
    \\VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
    \\ON CONFLICT (room_id) DO UPDATE SET membership = excluded.membership, name = excluded.name,
    \\  topic = excluded.topic, avatar_url = excluded.avatar_url, canonical_alias = excluded.canonical_alias,
    \\  encryption = excluded.encryption, heroes = excluded.heroes, joined = excluded.joined,
    \\  invited = excluded.invited, notifications = excluded.notifications, highlights = excluded.highlights,
    \\  latest_ts = excluded.latest_ts, latest_event = coalesce(excluded.latest_event, room.latest_event),
    \\  chunk = excluded.chunk, next_index = excluded.next_index
    \\RETURNING id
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
    .find_event = "SELECT chunk, idx, json FROM event WHERE room = ?1 AND event_id = ?2",
    .set_event_json = "UPDATE event SET json = ?3 WHERE room = ?1 AND event_id = ?2",
    .load_events = "SELECT idx, json FROM event WHERE chunk = ?1 AND idx < ?2 ORDER BY idx DESC LIMIT ?3",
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
});

/// Opens the store in the file at `path`, or a new one, or a store in
/// memory for ":memory:".
pub fn open(path: [:0]const u8, options: Options) Error!Store {
    var store: Store = .{ .db = undefined, .diagnostics = .{}, .statements = undefined };
    errdefer store.diagnostics.deinit();
    store.db = try .open(path, .{}, &store.diagnostics);
    errdefer store.db.close();
    try store.db.exec("PRAGMA journal_mode = WAL", &store.diagnostics);
    try store.db.exec(switch (options.durability) {
        .full => "PRAGMA synchronous = FULL",
        .normal => "PRAGMA synchronous = NORMAL",
    }, &store.diagnostics);
    try store.db.exec(schema, &store.diagnostics);
    var prepared: usize = 0;
    errdefer for (store.statements.values[0..prepared]) |s| s.finalize();
    for (&store.statements.values, sql.values) |*statement, text| {
        statement.* = try store.db.prepare(text, .{ .persistent = true }, &store.diagnostics);
        prepared += 1;
    }
    return store;
}

pub fn close(store: *Store) void {
    for (store.statements.values) |s| s.finalize();
    store.db.close();
    store.diagnostics.deinit();
    store.* = undefined;
}

/// Runs `query` with `values` to its end. For statements that return no
/// rows.
fn run(store: *Store, query: Query, values: anytype) Error!void {
    const s = store.statements.get(query);
    defer s.reset();
    try s.bindAll(values);
    while (try s.step(&store.diagnostics)) {}
}

/// Binds `values` to `query` and returns it at its first row, or null when
/// it has none. The caller resets the statement once it has read the row.
fn first(store: *Store, query: Query, values: anytype) Error!?sqlite.Statement {
    const s = store.statements.get(query);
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

/// Writes a room's row and returns its id. `latest_event` replaces the
/// stored one when it is not null.
pub fn putRoom(store: *Store, row: RoomRow, latest_event: ?[]const u8) Error!i64 {
    const s = (try store.first(.put_room, .{
        row.room_id,         row.membership, row.name,       row.topic,
        row.avatar_url,      row.canonical_alias, row.encryption, row.heroes,
        row.joined,          row.invited,    row.notifications, row.highlights,
        row.latest_ts,       latest_event,   row.chunk,      row.next_index,
    })) orelse return error.ConstraintFailed;
    defer s.reset();
    const id = try s.getColumn(i64, 0);
    while (try s.step(&store.diagnostics)) {}
    return id;
}

/// Calls `visitor.room(id, row)` for each stored room. The row's slices
/// are valid during the call only.
pub fn loadRooms(store: *Store, visitor: anytype) !void {
    const s = store.statements.get(.load_rooms);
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
    const s = store.statements.get(.load_members);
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

/// Writes an event at `index` of `chunk`. Returns false when the store
/// already has an event with its id in the room, and writes nothing then.
pub fn putEvent(store: *Store, room: i64, chunk: i64, index: i64, event_id: []const u8, json: []const u8) Error!bool {
    try store.run(.put_event, .{ room, chunk, index, event_id, json });
    return store.db.getChanges() == 1;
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

pub fn setEventJson(store: *Store, room: i64, event_id: []const u8, json: []const u8) Error!void {
    return store.run(.set_event_json, .{ room, event_id, json });
}

/// Calls `visitor.event(index, json)` for at most `limit` events of
/// `chunk` before `before`, newest first.
pub fn loadEvents(store: *Store, chunk: i64, before: i64, limit: usize, visitor: anytype) !void {
    const s = store.statements.get(.load_events);
    defer s.reset();
    try s.bindAll(.{ chunk, before, @as(i64, @intCast(limit)) });
    while (try s.step(&store.diagnostics)) {
        try visitor.event(try s.getColumn(i64, 0), try s.getColumn([]const u8, 1));
    }
}

pub fn putReceipt(store: *Store, room: i64, user_id: []const u8, receipt_type: []const u8, event_id: []const u8, ts: i64) Error!void {
    return store.run(.put_receipt, .{ room, user_id, receipt_type, event_id, ts });
}

/// Calls `visitor.receipt(user_id, type, event_id, ts)` for each stored
/// receipt of `room`.
pub fn loadReceipts(store: *Store, room: i64, visitor: anytype) !void {
    const s = store.statements.get(.load_receipts);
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
    const s = store.statements.get(.load_account_data);
    defer s.reset();
    try s.bindAll(.{room});
    while (try s.step(&store.diagnostics)) {
        try visitor.accountData(try s.getColumn([]const u8, 0), try s.getColumn([]const u8, 1));
    }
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
    const room = try store.putRoom(.{
        .room_id = "!r:x",   .membership = 0, .name = "Garden", .topic = null, .avatar_url = null,
        .canonical_alias = null, .encryption = null, .heroes = "[]", .joined = 2, .invited = 0,
        .notifications = 1,  .highlights = 0, .latest_ts = 5,    .chunk = 0,   .next_index = 0,
    }, null);
    const older = try store.newChunk(room, "p1");
    try std.testing.expect(try store.putEvent(room, older, 0, "$a", "{\"event_id\":\"$a\"}"));
    try std.testing.expect(try store.putEvent(room, older, 1, "$b", "{\"event_id\":\"$b\"}"));
    try std.testing.expect(!try store.putEvent(room, older, 2, "$b", "{}"));
    const newer = try store.newChunk(room, "p2");
    try std.testing.expect(try store.putEvent(room, newer, 0, "$c", "{\"event_id\":\"$c\"}"));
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
        fn event(v: @This(), index: i64, json: []const u8) !void {
            _ = json;
            try v.list.append(std.testing.allocator, index);
        }
    };
    try store.loadEvents(newer, 1, 10, Visitor{ .list = &seen });
    try std.testing.expectEqualSlices(i64, &.{ 0, -1, -2 }, seen.items);
}
