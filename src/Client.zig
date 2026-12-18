//! A Matrix client: one account on one homeserver, its rooms, and the store
//! that keeps them between runs.
//!
//! `init` opens the store and reads the session and the rooms from it, so an
//! app shows its rooms before the first sync returns. `sync` asks the server
//! for what happened since the stored token, files it in memory and in the
//! store in one transaction, and returns what changed, room by room.
//!
//! The client allocates while it learns of new rooms and events. A sync
//! that changes nothing allocates nothing: the buffers for the request, the
//! response and the parse keep their capacity between syncs.
//!
//! With `Options.pickle_key`, the client is a device of end-to-end
//! encryption: it uploads its keys, follows the devices of the members of
//! its encrypted rooms, takes room keys from to-device events, decrypts
//! each encrypted event as it files it, and encrypts what it sends to an
//! encrypted room after it has shared the room's key. An event whose key
//! comes later decrypts when the key comes, and the sync reports it as a
//! change of its room. A device that gets no key for want of an Olm
//! session is told so with `m.room_key.withheld`, and a session that no
//! longer decrypts is mended with a new one after the sync. Every
//! transaction goes through `begin`, `commit` and `rollback`, so that a
//! rolled-back sync leaves the device's sessions in memory as the store
//! has them. `crypto.Machine` holds the keys and sessions; the client
//! makes the requests that carry them.
//!
//! A client must not move once it has made a request, since the
//! connections it keeps open point back at it, as those of a
//! `std.http.Client` do.
//!
//! Modelled on `std.http.Client` for a type that owns connections and takes
//! an allocator and an `Io`, and on `std.Io.Threaded.InitOptions` for
//! `Options`.

const Client = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const json = @import("json.zig");
const event = @import("event.zig");
const Event = event.Event;
const Relation = event.Relation;
const Room = @import("Room.zig");
const Timeline = @import("room/Timeline.zig");
const Store = @import("Store.zig");
const sync_ = @import("sync.zig");
const Changes = sync_.Changes;
const Machine = @import("crypto/Machine.zig");
const Trust = @import("crypto/Trust.zig");
const trust = @import("trust.zig");
const membership_ = @import("room/membership.zig");
const profile_ = @import("profile.zig");
const PowerLevels = @import("room/PowerLevels.zig");
const EncodedKey = @import("crypto/canonical_json.zig").EncodedKey;
const push = @import("push/root.zig");
const media = @import("media/root.zig");
const TimedIo = @import("TimedIo.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

const log = std.log.scoped(.matrix);

gpa: Allocator,
io: Io,
http: std.http.Client,
/// The `Io` of `http`, which gives each read and write of a request its
/// timeout. It lives on the heap, since the connections `http` keeps hold
/// its address.
timed: *TimedIo,
store: Store,
options: Options,
/// The base URL of the client-server API, such as
/// `https://matrix.example.org`, with no slash at the end.
homeserver: ?[]const u8 = null,
user_id: ?[]const u8 = null,
device_id: ?[]const u8 = null,
access_token: ?[]const u8 = null,
/// "Bearer " and the access token, for the Authorization header.
authorization: ?[]const u8 = null,
/// The rooms, by room id, in the order the client learned of them.
rooms: std.array_hash_map.String(*Room) = .empty,
/// The global account data, by event type, as JSON content.
account_data: std.array_hash_map.String([]const u8) = .empty,
/// The token of the latest sync, which the next one starts from.
next_batch: std.ArrayList(u8) = .empty,
has_next_batch: bool = false,
changes: Changes = .{},
/// What the server said about the latest request that failed.
diagnostics: Diagnostics = .{},
/// The device's keys and sessions, when `Options.pickle_key` was given.
crypto: ?Machine = null,
/// The user's push rules, read from `m.push_rules` the first time an event
/// is evaluated, and again after it changes.
push_rules: ?push.Ruleset = null,
/// Whether the sync being processed has evaluated events, and whether its
/// `m.push_rules` changed after it did, so that it evaluates them again.
has_evaluated: bool = false,
must_reevaluate: bool = false,
/// The JSON of the state events that `getPowerLevels` reads from the
/// store, apart from `stored_json`, which a sync may be using.
levels_json: std.ArrayList(u8) = .empty,
/// The user's own display name and avatar, from the newest of a profile
/// call and the user's own joins, kept in the store.
profile: profile_.OwnProfile = .{},
/// The files downloaded, on disk.
media_cache: media.Cache,
/// Whether the server lacks the authenticated media API of v1.11, as a
/// 404 with `M_UNRECOGNIZED` from one of its routes says, so that
/// downloads take the old routes of `/_matrix/media/v3/`.
has_legacy_media: bool = false,

next_room_id: i64 = 1,
transaction_counter: u64 = 0,
url: Io.Writer.Allocating,
body: Io.Writer.Allocating,
payload: Io.Writer.Allocating,
scratch: Io.Writer.Allocating,
stored_json: std.ArrayList(u8) = .empty,
arena: std.heap.ArenaAllocator,
/// The nesting of the one whole document being read: a response or a
/// stored event. A document read inside another, such as an event's
/// content during a sync, keeps its nesting in a `json.Nesting` instead.
json_stack: std.BitStackUnmanaged = .empty,
parser: sync_.Parser = .{},
events: std.ArrayList(Event) = .empty,
relations: std.ArrayList(Relation) = .empty,
positions: std.ArrayList(Timeline.Position) = .empty,
loaded: std.ArrayList(Loaded) = .empty,
strings: std.ArrayList([]const u8) = .empty,
/// What the events of a page decrypted to, while the page is read.
pending: std.ArrayList(PendingClear) = .empty,
plain_bytes: std.ArrayList(u8) = .empty,
clears: std.ArrayList(Timeline.Clear) = .empty,
/// The events that waited for a room key that came, as ranges of
/// `stored_json`.
waiting: std.ArrayList(Waiting) = .empty,
/// The encrypted events of a page read back from the store, or that
/// waited for a room key, which decrypt together, and the store's row of
/// each.
batch_events: std.ArrayList(Event) = .empty,
batch_rows: std.ArrayList(i64) = .empty,
/// The room keys from devices the client did not know, with the first and
/// the last row of the events each decrypted, while a sync, a page or a
/// room key is filed, and their senders' ids, back to back.
unchecked: std.ArrayList(Unchecked) = .empty,
unchecked_senders: std.ArrayList(u8) = .empty,
/// The room keys from a user's devices that wait for the keys of those
/// devices, while the client checks them.
checks: std.ArrayList(Check) = .empty,
/// The joined members of a room whose key is being shared, every device
/// of theirs, those that lack the key, and those it went to.
user_ids: std.ArrayList([]const u8) = .empty,
/// The rooms that the user joined, left or made through the client since
/// the last sync that brought them, so that the sync reports each one's
/// membership as a change though the client set it already. The list is
/// empty but for a call's room, and a sync reads it once, not each room.
unsynced_rooms: std.ArrayList(*Room) = .empty,
/// The rooms the user forgot since the last sync, by id, which the store
/// keeps too. A leave after the sync's token comes in the next sync though
/// the user forgot the room since, as Synapse sends it, and that sync files
/// none of these leaves. The list is empty but after a forget, and the
/// next sync empties it.
forgotten_rooms: std.ArrayList([]const u8) = .empty,
recipients: std.ArrayList(Machine.Recipient) = .empty,
unshared: std.ArrayList(Machine.Recipient) = .empty,
sent: std.ArrayList(Machine.Recipient) = .empty,
/// The devices of a room that get no key for want of an Olm session, and
/// have not been told.
no_olm: std.ArrayList(Machine.Recipient) = .empty,
/// The devices whose sessions the client mends after a sync.
wedged: std.ArrayList(Machine.Wedged) = .empty,
/// The sessions that events began to wait for since the last request,
/// whose keys the client asks the user's verified devices for.
key_wants: std.ArrayList(KeyWant) = .empty,
/// The sessions whose waiting events all decrypted since the last
/// request, whose requests the client cancels.
key_cancels: std.ArrayList(EncodedKey) = .empty,
/// `Trust.own_generation` when the client last asked for the keys of
/// every waiting event, or null before the first sync of the program.
asked_own_generation: ?u32 = null,
/// Whether the store may hold sessions that events wait for: false only
/// once `wantWaitingKeys` found none and none was saved since, so that a
/// change of the user's devices costs no read of the store when no event
/// waits.
has_waiting_sessions: bool = true,
/// The content of an `m.room.encrypted` event being sent.
encrypted: Io.Writer.Allocating,
/// The sync filter, percent-encoded for the query.
filter: []const u8,
redirect_buffer: [4096]u8 = undefined,
decompress_buffer: []u8,
content_type: [128]u8 = undefined,

pub const Options = struct {
    /// The file of the store, or ":memory:" for a store that ends with the
    /// client.
    store_path: [:0]const u8 = ":memory:",
    durability: Store.Durability = .full,
    /// The homeserver to use until `discover` or the store names one.
    homeserver: ?[]const u8 = null,
    /// How many events of each room a sync brings at most.
    timeline_limit: u32 = 50,
    /// Whether the server sends only the members who sent the events it
    /// sends, as most rooms are too big to load whole.
    lazy_load_members: bool = true,
    /// The name of the device that `login` creates.
    device_display_name: []const u8 = "matrix-sdk",
    /// How long the server shows that the user types after `setTyping`
    /// said so. While the user types, the client renews the notice once
    /// half of this has passed.
    typing_timeout_ms: u32 = 10_000,
    /// The key that encrypts the device's Olm account and sessions in the
    /// store, which the client copies. Null leaves end-to-end encryption
    /// off: encrypted events stay encrypted, and sending to an encrypted
    /// room fails with `error.EncryptionUnavailable`.
    pickle_key: ?[]const u8 = null,
    /// The directory of the media cache, which the client does not copy.
    /// Null puts it beside a store's file, at the store's path with
    /// ".media" after it; a store in memory then keeps no media.
    media_cache_path: ?[]const u8 = null,
    /// How many bytes the media cache may take; 0 keeps nothing.
    media_cache_max_bytes: u64 = 256 * 1024 * 1024,
    /// How long a request waits for the server, at each read of what it
    /// answers and each write of what it sends, before it fails with
    /// `error.Timeout`: so long a download goes on while its bytes come.
    /// A sync waits its own `timeout_ms` more. Null waits forever.
    request_timeout_ms: ?u32 = 30_000,
};

/// What the server answered to a request that failed.
pub const Diagnostics = struct {
    status: u16 = 0,
    /// The `errcode` of the response, such as `M_FORBIDDEN`.
    errcode: [64]u8 = undefined,
    errcode_len: u8 = 0,
    /// The `error` of the response, for a person to read, cut to fit.
    message: [256]u8 = undefined,
    message_len: u16 = 0,

    pub fn getErrcode(d: *const Diagnostics) []const u8 {
        return d.errcode[0..d.errcode_len];
    }

    pub fn getMessage(d: *const Diagnostics) []const u8 {
        return d.message[0..d.message_len];
    }

    pub fn format(d: *const Diagnostics, w: *Io.Writer) Io.Writer.Error!void {
        try w.print("HTTP {d}", .{d.status});
        if (d.errcode_len != 0) try w.print(" {s}", .{d.getErrcode()});
        if (d.message_len != 0) try w.print(": {s}", .{d.getMessage()});
    }
};

/// What a request to the server fails with, beyond what the transport and
/// the store fail with.
pub const ApiError = error{
    /// No homeserver is known: call `discover` first.
    NoHomeserver,
    /// No session: call `login` first.
    NotLoggedIn,
    /// The access token is unknown to the server or missing.
    Unauthorized,
    /// The server refused the request.
    Forbidden,
    NotFound,
    /// The server asks the client to wait before it asks again.
    RateLimited,
    /// The server could not take the request as it was written: a field
    /// missing or of the wrong kind, or a call the room's state does not
    /// allow, such as forgetting a room the user is still in.
    BadRequest,
    /// The alias a new room asked for is taken.
    RoomInUse,
    /// The state a new room asked for is not allowed, such as its own
    /// `m.room.create` event.
    InvalidRoomState,
    /// The server does not make rooms of the version asked for.
    UnsupportedRoomVersion,
    /// The server failed, or answered in a way the client cannot read.
    ServerError,
    BadResponse,
    /// The server sent or took nothing for `Options.request_timeout_ms`:
    /// it is down or slow, or a server on plain HTTP was asked over https
    /// and waits for the rest of a TLS handshake it reads as a request.
    /// The diagnostics say which.
    Timeout,
    InvalidUrl,
    UnknownRoom,
    /// The room is encrypted and the client was made with no pickle key.
    EncryptionUnavailable,
    /// An encrypted attachment's ciphertext is not the one its event
    /// hashed: it was changed, and none of it was decrypted.
    HashMismatch,
};

pub const InitError = Store.Error || json.Error || error{
    BadStore,
    /// The store's Olm account does not open with the pickle key given.
    BadPickleKey,
};

/// Opens the store and reads the session, the sync token, the global
/// account data and the rooms from it.
pub fn init(gpa: Allocator, io: Io, options: Options) InitError!Client {
    var store: Store = try .open(options.store_path, .{ .durability = options.durability });
    errdefer store.close();
    const filter = try buildFilter(gpa, options);
    errdefer gpa.free(filter);
    const decompress_buffer = try gpa.alloc(u8, std.compress.flate.max_window_len);
    errdefer gpa.free(decompress_buffer);
    const timed = try gpa.create(TimedIo);
    errdefer gpa.destroy(timed);
    timed.* = .{ .inner = io, .timeout = requestTimeout(options, 0) };
    var client: Client = .{
        .gpa = gpa,
        .io = io,
        .http = .{ .allocator = gpa, .io = timed.io() },
        .timed = timed,
        .store = store,
        .options = options,
        .url = .init(gpa),
        .body = .init(gpa),
        .payload = .init(gpa),
        .scratch = .init(gpa),
        .encrypted = .init(gpa),
        .arena = .init(gpa),
        .filter = filter,
        .decompress_buffer = decompress_buffer,
        .media_cache = .init(gpa, io, mediaCacheOptions(options)),
    };
    // The options keep no pointer to the caller's key.
    client.options.pickle_key = null;
    errdefer client.deinitMemory();
    try client.loadSession();
    if (options.pickle_key) |key| {
        client.crypto = try .init(gpa, io, key);
        if (client.user_id) |user_id| if (client.device_id) |device_id| {
            try client.crypto.?.load(&client.store, user_id, device_id);
        };
    }
    if (client.homeserver == null) if (options.homeserver) |url| {
        client.homeserver = try dupeUrl(gpa, url);
    };
    try client.loadRooms();
    return client;
}

pub fn deinit(client: *Client) void {
    client.deinitMemory();
    // After `http`, whose connections close through it.
    client.gpa.destroy(client.timed);
    client.store.close();
    client.* = undefined;
}

/// The timeout of each read and write of a request, `wait_ms` more for a
/// long poll that the server holds as long.
fn requestTimeout(options: Options, wait_ms: u32) Io.Timeout {
    const ms = options.request_timeout_ms orelse return .none;
    return .{ .duration = .{ .raw = .fromMilliseconds(@as(i64, ms) + wait_ms), .clock = .awake } };
}

fn deinitMemory(client: *Client) void {
    const gpa = client.gpa;
    client.http.deinit();
    client.clearSession();
    if (client.homeserver) |h| gpa.free(h);
    for (client.rooms.values()) |room| room.deinit(gpa);
    client.rooms.deinit(gpa);
    for (client.account_data.keys(), client.account_data.values()) |k, v| {
        gpa.free(k);
        gpa.free(v);
    }
    client.account_data.deinit(gpa);
    client.next_batch.deinit(gpa);
    client.changes.deinit(gpa);
    client.url.deinit();
    client.body.deinit();
    client.payload.deinit();
    client.scratch.deinit();
    client.stored_json.deinit(gpa);
    client.arena.deinit();
    client.json_stack.deinit(gpa);
    client.parser.deinit(gpa);
    client.events.deinit(gpa);
    client.relations.deinit(gpa);
    client.positions.deinit(gpa);
    client.loaded.deinit(gpa);
    client.strings.deinit(gpa);
    client.pending.deinit(gpa);
    client.plain_bytes.deinit(gpa);
    client.clears.deinit(gpa);
    client.waiting.deinit(gpa);
    client.batch_events.deinit(gpa);
    client.batch_rows.deinit(gpa);
    client.unchecked.deinit(gpa);
    client.unchecked_senders.deinit(gpa);
    client.checks.deinit(gpa);
    client.user_ids.deinit(gpa);
    client.unsynced_rooms.deinit(gpa);
    for (client.forgotten_rooms.items) |id| gpa.free(id);
    client.forgotten_rooms.deinit(gpa);
    client.recipients.deinit(gpa);
    client.unshared.deinit(gpa);
    client.sent.deinit(gpa);
    client.no_olm.deinit(gpa);
    for (client.wedged.items) |w| gpa.free(w.user_id);
    client.wedged.deinit(gpa);
    client.key_wants.deinit(gpa);
    client.key_cancels.deinit(gpa);
    client.encrypted.deinit();
    if (client.crypto) |*m| m.deinit();
    if (client.push_rules) |*rules| rules.deinit();
    client.levels_json.deinit(gpa);
    client.profile.deinit(gpa);
    client.media_cache.deinit();
    gpa.free(client.filter);
    gpa.free(client.decompress_buffer);
}

fn mediaCacheOptions(options: Options) media.Cache.Options {
    if (options.media_cache_path) |p| return .{ .path = p, .max_bytes = options.media_cache_max_bytes };
    if (std.mem.eql(u8, options.store_path, ":memory:")) return .{};
    return .{ .path = options.store_path, .path_suffix = ".media", .max_bytes = options.media_cache_max_bytes };
}

fn clearSession(client: *Client) void {
    const gpa = client.gpa;
    inline for (.{ "user_id", "device_id", "access_token", "authorization" }) |field| {
        if (@field(client, field)) |s| gpa.free(s);
        @field(client, field) = null;
    }
}

fn buildFilter(gpa: Allocator, options: Options) Allocator.Error![]const u8 {
    var raw: [256]u8 = undefined;
    const filter = std.mem.print(&raw, "{{\"room\":{{\"state\":{{\"lazy_load_members\":{}}},\"timeline\":{{\"limit\":{d}}}}}}}", .{
        options.lazy_load_members, options.timeline_limit,
    }) catch unreachable;
    var w: Io.Writer.Allocating = .init(gpa);
    defer w.deinit();
    writeQueryValue(&w.writer, filter) catch return error.OutOfMemory;
    return w.toOwnedSlice() catch return error.OutOfMemory;
}

fn dupeUrl(gpa: Allocator, url: []const u8) Allocator.Error![]const u8 {
    return gpa.dupe(u8, std.mem.trimEnd(u8, url, "/"));
}

// The session and the rooms in the store.

fn loadSession(client: *Client) InitError!void {
    const gpa = client.gpa;
    client.homeserver = try client.store.getValue(gpa, "homeserver");
    client.user_id = try client.store.getValue(gpa, "user_id");
    client.device_id = try client.store.getValue(gpa, "device_id");
    client.access_token = try client.store.getValue(gpa, "access_token");
    if (client.access_token) |token| client.authorization = try std.mem.concat(gpa, u8, &.{ "Bearer ", token });
    if (try client.store.getValue(gpa, "next_batch")) |token| {
        defer gpa.free(token);
        try client.next_batch.appendSlice(gpa, token);
        client.has_next_batch = true;
    }
    if (try client.store.getValue(gpa, "forgotten_rooms")) |ids| {
        defer gpa.free(ids);
        try client.readForgottenRooms(ids);
    }
    try client.store.loadAccountData(0, struct {
        client: *Client,
        pub fn accountData(v: @This(), event_type: []const u8, content: []const u8) !void {
            _ = try Room.putAccountData(v.client.gpa, &v.client.account_data, event_type, content);
        }
    }{ .client = client });
    try profile_.loadOwnProfile(client);
}

/// Reads the rooms forgotten since the last sync, a JSON array of their
/// ids, as `saveForgottenRooms` writes it.
fn readForgottenRooms(client: *Client, ids: []const u8) InitError!void {
    const gpa = client.gpa;
    defer _ = client.arena.reset(.retain_capacity);
    var nesting: json.Nesting = .{};
    var r = nesting.reader(ids, client.arena.allocator());
    try r.beginArray();
    while (try r.hasNextItem()) {
        try client.forgotten_rooms.ensureUnusedCapacity(gpa, 1);
        client.forgotten_rooms.appendAssumeCapacity(try gpa.dupe(u8, try r.string()));
    }
}

/// Writes to the store the rooms forgotten since the last sync and the
/// room `id`, which the caller adds to `forgotten_rooms` once the store
/// has it.
pub fn saveForgottenRooms(client: *Client, id: []const u8) !void {
    client.scratch.clearRetainingCapacity();
    const w = &client.scratch.writer;
    w.writeByte('[') catch return error.OutOfMemory;
    for (client.forgotten_rooms.items) |old| {
        json.writeString(w, old) catch return error.OutOfMemory;
        w.writeByte(',') catch return error.OutOfMemory;
    }
    json.writeString(w, id) catch return error.OutOfMemory;
    w.writeByte(']') catch return error.OutOfMemory;
    try client.store.putValue("forgotten_rooms", client.scratch.written());
}

fn isForgotten(client: *const Client, room_id: []const u8) bool {
    for (client.forgotten_rooms.items) |id| if (std.mem.eql(u8, id, room_id)) return true;
    return false;
}

fn loadRooms(client: *Client) InitError!void {
    try client.store.loadRooms(struct {
        client: *Client,
        pub fn room(v: @This(), id: i64, row: Store.RoomRow) !void {
            try v.client.addStoredRoom(id, row);
        }
    }{ .client = client });
}

fn addStoredRoom(client: *Client, id: i64, row: Store.RoomRow) !void {
    const gpa = client.gpa;
    try client.rooms.ensureUnusedCapacity(gpa, 1);
    const room = try Room.init(gpa, row.room_id);
    errdefer room.deinit(gpa);
    room.store_id = id;
    room.membership = std.enums.fromInt(Room.Membership, row.membership) orelse .join;
    _ = try Room.setString(gpa, &room.name, row.name);
    _ = try Room.setString(gpa, &room.topic, row.topic);
    _ = try Room.setString(gpa, &room.avatar_url, row.avatar_url);
    _ = try Room.setString(gpa, &room.canonical_alias, row.canonical_alias);
    _ = try Room.setString(gpa, &room.encryption, row.encryption);
    room.joined_member_count = @intCast(row.joined);
    room.invited_member_count = @intCast(row.invited);
    room.notification_count, room.push_notification_count = unpackCounts(row.notifications);
    room.highlight_count, room.push_highlight_count = unpackCounts(row.highlights);
    room.latest_ts = row.latest_ts;
    room.chunk = row.chunk;
    room.next_index = row.next_index;
    // The heroes are a JSON array of strings.
    const arena = client.arena.allocator();
    defer _ = client.arena.reset(.retain_capacity);
    client.strings.clearRetainingCapacity();
    var nesting: json.Nesting = .{};
    var r = nesting.reader(row.heroes, arena);
    if (try r.peek() == .array_begin) {
        try r.beginArray();
        while (try r.hasNextItem()) if (try r.optionalString()) |hero| try client.strings.append(gpa, hero);
    }
    _ = try room.setHeroes(gpa, client.strings.items);
    client.rooms.putAssumeCapacity(room.id, room);
    client.next_room_id = @max(client.next_room_id, id + 1);
}

/// Reads the members, receipts and account data of `room` from the store,
/// once, for a room the client read from the store at `init`.
pub fn load(client: *Client, room: *Room) !void {
    if (room.is_loaded) return;
    const gpa = client.gpa;
    const Visitor = struct {
        client: *Client,
        room: *Room,
        pub fn member(v: @This(), user_id: []const u8, raw: []const u8) !void {
            const c = v.client;
            const arena = c.arena.allocator();
            var r: json.Reader = .init(c.gpa, raw, c.json_stack, arena);
            defer c.json_stack = r.finish();
            const e = try Event.read(&r);
            _ = try c.applyMember(v.room, user_id, e.sender, e.content);
        }
        pub fn receipt(v: @This(), user_id: []const u8, receipt_type: []const u8, event_id: []const u8, ts: i64) !void {
            _ = try v.room.setReceipt(v.client.gpa, user_id, event_id, ts, std.mem.eql(u8, receipt_type, "m.read.private"));
        }
        pub fn accountData(v: @This(), event_type: []const u8, content: []const u8) !void {
            _ = try v.room.setAccountData(v.client.gpa, event_type, content);
        }
    };
    defer _ = client.arena.reset(.retain_capacity);
    const visitor: Visitor = .{ .client = client, .room = room };
    try client.store.loadMembers(room.store_id, visitor);
    try client.store.loadReceipts(room.store_id, visitor);
    try client.store.loadAccountData(room.store_id, visitor);
    _ = gpa;
    room.is_loaded = true;
}

/// The room with `room_id`, or null when the client does not know it.
pub fn getRoom(client: *const Client, room_id: []const u8) ?*Room {
    return client.rooms.get(room_id);
}

pub fn isLoggedIn(client: *const Client) bool {
    return client.access_token != null;
}

// Transactions.

/// Starts a transaction of the store, which `commit` or `rollback` ends.
pub fn begin(client: *Client) Store.Error!void {
    return client.store.begin();
}

/// Commits the transaction, with what the device's sessions noted in it.
pub fn commit(client: *Client) !void {
    if (client.crypto) |*m| return m.commit(&client.store);
    return client.store.commit();
}

/// Undoes the transaction, and forgets what memory holds beyond the store:
/// the device's sessions, which come back from the store when next
/// needed, which sessions the rooms' waiting events were recorded for,
/// and the room keys from unknown devices noted for the store.
pub fn rollback(client: *Client) void {
    if (client.crypto) |*m| m.rollback(&client.store) else client.store.rollback();
    for (client.rooms.values()) |r| r.waiting_sessions.clearRetainingCapacity();
    client.unchecked.clearRetainingCapacity();
    client.unchecked_senders.clearRetainingCapacity();
    client.key_wants.clearRetainingCapacity();
    client.key_cancels.clearRetainingCapacity();
}

// Requests.

/// Starts the URL of a request with the homeserver and `path`.
pub fn beginUrl(client: *Client, path: []const u8) ApiError!*Io.Writer {
    const homeserver = client.homeserver orelse return error.NoHomeserver;
    client.url.clearRetainingCapacity();
    const w = &client.url.writer;
    w.writeAll(homeserver) catch return error.InvalidUrl;
    w.writeAll(path) catch return error.InvalidUrl;
    return w;
}

/// Writes `s` as one segment of a URL's path, escaping every byte that is
/// not unreserved, as `std.Uri.Component.percentEncode` does for its
/// classes of characters.
pub fn writeSegment(w: *Io.Writer, s: []const u8) Io.Writer.Error!void {
    return std.Uri.Component.percentEncode(w, s, isUnreserved);
}

fn writeQueryValue(w: *Io.Writer, s: []const u8) Io.Writer.Error!void {
    return std.Uri.Component.percentEncode(w, s, isUnreserved);
}

fn isUnreserved(c: u8) bool {
    return switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~' => true,
        else => false,
    };
}

pub const Auth = enum { none, token };

/// Sends the request whose URL is in `url`, and puts the response's body
/// in `body`. A response that is not a success fills `diagnostics` and
/// fails with the error its `errcode` names. A request goes out once more,
/// on a new connection, when the server had ended the kept connection it
/// went out on, as `Lost` tells.
pub fn send(client: *Client, method: std.http.Method, payload: ?[]const u8, auth: Auth) !void {
    return client.sendAs(method, payload, auth, .plain);
}

/// Sends a request whose body holds a secret, such as a password, as
/// `send` does, and leaves no copy of the secret in memory that the client
/// can reach. `body` is a value whose `format` method writes the body, as
/// for a value printed with `{f}`, and which writes the same bytes each
/// time.
///
/// The body goes into a buffer of its own, sized up front by a first pass
/// that counts its bytes, as `std.fmt.count` counts, so that no write grows
/// the buffer and lets go of a block that holds the secret. After the
/// response, on every path, the buffer and the connection's write buffer,
/// which keeps the bytes it sent, are zeroed with `std.crypto.secureZero`.
///
/// Out of reach stay the copy on the stack from which a TLS connection
/// encrypts each record, in `std.crypto.tls.Client.prepareCiphertextRecord`,
/// and what the kernel keeps of the bytes it sent.
pub fn sendSecret(client: *Client, method: std.http.Method, body: anytype, auth: Auth) !void {
    const gpa = client.gpa;
    // A buffer of no bytes, where `std.fmt.count` has one of 64, so that
    // counting copies nothing.
    var counter: Io.Writer.Discarding = .init(&.{});
    body.format(&counter.writer) catch |err| switch (err) {
        error.WriteFailed => unreachable,
    };
    const bytes = try gpa.alloc(u8, @intCast(counter.fullCount()));
    defer {
        std.crypto.secureZero(u8, bytes);
        // `free` would mark the zeroed bytes undefined, which a safe build
        // writes over them, and a test could no longer see them zeroed.
        if (bytes.len != 0) gpa.rawFree(bytes, .of(u8), @returnAddress());
    }
    var w: Io.Writer = .fixed(bytes);
    body.format(&w) catch |err| switch (err) {
        // The count made room for every byte.
        error.WriteFailed => unreachable,
    };
    std.lang.assert(w.end == bytes.len);
    try client.sendAs(method, bytes, auth, .secret);
}

/// What a request's body holds, which tells what its connection may keep
/// of it after.
const Payload = enum {
    plain,
    /// A secret, which the connection's write buffer must not keep.
    secret,
};

/// How a request's connection failed, which tells whether the request may
/// go out again on a new connection. A server ends a kept connection that
/// waited too long, and the end may cross a request on the way.
const Lost = enum {
    /// The server answered, or the request failed some other way.
    no,
    /// A write failed as the server had ended the connection, so that the
    /// server took no whole request, and any request may go out again.
    unsent,
    /// The server ended the connection before a byte of its answer, maybe
    /// after it took the whole request, so that only a request that the
    /// server may take twice to the same end, as `isRepeatable` tells,
    /// goes out again.
    unanswered,

    fn ofSend(connection: *const std.http.Client.Connection) Lost {
        const err = connection.stream_writer.err orelse return .no;
        return switch (err) {
            // `std.Io.Threaded` reads `EPIPE` as `SocketUnconnected`.
            error.ConnectionResetByPeer, error.SocketUnconnected => .unsent,
            else => .no,
        };
    }

    fn ofHead(connection: *std.http.Client.Connection, err: anyerror) Lost {
        if (err == error.HttpConnectionClosing) return .unanswered;
        if (err != error.ReadFailed) return .no;
        const read_err = connection.stream_reader.err orelse return .no;
        if (read_err != error.ConnectionResetByPeer) return .no;
        return if (connection.reader().bufferedLen() == 0) .unanswered else .no;
    }

    fn allowsAgain(lost: Lost, method: std.http.Method, url: []const u8) bool {
        return switch (lost) {
            .no => false,
            .unsent => true,
            .unanswered => isRepeatable(method, url),
        };
    }
};

/// Whether the server may take the request to `url` twice to the same end,
/// so that one whose answer never came may go out again. A GET reads, and
/// each PUT the client makes sets what its path or transaction id names. Of
/// the POSTs, those of `repeatable_posts` read keys or set again what they
/// set, as Synapse takes a membership the user has already, while the rest
/// make something anew, such as a room, a login, a backup version or a
/// claim of one-time keys, or are refused a second time, as a kick, an
/// unban and a logout are. A DELETE is refused a second time.
fn isRepeatable(method: std.http.Method, url: []const u8) bool {
    switch (method) {
        .GET, .HEAD, .PUT => return true,
        .POST => {},
        else => return false,
    }
    const path = url[0 .. std.mem.findScalar(u8, url, '?') orelse url.len];
    for (repeatable_posts) |suffix| if (std.mem.endsWith(u8, path, suffix)) return true;
    // `/join/{roomIdOrAlias}` and `/rooms/{roomId}/receipt/{type}/{eventId}`,
    // whose ids hold no `/` but escaped.
    return std.mem.find(u8, path, "/v3/join/") != null or std.mem.find(u8, path, "/receipt/") != null;
}

const repeatable_posts = [_][]const u8{
    "/keys/upload",
    "/keys/query",
    "/keys/signatures/upload",
    "/keys/device_signing/upload",
    "/join",
    "/leave",
    "/invite",
    "/ban",
    "/forget",
};

fn sendAs(client: *Client, method: std.http.Method, payload: ?[]const u8, auth: Auth, kind: Payload) !void {
    client.timed.has_timed_out = false;
    try client.dropEndedConnections();
    const is_kept = client.http.connection_pool.free_len != 0;
    var lost: Lost = .no;
    client.exchange(method, payload, auth, kind, &lost) catch |err| {
        if (!is_kept or !lost.allowsAgain(method, client.url.written())) return client.failOrTimeout(err);
        log.debug("the server ended a kept connection before it answered: {t}; sending again on a new one", .{err});
        // The other kept connections waited as long.
        try client.dropKeptConnections();
        client.timed.has_timed_out = false;
        client.exchange(method, payload, auth, kind, &lost) catch |again| return client.failOrTimeout(again);
    };
}

/// Makes the request whose URL is in `url` and reads the response into
/// `body`, as `std.http.Client.fetch` does, and lets the connection go back
/// to the pool only once the response came whole. `fetch`, through
/// `Request.deinit`, keeps a connection whose request failed before the
/// response's head, though the request went out in part or whole, and the
/// next request on it would read this one's answer, or the server would
/// read it as the rest of this one. `lost` says whether the connection
/// failed as `Lost` tells.
fn exchange(client: *Client, method: std.http.Method, payload: ?[]const u8, auth: Auth, kind: Payload, lost: *Lost) !void {
    client.body.clearRetainingCapacity();
    const uri = std.Uri.parse(client.url.written()) catch return error.InvalidUrl;
    const authorization: std.http.Client.Request.Headers.Value = switch (auth) {
        .none => .omit,
        .token => .{ .override = client.authorization orelse return error.NotLoggedIn },
    };
    var req = try client.http.request(method, uri, .{
        // A request with a body follows no redirect, as in `fetch`.
        .redirect_behavior = if (payload == null) @fromBackingInt(@intCast(3)) else .unhandled,
        .headers = .{
            .authorization = authorization,
            .content_type = if (payload != null) .{ .override = "application/json" } else .default,
        },
    });
    defer req.deinit();
    var is_whole = false;
    // This runs before `deinit` gives the connection back to the pool.
    defer if (req.connection) |connection| {
        if (!is_whole) connection.closing = true;
        if (kind == .secret) std.crypto.secureZero(u8, connection.writer().buffer);
    };
    writeRequest(&req, payload) catch |err| {
        lost.* = .ofSend(req.connection.?);
        return err;
    };
    var response = req.receiveHead(&client.redirect_buffer) catch |err| {
        if (req.connection) |connection| lost.* = .ofHead(connection, err);
        return err;
    };
    const decompress_buffer: []u8 = switch (response.head.content_encoding) {
        .identity => &.{},
        .zstd, .deflate, .gzip => client.decompress_buffer,
        .compress => return error.UnsupportedCompressionMethod,
    };
    var transfer_buffer: [64]u8 = undefined;
    var decompress: std.http.Decompress = undefined;
    const reader = response.readerDecompressing(&transfer_buffer, &decompress, decompress_buffer);
    _ = reader.streamRemaining(&client.body.writer) catch |err| switch (err) {
        error.ReadFailed => return bodyFailure(&response),
        else => |e| return e,
    };
    is_whole = true;
    const status = response.head.status;
    if (status.class() == .success) return;
    return client.fail(@backingInt(status), client.body.written());
}

fn writeRequest(req: *std.http.Client.Request, payload: ?[]const u8) Io.Writer.Error!void {
    const p = payload orelse return req.sendBodiless();
    req.transfer_encoding = .{ .content_length = p.len };
    var body = try req.sendBodyUnflushed(&.{});
    try body.writer.writeAll(p);
    try body.end();
    try req.connection.?.flush();
}

/// Closes each kept connection that the server ended, or that holds bytes
/// no request asked for, so that no request goes out on one. A kept
/// connection of HTTP/1.1 has nothing to read while it waits: a server that
/// ends it sends its end, or a 408 before it, which `poll` reports as
/// readable. `std.http.Client` reuses a connection without a look, and its
/// pool has no call for one, so this walks the pool's free list under its
/// mutex, as `ConnectionPool.resize` does. `std.Io` offers no `poll` of a
/// socket, so it goes through `std.posix`, as `sendAtOnce` does; Windows
/// has only the bytes looked at.
fn dropEndedConnections(client: *Client) Io.Cancelable!void {
    const io = client.http.io;
    const pool = &client.http.connection_pool;
    if (pool.free_len == 0) return;
    try pool.mutex.lock(io);
    defer pool.mutex.unlock(io);
    var next = pool.free.first;
    while (next) |node| {
        next = node.next;
        const connection: *std.http.Client.Connection = @alignCast(@fieldParentPtr("pool_node", node));
        if (!isEnded(connection)) continue;
        pool.free.remove(node);
        pool.free_len -= 1;
        connection.destroy(io);
    }
}

fn isEnded(connection: *std.http.Client.Connection) bool {
    if (connection.reader().bufferedLen() != 0 or connection.stream_reader.interface.bufferedLen() != 0) return true;
    if (@import("builtin").os.tag == .windows) return false;
    var fds = [1]std.posix.pollfd{.{ .fd = connection.stream_reader.stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    return (std.posix.poll(&fds, 0) catch return false) != 0;
}

/// Closes every kept connection, so that the next request makes a new one.
fn dropKeptConnections(client: *Client) Io.Cancelable!void {
    const pool = &client.http.connection_pool;
    const size = pool.free_size;
    try pool.resize(client.http.io, 0);
    try pool.resize(client.http.io, size);
}

/// Lets go of the response body's buffer once a large response grew it,
/// as `std.ArrayList.clearAndFree` lets go of a list's, so that memory
/// after a first sync or a long page keeps no megabytes for the small
/// responses that follow. The buffer that takes its place has room for
/// them from the start, and holds no memory until a response is written
/// into it, so that the next sync grows nothing. A steady sync keeps its
/// buffer and allocates nothing.
fn releaseBody(client: *Client) void {
    if (client.body.writer.buffer.len <= max_kept_body) return;
    client.body.deinit();
    client.body = Io.Writer.Allocating.initCapacity(client.gpa, max_kept_body) catch .init(client.gpa);
}

/// The largest buffer `releaseBody` keeps: room for an incremental sync of
/// a busy account.
const max_kept_body = 256 * 1024;

/// Records a failed response in `diagnostics` and returns its error.
fn fail(client: *Client, status: u16, body: []const u8) ApiError {
    const d = &client.diagnostics;
    d.* = .{ .status = status };
    const arena = client.arena.allocator();
    var r: json.Reader = .init(client.gpa, body, client.json_stack, arena);
    defer client.json_stack = r.finish();
    readError(&r, d) catch {};
    const errcode = d.getErrcode();
    if (std.mem.eql(u8, errcode, "M_UNKNOWN_TOKEN") or std.mem.eql(u8, errcode, "M_MISSING_TOKEN")) return error.Unauthorized;
    if (std.mem.eql(u8, errcode, "M_FORBIDDEN")) return error.Forbidden;
    if (std.mem.eql(u8, errcode, "M_LIMIT_EXCEEDED")) return error.RateLimited;
    if (std.mem.eql(u8, errcode, "M_NOT_FOUND") or status == 404) return error.NotFound;
    if (std.mem.eql(u8, errcode, "M_ROOM_IN_USE")) return error.RoomInUse;
    if (std.mem.eql(u8, errcode, "M_INVALID_ROOM_STATE")) return error.InvalidRoomState;
    if (std.mem.eql(u8, errcode, "M_UNSUPPORTED_ROOM_VERSION")) return error.UnsupportedRoomVersion;
    if (status == 401) return error.Unauthorized;
    if (status == 403) return error.Forbidden;
    if (status == 429) return error.RateLimited;
    if (status >= 500) return error.ServerError;
    // `M_BAD_JSON`, `M_NOT_JSON`, `M_MISSING_PARAM`, `M_INVALID_PARAM` and
    // `M_UNKNOWN` come with 400. A route the server does not know is no
    // fault of the request's, and the media calls read it as such.
    if (status == 400 and !std.mem.eql(u8, errcode, "M_UNRECOGNIZED")) return error.BadRequest;
    return error.BadResponse;
}

/// Returns `err`, the failure of a request, or `error.Timeout` when one of
/// its reads or writes waited past its timeout, which `diagnostics` then
/// tells, with whether the TLS handshake got no answer.
fn failOrTimeout(client: *Client, err: anytype) (@TypeOf(err) || error{Timeout}) {
    if (!client.timed.has_timed_out) return err;
    client.timed.has_timed_out = false;
    const ms: i96 = switch (client.timed.timeout) {
        .duration => |d| @divTrunc(d.raw.nanoseconds, std.time.ns_per_ms),
        .none, .deadline => 0,
    };
    const d = &client.diagnostics;
    d.* = .{};
    var w: Io.Writer = .fixed(&d.message);
    if (@as(anyerror, err) == error.TlsInitializationFailed) {
        w.print("no answer to the TLS handshake within {d} ms: the server may speak plain HTTP", .{ms}) catch {};
    } else {
        w.print("no answer from the server within {d} ms", .{ms}) catch {};
    }
    d.message_len = @intCast(w.end);
    return error.Timeout;
}

/// Why reading the body of `response` failed: the body's own fault, such
/// as a bad chunk, or the connection's, such as a read that timed out,
/// which `std.http.Client.Response.bodyErr` does not report.
fn bodyFailure(response: *const std.http.Client.Response) (std.http.Reader.BodyError || Io.net.Stream.Reader.Error || error{ReadFailed}) {
    if (response.bodyErr()) |err| return err;
    const connection = response.request.connection orelse return error.ReadFailed;
    return connection.stream_reader.err orelse error.ReadFailed;
}

fn readError(r: *json.Reader, d: *Diagnostics) !void {
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "errcode")) {
            const s = (try r.optionalString()) orelse "";
            const n = @min(s.len, d.errcode.len);
            @memcpy(d.errcode[0..n], s[0..n]);
            d.errcode_len = @intCast(n);
        } else if (std.mem.eql(u8, key, "error")) {
            const s = (try r.optionalString()) orelse "";
            const n = @min(s.len, d.message.len);
            @memcpy(d.message[0..n], s[0..n]);
            d.message_len = @intCast(n);
        } else try r.skip();
    }
}

/// Starts reading the body of the latest response. The caller finishes
/// the reader into `json_stack`.
pub fn readBody(client: *Client) json.Reader {
    return .init(client.gpa, client.body.written(), client.json_stack, client.arena.allocator());
}

/// Reads the string field `name` of the latest response's top-level
/// object, which stays valid until the next request.
pub fn bodyString(client: *Client, name: []const u8) !?[]const u8 {
    var r = client.readBody();
    defer client.json_stack = r.finish();
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, name)) return try r.optionalString();
        try r.skip();
    }
    return null;
}

// Discovery and the session.

/// Finds the homeserver of `server_name`, such as "example.org", through
/// its `/.well-known/matrix/client`, checks that it speaks the
/// client-server API, and uses it. A name that starts with a scheme, such
/// as "http://127.0.0.1:8008", is asked as it is.
pub fn discover(client: *Client, server_name: []const u8) !void {
    const gpa = client.gpa;
    const base = if (std.mem.find(u8, server_name, "://") != null)
        try dupeUrl(gpa, server_name)
    else
        try std.mem.concat(gpa, u8, &.{ "https://", std.mem.trimEnd(u8, server_name, "/") });
    defer gpa.free(base);

    client.url.clearRetainingCapacity();
    client.url.writer.print("{s}/.well-known/matrix/client", .{base}) catch return error.OutOfMemory;
    var homeserver: []const u8 = base;
    if (client.send(.GET, null, .none)) {
        var r = client.readBody();
        defer client.json_stack = r.finish();
        homeserver = (try readWellKnown(&r)) orelse return error.BadResponse;
    } else |err| switch (err) {
        // A server with no well-known file serves the API itself.
        error.NotFound => {},
        else => |e| return e,
    }
    const found = try dupeUrl(gpa, homeserver);
    errdefer gpa.free(found);

    client.url.clearRetainingCapacity();
    client.url.writer.print("{s}/_matrix/client/versions", .{found}) catch return error.OutOfMemory;
    try client.send(.GET, null, .none);
    if (try client.bodyString("versions") == null) {
        // `versions` is an array, which `bodyString` reports as null, so
        // look for the key itself.
        if (std.mem.find(u8, client.body.written(), "\"versions\"") == null) return error.BadResponse;
    }
    if (client.homeserver) |old| gpa.free(old);
    client.homeserver = found;
    try client.store.putValue("homeserver", found);
}

fn readWellKnown(r: *json.Reader) !?[]const u8 {
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (!std.mem.eql(u8, key, "m.homeserver") or try r.peek() != .object_begin) {
            try r.skip();
            continue;
        }
        try r.beginObject();
        while (try r.nextKey()) |field| {
            if (std.mem.eql(u8, field, "base_url")) return try r.optionalString();
            try r.skip();
        }
    }
    return null;
}

pub const LoginOptions = struct {
    /// The user's localpart, such as "alice", or their full id.
    user: []const u8,
    password: []const u8,
    /// The device to log in as again, or null for a new one.
    device_id: ?[]const u8 = null,
};

/// Logs in with a password and keeps the session in the store. The
/// password goes out through `sendSecret`, which leaves no copy of it.
pub fn login(client: *Client, options: LoginOptions) !void {
    _ = try client.beginUrl("/_matrix/client/v3/login");
    const body: LoginBody = .{ .options = options, .device_display_name = client.options.device_display_name };
    try client.sendSecret(.POST, body, .none);

    var user_id: ?[]const u8 = null;
    var device_id: ?[]const u8 = null;
    var access_token: ?[]const u8 = null;
    {
        var r = client.readBody();
        defer client.json_stack = r.finish();
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "user_id")) {
                user_id = try r.optionalString();
            } else if (std.mem.eql(u8, key, "device_id")) {
                device_id = try r.optionalString();
            } else if (std.mem.eql(u8, key, "access_token")) {
                access_token = try r.optionalString();
            } else try r.skip();
        }
    }
    try client.setSession(user_id orelse return error.BadResponse, device_id orelse return error.BadResponse, access_token orelse return error.BadResponse);
    // A sync uploads the keys again when this fails.
    client.uploadKeys() catch |err| log.warn("could not upload the device's keys: {t}", .{err});
}

/// The body of a password login, which `sendSecret` writes.
const LoginBody = struct {
    options: LoginOptions,
    device_display_name: []const u8,

    pub fn format(body: LoginBody, w: *Io.Writer) Io.Writer.Error!void {
        try w.writeAll("{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":");
        try json.writeString(w, body.options.user);
        try w.writeAll("},\"password\":");
        try json.writeString(w, body.options.password);
        try w.writeAll(",\"initial_device_display_name\":");
        try json.writeString(w, body.device_display_name);
        if (body.options.device_id) |id| {
            try w.writeAll(",\"device_id\":");
            try json.writeString(w, id);
        }
        try w.writeByte('}');
    }
};

/// Uses a session that an app kept itself, as after a login elsewhere.
pub fn setSession(client: *Client, user_id: []const u8, device_id: []const u8, access_token: []const u8) !void {
    const gpa = client.gpa;
    const new_user = try gpa.dupe(u8, user_id);
    errdefer gpa.free(new_user);
    const new_device = try gpa.dupe(u8, device_id);
    errdefer gpa.free(new_device);
    const new_token = try gpa.dupe(u8, access_token);
    errdefer gpa.free(new_token);
    const new_authorization = try std.mem.concat(gpa, u8, &.{ "Bearer ", access_token });
    errdefer gpa.free(new_authorization);
    try client.begin();
    errdefer client.rollback();
    try client.store.putValue("user_id", user_id);
    try client.store.putValue("device_id", device_id);
    try client.store.putValue("access_token", access_token);
    // A restart then knows where the session lives, however the client
    // learnt it.
    if (client.homeserver) |url| try client.store.putValue("homeserver", url);
    try client.commit();
    client.clearSession();
    client.user_id = new_user;
    client.device_id = new_device;
    client.access_token = new_token;
    client.authorization = new_authorization;
    if (client.crypto) |*m| try m.ensureAccount(&client.store, new_user, new_device);
}

/// Uploads what the server lacks of the device's keys: its identity keys,
/// once, and one-time keys and a fallback key whenever a sync says the
/// server runs low. `sync` calls it when needed.
pub fn uploadKeys(client: *Client) !void {
    const m = if (client.crypto) |*m| m else return;
    if (!m.needsUpload()) return;
    _ = try client.beginUrl("/_matrix/client/v3/keys/upload");
    client.payload.clearRetainingCapacity();
    try m.writeKeysUpload(&client.store, &client.payload.writer);
    try client.send(.POST, client.payload.written(), .token);
    try m.receiveKeysUpload(&client.store, client.body.written());
}

/// The device's identity keys in base64, or null before the client has an
/// account, which it makes at `login` or `setSession` with a pickle key.
pub const IdentityKeys = struct {
    curve25519: []const u8,
    ed25519: []const u8,
};

pub fn identityKeys(client: *const Client) ?IdentityKeys {
    const m = if (client.crypto) |*m| m else return null;
    if (!m.hasAccount()) return null;
    return .{ .curve25519 = &m.curve25519, .ed25519 = &m.ed25519 };
}

/// Who the server says the access token belongs to. The slices stay valid
/// until the next request.
pub const WhoAmI = struct {
    user_id: []const u8,
    device_id: ?[]const u8,
};

pub fn whoami(client: *Client) !WhoAmI {
    _ = try client.beginUrl("/_matrix/client/v3/account/whoami");
    try client.send(.GET, null, .token);
    var r = client.readBody();
    defer client.json_stack = r.finish();
    var result: WhoAmI = .{ .user_id = "", .device_id = null };
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "user_id")) {
            result.user_id = (try r.optionalString()) orelse "";
        } else if (std.mem.eql(u8, key, "device_id")) {
            result.device_id = try r.optionalString();
        } else try r.skip();
    }
    if (result.user_id.len == 0) return error.BadResponse;
    return result;
}

/// Ends the session on the server, and forgets it here. The rooms stay in
/// the store until the app deletes it.
pub fn logout(client: *Client) !void {
    _ = try client.beginUrl("/_matrix/client/v3/logout");
    try client.send(.POST, "{}", .token);
    try client.begin();
    errdefer client.rollback();
    try client.store.deleteValue("access_token");
    try client.store.deleteValue("device_id");
    try profile_.forgetOwnProfile(client);
    try client.commit();
    client.clearSession();
}

// Trust: cross-signing, verification by emoji, secret storage and key
// backup, whose requests are in `trust.zig`.

pub const BootstrapOptions = trust.BootstrapOptions;
pub const RequestOptions = trust.RequestOptions;
pub const StorageOptions = trust.StorageOptions;
pub const RecoveryKey = trust.RecoveryKey;
pub const Unlock = trust.Unlock;
pub const bootstrapCrossSigning = trust.bootstrapCrossSigning;
pub const queryKeys = trust.queryKeys;
pub const deviceTrust = trust.deviceTrust;
pub const userTrust = trust.userTrust;
pub const masterKey = trust.masterKey;
pub const KeyStatus = trust.KeyStatus;
pub const getKeyStatus = trust.getKeyStatus;
pub const countUnbackedKeys = trust.countUnbackedKeys;
pub const loadDevices = trust.loadDevices;
pub const eventTrust = trust.eventTrust;
pub const acceptIdentityChange = trust.acceptIdentityChange;
pub const requestVerification = trust.requestVerification;
pub const verifications = trust.verifications;
pub const acceptVerification = trust.acceptVerification;
pub const startSas = trust.startSas;
pub const confirmSas = trust.confirmSas;
pub const mismatchSas = trust.mismatchSas;
pub const cancelVerification = trust.cancelVerification;
pub const dismissVerification = trust.dismissVerification;
pub const requestSecrets = trust.requestSecrets;
pub const enableSecretStorage = trust.enableSecretStorage;
pub const openSecretStorage = trust.openSecretStorage;
pub const enableBackup = trust.enableBackup;
pub const uploadBackup = trust.uploadBackup;
pub const restoreBackup = trust.restoreBackup;

// Joining, leaving, inviting, making and forgetting rooms, whose requests
// are in `room/membership.zig`.

pub const JoinOptions = membership_.JoinOptions;
pub const CreateOptions = membership_.CreateOptions;
pub const Preset = membership_.Preset;
pub const Visibility = membership_.Visibility;
pub const StateEvent = membership_.StateEvent;
pub const join = membership_.join;
pub const leave = membership_.leave;
pub const invite = membership_.invite;
pub const kick = membership_.kick;
pub const ban = membership_.ban;
pub const unban = membership_.unban;
pub const forget = membership_.forget;
pub const createRoom = membership_.createRoom;

// Profiles, whose request is in `profile.zig`.

pub const Profile = profile_.Profile;
pub const fetchProfile = profile_.fetchProfile;

test {
    _ = membership_;
    _ = profile_;
    _ = TimedIo;
}

// Sync.

pub const SyncOptions = struct {
    /// How long the server may wait for something to happen before it
    /// answers with nothing.
    timeout_ms: u32 = 0,
};

/// Asks the server for what happened since the latest sync, files it, and
/// returns what changed. The changes stay valid until the next sync.
pub fn sync(client: *Client, options: SyncOptions) !*const Changes {
    const w = try client.beginUrl("/_matrix/client/v3/sync?filter=");
    w.writeAll(client.filter) catch return error.OutOfMemory;
    w.print("&timeout={d}", .{options.timeout_ms}) catch return error.OutOfMemory;
    if (client.has_next_batch) {
        w.writeAll("&since=") catch return error.OutOfMemory;
        writeQueryValue(w, client.next_batch.items) catch return error.OutOfMemory;
    }
    {
        // The server holds a long poll as long before it answers.
        client.timed.timeout = requestTimeout(client.options, options.timeout_ms);
        defer client.timed.timeout = requestTimeout(client.options, 0);
        try client.send(.GET, null, .token);
    }
    const changes = try client.processSync();
    client.releaseBody();
    if (client.crypto) |*m| {
        if (m.queries.items.len != 0) client.checkDevices(m) catch |err| log.warn("could not check the devices of senders: {t}", .{err});
        if (m.needsUpload()) client.uploadKeys() catch |err| log.warn("could not upload the device's keys: {t}", .{err});
        if (m.wedged.items.len != 0) client.unwedge() catch |err| log.warn("could not mend a wedged session: {t}", .{err});
        m.trust.reportNotices(&client.changes);
        if (m.trust.hasWork()) trust.afterSync(client) catch |err| log.warn("could not carry on with trust: {t}", .{err});
        // The devices to ask are those the user verified, which a sync
        // may have just verified.
        if (client.asked_own_generation != m.trust.own_generation) {
            client.asked_own_generation = m.trust.own_generation;
            client.wantWaitingKeys() catch |err| log.warn("could not read the sessions that events wait for: {t}", .{err});
        }
        if (client.key_wants.items.len != 0 or client.key_cancels.items.len != 0) trust.sendKeyRequests(client) catch |err| log.warn("could not ask for room keys: {t}", .{err});
    }
    return changes;
}

/// Files the sync response in `body`.
fn processSync(client: *Client) !*const Changes {
    const gpa = client.gpa;
    defer _ = client.arena.reset(.retain_capacity);
    for (client.changes.rooms.items) |change| change.room.change_index = Room.no_change;
    client.changes.rooms.clearRetainingCapacity();
    client.changes.has_account_data = false;
    client.changes.has_verifications = false;
    client.changes.has_profile = false;
    client.changes.is_initial = !client.has_next_batch;
    if (client.crypto) |*m| m.trust.sync_now_ms = Trust.nowMs(m);
    client.has_evaluated = false;
    client.must_reevaluate = false;

    var r = client.readBody();
    defer client.json_stack = r.finish();
    try client.begin();
    errdefer client.rollback();
    const result = try client.parser.parse(gpa, &r, SyncSink{ .client = client });
    const next_batch = result.next_batch orelse return error.BadResponse;
    if (client.unsynced_rooms.items.len != 0) client.reportUnsynced();
    if (client.must_reevaluate) try client.reevaluateSync();
    if (client.crypto) |*m| m.noteKeyCounts(result.one_time_keys, result.has_unused_fallback);
    try profile_.saveOwnProfile(client);
    try client.store.putValue("next_batch", next_batch);
    const has_forgotten = client.forgotten_rooms.items.len != 0;
    if (has_forgotten) try client.store.deleteValue("forgotten_rooms");
    try client.commit();
    if (has_forgotten) {
        for (client.forgotten_rooms.items) |id| gpa.free(id);
        client.forgotten_rooms.clearRetainingCapacity();
    }
    client.next_batch.clearRetainingCapacity();
    try client.next_batch.appendSlice(gpa, next_batch);
    client.has_next_batch = true;
    return &client.changes;
}

/// Notes that a call of the user's set the membership of `r`, for the next
/// sync to report. The caller reserved the room's place in
/// `unsynced_rooms` before its request, so that nothing fails after the
/// server said yes.
pub fn noteUnsynced(client: *Client, r: *Room) void {
    for (client.unsynced_rooms.items) |u| if (u == r) return;
    client.unsynced_rooms.appendAssumeCapacity(r);
}

/// Reports the membership of each room in `unsynced_rooms` that the sync
/// being processed brought, and keeps the others for a later sync.
fn reportUnsynced(client: *Client) void {
    var kept: usize = 0;
    for (client.unsynced_rooms.items) |r| {
        const i = r.change_index;
        if (i == Room.no_change) {
            client.unsynced_rooms.items[kept] = r;
            kept += 1;
            continue;
        }
        const what = &client.changes.rooms.items[i].what;
        switch (r.membership) {
            .join => what.joined = true,
            .invite => what.invited = true,
            .leave, .ban => what.left = true,
            .knock => {},
        }
    }
    client.unsynced_rooms.shrinkRetainingCapacity(kept);
}

/// Records that `room` changed in the sync being processed.
fn noteChange(client: *Client, room: *Room, what: Changes.What, new_events: u32) Allocator.Error!void {
    if (what.isEmpty()) return;
    if (room.change_index != Room.no_change) {
        const change = &client.changes.rooms.items[room.change_index];
        change.what = change.what.merge(what);
        change.new_events += new_events;
        return;
    }
    room.change_index = @intCast(client.changes.rooms.items.len);
    try client.changes.rooms.append(client.gpa, .{ .room = room, .what = what, .new_events = new_events });
}

/// Records that `count` stored events of `room` decrypted in the sync
/// being processed, in its timeline or in the store alone.
fn noteDecrypted(client: *Client, room: *Room, count: u32) Allocator.Error!void {
    try client.noteChange(room, .{ .decrypted = true }, 0);
    client.changes.rooms.items[room.change_index].decrypted_events += count;
}

/// Records that `count` decrypted events of `room` had their sender's
/// device checked after the sync.
fn noteChecked(client: *Client, room: *Room, count: u32) Allocator.Error!void {
    try client.noteChange(room, .{ .checked = true }, 0);
    client.changes.rooms.items[room.change_index].checked_events += count;
}

/// Where the parser hands what it reads of a sync.
const SyncSink = struct {
    client: *Client,

    pub fn room(sink: SyncSink, update: *const sync_.RoomUpdate) !void {
        return sink.client.applyRoom(update);
    }

    pub fn accountData(sink: SyncSink, events: []const Event) !void {
        return sink.client.applyAccountData(events);
    }

    pub fn toDevice(sink: SyncSink, events: []const Event) !void {
        return sink.client.applyToDevice(events);
    }

    pub fn deviceLists(sink: SyncSink, changed: []const []const u8, left: []const []const u8) !void {
        const client = sink.client;
        const m = if (client.crypto) |*m| m else return;
        try m.markChanged(&client.store, changed);
        try m.markChanged(&client.store, left);
    }
};

/// Takes the room keys that a sync's to-device events carry, and decrypts
/// the events that waited for them, and files the notices that say why a
/// key will not come.
fn applyToDevice(client: *Client, events: []const Event) !void {
    const m = if (client.crypto) |*m| m else return;
    for (events) |e| {
        if (Trust.isTrustToDevice(e.type)) {
            try Trust.noteToDevice(m, e);
            continue;
        }
        if (std.mem.eql(u8, e.type, "m.room_key.withheld")) {
            const notice = (try m.receiveWithheld(&client.store, e)) orelse continue;
            const r = client.rooms.get(notice.room_id) orelse continue;
            if (notice.session_id) |*id| try client.markWithheld(r, id, notice.code);
            continue;
        }
        const key = (try m.receiveToDevice(&client.store, e)) orelse continue;
        const r = client.rooms.get(key.room_id) orelse continue;
        try client.decryptWaiting(r, &key.session_id);
    }
}

/// Records why the waiting events of `r`'s timeline that wait for the
/// session `session_id` will not decrypt, and reports it as a change of
/// the room.
fn markWithheld(client: *Client, r: *Room, session_id: []const u8, code: Machine.Withheld) !void {
    var count: u32 = 0;
    for (r.timeline.items.items, 0..) |item, i| {
        if (item.encryption != .missing_session) continue;
        // The timeline keeps no session id, so the content tells it, as
        // the reader notes it.
        const raw = item.raw.slice(r.timeline.bytes.items);
        var nesting: json.Nesting = .{};
        var reader = nesting.reader(raw, client.arena.allocator());
        const e = Event.read(&reader) catch continue;
        if (!std.mem.eql(u8, e.encrypted.session_id, session_id)) continue;
        r.timeline.setWithheld(i, code);
        count += 1;
    }
    if (count != 0) try client.noteChange(r, .{ .withheld = true }, 0);
}

/// Notes that the event in the store's row `row` of `r` waits for the
/// session `session_id`, for `saveWaiting` to record.
fn noteWaiting(client: *Client, r: *Room, session_id: *const EncodedKey, row: i64) !void {
    for (r.waiting_sessions.items) |*w| if (std.mem.eql(u8, &w.session_id, session_id)) {
        if (row < w.first_event) {
            w.first_event = row;
            w.is_saved = false;
        }
        if (row > w.last_event) {
            w.last_event = row;
            w.is_saved = false;
        }
        return;
    };
    try r.waiting_sessions.append(client.gpa, .{ .session_id = session_id.*, .first_event = row, .last_event = row, .is_saved = false });
    if (client.crypto != null) try client.key_wants.append(client.gpa, .{ .room = r.store_id, .session_id = session_id.* });
}

/// Notes every session that events wait for, as `noteWaiting` notes a new
/// one, so that the client asks the user's verified devices for those it
/// never asked for: the program started, or the devices it trusts
/// changed, and a device that had none to ask may have one now. A device
/// with none to ask reads nothing, since the devices it trusts change
/// again before it has one.
fn wantWaitingKeys(client: *Client) !void {
    if (!client.has_waiting_sessions) return;
    if (!try trust.hasDeviceToAsk(client)) return;
    var count: usize = 0;
    try client.store.loadWaitingSessions(struct {
        client: *Client,
        count: *usize,
        pub fn session(v: @This(), room: i64, session_id: []const u8) !void {
            v.count.* += 1;
            if (session_id.len != @sizeOf(EncodedKey)) return;
            try v.client.key_wants.append(v.client.gpa, .{ .room = room, .session_id = session_id[0..@sizeOf(EncodedKey)].* });
        }
    }{ .client = client, .count = &count });
    client.has_waiting_sessions = count != 0;
}

/// A session that events of a room began to wait for, whose key the
/// client asks for after the sync or page that brought them.
pub const KeyWant = struct {
    /// The room's id in the store.
    room: i64,
    session_id: EncodedKey,
};

/// Records in the store, with one row for each session, what `noteWaiting`
/// noted of `r` since the last time.
fn saveWaiting(client: *Client, r: *Room) !void {
    for (r.waiting_sessions.items) |*w| {
        if (w.is_saved) continue;
        client.has_waiting_sessions = true;
        try client.store.putWaiting(r.store_id, &w.session_id, .{ .first_event = w.first_event, .last_event = w.last_event });
        w.is_saved = true;
    }
}

/// A room key from a device the client did not know, as `noteUnchecked`
/// noted it for `saveUnchecked`.
const Unchecked = struct {
    session_id: EncodedKey,
    /// The sender's id, in `unchecked_senders`.
    sender: Timeline.Span,
    first_event: i64,
    last_event: i64,
};

/// Notes that the event `e` in the store's row `row` decrypted with a room
/// key from a device the client did not know, for `saveUnchecked` to
/// record.
fn noteUnchecked(client: *Client, e: Event, row: i64) !void {
    const session_id = Machine.sessionKey(e.encrypted.session_id) orelse return;
    for (client.unchecked.items) |*u| if (std.mem.eql(u8, &u.session_id, &session_id)) {
        u.first_event = @min(u.first_event, row);
        u.last_event = @max(u.last_event, row);
        return;
    };
    const gpa = client.gpa;
    try client.unchecked.ensureUnusedCapacity(gpa, 1);
    const start = client.unchecked_senders.items.len;
    try client.unchecked_senders.appendSlice(gpa, e.sender);
    client.unchecked.appendAssumeCapacity(.{
        .session_id = session_id,
        .sender = .{ .start = @intCast(start), .len = @intCast(e.sender.len) },
        .first_event = row,
        .last_event = row,
    });
}

/// Records in the store, with one row for each room key, what
/// `noteUnchecked` noted of `r`.
fn saveUnchecked(client: *Client, r: *const Room) !void {
    if (client.unchecked.items.len == 0) return;
    defer {
        client.unchecked.clearRetainingCapacity();
        client.unchecked_senders.clearRetainingCapacity();
    }
    for (client.unchecked.items) |u| {
        try client.store.putUnchecked(u.sender.slice(client.unchecked_senders.items), &u.session_id, .{
            .room = r.store_id,
            .first_event = u.first_event,
            .last_event = u.last_event,
        });
    }
}

/// A room key from a device the client did not know, as the store keeps
/// it.
const Check = struct { session_id: EncodedKey, unchecked: Store.Unchecked };

/// Asks for the devices of the users `Machine.queries` names, notes those
/// whose trust the answer changed, and checks each room key that came
/// from a device of theirs the client did not know: the events a key
/// decrypted take the device the answer shows holding its keys, or fail
/// as `mismatched` when the answer shows the key forged. Both are changes
/// of their rooms.
fn checkDevices(client: *Client, m: *Machine) !void {
    const store = &client.store;
    client.payload.clearRetainingCapacity();
    const is_asking = try m.writeKeysQuery(store, &client.payload.writer, m.queries.items) != 0;
    if (is_asking) {
        _ = try client.beginUrl("/_matrix/client/v3/keys/query");
        try client.send(.POST, client.payload.written(), .token);
    }
    try client.begin();
    errdefer client.rollback();
    // The client follows the senders from now on, and a change of their
    // devices names them in a later sync.
    try m.trackUsers(store, m.queries.items);
    if (is_asking) try m.receiveKeysQuery(store, client.body.written());
    try Trust.noteTrustChanges(m, store);
    // A check may put its sender among the queries again, so the list is
    // read by index.
    var i: usize = 0;
    while (i < m.queries.items.len) : (i += 1) {
        const user_id = m.queries.items[i];
        // The rows are read before any changes, as in `decryptWaiting`.
        client.checks.clearRetainingCapacity();
        try store.loadUnchecked(user_id, struct {
            client: *Client,
            pub fn session(v: @This(), session_id: []const u8, unchecked: Store.Unchecked) !void {
                if (session_id.len != @sizeOf(EncodedKey)) return;
                try v.client.checks.append(v.client.gpa, .{ .session_id = session_id[0..@sizeOf(EncodedKey)].*, .unchecked = unchecked });
            }
        }{ .client = client });
        for (client.checks.items) |c| try client.checkSession(m, user_id, c);
    }
    try client.commit();
    m.clearQueries();
}

/// Checks the room key `c` from a device of `user_id` against the devices
/// the client knows now, and marks the events it decrypted, in the store
/// and in the timeline.
fn checkSession(client: *Client, m: *Machine, user_id: []const u8, c: Check) !void {
    const gpa = client.gpa;
    const store = &client.store;
    const device = try m.checkSession(store, &c.session_id);
    const count = switch (device) {
        .unknown => return,
        .known => |device_id| try store.setSessionDevice(&c.session_id, c.unchecked, device_id),
        .forged => try store.deleteSessionClears(&c.session_id, c.unchecked),
    };
    try store.deleteUnchecked(user_id, &c.session_id);
    const r = for (client.rooms.values()) |r| {
        if (r.store_id == c.unchecked.room) break r;
    } else return;
    defer _ = client.arena.reset(.retain_capacity);
    const arena = client.arena.allocator();
    for (r.timeline.items.items, 0..) |item, i| {
        if (item.encryption != .decrypted or item.sender_device != .unknown) continue;
        // The timeline keeps no session id, so the content tells it, as
        // `markWithheld` reads it.
        const raw = item.raw.slice(r.timeline.bytes.items);
        const id = (json.findString(raw, &.{ "content", "session_id" }, arena) catch null) orelse continue;
        if (!std.mem.eql(u8, std.mem.trimEnd(u8, id, "="), &c.session_id)) continue;
        switch (device) {
            .unknown => unreachable,
            .known => |device_id| try r.timeline.setDevice(gpa, i, device_id),
            .forged => {
                var nesting: json.Nesting = .{};
                var reader = nesting.reader(raw, arena);
                const e = Event.read(&reader) catch continue;
                try r.timeline.setFailed(gpa, i, .mismatched, e);
            },
        }
    }
    if (count != 0) try client.noteChecked(r, @intCast(count));
}

/// An event that waited for a room key, as a range of `stored_json` that
/// holds its id and then its JSON, and its row in the store.
const Waiting = struct { start: usize, id_len: usize, len: usize, row: i64 };

/// Decrypts the events of `r` that waited for the Megolm session
/// `session_id`, in the store and in the timeline, and reports them as a
/// change of the room, whether its timeline holds them or not.
pub fn decryptWaiting(client: *Client, r: *Room, session_id: []const u8) !void {
    const gpa = client.gpa;
    const m = &client.crypto.?;
    // Most room keys come before any event waits for them.
    const waiting = (try client.store.getWaiting(r.store_id, session_id)) orelse return;
    // The rows are read before any changes, since a statement that steps
    // over rows may skip one that changes under it.
    client.stored_json.clearRetainingCapacity();
    client.waiting.clearRetainingCapacity();
    try client.store.loadMissing(r.store_id, waiting, struct {
        client: *Client,
        pub fn event(v: @This(), row: i64, event_id: []const u8, raw: []const u8) !void {
            const c = v.client;
            try c.waiting.append(c.gpa, .{ .start = c.stored_json.items.len, .id_len = event_id.len, .len = raw.len, .row = row });
            try c.stored_json.appendSlice(c.gpa, event_id);
            try c.stored_json.appendSlice(c.gpa, raw);
        }
    }{ .client = client });
    const arena = client.arena.allocator();
    client.batch_events.clearRetainingCapacity();
    client.batch_rows.clearRetainingCapacity();
    for (client.waiting.items) |w| {
        const bytes = client.stored_json.items[w.start..];
        const raw = bytes[w.id_len..][0..w.len];
        // The sync's reader is reading, so this one keeps its own nesting.
        var nesting: json.Nesting = .{};
        var reader = nesting.reader(raw, arena);
        const e = Event.read(&reader) catch continue;
        // Between the rows wait the events of other sessions too.
        if (!e.hasCiphertext() or !std.mem.eql(u8, e.encrypted.session_id, session_id)) continue;
        try client.batch_events.append(gpa, e);
        try client.batch_rows.append(gpa, w.row);
    }
    m.beginBatch(r.id, client.batch_events.items);
    var count: u32 = 0;
    var still_waiting = false;
    var has_decrypted_shown = false;
    var has_new_reason = false;
    for (client.batch_events.items, client.batch_rows.items, 0..) |e, row, i| {
        const event_id = e.id;
        const d = switch ((try m.decryptAt(&client.store, i)).?) {
            .decrypted => |d| d,
            .missing_session => |missing| {
                // The key reaches only from a later message on, which the
                // event shown says from now on.
                still_waiting = true;
                const index = r.timeline.find(event_id, r.timeline.len()) orelse continue;
                const reason = whyMissing(m, missing, e.origin_server_ts);
                if (r.timeline.items.items[index].waiting.missing == reason) continue;
                r.timeline.setMissing(index, reason);
                has_new_reason = true;
                continue;
            },
            .failed => |failure| {
                log.debug("{s} of {s} does not decrypt: {t}", .{ event_id, r.id, failure });
                if (r.timeline.find(event_id, r.timeline.len())) |index| r.timeline.items.items[index].failure = timelineFailure(failure);
                continue;
            },
        };
        try client.store.setEventDecrypted(r.store_id, event_id, d.plaintext, d.sender_device);
        if (d.is_unchecked) try client.noteUnchecked(e, row);
        count += 1;
        const index = r.timeline.find(event_id, r.timeline.len()) orelse continue;
        const relation = try client.readRelation(d.content);
        try r.timeline.setDecrypted(gpa, index, .{
            .encryption = .decrypted,
            .plaintext = d.plaintext,
            .type = d.type,
            .content = d.content,
            .sender_device = d.sender_device,
        }, if (relation.kind != .none) relation else null);
        // The rules decide again on what it decrypted to, which may
        // mention the user where the encrypted event could not.
        try client.evaluateAt(r, null, index);
        has_decrypted_shown = true;
    }
    if (has_decrypted_shown) {
        if (try client.recountPush(r)) {
            try client.noteChange(r, .{ .unread = true }, 0);
            try client.writeRoom(r, null);
        }
    }
    try client.saveUnchecked(r);
    if (!still_waiting) {
        if (session_id.len == @sizeOf(EncodedKey)) try client.key_cancels.append(gpa, session_id[0..@sizeOf(EncodedKey)].*);
        try client.store.deleteWaiting(r.store_id, session_id);
        for (r.waiting_sessions.items, 0..) |*w, i| if (std.mem.eql(u8, &w.session_id, session_id)) {
            _ = r.waiting_sessions.swapRemove(i);
            break;
        };
    }
    if (count != 0) try client.noteDecrypted(r, count);
    if (has_new_reason) try client.noteChange(r, .{ .missing = true }, 0);
}

/// Files the global account data of a sync.
fn applyAccountData(client: *Client, events: []const Event) !void {
    for (events) |e| {
        if (e.type.len == 0) continue;
        if (try Room.putAccountData(client.gpa, &client.account_data, e.type, e.content)) {
            try client.store.putAccountData(0, e.type, e.content);
            client.changes.has_account_data = true;
            if (std.mem.eql(u8, e.type, "m.push_rules")) try client.replacePushRules(e.content);
        }
    }
}

/// Files one room of a sync.
fn applyRoom(client: *Client, update: *const sync_.RoomUpdate) !void {
    const gpa = client.gpa;
    if (update.membership == .leave or update.membership == .ban) {
        if (client.forgotten_rooms.items.len != 0 and client.rooms.get(update.id) == null and client.isForgotten(update.id)) return;
    }
    var what: Changes.What = .{};
    const r, const is_new = try client.getOrAddRoom(update.id);
    if (is_new or r.membership != update.membership) {
        r.membership = update.membership;
        switch (update.membership) {
            .join => what.joined = true,
            .invite => what.invited = true,
            .leave, .ban => {
                what.left = true;
                if (!is_new) try client.noteLeft(r);
            },
            .knock => {},
        }
    }
    if (update.heroes) |heroes| {
        if (try r.setHeroes(gpa, heroes)) what.members = true;
    }
    if (update.joined_member_count) |n| if (n != r.joined_member_count) {
        r.joined_member_count = n;
        what.members = true;
    };
    if (update.invited_member_count) |n| if (n != r.invited_member_count) {
        r.invited_member_count = n;
        what.members = true;
    };
    for (update.state) |e| try client.applyState(r, e, &what);
    var new_events: u32 = 0;
    if (update.timeline.len != 0 or update.is_limited) new_events = try client.applyTimeline(r, update, &what);
    for (update.ephemeral) |e| try client.applyEphemeral(r, e, &what);
    for (update.account_data) |e| {
        if (e.type.len == 0) continue;
        if (try r.setAccountData(gpa, e.type, e.content)) {
            try client.store.putAccountData(r.store_id, e.type, e.content);
            what.account_data = true;
        }
    }
    if (update.notification_count) |n| if (n != r.notification_count) {
        r.notification_count = n;
        what.unread = true;
    };
    if (update.highlight_count) |n| if (n != r.highlight_count) {
        r.highlight_count = n;
        what.unread = true;
    };
    if (is_new or what.joined or what.invited or what.left or what.state or what.members or what.timeline or what.unread or what.timeline_reset) {
        const latest = if (new_events != 0) update.timeline[update.timeline.len - 1].raw else null;
        try client.writeRoom(r, latest);
    }
    // Only a change of the room's members or state brings someone new to
    // follow, and most syncs bring neither.
    if (what.joined or what.members or what.state) if (client.crypto) |*m| {
        if (r.membership == .join and r.isEncrypted()) try client.trackMembers(m, r);
    };
    try client.noteChange(r, what, new_events);
}

/// Forgets what the client keeps for sending in a room the user left: its
/// Megolm session, which must not reach whoever joins after, and its
/// member list, which it asks for again before it next shares a key there.
pub fn noteLeft(client: *Client, r: *Room) !void {
    r.has_all_members = false;
    r.typing_notice_until = 0;
    if (client.crypto) |*m| try m.discardOutbound(&client.store, r.id);
}

/// Follows the devices of the members of an encrypted room the user is in,
/// the joined and the invited, whom its key goes to, so that the syncs
/// report changes to their devices from the first one on.
fn trackMembers(client: *Client, m: *Machine, r: *const Room) !void {
    client.user_ids.clearRetainingCapacity();
    for (r.members.keys(), r.members.values()) |user_id, member| {
        if (member.membership == .join or member.membership == .invite) try client.user_ids.append(client.gpa, user_id);
    }
    if (!m.isTracking(client.user_ids.items)) try m.trackUsers(&client.store, client.user_ids.items);
}

/// The room of `room_id`, and whether the client added it now. A new room
/// takes the next row of the store, which the sync that brings it writes.
pub fn getOrAddRoom(client: *Client, room_id: []const u8) !struct { *Room, bool } {
    const gpa = client.gpa;
    if (client.rooms.get(room_id)) |r| return .{ r, false };
    try client.rooms.ensureUnusedCapacity(gpa, 1);
    const r = try Room.init(gpa, room_id);
    r.store_id = client.next_room_id;
    r.is_loaded = true;
    client.next_room_id += 1;
    client.rooms.putAssumeCapacity(r.id, r);
    return .{ r, true };
}

/// Writes the row of `r` to the store, with `latest_event` as its newest
/// event, or the one it has for null.
pub fn writeRoom(client: *Client, r: *Room, latest_event: ?[]const u8) !void {
    client.scratch.clearRetainingCapacity();
    const w = &client.scratch.writer;
    w.writeByte('[') catch return error.OutOfMemory;
    for (r.heroes.items, 0..) |hero, i| {
        if (i != 0) w.writeByte(',') catch return error.OutOfMemory;
        json.writeString(w, hero) catch return error.OutOfMemory;
    }
    w.writeByte(']') catch return error.OutOfMemory;
    try client.store.putRoom(r.store_id, .{
        .room_id = r.id,
        .membership = @backingInt(r.membership),
        .name = r.name,
        .topic = r.topic,
        .avatar_url = r.avatar_url,
        .canonical_alias = r.canonical_alias,
        .encryption = r.encryption,
        .heroes = client.scratch.written(),
        .joined = r.joined_member_count,
        .invited = r.invited_member_count,
        .notifications = packCounts(r.notification_count, r.push_notification_count),
        .highlights = packCounts(r.highlight_count, r.push_highlight_count),
        .latest_ts = r.latest_ts,
        .chunk = r.chunk,
        .next_index = r.next_index,
    }, latest_event);
}

/// The server's count and the client's in the one column the store has for
/// both: the server's in the low 32 bits and the client's in the high, so
/// that the counts by the push rules add no column.
fn packCounts(server: u32, client: u32) i64 {
    return @bitCast((@as(u64, client) << 32) | server);
}

fn unpackCounts(column: i64) struct { u32, u32 } {
    const bits: u64 = @bitCast(column);
    return .{ @truncate(bits), @truncate(bits >> 32) };
}

test packCounts {
    const server, const own = unpackCounts(packCounts(7, 3));
    try std.testing.expectEqual(@as(u32, 7), server);
    try std.testing.expectEqual(@as(u32, 3), own);
    // A store written before the client counted holds the server's alone.
    try std.testing.expectEqual(@as(u32, 0), unpackCounts(12)[1]);
}

/// The fields of content that the client reads from state events.
const StateFields = struct {
    name: ?[]const u8 = null,
    topic: ?[]const u8 = null,
    url: ?[]const u8 = null,
    alias: ?[]const u8 = null,
    algorithm: ?[]const u8 = null,
    membership: ?[]const u8 = null,
    displayname: ?[]const u8 = null,
    avatar_url: ?[]const u8 = null,
};

/// Reads the fields of `content`, or none from content too deeply nested
/// to read.
fn readStateFields(client: *Client, content: []const u8) !StateFields {
    return readStateFieldsIn(content, client.arena.allocator()) catch |err| switch (err) {
        error.OutOfMemory => if (client.arena.queryCapacity() == 0) err else .{},
        else => .{},
    };
}

fn readStateFieldsIn(content: []const u8, arena: Allocator) json.Error!StateFields {
    var fields: StateFields = .{};
    var nesting: json.Nesting = .{};
    var r = nesting.reader(content, arena);
    if (try r.peek() != .object_begin) return fields;
    try r.beginObject();
    while (try r.nextKey()) |key| {
        inline for (@typeInfo(StateFields).@"struct".field_names) |name| {
            if (std.mem.eql(u8, key, name)) {
                @field(fields, name) = try r.optionalString();
                break;
            }
        } else try r.skip();
    }
    return fields;
}

/// Files a state event of `r`, from the state section or the timeline.
fn applyState(client: *Client, r: *Room, e: Event, what: *Changes.What) !void {
    const gpa = client.gpa;
    const state_key = e.state_key orelse return;
    const t = e.type;
    if (std.mem.eql(u8, t, "m.room.member")) {
        const fields = try client.readStateFields(e.content);
        if (try client.applyMemberFields(r, state_key, e.sender, fields)) what.members = true;
        if (client.user_id) |me| if (std.mem.eql(u8, me, state_key)) {
            if (fields.membership) |m| if (Room.Membership.parse(m)) |membership| {
                if (membership != r.membership and r.membership != .join) what.joined = membership == .join;
                // A join of the user's own carries their profile, as the
                // server sends one to every room the user is in when the
                // profile changes.
                if (membership == .join and std.mem.eql(u8, e.sender, me)) {
                    const own: Profile = .{ .display_name = fields.displayname, .avatar_url = fields.avatar_url };
                    if (try profile_.keepOwnProfile(client, own, e.origin_server_ts)) client.changes.has_profile = true;
                }
            };
        };
    } else if (std.mem.eql(u8, t, "m.room.power_levels") or std.mem.eql(u8, t, "m.room.create")) {
        // Only these change the levels, which the next `getPowerLevels`
        // reads again.
        if (state_key.len == 0) {
            r.clearPowerLevels(gpa);
            what.power_levels = true;
        }
    } else if (std.mem.eql(u8, t, "m.room.name")) {
        if (try Room.setString(gpa, &r.name, (try client.readStateFields(e.content)).name)) what.state = true;
    } else if (std.mem.eql(u8, t, "m.room.topic")) {
        if (try Room.setString(gpa, &r.topic, (try client.readStateFields(e.content)).topic)) what.state = true;
    } else if (std.mem.eql(u8, t, "m.room.avatar")) {
        if (try Room.setString(gpa, &r.avatar_url, (try client.readStateFields(e.content)).url)) what.state = true;
    } else if (std.mem.eql(u8, t, "m.room.canonical_alias")) {
        if (try Room.setString(gpa, &r.canonical_alias, (try client.readStateFields(e.content)).alias)) what.state = true;
    } else if (std.mem.eql(u8, t, "m.room.encryption")) {
        const algorithm = (try client.readStateFields(e.content)).algorithm orelse "unknown";
        if (try Room.setString(gpa, &r.encryption, algorithm)) what.state = true;
        r.encryption_settings = null;
    }
    try client.store.putState(r.store_id, t, state_key, e.raw);
}

/// Files the member event of `user_id`, which `sender` sent, with
/// `content`. Returns whether the member changed.
fn applyMember(client: *Client, r: *Room, user_id: []const u8, sender: []const u8, content: []const u8) !bool {
    return client.applyMemberFields(r, user_id, sender, try client.readStateFields(content));
}

fn applyMemberFields(client: *Client, r: *Room, user_id: []const u8, sender: []const u8, fields: StateFields) !bool {
    const membership = if (fields.membership) |m| Room.Membership.parse(m) orelse .leave else .leave;
    return r.setMember(client.gpa, user_id, sender, membership, fields.displayname, fields.avatar_url);
}

/// The user who invited the user to `r`, while the user is invited: the
/// sender of their own member event, as the stripped state of the sync's
/// `invite` section gives it. Null for a room the user is not invited to,
/// and for a room read from the store until `load` read its members.
pub fn getInviter(client: *const Client, r: *const Room) ?[]const u8 {
    if (r.membership != .invite) return null;
    const me = client.user_id orelse return null;
    const member = r.members.get(me) orelse return null;
    return member.sender;
}

/// The power levels of `r`, from its `m.room.power_levels` and
/// `m.room.create` as the store keeps them. The first call reads them, and
/// the room keeps them until a sync brings either event anew, when its
/// change has `power_levels` set. A room of which the store has neither
/// gets the specification's defaults. The levels stay valid until then.
pub fn getPowerLevels(client: *Client, r: *Room) !*const PowerLevels {
    if (r.power_levels) |levels| return levels;
    const arena = client.arena.allocator();
    var source: PowerLevels.Source = .{};
    if (try client.readRoomState(r, "m.room.create")) |e| {
        source.create = try arena.dupe(u8, e.content);
        source.creator = try arena.dupe(u8, e.sender);
    }
    if (try client.readRoomState(r, "m.room.power_levels")) |e| source.power_levels = e.content;
    const levels = try PowerLevels.parse(client.gpa, arena, source);
    r.power_levels = levels;
    return levels;
}

/// The state event of `event_type` with an empty state key of `r`, as the
/// store keeps it in `levels_json`, valid until the next call. Null when
/// the store has none, or one that does not read.
fn readRoomState(client: *Client, r: *const Room, event_type: []const u8) !?Event {
    if (!try client.store.getState(r.store_id, event_type, "", client.gpa, &client.levels_json)) return null;
    var nesting: json.Nesting = .{};
    var reader = nesting.reader(client.levels_json.items, client.arena.allocator());
    return Event.read(&reader) catch null;
}

/// Appends a sync's timeline to `r`, in memory and in the store. Returns
/// how many events it added.
fn applyTimeline(client: *Client, r: *Room, update: *const sync_.RoomUpdate, what: *Changes.What) !u32 {
    const gpa = client.gpa;
    if (r.chunk == 0 or update.is_limited) {
        // The events start a new run, which pages back over the gap with
        // the sync's token.
        r.chunk = try client.store.newChunk(r.store_id, update.prev_batch);
        r.next_index = 0;
        if (update.is_limited and r.timeline.len() != 0) {
            client.dropRemoteEvents(r);
            what.timeline_reset = true;
        }
    }
    // An event may already be here when a sync that failed is asked again.
    const may_repeat = r.timeline.len() != 0;
    var added: u32 = 0;
    var context: ?PushContext = null;
    const counts = .{ r.push_notification_count, r.push_highlight_count };
    client.beginBatch(r, update.timeline);
    for (update.timeline, 0..) |e, i| {
        if (e.id.len == 0) continue;
        if (e.transaction_id) |txn| {
            if (r.timeline.findLocal(txn)) |local| r.timeline.remove(local);
        }
        if (may_repeat and r.timeline.find(e.id, 2 * update.timeline.len) != null) continue;
        const position: Timeline.Position = .{ .chunk = r.chunk, .index = r.next_index };
        const d: Decrypting = if (e.hasCiphertext()) try client.decryptAt(r, e, i) else .{};
        const row = (try client.store.putEvent(r.store_id, r.chunk, r.next_index, e.id, e.raw, d.forStore())) orelse continue;
        if (d.missing_session) |*id| try client.noteWaiting(r, id, row);
        if (d.is_unchecked) try client.noteUnchecked(e, row);
        r.next_index += 1;
        try r.timeline.append(gpa, e, try client.relationOf(e, d.clear), position, d.clear);
        if (client.crypto) |*m| if (m.trust.isRecent(e.origin_server_ts)) try Trust.noteTimelineEvent(m, r.id, e, d.clear);
        r.latest_ts = @max(r.latest_ts, e.origin_server_ts);
        added += 1;
        if (e.state_key != null) try client.applyState(r, e, what);
        const content = if (i < update.timeline_content.len) update.timeline_content[i] else push.Content{ .raw = e.content };
        try client.evaluateNew(r, &context, e, content, d.clear);
        if (std.mem.eql(u8, e.type, "m.room.redaction")) try client.applyRedaction(r, e);
    }
    try client.saveWaiting(r);
    try client.saveUnchecked(r);
    if (added != 0) what.timeline = true;
    if (counts[0] != r.push_notification_count or counts[1] != r.push_highlight_count) what.unread = true;
    return added;
}

/// Empties the timeline of `r` but for the messages this client is still
/// sending.
fn dropRemoteEvents(client: *Client, r: *Room) void {
    _ = client;
    var i: usize = 0;
    const items = &r.timeline.items;
    while (i < items.items.len) {
        if (items.items[i].send_state == .remote) {
            _ = items.orderedRemove(i);
        } else i += 1;
    }
    if (items.items.len == 0) r.timeline.clear();
}

/// What became of an event as the client filed it.
const Decrypting = struct {
    clear: Timeline.Clear = .{},
    /// The Megolm session an encrypted event waits for.
    missing_session: ?EncodedKey = null,
    /// Whether the room key came from a device the client did not know,
    /// which `noteUnchecked` notes.
    is_unchecked: bool = false,

    /// What the store keeps of it, valid while the decrypted plaintext
    /// is.
    fn forStore(d: *const Decrypting) Store.Decryption {
        if (d.clear.encryption != .decrypted) return .{};
        return .{ .decrypted = d.clear.plaintext, .sender_device = d.clear.sender_device };
    }
};

/// Why an event sent at `sent_ms` waits for the session that `missing`
/// names.
fn whyMissing(m: *const Machine, missing: Machine.Missing, sent_ms: i64) Timeline.Missing {
    if (missing.has_session) return .unknown_message_index;
    const since = m.account_since_ms orelse return .unknown_session;
    return if (sent_ms < since) .sent_before_device else .unknown_session;
}

/// The timeline's name for why an event will never decrypt.
fn timelineFailure(failure: Machine.Failure) Timeline.Failure {
    return switch (failure) {
        inline else => |tag| @field(Timeline.Failure, @tagName(tag)),
    };
}

/// Starts decrypting `events` of `r` together, which `decryptAt` then
/// takes one at a time, in order.
fn beginBatch(client: *Client, r: *const Room, events: []const Event) void {
    if (client.crypto) |*m| m.beginBatch(r.id, events);
}

/// Decrypts `e`, the encrypted event at `index` of the batch `beginBatch`
/// started. What it decrypted to stays valid until the batch reads its
/// next events. A caller files an event that came in the clear, as most
/// do, without this call, which copies the event.
fn decryptAt(client: *Client, r: *const Room, e: Event, index: usize) !Decrypting {
    std.lang.assert(e.hasCiphertext());
    const m = if (client.crypto) |*m| m else {
        // The event waits for a client that decrypts.
        var d: Decrypting = .{ .clear = .{ .encryption = .missing_session, .missing = .unknown_session } };
        const id = e.encrypted.session_id;
        if (id.len == @sizeOf(EncodedKey)) d.missing_session = id[0..@sizeOf(EncodedKey)].*;
        return d;
    };
    return switch ((try m.decryptAt(&client.store, index)).?) {
        .decrypted => |d| .{ .clear = .{
            .encryption = .decrypted,
            .plaintext = d.plaintext,
            .type = d.type,
            .content = d.content,
            .sender_device = d.sender_device,
        }, .is_unchecked = d.is_unchecked },
        .missing_session => |missing| .{
            .clear = .{ .encryption = .missing_session, .withheld = missing.withheld, .missing = whyMissing(m, missing, e.origin_server_ts) },
            .missing_session = missing.session_id,
        },
        .failed => |failure| failed: {
            log.debug("{s} of {s} does not decrypt: {t}", .{ e.id, r.id, failure });
            break :failed .{ .clear = .{ .encryption = .failed, .failure = timelineFailure(failure) } };
        },
    };
}

/// The relation an event declares in its content, or for an encrypted
/// event that declares none outside, in what it decrypted to.
fn relationOf(client: *Client, e: Event, clear: Timeline.Clear) !Relation {
    // The reader saw whether an encrypted event's content relates.
    const relation = if (e.isEncrypted() and !e.encrypted.has_relation) Relation{} else try client.readRelation(e.content);
    if (relation.kind != .none or clear.encryption != .decrypted) return relation;
    return client.readRelation(clear.content);
}

/// What an event of a page decrypted to, as spans of `plain_bytes`, which
/// grows while the page is read.
const PendingClear = struct {
    encryption: Timeline.Encryption = .none,
    plaintext: Timeline.Span = .{},
    type: Timeline.Span = .{},
    content: Timeline.Span = .{},
    /// Empty when the device is unknown.
    sender_device: Timeline.Span = .{},
    failure: Timeline.Failure = .none,
    withheld: Machine.Withheld = .none,
    missing: Timeline.Missing = .none,
};

/// Keeps what an event of a page decrypted to until the page is read.
fn addPending(client: *Client, clear: Timeline.Clear) !void {
    const gpa = client.gpa;
    var p: PendingClear = .{ .encryption = clear.encryption, .failure = clear.failure, .withheld = clear.withheld, .missing = clear.missing };
    if (clear.encryption == .decrypted) {
        const base = client.plain_bytes.items.len;
        try client.plain_bytes.appendSlice(gpa, clear.plaintext);
        p.plaintext = .{ .start = @intCast(base), .len = @intCast(clear.plaintext.len) };
        p.type = try client.keepField(base, clear.plaintext, clear.type);
        p.content = try client.keepField(base, clear.plaintext, clear.content);
        if (clear.sender_device) |device| {
            const start = client.plain_bytes.items.len;
            try client.plain_bytes.appendSlice(gpa, device);
            p.sender_device = .{ .start = @intCast(start), .len = @intCast(device.len) };
        }
    }
    try client.pending.append(gpa, p);
}

/// The span of `field` in `plain_bytes`: inside the plaintext copied at
/// `base` when it is a slice of `plaintext`, or else a copy of its own.
fn keepField(client: *Client, base: usize, plaintext: []const u8, field: []const u8) !Timeline.Span {
    if (field.len == 0) return .{};
    const p = @intFromPtr(plaintext.ptr);
    const f = @intFromPtr(field.ptr);
    if (f >= p and f + field.len <= p + plaintext.len) return .{ .start = @intCast(base + (f - p)), .len = @intCast(field.len) };
    const start = client.plain_bytes.items.len;
    try client.plain_bytes.appendSlice(client.gpa, field);
    return .{ .start = @intCast(start), .len = @intCast(field.len) };
}

/// Fills `clears` from `pending`, once `plain_bytes` has stopped growing.
fn buildClears(client: *Client) Allocator.Error!void {
    client.clears.clearRetainingCapacity();
    try client.clears.ensureTotalCapacity(client.gpa, client.pending.items.len);
    const b = client.plain_bytes.items;
    for (client.pending.items) |p| client.clears.appendAssumeCapacity(.{
        .encryption = p.encryption,
        .plaintext = p.plaintext.slice(b),
        .type = p.type.slice(b),
        .content = p.content.slice(b),
        .sender_device = if (p.sender_device.len != 0) p.sender_device.slice(b) else null,
        .failure = p.failure,
        .withheld = p.withheld,
        .missing = p.missing,
    });
}

/// The `type` and `content` of a plaintext the store kept, which the client
/// decrypted before from `sender_device`.
fn clearOf(client: *Client, plaintext: []const u8, sender_device: ?[]const u8) Timeline.Clear {
    var clear: Timeline.Clear = .{ .encryption = .decrypted, .plaintext = plaintext, .content = "{}", .sender_device = sender_device };
    var nesting: json.Nesting = .{};
    var r = nesting.reader(plaintext, client.arena.allocator());
    readClear(&r, &clear) catch return .{ .encryption = .failed };
    return clear;
}

fn readClear(r: *json.Reader, clear: *Timeline.Clear) json.Error!void {
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "type")) {
            clear.type = (try r.optionalString()) orelse "";
        } else if (std.mem.eql(u8, key, "content")) {
            clear.content = try r.raw();
        } else try r.skip();
    }
}

fn readRelation(client: *Client, content: []const u8) !Relation {
    // Most events relate to nothing, and a search for the key costs less
    // than a parse.
    if (!mayRelate(content)) return .{};
    var nesting: json.Nesting = .{};
    var r = nesting.reader(content, client.arena.allocator());
    // Content that cannot be read relates to nothing.
    return Relation.read(&r) catch .{};
}

/// Whether `content` has the bytes `m.relates_to`. It looks for the key's
/// `_`, which content seldom has, with `std.mem.findScalarPos`, which
/// compares many bytes at once. `std.mem.find` would fill a table of 256
/// entries for each event before it searched.
fn mayRelate(content: []const u8) bool {
    const key = "m.relates_to";
    const underscore = comptime std.mem.findScalar(u8, key, '_').?;
    var from: usize = underscore;
    while (std.mem.findScalarPos(u8, content, from, '_')) |at| : (from = at + 1) {
        const start = at - underscore;
        if (start + key.len <= content.len and std.mem.eql(u8, content[start..][0..key.len], key)) return true;
    }
    return false;
}

test mayRelate {
    try std.testing.expect(mayRelate("{\"m.relates_to\":{}}"));
    try std.testing.expect(mayRelate("m.relates_to"));
    try std.testing.expect(!mayRelate("{\"body\":\"a_b\",\"m.relates_t\":1}"));
    try std.testing.expect(!mayRelate("_to"));
    try std.testing.expect(!mayRelate(""));
}

/// Removes the content of the event that `redaction` redacts, in memory
/// and in the store.
fn applyRedaction(client: *Client, r: *Room, redaction: Event) !void {
    const gpa = client.gpa;
    const arena = client.arena.allocator();
    const target = (event.redactsId(redaction, arena) catch return) orelse return;
    if (r.timeline.find(target, r.timeline.len())) |index| {
        // The event as the server sent it, and not what it decrypted to,
        // as the store keeps it below. The sync's reader is reading, so
        // these keep their own nesting.
        var nesting: json.Nesting = .{};
        var reader = nesting.reader(r.timeline.get(index).raw, arena);
        const original = Event.read(&reader) catch return;
        client.scratch.clearRetainingCapacity();
        event.writeRedacted(&client.scratch.writer, original, redaction.id, arena) catch |err| switch (err) {
            error.WriteFailed, error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        var redacted_nesting: json.Nesting = .{};
        var redacted_reader = redacted_nesting.reader(client.scratch.written(), arena);
        const redacted = Event.read(&redacted_reader) catch return;
        try r.timeline.redact(gpa, index, redacted);
    }
    if (try client.store.findEvent(r.store_id, target, gpa, &client.stored_json) != null) {
        // The sync's reader is reading, so this one keeps its own nesting.
        var nesting: json.Nesting = .{};
        var reader = nesting.reader(client.stored_json.items, arena);
        const original = Event.read(&reader) catch return;
        client.scratch.clearRetainingCapacity();
        event.writeRedacted(&client.scratch.writer, original, redaction.id, arena) catch |err| switch (err) {
            error.WriteFailed, error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        try client.store.setEventJson(r.store_id, target, client.scratch.written());
    }
}

/// Files a receipt or typing event of `r`.
fn applyEphemeral(client: *Client, r: *Room, e: Event, what: *Changes.What) !void {
    const gpa = client.gpa;
    var nesting: json.Nesting = .{};
    var reader = nesting.reader(e.content, client.arena.allocator());
    if (try reader.peek() != .object_begin) return;
    if (std.mem.eql(u8, e.type, "m.typing")) {
        client.strings.clearRetainingCapacity();
        try reader.beginObject();
        while (try reader.nextKey()) |key| {
            if (!std.mem.eql(u8, key, "user_ids") or try reader.peek() != .array_begin) {
                try reader.skip();
                continue;
            }
            try reader.beginArray();
            while (try reader.hasNextItem()) if (try reader.optionalString()) |u| try client.strings.append(gpa, u);
        }
        if (try r.setTyping(gpa, client.strings.items)) what.typing = true;
    } else if (std.mem.eql(u8, e.type, "m.receipt")) {
        // {"$event": {"m.read": {"@user": {"ts": 1}}}}
        try reader.beginObject();
        while (try reader.nextKey()) |event_id| {
            if (try reader.peek() != .object_begin) {
                try reader.skip();
                continue;
            }
            try reader.beginObject();
            while (try reader.nextKey()) |receipt_type| {
                const is_private = std.mem.eql(u8, receipt_type, "m.read.private");
                if ((!is_private and !std.mem.eql(u8, receipt_type, "m.read")) or try reader.peek() != .object_begin) {
                    try reader.skip();
                    continue;
                }
                try reader.beginObject();
                while (try reader.nextKey()) |user_id| {
                    var ts: i64 = 0;
                    if (try reader.peek() == .object_begin) {
                        try reader.beginObject();
                        while (try reader.nextKey()) |field| {
                            if (std.mem.eql(u8, field, "ts")) ts = try reader.int(i64) else try reader.skip();
                        }
                    } else try reader.skip();
                    if (try r.setReceipt(gpa, user_id, event_id, ts, is_private)) {
                        try client.store.putReceipt(r.store_id, user_id, receipt_type, event_id, ts);
                        what.receipts = true;
                        // The user read the room up to here.
                        if (client.user_id) |me| if (std.mem.eql(u8, me, user_id)) {
                            if (try client.recountPush(r)) what.unread = true;
                        };
                    }
                }
            }
        }
    }
}

// Sending.

pub const SendOptions = struct {
    /// The transaction id to send with, so that a retry of a request whose
    /// answer was lost makes no second event. Null makes a new one.
    transaction_id: ?[]const u8 = null,
};

/// Writes a new transaction id into `buffer`: the time and a counter, which
/// no earlier run of this client used.
pub fn newTransactionId(client: *Client, buffer: []u8) []const u8 {
    client.transaction_counter += 1;
    const now = Io.Clock.real.now(client.io).toMilliseconds();
    return std.mem.print(buffer, "m{d}.{d}", .{ now, client.transaction_counter }) catch unreachable;
}

/// Sends an event of `event_type` with `content`, which is JSON, to `r`.
/// The timeline shows it at once as sending, and as sent when the server
/// accepts it. In an encrypted room the client first shares the room's key
/// with every device of its joined members that lacks it, then sends the
/// event encrypted. Returns the event's id, valid until the next request.
pub fn sendEvent(client: *Client, r: *Room, event_type: []const u8, content: []const u8, options: SendOptions) ![]const u8 {
    const gpa = client.gpa;
    var txn_buffer: [64]u8 = undefined;
    const txn = options.transaction_id orelse client.newTransactionId(&txn_buffer);
    const now = Io.Clock.real.now(client.io).toMilliseconds();
    if (r.timeline.findLocal(txn) == null) {
        try r.timeline.appendLocal(gpa, txn, event_type, client.user_id orelse return error.NotLoggedIn, content, now);
    }
    var sent_type = event_type;
    var sent_content = content;
    if (r.isEncrypted()) {
        client.encryptFor(r, event_type, content) catch |err| {
            if (r.timeline.findLocal(txn)) |i| r.timeline.markFailed(i);
            return err;
        };
        sent_type = "m.room.encrypted";
        sent_content = client.encrypted.written();
    }
    const w = try client.beginUrl("/_matrix/client/v3/rooms/");
    writeSegment(w, r.id) catch return error.OutOfMemory;
    w.writeAll("/send/") catch return error.OutOfMemory;
    writeSegment(w, sent_type) catch return error.OutOfMemory;
    w.writeByte('/') catch return error.OutOfMemory;
    writeSegment(w, txn) catch return error.OutOfMemory;
    client.send(.PUT, sent_content, .token) catch |err| {
        if (r.timeline.findLocal(txn)) |i| r.timeline.markFailed(i);
        return err;
    };
    const event_id = (try client.bodyString("event_id")) orelse return error.BadResponse;
    if (r.timeline.findLocal(txn)) |i| try r.timeline.markSent(gpa, i, event_id);
    return event_id;
}

/// Writes `content` encrypted for `r` into `encrypted`, after sharing the
/// room's key.
fn encryptFor(client: *Client, r: *Room, event_type: []const u8, content: []const u8) !void {
    const m = if (client.crypto) |*m| m else return error.EncryptionUnavailable;
    if (!m.hasAccount()) return error.NotLoggedIn;
    const out = try client.shareRoomKey(m, r);
    client.encrypted.clearRetainingCapacity();
    try m.encryptRoomEvent(&client.store, &client.encrypted.writer, out, event_type, content);
}

/// Makes sure that the room's Megolm session for sending went to every
/// device of its joined and invited members, as the devices' signed keys
/// name them, and returns it. Invited members get it as matrix-rust-sdk
/// gives it to them, so that one who joins reads what was sent while the
/// invite waited, unless the room's history is visible only to the
/// joined. The session changes first when the room's settings or a
/// departed member call for it. A device for which the server holds no
/// one-time key gets the session with a later message.
///
/// Each step keeps what it changed in the store before the request that
/// depends on it: the session before its key goes out, and the Olm
/// sessions before the messages they encrypted.
fn shareRoomKey(client: *Client, m: *Machine, r: *Room) !*Machine.Outbound {
    const gpa = client.gpa;
    const store = &client.store;
    try client.load(r);
    if (!r.has_all_members) try client.fetchMembers(r);
    const settings = r.encryption_settings orelse try client.readEncryptionSettings(r);

    client.user_ids.clearRetainingCapacity();
    var has_invited = false;
    // The joined come first, so that a room with no invite pending costs
    // what it cost before invitees got the key.
    for (r.members.keys(), r.members.values()) |user_id, member| {
        if (member.membership == .join) {
            try client.user_ids.append(gpa, user_id);
        } else if (member.membership == .invite) has_invited = true;
    }
    if (has_invited and try client.isHistoryShared(r)) {
        for (r.members.keys(), r.members.values()) |user_id, member| {
            if (member.membership == .invite) try client.user_ids.append(gpa, user_id);
        }
    }
    // A message after the first in a room finds every member followed and
    // the session current, and opens no transaction for either.
    if (!m.isTracking(client.user_ids.items)) {
        try client.begin();
        errdefer client.rollback();
        try m.trackUsers(store, client.user_ids.items);
        try client.commit();
    }
    client.payload.clearRetainingCapacity();
    if (try m.writeKeysQuery(store, &client.payload.writer, client.user_ids.items) != 0) {
        _ = try client.beginUrl("/_matrix/client/v3/keys/query");
        try client.send(.POST, client.payload.written(), .token);
        try client.begin();
        errdefer client.rollback();
        try m.receiveKeysQuery(store, client.body.written());
        try client.commit();
    }

    client.recipients.clearRetainingCapacity();
    for (client.user_ids.items) |user_id| {
        const user = try m.getUser(store, user_id);
        for (user.devices.items) |*device| try client.recipients.append(gpa, .{ .user_id = user_id, .device = device });
    }
    const out = m.currentOutbound(r.id, settings, client.recipients.items) orelse out: {
        try client.begin();
        errdefer client.rollback();
        const out = try m.outboundSession(store, r.id, settings, client.recipients.items);
        try client.commit();
        break :out out;
    };
    client.unshared.clearRetainingCapacity();
    for (client.recipients.items) |rc| {
        if (!try Machine.isShared(out, rc, &client.stored_json, gpa)) try client.unshared.append(gpa, rc);
    }
    if (client.unshared.items.len == 0) return out;

    client.payload.clearRetainingCapacity();
    if (try m.writeKeysClaim(store, &client.payload.writer, client.unshared.items, .lacking_session) != 0) {
        _ = try client.beginUrl("/_matrix/client/v3/keys/claim");
        try client.send(.POST, client.payload.written(), .token);
        try client.begin();
        errdefer client.rollback();
        try m.receiveKeysClaim(store, client.body.written());
        try client.commit();
    }
    try client.tellNoOlm(m, out);
    client.payload.clearRetainingCapacity();
    {
        try client.begin();
        errdefer client.rollback();
        try m.writeRoomKeyMessages(store, &client.payload.writer, out, client.unshared.items, &client.sent);
        try client.commit();
    }
    if (client.sent.items.len == 0) return out;
    var txn_buffer: [64]u8 = undefined;
    const txn = client.newTransactionId(&txn_buffer);
    const w = try client.beginUrl("/_matrix/client/v3/sendToDevice/m.room.encrypted/");
    writeSegment(w, txn) catch return error.OutOfMemory;
    try client.send(.PUT, client.payload.written(), .token);
    try client.begin();
    errdefer client.rollback();
    try m.markShared(store, out, client.sent.items);
    try client.commit();
    return out;
}

/// Tells each device of `unshared` that the device has no Olm session
/// with, as when the server held no one-time key for it, that it gets no
/// key: `m.room_key.withheld` with `m.no_olm`, once for each device, as
/// other clients send it.
fn tellNoOlm(client: *Client, m: *Machine, out: *const Machine.Outbound) !void {
    const gpa = client.gpa;
    const store = &client.store;
    client.no_olm.clearRetainingCapacity();
    for (client.unshared.items) |rc| {
        if (try m.hasOlmSession(store, rc.device.curve25519)) continue;
        if (try m.hasToldNoOlm(store, rc.device.curve25519)) continue;
        try client.no_olm.append(gpa, rc);
    }
    if (client.no_olm.items.len == 0) return;
    client.payload.clearRetainingCapacity();
    try m.writeNoOlmMessages(&client.payload.writer, out, client.no_olm.items);
    var txn_buffer: [64]u8 = undefined;
    const txn = client.newTransactionId(&txn_buffer);
    const w = try client.beginUrl("/_matrix/client/v3/sendToDevice/m.room_key.withheld/");
    writeSegment(w, txn) catch return error.OutOfMemory;
    try client.send(.PUT, client.payload.written(), .token);
    try client.begin();
    errdefer client.rollback();
    try m.markToldNoOlm(store, client.no_olm.items);
    try client.commit();
}

/// Mends the Olm sessions that a sync found wedged: for each device whose
/// message did not decrypt, at most once an hour, claims a new one-time
/// key, starts a new session, and sends an `m.dummy` over it, so that the
/// other device takes up the new session, as other clients do.
fn unwedge(client: *Client) !void {
    const m = &client.crypto.?;
    const store = &client.store;
    const gpa = client.gpa;
    for (client.wedged.items) |w| gpa.free(w.user_id);
    client.wedged.clearRetainingCapacity();
    try m.takeWedged(store, &client.wedged);
    for (client.wedged.items) |w| {
        client.unwedgeOne(m, w) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => log.warn("could not mend the session with a device of {s}: {t}", .{ w.user_id, err }),
        };
    }
}

fn unwedgeOne(client: *Client, m: *Machine, w: Machine.Wedged) !void {
    const store = &client.store;
    var device = try m.findDevice(store, w.user_id, w.curve25519);
    if (device == null) {
        // The device is new: ask for its keys, which name its id.
        try m.markOutdated(store, w.user_id);
        client.payload.clearRetainingCapacity();
        if (try m.writeKeysQuery(store, &client.payload.writer, &.{w.user_id}) != 0) {
            _ = try client.beginUrl("/_matrix/client/v3/keys/query");
            try client.send(.POST, client.payload.written(), .token);
            try client.begin();
            errdefer client.rollback();
            try m.receiveKeysQuery(store, client.body.written());
            try client.commit();
        }
        device = try m.findDevice(store, w.user_id, w.curve25519);
    }
    const rc: Machine.Recipient = .{ .user_id = w.user_id, .device = device orelse return error.UnknownDevice };
    {
        try client.begin();
        errdefer client.rollback();
        try m.noteUnwedged(store, w.curve25519);
        try client.commit();
    }
    client.payload.clearRetainingCapacity();
    _ = try m.writeKeysClaim(store, &client.payload.writer, &.{rc}, .every);
    _ = try client.beginUrl("/_matrix/client/v3/keys/claim");
    try client.send(.POST, client.payload.written(), .token);
    const sessions_before = try m.countOlmSessions(store, w.curve25519);
    {
        try client.begin();
        errdefer client.rollback();
        try m.receiveKeysClaim(store, client.body.written());
        try client.commit();
    }
    if (try m.countOlmSessions(store, w.curve25519) == sessions_before) return error.NoOneTimeKey;
    client.payload.clearRetainingCapacity();
    {
        try client.begin();
        errdefer client.rollback();
        if (!try m.writeDummyMessage(store, &client.payload.writer, rc)) return error.NoOneTimeKey;
        try client.commit();
    }
    var txn_buffer: [64]u8 = undefined;
    const txn = client.newTransactionId(&txn_buffer);
    const url = try client.beginUrl("/_matrix/client/v3/sendToDevice/m.room.encrypted/");
    writeSegment(url, txn) catch return error.OutOfMemory;
    try client.send(.PUT, client.payload.written(), .token);
}

/// Reads every member of `r` but those who left, which the client must
/// know before it shares the room's key.
fn fetchMembers(client: *Client, r: *Room) !void {
    const gpa = client.gpa;
    const w = try client.beginUrl("/_matrix/client/v3/rooms/");
    writeSegment(w, r.id) catch return error.OutOfMemory;
    w.writeAll("/members?not_membership=leave") catch return error.OutOfMemory;
    try client.send(.GET, null, .token);
    defer _ = client.arena.reset(.retain_capacity);
    client.events.clearRetainingCapacity();
    {
        var reader = client.readBody();
        defer client.json_stack = reader.finish();
        try reader.beginObject();
        while (try reader.nextKey()) |key| {
            if (std.mem.eql(u8, key, "chunk")) try readEvents(gpa, &reader, &client.events) else try reader.skip();
        }
    }
    try client.begin();
    errdefer client.rollback();
    for (client.events.items) |e| {
        const key = e.state_key orelse continue;
        if (!std.mem.eql(u8, e.type, "m.room.member")) continue;
        try client.store.putState(r.store_id, e.type, key, e.raw);
        _ = try client.applyMember(r, key, e.sender, e.content);
    }
    try client.commit();
    r.has_all_members = true;
}

/// Whether the room's history is visible to its invited members, as its
/// `m.room.history_visibility` in the store says: from the invite on, or
/// all of it. Only `joined` hides it from them.
fn isHistoryShared(client: *Client, r: *const Room) !bool {
    defer _ = client.arena.reset(.retain_capacity);
    if (!try client.store.getState(r.store_id, "m.room.history_visibility", "", client.gpa, &client.stored_json)) return true;
    const visibility = json.findString(client.stored_json.items, &.{ "content", "history_visibility" }, client.arena.allocator()) catch return true;
    return !std.mem.eql(u8, visibility orelse return true, "joined");
}

/// Reads how often the room's session changes from its `m.room.encryption`
/// event in the store, and keeps it in the room.
fn readEncryptionSettings(client: *Client, r: *Room) !Machine.RoomSettings {
    defer _ = client.arena.reset(.retain_capacity);
    const arena = client.arena.allocator();
    var settings: Machine.RoomSettings = .{};
    if (try client.store.getState(r.store_id, "m.room.encryption", "", client.gpa, &client.stored_json)) {
        var nesting: json.Nesting = .{};
        var reader = nesting.reader(client.stored_json.items, arena);
        if (Event.read(&reader)) |e| {
            settings = .read(e.content, arena);
        } else |_| {}
    }
    r.encryption_settings = settings;
    return settings;
}

/// Sends a text message.
pub fn sendText(client: *Client, r: *Room, body: []const u8, options: SendOptions) ![]const u8 {
    var content: Io.Writer.Allocating = .init(client.gpa);
    defer content.deinit();
    const w = &content.writer;
    w.writeAll("{\"msgtype\":\"m.text\",\"body\":") catch return error.OutOfMemory;
    json.writeString(w, body) catch return error.OutOfMemory;
    w.writeByte('}') catch return error.OutOfMemory;
    return client.sendEvent(r, "m.room.message", content.written(), options);
}

/// Reacts to `event_id` with `key`, such as an emoji.
pub fn react(client: *Client, r: *Room, event_id: []const u8, key: []const u8) ![]const u8 {
    var content: Io.Writer.Allocating = .init(client.gpa);
    defer content.deinit();
    const w = &content.writer;
    w.writeAll("{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":") catch return error.OutOfMemory;
    json.writeString(w, event_id) catch return error.OutOfMemory;
    w.writeAll(",\"key\":") catch return error.OutOfMemory;
    json.writeString(w, key) catch return error.OutOfMemory;
    w.writeAll("}}") catch return error.OutOfMemory;
    return client.sendEvent(r, "m.reaction", content.written(), .{});
}

/// Redacts `event_id`, with an optional reason. Returns the redaction's
/// id, valid until the next request. The redacted event loses its content
/// when the redaction comes back in a sync.
pub fn redact(client: *Client, r: *Room, event_id: []const u8, reason: ?[]const u8) ![]const u8 {
    var txn_buffer: [64]u8 = undefined;
    const txn = client.newTransactionId(&txn_buffer);
    const w = try client.beginUrl("/_matrix/client/v3/rooms/");
    writeSegment(w, r.id) catch return error.OutOfMemory;
    w.writeAll("/redact/") catch return error.OutOfMemory;
    writeSegment(w, event_id) catch return error.OutOfMemory;
    w.writeByte('/') catch return error.OutOfMemory;
    writeSegment(w, txn) catch return error.OutOfMemory;
    client.payload.clearRetainingCapacity();
    const p = &client.payload.writer;
    if (reason) |text| {
        p.writeAll("{\"reason\":") catch return error.OutOfMemory;
        json.writeString(p, text) catch return error.OutOfMemory;
        p.writeByte('}') catch return error.OutOfMemory;
    } else p.writeAll("{}") catch return error.OutOfMemory;
    try client.send(.PUT, client.payload.written(), .token);
    return (try client.bodyString("event_id")) orelse error.BadResponse;
}

/// Tells the server that the user has read `r` up to `event_id`.
pub fn sendReadReceipt(client: *Client, r: *Room, event_id: []const u8) !void {
    const w = try client.beginUrl("/_matrix/client/v3/rooms/");
    writeSegment(w, r.id) catch return error.OutOfMemory;
    w.writeAll("/receipt/m.read/") catch return error.OutOfMemory;
    writeSegment(w, event_id) catch return error.OutOfMemory;
    try client.send(.POST, "{}", .token);
}

/// Tells the server whether the user types in `r`, which the other members
/// see. The caller says so on each change to the draft and the client
/// decides when to ask: while the user types, it renews the notice once
/// half of `Options.typing_timeout_ms` has passed and sends nothing in
/// between, and it says the user stopped only while a notice it sent has
/// not lapsed. A request that fails changes nothing, so the next call
/// tries again.
pub fn setTyping(client: *Client, r: *Room, is_typing: bool) !void {
    const now = Io.Clock.awake.now(client.io).toMilliseconds();
    const timeout: i64 = client.options.typing_timeout_ms;
    if (is_typing) {
        if (r.typing_notice_until - now > @divTrunc(timeout, 2)) return;
    } else if (r.typing_notice_until <= now) {
        r.typing_notice_until = 0;
        return;
    }
    const user_id = client.user_id orelse return error.NotLoggedIn;
    const w = try client.beginUrl("/_matrix/client/v3/rooms/");
    writeSegment(w, r.id) catch return error.OutOfMemory;
    w.writeAll("/typing/") catch return error.OutOfMemory;
    writeSegment(w, user_id) catch return error.OutOfMemory;
    client.payload.clearRetainingCapacity();
    const p = &client.payload.writer;
    if (is_typing) {
        p.print("{{\"typing\":true,\"timeout\":{d}}}", .{timeout}) catch return error.OutOfMemory;
    } else p.writeAll("{\"typing\":false}") catch return error.OutOfMemory;
    try client.send(.PUT, client.payload.written(), .token);
    r.typing_notice_until = if (is_typing) now + timeout else 0;
}

// Paging back.

pub const Page = struct {
    /// How many events the timeline gained at its start.
    count: usize,
    /// Whether the timeline now starts at the room's creation.
    is_start: bool,
};

/// Adds up to `limit` older events at the start of the timeline of `r`:
/// from the store while it has them, and from the server's `/messages`
/// over a gap, which the store then keeps.
pub fn paginateBack(client: *Client, r: *Room, limit: usize) !Page {
    var page: Page = .{ .count = 0, .is_start = false };
    if (r.chunk == 0) {
        page.is_start = true;
        return page;
    }
    while (page.count < limit) {
        const oldest = oldestPosition(r);
        const from_store = try client.loadFromStore(r, oldest, limit - page.count);
        page.count += from_store;
        if (page.count >= limit) break;
        if (from_store != 0) continue;
        const token = (try client.store.getChunkToken(client.gpa, oldest.chunk)) orelse {
            page.is_start = true;
            break;
        };
        defer client.gpa.free(token);
        const fetched = try client.fetchMessages(r, oldest, token, limit - page.count);
        page.count += fetched.count;
        if (fetched.is_start) {
            page.is_start = true;
            break;
        }
        if (fetched.count == 0 and !fetched.merged) break;
    }
    if (client.crypto != null and client.key_wants.items.len != 0) trust.sendKeyRequests(client) catch |err| log.warn("could not ask for room keys: {t}", .{err});
    return page;
}

/// Where the oldest stored event of the timeline is, or where the next
/// one goes when the timeline holds none.
fn oldestPosition(r: *const Room) Timeline.Position {
    for (r.timeline.items.items) |item| {
        if (item.position.isStored()) return item.position;
    }
    return .{ .chunk = r.chunk, .index = r.next_index };
}

/// Prepends up to `limit` events that the store holds before `oldest` in
/// its chunk. Returns how many.
fn loadFromStore(client: *Client, r: *Room, oldest: Timeline.Position, limit: usize) !usize {
    const gpa = client.gpa;
    defer _ = client.arena.reset(.retain_capacity);
    // The JSON of the loaded events goes into one buffer, and the events
    // point into it once it has stopped growing.
    client.stored_json.clearRetainingCapacity();
    client.loaded.clearRetainingCapacity();
    const Visitor = struct {
        client: *Client,
        pub fn event(v: @This(), row: i64, index: i64, raw: []const u8, decrypted: ?[]const u8, sender_device: ?[]const u8) !void {
            const c = v.client;
            const plaintext = decrypted orelse "";
            const device = sender_device orelse "";
            try c.loaded.append(c.gpa, .{
                .start = c.stored_json.items.len,
                .len = raw.len,
                .plaintext_len = plaintext.len,
                .device_len = device.len,
                .row = row,
                .index = index,
                .is_decrypted = decrypted != null,
            });
            try c.stored_json.appendSlice(c.gpa, raw);
            try c.stored_json.appendSlice(c.gpa, plaintext);
            try c.stored_json.appendSlice(c.gpa, device);
        }
    };
    try client.store.loadEvents(oldest.chunk, oldest.index, limit, Visitor{ .client = client });
    if (client.loaded.items.len == 0) return 0;
    client.events.clearRetainingCapacity();
    client.relations.clearRetainingCapacity();
    client.positions.clearRetainingCapacity();
    client.pending.clearRetainingCapacity();
    client.plain_bytes.clearRetainingCapacity();
    const arena = client.arena.allocator();
    client.batch_events.clearRetainingCapacity();
    for (client.loaded.items) |loaded| {
        const raw = client.stored_json.items[loaded.start..][0..loaded.len];
        var reader: json.Reader = .init(gpa, raw, client.json_stack, arena);
        const read = Event.read(&reader);
        client.json_stack = reader.finish();
        const e = try read;
        try client.events.append(gpa, e);
        try client.positions.append(gpa, .{ .chunk = oldest.chunk, .index = loaded.index });
        // An event the store holds encrypted decrypts now when its session
        // came while its room was not in memory, together with the others.
        if (!loaded.is_decrypted and e.hasCiphertext()) try client.batch_events.append(gpa, e);
    }
    client.beginBatch(r, client.batch_events.items);
    var next: usize = 0;
    // A transaction starts at the first event that decrypts now, which
    // notes its message index.
    var is_writing = false;
    errdefer if (is_writing) client.rollback();
    for (client.loaded.items, client.events.items) |loaded, e| {
        if (loaded.is_decrypted) {
            const plaintext = client.stored_json.items[loaded.start + loaded.len ..][0..loaded.plaintext_len];
            const device = client.stored_json.items[loaded.start + loaded.len + loaded.plaintext_len ..][0..loaded.device_len];
            try client.addPending(client.clearOf(plaintext, if (device.len != 0) device else null));
        } else if (e.hasCiphertext()) {
            if (!is_writing and client.crypto != null) {
                try client.begin();
                is_writing = true;
            }
            const d = try client.decryptAt(r, e, next);
            next += 1;
            if (d.clear.encryption == .decrypted) try client.store.setEventDecrypted(r.store_id, e.id, d.clear.plaintext, d.clear.sender_device);
            if (d.is_unchecked) try client.noteUnchecked(e, loaded.row);
            try client.addPending(d.clear);
        } else try client.addPending(.{});
    }
    if (is_writing) {
        is_writing = false;
        try client.saveUnchecked(r);
        client.commit() catch |err| {
            client.rollback();
            return err;
        };
    }
    try client.buildClears();
    for (client.events.items, client.clears.items) |e, clear| try client.relations.append(gpa, try client.relationOf(e, clear));
    try r.timeline.prepend(gpa, client.events.items, client.relations.items, client.positions.items, client.clears.items);
    return client.events.items.len;
}

/// An event `loadFromStore` read, as a range of `stored_json` that holds
/// its JSON and then what it decrypted to.
const Loaded = struct {
    start: usize,
    len: usize,
    plaintext_len: usize,
    /// The length of the id of the device it came from, after the
    /// plaintext, or 0 when unknown.
    device_len: usize,
    /// Its row in the store.
    row: i64,
    index: i64,
    is_decrypted: bool,
};

const Fetched = struct { count: usize, is_start: bool, merged: bool };

/// Asks the server for up to `limit` events before the chunk's start, keeps
/// them in the store and prepends them.
fn fetchMessages(client: *Client, r: *Room, oldest: Timeline.Position, token: []const u8, limit: usize) !Fetched {
    const gpa = client.gpa;
    const w = try client.beginUrl("/_matrix/client/v3/rooms/");
    writeSegment(w, r.id) catch return error.OutOfMemory;
    w.writeAll("/messages?dir=b&from=") catch return error.OutOfMemory;
    writeQueryValue(w, token) catch return error.OutOfMemory;
    w.print("&limit={d}", .{limit}) catch return error.OutOfMemory;
    if (client.options.lazy_load_members) w.writeAll("&filter=%7B%22lazy_load_members%22%3Atrue%7D") catch return error.OutOfMemory;
    try client.send(.GET, null, .token);

    defer _ = client.arena.reset(.retain_capacity);
    client.events.clearRetainingCapacity();
    client.parser.state.clearRetainingCapacity();
    var end: ?[]const u8 = null;
    {
        var reader = client.readBody();
        defer client.json_stack = reader.finish();
        try reader.beginObject();
        while (try reader.nextKey()) |key| {
            if (std.mem.eql(u8, key, "chunk")) {
                try readEvents(gpa, &reader, &client.events);
            } else if (std.mem.eql(u8, key, "state")) {
                try readEvents(gpa, &reader, &client.parser.state);
            } else if (std.mem.eql(u8, key, "end")) {
                end = try reader.optionalString();
            } else try reader.skip();
        }
    }

    try client.begin();
    errdefer client.rollback();
    var kept: usize = 0;
    var merged = false;
    client.relations.clearRetainingCapacity();
    client.positions.clearRetainingCapacity();
    client.pending.clearRetainingCapacity();
    client.plain_bytes.clearRetainingCapacity();
    // The loop moves each kept event to `kept`, at or before its own index,
    // which the batch has read by then.
    client.beginBatch(r, client.events.items);
    for (client.events.items, 0..) |e, i| {
        if (e.id.len == 0) continue;
        const index = oldest.index - 1 - @as(i64, @intCast(kept));
        const d: Decrypting = if (e.hasCiphertext()) try client.decryptAt(r, e, i) else .{};
        const row = (try client.store.putEvent(r.store_id, oldest.chunk, index, e.id, e.raw, d.forStore())) orelse {
            // The store has this event: the gap is closed. An older chunk
            // that holds it joins this one.
            const found = (try client.store.findEvent(r.store_id, e.id, gpa, null)).?;
            if (found.chunk != oldest.chunk) {
                try client.store.mergeChunks(gpa, found.chunk, oldest.chunk);
                merged = true;
            }
            break;
        };
        if (d.missing_session) |*id| try client.noteWaiting(r, id, row);
        if (d.is_unchecked) try client.noteUnchecked(e, row);
        client.events.items[kept] = e;
        try client.addPending(d.clear);
        try client.positions.append(gpa, .{ .chunk = oldest.chunk, .index = index });
        kept += 1;
    }
    try client.saveWaiting(r);
    try client.saveUnchecked(r);
    const is_start = !merged and end == null;
    if (!merged) try client.store.setChunkToken(oldest.chunk, end);
    for (client.parser.state.items) |e| {
        const key = e.state_key orelse continue;
        if (!std.mem.eql(u8, e.type, "m.room.member")) continue;
        try client.store.addState(r.store_id, e.type, key, e.raw);
        if (r.members.get(key) == null) _ = try client.applyMember(r, key, e.sender, e.content);
    }
    try client.commit();
    try client.buildClears();
    for (client.events.items[0..kept], client.clears.items) |e, clear| try client.relations.append(gpa, try client.relationOf(e, clear));
    try r.timeline.prepend(gpa, client.events.items[0..kept], client.relations.items, client.positions.items, client.clears.items);
    // The events point into the body until the timeline has copied them.
    client.releaseBody();
    return .{ .count = kept, .is_start = is_start, .merged = merged };
}

fn readEvents(gpa: Allocator, reader: *json.Reader, list: *std.ArrayList(Event)) !void {
    if (try reader.peek() != .array_begin) return reader.skip();
    try reader.beginArray();
    while (try reader.nextItem()) |item| {
        if (item != .object_begin) {
            try reader.skip();
            continue;
        }
        try list.append(gpa, try Event.read(reader));
    }
}

// Push rules.

/// The user's push rules: those of `m.push_rules` over the default rules,
/// read the first time they are asked for after they changed. The pointer
/// is valid until the next sync.
pub fn pushRules(client: *Client) !*push.Ruleset {
    if (client.push_rules) |*rules| return rules;
    const user_id = client.user_id orelse return error.NotLoggedIn;
    client.push_rules = try .parse(client.gpa, client.account_data.get("m.push_rules"), user_id);
    return &client.push_rules.?;
}

fn dropPushRules(client: *Client) void {
    if (client.push_rules) |*rules| rules.deinit();
    client.push_rules = null;
}

/// Takes the rules of a new `m.push_rules`. Rooms that came before the
/// rules in this sync were evaluated by the rules the client had, and are
/// evaluated again only when the new ones decide differently. A first
/// sync that puts its rooms before its account data, as a server that
/// writes ruma's response does, evaluates by the default rules, and the
/// rules that come are the defaults for a user who changed none, whether
/// the server sends none of them or all.
fn replacePushRules(client: *Client, content: []const u8) !void {
    const old = if (client.push_rules) |*rules| rules else return;
    const user_id = client.user_id orelse return client.dropPushRules();
    var new: push.Ruleset = try .parse(client.gpa, content, user_id);
    if (old.eql(&new)) {
        // The old ones keep what they learnt of each event type.
        new.deinit();
        return;
    }
    old.deinit();
    client.push_rules = new;
    if (client.has_evaluated) client.must_reevaluate = true;
}

/// What the push rules ask of a room while its events are evaluated: the
/// user's name in it and its member count, as matrix-rust-sdk takes them,
/// and its power levels, which `getPowerLevels` reads only when a rule
/// asks, as only a mention of the whole room does, and the room keeps.
const PushContext = struct {
    client: *Client,
    room: *Room,
    room_id: []const u8,
    user_id: []const u8,
    display_name: []const u8,
    member_count: u64,

    fn init(client: *Client, r: *Room) ?PushContext {
        const user_id = client.user_id orelse return null;
        const member = r.members.get(user_id);
        const name = if (member) |m| m.display_name orelse push.localpart(user_id) else push.localpart(user_id);
        return .{
            .client = client,
            .room = r,
            .room_id = r.id,
            .user_id = user_id,
            .display_name = name,
            .member_count = @as(u64, r.joined_member_count) + r.invited_member_count,
        };
    }

    pub fn allowsNotification(context: *PushContext, sender: []const u8, key: []const u8) bool {
        const levels = context.client.getPowerLevels(context.room) catch return false;
        return levels.allows(sender, .{ .notify = key });
    }
};

/// The context the push rules evaluate the events of `r` in, for a caller
/// that evaluates events itself with `Ruleset.evaluate`. Its power levels
/// are the room's, from `getPowerLevels`, and stay valid until a sync
/// brings new ones.
pub fn pushContext(client: *Client, r: *Room) !?push.Context {
    const context = PushContext.init(client, r) orelse return null;
    return .{
        .room_id = context.room_id,
        .user_id = context.user_id,
        .display_name = context.display_name,
        .member_count = context.member_count,
        .power_levels = try client.getPowerLevels(r),
    };
}

/// Evaluates `e`, which the sync just appended to the timeline of `r`, with
/// `content`, what the parser noted of its content, or what it decrypted
/// to, and counts it.
fn evaluateNew(client: *Client, r: *Room, context: *?PushContext, e: Event, content: push.Content, clear: Timeline.Clear) !void {
    const me = client.user_id orelse return;
    if (context.* == null) context.* = PushContext.init(client, r) orelse return;
    client.has_evaluated = true;
    const rules = try client.pushRules();
    const view: push.Event = .{
        .type = if (clear.encryption == .decrypted) clear.type else e.type,
        .sender = e.sender,
        .state_key = e.state_key,
        .content = if (clear.encryption == .decrypted) .readFrom(clear.content, client.arena.allocator()) else content,
        .raw = e.raw,
    };
    const actions = rules.evaluate(&view, &context.*.?);
    try r.timeline.setPush(client.gpa, r.timeline.len() - 1, actions);
    if (std.mem.eql(u8, e.sender, me)) {
        // The user's own event marks what came before it as read.
        r.push_notification_count = 0;
        r.push_highlight_count = 0;
        return;
    }
    if (actions.notify) r.push_notification_count += 1;
    if (actions.highlight) r.push_highlight_count += 1;
}

/// Evaluates the event at `index` of the timeline of `r` from what the
/// timeline holds of it, and records what the rules decided.
fn evaluateAt(client: *Client, r: *Room, context: ?*PushContext, index: usize) !void {
    var own: PushContext = undefined;
    const ctx = context orelse blk: {
        own = PushContext.init(client, r) orelse return;
        break :blk &own;
    };
    const rules = try client.pushRules();
    const entry = r.timeline.get(index);
    const view: push.Event = .{
        .type = entry.type,
        .sender = entry.sender,
        .state_key = entry.state_key,
        .content = .readFrom(entry.content, client.arena.allocator()),
        .raw = entry.raw,
    };
    try r.timeline.setPush(client.gpa, index, rules.evaluate(&view, ctx));
}

/// What the push rules decide for the event at `index` of the timeline of
/// `r`. The sync decided for each event it brought; an event read back
/// from the store or paged back is evaluated now, once. The sound is valid
/// until the timeline next changes.
pub fn pushActions(client: *Client, r: *Room, index: usize) !push.Actions {
    if (r.timeline.get(index).push) |actions| return actions;
    defer _ = client.arena.reset(.retain_capacity);
    try client.evaluateAt(r, null, index);
    return r.timeline.get(index).push orelse .{};
}

/// Counts again the events of `r` that notify and highlight after the
/// newest one the user read: their latest read receipt's, or their own
/// latest event. Returns whether the counts changed. When the timeline
/// holds neither, the counts stay as they are.
fn recountPush(client: *Client, r: *Room) !bool {
    const me = client.user_id orelse return false;
    const items = r.timeline.items.items;
    const b = r.timeline.bytes.items;
    const read_id = if (r.receipts.get(me)) |receipt| receipt.event_id else "";
    var start = items.len;
    while (start > 0) {
        const item = items[start - 1];
        if (std.mem.eql(u8, item.sender.slice(b), me)) break;
        if (read_id.len != 0 and std.mem.eql(u8, item.id.slice(b), read_id)) break;
        start -= 1;
    } else return false;
    var context = PushContext.init(client, r) orelse return false;
    var notifications: u32 = 0;
    var highlights: u32 = 0;
    for (start..r.timeline.items.items.len) |i| {
        if (!r.timeline.items.items[i].flags.is_evaluated) try client.evaluateAt(r, &context, i);
        const flags = r.timeline.items.items[i].flags;
        if (flags.notifies) notifications += 1;
        if (flags.highlights) highlights += 1;
    }
    if (notifications == r.push_notification_count and highlights == r.push_highlight_count) return false;
    r.push_notification_count = notifications;
    r.push_highlight_count = highlights;
    return true;
}

/// Evaluates again the events this sync brought, by rules that changed
/// after the sync filed their rooms.
fn reevaluateSync(client: *Client) !void {
    for (client.changes.rooms.items) |change| {
        const r = change.room;
        var context = PushContext.init(client, r) orelse return;
        const items = r.timeline.items.items;
        var remaining = change.new_events;
        var i = items.len;
        while (i > 0 and remaining > 0) {
            i -= 1;
            if (items[i].send_state != .remote) continue;
            try client.evaluateAt(r, &context, i);
            remaining -= 1;
        }
        if (try client.recountPush(r)) try client.writeRoom(r, null);
    }
}

/// Where `setPushRule` puts a new rule among the user's rules of its kind.
pub const PushRulePlace = struct {
    /// The id of the rule it goes before, or after, or null for the
    /// place the server picks, which is first.
    before: ?[]const u8 = null,
    after: ?[]const u8 = null,
};

/// Adds or replaces the user's rule of `kind` with `rule_id`. `rule` is
/// the rule's JSON without its id: `actions`, and `conditions` for an
/// override or underride rule or `pattern` for a content rule. The next
/// sync brings the rules as the server keeps them.
pub fn setPushRule(client: *Client, kind: push.Ruleset.Kind, rule_id: []const u8, rule: []const u8, place: PushRulePlace) !void {
    const w = try client.beginPushRuleUrl(kind, rule_id, null);
    if (place.before) |id| {
        w.writeAll("?before=") catch return error.OutOfMemory;
        writeQueryValue(w, id) catch return error.OutOfMemory;
    } else if (place.after) |id| {
        w.writeAll("?after=") catch return error.OutOfMemory;
        writeQueryValue(w, id) catch return error.OutOfMemory;
    }
    try client.send(.PUT, rule, .token);
}

/// Removes the user's rule of `kind` with `rule_id`. A default rule
/// cannot be removed, only turned off.
pub fn deletePushRule(client: *Client, kind: push.Ruleset.Kind, rule_id: []const u8) !void {
    _ = try client.beginPushRuleUrl(kind, rule_id, null);
    try client.send(.DELETE, null, .token);
}

/// Turns the rule of `kind` with `rule_id` on or off.
pub fn setPushRuleEnabled(client: *Client, kind: push.Ruleset.Kind, rule_id: []const u8, is_enabled: bool) !void {
    _ = try client.beginPushRuleUrl(kind, rule_id, "/enabled");
    try client.send(.PUT, if (is_enabled) "{\"enabled\":true}" else "{\"enabled\":false}", .token);
}

/// Sets the actions of the rule of `kind` with `rule_id`, as a JSON array
/// such as `["notify",{"set_tweak":"sound","value":"default"}]`.
pub fn setPushRuleActions(client: *Client, kind: push.Ruleset.Kind, rule_id: []const u8, actions: []const u8) !void {
    _ = try client.beginPushRuleUrl(kind, rule_id, "/actions");
    client.payload.clearRetainingCapacity();
    client.payload.writer.print("{{\"actions\":{s}}}", .{actions}) catch return error.OutOfMemory;
    try client.send(.PUT, client.payload.written(), .token);
}

fn beginPushRuleUrl(client: *Client, kind: push.Ruleset.Kind, rule_id: []const u8, suffix: ?[]const u8) !*Io.Writer {
    const w = try client.beginUrl("/_matrix/client/v3/pushrules/global/");
    w.writeAll(@tagName(kind)) catch return error.OutOfMemory;
    w.writeByte('/') catch return error.OutOfMemory;
    writeSegment(w, rule_id) catch return error.OutOfMemory;
    if (suffix) |s| w.writeAll(s) catch return error.OutOfMemory;
    return w;
}

// Media.

/// A file from the media repository, as a download delivered it.
pub const Media = struct {
    /// The type the server gave the file, valid until the next request.
    content_type: []const u8,
    size: u64,
    /// Whether the cache on disk served it, with no request.
    is_cached: bool = false,
};

pub const ThumbnailOptions = struct {
    width: u32,
    height: u32,
    method: Method = .scale,
    /// Whether the server may send an animated thumbnail of a picture that
    /// moves.
    animated: bool = false,

    pub const Method = enum { scale, crop };
};

/// What the media repository allows, from its `/config`.
pub const MediaConfig = struct {
    /// The largest upload, in bytes, or null when the server sets none.
    upload_size: ?u64 = null,
};

/// Downloads the file at the `mxc://` URI `uri` into `w`, through the
/// cache: a file the cache holds comes from disk, and one it does not is
/// kept there after it arrives. The bytes stream through, so a large file
/// never sits whole in memory. `w` is not flushed.
pub fn download(client: *Client, uri: []const u8, w: *Io.Writer) !Media {
    return client.getMedia(uri, null, .{ .plain = w });
}

/// Downloads a thumbnail of the file at `uri` into `w`, through the cache,
/// which keeps each size and method apart.
pub fn downloadThumbnail(client: *Client, uri: []const u8, options: ThumbnailOptions, w: *Io.Writer) !Media {
    return client.getMedia(uri, options, .{ .plain = w });
}

/// Downloads the encrypted attachment `file` and writes what it decrypts
/// to into `w`. The SHA-256 of the whole ciphertext is checked before a
/// byte is decrypted: one that is not the hash `file` gives fails with
/// `error.HashMismatch`, and nothing is written. The ciphertext waits on
/// disk for the check, in the cache, and in the working directory when the
/// client has no cache.
pub fn downloadEncrypted(client: *Client, file: *const media.EncryptedFile, w: *Io.Writer) !Media {
    return client.getMedia(file.url, null, .{ .encrypted = .{ .file = file, .w = w } });
}

/// What a message's file or its thumbnail is, as its content names it.
const EventMedia = union(enum) {
    url: []const u8,
    file: media.EncryptedFile,
};

/// Downloads the file of the message at `index` of the timeline of `r`
/// into `w`, decrypting an encrypted attachment. With `thumbnail`, it
/// downloads the thumbnail the message names, or for a file in the clear
/// that names none, one of that size that the server makes. A message with
/// no file fails with `error.NotFound`. The type of an encrypted file is
/// the one its message gives, since the server holds only ciphertext.
pub fn downloadEventMedia(client: *Client, r: *const Room, index: usize, thumbnail: ?ThumbnailOptions, w: *Io.Writer) !Media {
    if (index >= r.timeline.len()) return error.NotFound;
    defer _ = client.arena.reset(.retain_capacity);
    const content = r.timeline.get(index).content;
    const found = readEventMedia(content, client.arena.allocator()) catch return error.BadResponse;
    if (thumbnail != null) if (found.thumbnail) |t| switch (t) {
        .url => |url| return client.download(url, w),
        .file => |*file| return client.typed(try client.downloadEncrypted(file, w), found.thumbnail_type),
    };
    return switch (found.file orelse return error.NotFound) {
        .url => |url| if (thumbnail) |t| client.downloadThumbnail(url, t, w) else client.download(url, w),
        // The server cannot make a thumbnail of a file it cannot read.
        .file => |*file| if (thumbnail != null) error.NotFound else client.typed(try client.downloadEncrypted(file, w), found.content_type),
    };
}

/// `got` with the type `content_type`, when a message gives one.
fn typed(client: *Client, got: Media, content_type: ?[]const u8) Media {
    var m = got;
    if (content_type) |t| m.content_type = client.keepContentType(t);
    return m;
}

const FoundMedia = struct {
    file: ?EventMedia = null,
    thumbnail: ?EventMedia = null,
    /// `info.mimetype` and `info.thumbnail_info.mimetype`.
    content_type: ?[]const u8 = null,
    thumbnail_type: ?[]const u8 = null,
};

fn readEventMedia(content: []const u8, arena: Allocator) !FoundMedia {
    var found: FoundMedia = .{};
    var nesting: json.Nesting = .{};
    var r = nesting.reader(content, arena);
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "url")) {
            const url = try r.optionalString();
            // An encrypted file outranks a URL beside it, which a server
            // could have added.
            if (url != null and (found.file == null or found.file.? != .file)) found.file = .{ .url = url.? };
        } else if (std.mem.eql(u8, key, "file")) {
            found.file = .{ .file = try media.EncryptedFile.read(&r) };
        } else if (std.mem.eql(u8, key, "info") and try r.peek() == .object_begin) {
            try r.beginObject();
            while (try r.nextKey()) |info_key| {
                if (std.mem.eql(u8, info_key, "thumbnail_url")) {
                    const url = try r.optionalString();
                    if (url != null and (found.thumbnail == null or found.thumbnail.? != .file)) found.thumbnail = .{ .url = url.? };
                } else if (std.mem.eql(u8, info_key, "thumbnail_file")) {
                    found.thumbnail = .{ .file = try media.EncryptedFile.read(&r) };
                } else if (std.mem.eql(u8, info_key, "mimetype")) {
                    found.content_type = try r.optionalString();
                } else if (std.mem.eql(u8, info_key, "thumbnail_info") and try r.peek() == .object_begin) {
                    try r.beginObject();
                    while (try r.nextKey()) |thumbnail_key| {
                        if (std.mem.eql(u8, thumbnail_key, "mimetype")) found.thumbnail_type = try r.optionalString() else try r.skip();
                    }
                } else try r.skip();
            }
        } else try r.skip();
    }
    return found;
}

/// Where a download goes: to the caller as it is, or decrypted after its
/// hash is checked.
const Sink = union(enum) {
    plain: *Io.Writer,
    encrypted: struct { file: *const media.EncryptedFile, w: *Io.Writer },
};

const media_buffer_len = 16 * 1024;

fn getMedia(client: *Client, uri: []const u8, thumbnail: ?ThumbnailOptions, sink: Sink) !Media {
    const server, const media_id = try parseMxc(uri);
    const cache = &client.media_cache;
    var key_buffer: [512]u8 = undefined;
    const key: []const u8 = (if (thumbnail) |t|
        std.mem.print(&key_buffer, "thumbnail {d}x{d} {t} {} {s}", .{ t.width, t.height, t.method, t.animated, uri })
    else
        std.mem.print(&key_buffer, "download {s}", .{uri})) catch "";
    const name = media.Cache.nameOf(key);
    // A key too long to write is never kept.
    const may_keep = key.len != 0 and cache.isEnabled();
    var file_buffer: [media_buffer_len]u8 = undefined;

    if (may_keep) {
        const opened = cache.open(&name, &file_buffer) catch |err| blk: {
            log.warn("cannot read the media cache: {t}", .{err});
            break :blk null;
        };
        if (opened) |found| {
            var hit = found;
            defer hit.close();
            const content_type = client.keepContentType(hit.contentType());
            try deliver(&hit.reader, hit.header_len, hit.size, sink, false);
            return .{ .content_type = content_type, .size = hit.size, .is_cached = true };
        }
    }

    client.timed.has_timed_out = false;
    var request: std.http.Client.Request = undefined;
    var response = client.openMedia(&request, server, media_id, thumbnail) catch |err| return client.failOrTimeout(err);
    defer request.deinit();
    const content_type = client.keepContentType(response.head.content_type orelse "application/octet-stream");
    var transfer: [64]u8 = undefined;
    const body = response.reader(&transfer);
    const fits = if (response.head.content_length) |n| n + media.Cache.magic.len + 1 + content_type.len <= cache.max_bytes else true;
    if (sink == .plain and !(may_keep and fits)) {
        const size = body.streamRemaining(sink.plain) catch |err| switch (err) {
            error.ReadFailed => return client.failOrTimeout(bodyFailure(&response)),
            error.WriteFailed => return error.WriteFailed,
        };
        return .{ .content_type = content_type, .size = size };
    }

    // The file goes to disk first: to be kept, and for an encrypted one,
    // to wait there while its hash is checked.
    var pending: media.Cache.Pending = undefined;
    var write_buffer: [media_buffer_len]u8 = undefined;
    try cache.begin(&pending, name, content_type, &write_buffer);
    var is_done = false;
    defer if (!is_done) cache.abandon(&pending);
    const file_writer = &pending.writer.interface;
    switch (sink) {
        .plain => _ = body.streamRemaining(file_writer) catch |err| switch (err) {
            error.ReadFailed => return client.failOrTimeout(bodyFailure(&response)),
            error.WriteFailed => return pending.writer.err.?,
        },
        .encrypted => |e| {
            // The network's reader needs a writer with a buffer.
            var hash_buffer: [4096]u8 = undefined;
            var hashed: Io.Writer.Hashed(Sha256) = .initHasher(file_writer, .init(.{}), &hash_buffer);
            _ = body.streamRemaining(&hashed.writer) catch |err| switch (err) {
                error.ReadFailed => return client.failOrTimeout(bodyFailure(&response)),
                error.WriteFailed => return pending.writer.err.?,
            };
            try hashed.writer.flush();
            if (!e.file.isHash(hashed.hasher.finalResult())) return error.HashMismatch;
        },
    }
    try file_writer.flush();
    const size = pending.size();
    var reader = try pending.reader(client.io, &file_buffer);
    try deliver(&reader, pending.header_len, size, sink, true);
    if (may_keep) {
        is_done = true;
        _ = cache.commit(&pending) catch |err| log.warn("cannot keep {s} in the media cache: {t}", .{ uri, err });
    }
    return .{ .content_type = content_type, .size = size };
}

/// Writes the `size` bytes `r` holds after `start` to the sink: as they
/// are, or for an encrypted file, decrypted, after a first pass that checks
/// their hash unless `is_checked`. The size is known, so that a caller's
/// buffer of exactly that size is enough.
fn deliver(r: *Io.File.Reader, start: u64, size: u64, sink: Sink, is_checked: bool) !void {
    switch (sink) {
        .plain => |w| try streamFile(r, w, size),
        .encrypted => |e| {
            if (!is_checked) {
                var hash_buffer: [4096]u8 = undefined;
                var hashing: Io.Writer.Hashing(Sha256) = .initHasher(.init(.{}), &hash_buffer);
                try streamFile(r, &hashing.writer, size);
                hashing.writer.flush() catch unreachable; // Hashing never fails.
                if (!e.file.isHash(hashing.hasher.finalResult())) return error.HashMismatch;
                try r.seekTo(start);
            }
            var cipher_buffer: [4096]u8 = undefined;
            var cipher: media.attachment.Cipher = .init(e.w, e.file.key, &cipher_buffer);
            try streamFile(r, &cipher.writer, size);
            try cipher.writer.flush();
        },
    }
}

fn streamFile(r: *Io.File.Reader, w: *Io.Writer, size: u64) !void {
    r.interface.streamExact64(w, size) catch |err| switch (err) {
        error.ReadFailed => return r.err.?,
        error.WriteFailed => return error.WriteFailed,
        // The file is shorter than its size said: another process cut it.
        error.EndOfStream => return error.EndOfStream,
    };
}

/// Copies `content_type` into the client, cut to fit, where it stays until
/// the next request.
fn keepContentType(client: *Client, content_type: []const u8) []const u8 {
    const n = @min(content_type.len, client.content_type.len);
    @memcpy(client.content_type[0..n], content_type[0..n]);
    return client.content_type[0..n];
}

/// Asks for a file or a thumbnail through the authenticated media API, or
/// through the old one when the server lacks it, and returns the response
/// of a success, whose request the caller ends. A server that answers the
/// new route with 404 and `M_UNRECOGNIZED` lacks it, which the client
/// remembers.
fn openMedia(client: *Client, request: *std.http.Client.Request, server: []const u8, media_id: []const u8, thumbnail: ?ThumbnailOptions) !std.http.Client.Response {
    var is_again = false;
    while (true) {
        const is_legacy = client.has_legacy_media;
        const w = try client.beginUrl(if (is_legacy) "/_matrix/media/v3/" else "/_matrix/client/v1/media/");
        w.writeAll(if (thumbnail != null) "thumbnail/" else "download/") catch return error.OutOfMemory;
        writeSegment(w, server) catch return error.OutOfMemory;
        w.writeByte('/') catch return error.OutOfMemory;
        writeSegment(w, media_id) catch return error.OutOfMemory;
        if (thumbnail) |t| {
            w.print("?width={d}&height={d}&method={t}", .{ t.width, t.height, t.method }) catch return error.OutOfMemory;
            if (t.animated) w.writeAll("&animated=true") catch return error.OutOfMemory;
        }
        const uri = std.Uri.parse(client.url.written()) catch return error.InvalidUrl;
        try client.dropEndedConnections();
        const is_kept = client.http.connection_pool.free_len != 0;
        request.* = try client.http.request(.GET, uri, .{
            .headers = .{
                // The old routes take no access token.
                .authorization = if (is_legacy) .omit else .{ .override = client.authorization orelse return error.NotLoggedIn },
                // The bytes as the server keeps them, which the hash of an
                // encrypted file is of.
                .accept_encoding = .omit,
            },
        });
        var lost: Lost = .no;
        var response = openHead(request, &client.redirect_buffer, &lost) catch |err| {
            // The connection may hold the request in part, as in `exchange`.
            if (request.connection) |connection| connection.closing = true;
            request.deinit();
            if (is_again or !is_kept or !lost.allowsAgain(.GET, client.url.written())) return err;
            log.debug("the server ended a kept connection before it answered: {t}; asking again on a new one", .{err});
            is_again = true;
            try client.dropKeptConnections();
            continue;
        };
        if (response.head.status.class() == .success) return response;
        errdefer request.deinit();
        const status = @backingInt(response.head.status);
        client.body.clearRetainingCapacity();
        var transfer: [64]u8 = undefined;
        _ = response.reader(&transfer).streamRemaining(&client.body.writer) catch {};
        const err = client.fail(status, client.body.written());
        if (!is_legacy and status == 404 and std.mem.eql(u8, client.diagnostics.getErrcode(), "M_UNRECOGNIZED")) {
            client.has_legacy_media = true;
            request.deinit();
            continue;
        }
        return err;
    }
}

fn openHead(request: *std.http.Client.Request, redirect_buffer: []u8, lost: *Lost) !std.http.Client.Response {
    request.sendBodiless() catch |err| {
        lost.* = .ofSend(request.connection.?);
        return err;
    };
    return request.receiveHead(redirect_buffer) catch |err| {
        if (request.connection) |connection| lost.* = .ofHead(connection, err);
        return err;
    };
}

/// Reads what the media repository allows.
pub fn mediaConfig(client: *Client) !MediaConfig {
    _ = try client.beginUrl(if (client.has_legacy_media) "/_matrix/media/v3/config" else "/_matrix/client/v1/media/config");
    client.send(.GET, null, .token) catch |err| switch (err) {
        error.BadResponse, error.NotFound => if (!client.has_legacy_media and std.mem.eql(u8, client.diagnostics.getErrcode(), "M_UNRECOGNIZED")) {
            client.has_legacy_media = true;
            return client.mediaConfig();
        } else return err,
        else => |e| return e,
    };
    var r = client.readBody();
    defer client.json_stack = r.finish();
    var config: MediaConfig = .{};
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "m.upload.size")) config.upload_size = try r.optionalInt(u64) else try r.skip();
    }
    return config;
}

pub const UploadOptions = struct {
    content_type: []const u8 = "application/octet-stream",
    /// The file's name, which the server keeps with it.
    filename: ?[]const u8 = null,
};

/// Uploads `size` bytes from `reader` to the media repository as they come,
/// and returns the file's `mxc://` URI, valid until the next request. A
/// reader that ends early fails with `error.EndOfStream`.
pub fn upload(client: *Client, reader: *Io.Reader, size: u64, options: UploadOptions) ![]const u8 {
    return client.uploadContext(reader, size, options, NoProgress{});
}

/// As `upload`, and tells `context` how far the upload went. `context`
/// must have a method `progress`, which takes the bytes sent so far and
/// `size`, both `u64`. It hears of bytes as they leave for the server,
/// once this process handed them to the system, not as `reader` gives
/// them: what the body's and the connection's buffers hold is not yet
/// sent. It is called on this thread each time the count grows, the last
/// time with `size` once the whole body left, before the server answers.
pub fn uploadContext(client: *Client, reader: *Io.Reader, size: u64, options: UploadOptions, context: anytype) ![]const u8 {
    return client.postMedia(reader, size, options, null, Progress(@TypeOf(context)){ .context = context, .total = size });
}

/// Encrypts `size` bytes from `reader` with a new key as it uploads them,
/// and returns the `EncryptedFile` that an event carries, whose URL is
/// valid until the next request. The server sees no name and no type.
pub fn uploadEncrypted(client: *Client, reader: *Io.Reader, size: u64) !media.EncryptedFile {
    return client.uploadEncryptedContext(reader, size, NoProgress{});
}

/// As `uploadEncrypted`, and tells `context` how far the upload went, as
/// `uploadContext` does.
pub fn uploadEncryptedContext(client: *Client, reader: *Io.Reader, size: u64, context: anytype) !media.EncryptedFile {
    return client.postEncrypted(reader, size, Progress(@TypeOf(context)){ .context = context, .total = size });
}

fn postEncrypted(client: *Client, reader: *Io.Reader, size: u64, progress: anytype) !media.EncryptedFile {
    const key: media.attachment.Key = .generate(client.io);
    var hash: [Sha256.digest_length]u8 = undefined;
    const url = try client.postMedia(reader, size, .{}, .{ .key = key, .hash = &hash }, progress);
    return .{ .url = url, .key = key, .sha256 = hash };
}

/// Tells a caller's `context` of the bytes sent of one upload in a send
/// that may make more: `before` bytes went up in the uploads before this
/// one, of `total` in all.
fn Progress(comptime Context: type) type {
    return struct {
        context: Context,
        before: u64 = 0,
        total: u64,

        fn sent(p: @This(), n: u64) void {
            p.context.progress(p.before + n, p.total);
        }
    };
}

/// The context of an upload that tells no one how far it went.
const NoProgress = struct {
    fn progress(_: NoProgress, _: u64, _: u64) void {}
};

const UploadEncryption = struct {
    key: media.attachment.Key,
    /// Where the hash of the ciphertext goes.
    hash: *[Sha256.digest_length]u8,
};

fn postMedia(client: *Client, reader: *Io.Reader, size: u64, options: UploadOptions, encryption: ?UploadEncryption, progress: anytype) ![]const u8 {
    client.timed.has_timed_out = false;
    try client.dropEndedConnections();
    return client.requestUpload(reader, size, options, encryption, progress) catch |err| return client.failOrTimeout(err);
}

fn requestUpload(client: *Client, reader: *Io.Reader, size: u64, options: UploadOptions, encryption: ?UploadEncryption, progress: anytype) ![]const u8 {
    const w = try client.beginUrl("/_matrix/media/v3/upload");
    if (options.filename) |f| {
        w.writeAll("?filename=") catch return error.OutOfMemory;
        writeQueryValue(w, f) catch return error.OutOfMemory;
    }
    const uri = std.Uri.parse(client.url.written()) catch return error.InvalidUrl;
    var request = try client.http.request(.POST, uri, .{
        .redirect_behavior = .unhandled,
        .headers = .{
            .authorization = .{ .override = client.authorization orelse return error.NotLoggedIn },
            .content_type = .{ .override = options.content_type },
            .accept_encoding = .omit,
        },
    });
    defer request.deinit();
    var is_whole = false;
    // This runs before `deinit`: a connection that failed in the middle of
    // the upload holds part of it, as in `exchange`.
    defer if (!is_whole) if (request.connection) |connection| {
        connection.closing = true;
    };
    sendAtOnce(request.connection.?);
    request.transfer_encoding = .{ .content_length = size };
    var send_buffer: [media_buffer_len]u8 = undefined;
    var body = try request.sendBodyUnflushed(&send_buffer);
    var sending: Sending = .{ .body = &body, .connection = request.connection.?, .size = size };
    if (encryption) |e| {
        var hashed: Io.Writer.Hashed(Sha256) = .initHasher(&body.writer, .init(.{}), &.{});
        var cipher_buffer: [4096]u8 = undefined;
        var cipher: media.attachment.Cipher = .init(&hashed.writer, e.key, &cipher_buffer);
        try streamUpload(reader, &cipher.writer, &sending, progress);
        try cipher.writer.flush();
        e.hash.* = hashed.hasher.finalResult();
    } else try streamUpload(reader, &body.writer, &sending, progress);
    try body.end();
    try request.connection.?.flush();
    if (sending.told != size) progress.sent(size);
    var response = try request.receiveHead(&.{});
    client.body.clearRetainingCapacity();
    var transfer: [64]u8 = undefined;
    _ = response.reader(&transfer).streamRemaining(&client.body.writer) catch |err| switch (err) {
        error.ReadFailed => return bodyFailure(&response),
        error.WriteFailed => return error.OutOfMemory,
    };
    is_whole = true;
    if (response.head.status.class() != .success) return client.fail(@backingInt(response.head.status), client.body.written());
    return (try client.bodyString("content_uri")) orelse error.BadResponse;
}

/// Has the connection send each piece of an upload as soon as it is
/// written, with `TCP_NODELAY`, set as `std.Io.Threaded` sets a socket's
/// options. An upload writes a long body after its head, and its last
/// piece is shorter than a segment, which the kernel otherwise holds until
/// the server acknowledges the piece before; a server that delays its
/// acknowledgement holds the upload 40 ms more. `std.Io` offers no such
/// option, so this goes to the socket through `std.posix`. A system that
/// refuses it leaves the upload as it was.
fn sendAtOnce(connection: *std.http.Client.Connection) void {
    if (@import("builtin").os.tag == .windows) return;
    const one: u32 = 1;
    std.posix.setsockopt(connection.stream_writer.stream.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch |err|
        log.debug("the connection sends uploads in segments: {t}", .{err});
}

/// Pumps an upload's `size` bytes from `reader` into `w`, which leads to
/// the request's body, as `std.Io.Reader.streamExact64` does, and tells
/// `progress` after each piece if more bytes left for the server.
fn streamUpload(reader: *Io.Reader, w: *Io.Writer, sending: *Sending, progress: anytype) !void {
    var remaining = sending.size;
    while (remaining != 0) {
        remaining -= reader.stream(w, .limited64(remaining)) catch |err| switch (err) {
            error.ReadFailed => return error.ReadFailed,
            error.WriteFailed => return error.WriteFailed,
            error.EndOfStream => return error.EndOfStream,
        };
        const sent = sending.sentBytes();
        if (sent == sending.told) continue;
        sending.told = sent;
        progress.sent(sent);
    }
}

/// The body of an upload on its way, and how much of it the caller heard
/// had left.
const Sending = struct {
    body: *const std.http.BodyWriter,
    connection: *std.http.Client.Connection,
    size: u64,
    told: u64 = 0,

    /// The bytes of the body that left this process: those the body
    /// handed to the connection, less those the connection's buffers
    /// still hold. Those count the head too until it left, so the count
    /// is short by the head at first, and through TLS a buffer holds
    /// ciphertext, a little longer than the bytes it carries.
    fn sentBytes(s: *const Sending) u64 {
        const handed = s.size - s.body.state.content_length;
        var held: u64 = s.connection.writer().buffered().len;
        if (s.connection.protocol == .tls) held += s.connection.stream_writer.interface.buffered().len;
        return handed -| held;
    }
};

/// The kind of a file message, which names its `msgtype`.
pub const MediaKind = enum {
    image,
    file,
    video,
    audio,

    fn msgtype(kind: MediaKind) []const u8 {
        return switch (kind) {
            .image => "m.image",
            .file => "m.file",
            .video => "m.video",
            .audio => "m.audio",
        };
    }
};

/// A file to send as a message, read from `reader` as it uploads.
pub const Attachment = struct {
    kind: MediaKind,
    /// What a client that shows no file shows: its name, or a caption.
    body: []const u8,
    /// The file's name, when `body` is a caption.
    filename: ?[]const u8 = null,
    content_type: []const u8 = "application/octet-stream",
    reader: *Io.Reader,
    size: u64,
    /// The size in pixels of a picture or a video.
    width: ?u32 = null,
    height: ?u32 = null,
    /// How long a video or a recording lasts, in milliseconds.
    duration_ms: ?u64 = null,
    /// A picture of the file, which the caller made.
    thumbnail: ?Thumbnail = null,

    pub const Thumbnail = struct {
        reader: *Io.Reader,
        size: u64,
        content_type: []const u8 = "image/jpeg",
        width: ?u32 = null,
        height: ?u32 = null,
    };
};

/// Uploads `attachment`, and its thumbnail first, then sends the message
/// that points at them, with their `info`. In an encrypted room both go up
/// encrypted, each under a key of its own, and the message carries their
/// keys as `file` and `thumbnail_file`, so the server never sees a byte of
/// either. Returns the event's id, valid until the next request.
pub fn sendMedia(client: *Client, r: *Room, attachment: Attachment, options: SendOptions) ![]const u8 {
    return client.sendMediaContext(r, attachment, options, NoProgress{});
}

/// As `sendMedia`, and tells `context` how far the uploads went, as
/// `uploadContext` does: of the thumbnail's bytes and then the file's,
/// against the sum of their sizes.
pub fn sendMediaContext(client: *Client, r: *Room, attachment: Attachment, options: SendOptions, context: anytype) ![]const u8 {
    const is_encrypted = r.isEncrypted();
    if (is_encrypted and client.crypto == null) return error.EncryptionUnavailable;
    var content: Io.Writer.Allocating = .init(client.gpa);
    defer content.deinit();
    const w = &content.writer;
    const thumbnail_size = if (attachment.thumbnail) |t| t.size else 0;
    const progress: Progress(@TypeOf(context)) = .{ .context = context, .total = thumbnail_size + attachment.size };
    writeMediaContent(client, w, attachment, is_encrypted, progress) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };
    return client.sendEvent(r, "m.room.message", content.written(), options);
}

fn writeMediaContent(client: *Client, w: *Io.Writer, attachment: Attachment, is_encrypted: bool, progress: anytype) !void {
    // Each URI is valid until the next request, so each goes into the
    // content as soon as its upload returns.
    var file_progress = progress;
    try w.writeAll("{\"info\":{");
    if (attachment.thumbnail) |t| {
        file_progress.before = t.size;
        if (is_encrypted) {
            const file = try client.postEncrypted(t.reader, t.size, progress);
            try w.writeAll("\"thumbnail_file\":");
            try file.write(w);
        } else {
            const url = try client.postMedia(t.reader, t.size, .{ .content_type = t.content_type }, null, progress);
            try w.writeAll("\"thumbnail_url\":");
            try json.writeString(w, url);
        }
        try w.writeAll(",\"thumbnail_info\":{\"mimetype\":");
        try json.writeString(w, t.content_type);
        try w.print(",\"size\":{d}", .{t.size});
        if (t.width) |n| try w.print(",\"w\":{d}", .{n});
        if (t.height) |n| try w.print(",\"h\":{d}", .{n});
        try w.writeAll("},");
    }
    try w.writeAll("\"mimetype\":");
    try json.writeString(w, attachment.content_type);
    try w.print(",\"size\":{d}", .{attachment.size});
    if (attachment.width) |n| try w.print(",\"w\":{d}", .{n});
    if (attachment.height) |n| try w.print(",\"h\":{d}", .{n});
    if (attachment.duration_ms) |n| try w.print(",\"duration\":{d}", .{n});
    try w.writeAll("},");
    if (is_encrypted) {
        const file = try client.postEncrypted(attachment.reader, attachment.size, file_progress);
        try w.writeAll("\"file\":");
        try file.write(w);
    } else {
        const url = try client.postMedia(attachment.reader, attachment.size, .{
            .content_type = attachment.content_type,
            .filename = attachment.filename orelse attachment.body,
        }, null, file_progress);
        try w.writeAll("\"url\":");
        try json.writeString(w, url);
    }
    try w.print(",\"msgtype\":\"{s}\",\"body\":", .{attachment.kind.msgtype()});
    try json.writeString(w, attachment.body);
    if (attachment.filename) |f| {
        try w.writeAll(",\"filename\":");
        try json.writeString(w, f);
    }
    try w.writeByte('}');
}

fn parseMxc(uri: []const u8) ApiError!struct { []const u8, []const u8 } {
    const prefix = "mxc://";
    if (!std.mem.startsWith(u8, uri, prefix)) return error.InvalidUrl;
    const rest = uri[prefix.len..];
    const slash = std.mem.findScalar(u8, rest, '/') orelse return error.InvalidUrl;
    if (slash == 0 or slash + 1 == rest.len) return error.InvalidUrl;
    return .{ rest[0..slash], rest[slash + 1 ..] };
}

test parseMxc {
    const server, const id = try parseMxc("mxc://example.org/abc");
    try std.testing.expectEqualStrings("example.org", server);
    try std.testing.expectEqualStrings("abc", id);
    try std.testing.expectError(error.InvalidUrl, parseMxc("https://x/y"));
    try std.testing.expectError(error.InvalidUrl, parseMxc("mxc://x/"));
}
