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
//! change of its room. `crypto.Machine` holds the keys and sessions; the
//! client makes the requests that carry them.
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
const EncodedKey = @import("crypto/canonical_json.zig").EncodedKey;

const log = std.log.scoped(.matrix);

gpa: Allocator,
io: Io,
http: std.http.Client,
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
rooms: std.StringArrayHashMapUnmanaged(*Room) = .empty,
/// The global account data, by event type, as JSON content.
account_data: std.StringArrayHashMapUnmanaged([]const u8) = .empty,
/// The token of the latest sync, which the next one starts from.
next_batch: std.ArrayList(u8) = .empty,
has_next_batch: bool = false,
changes: Changes = .{},
/// What the server said about the latest request that failed.
diagnostics: Diagnostics = .{},
/// The device's keys and sessions, when `Options.pickle_key` was given.
crypto: ?Machine = null,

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
/// The joined members of a room whose key is being shared, every device
/// of theirs, those that lack the key, and those it went to.
user_ids: std.ArrayList([]const u8) = .empty,
recipients: std.ArrayList(Machine.Recipient) = .empty,
unshared: std.ArrayList(Machine.Recipient) = .empty,
sent: std.ArrayList(Machine.Recipient) = .empty,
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
    /// The key that encrypts the device's Olm account and sessions in the
    /// store, which the client copies. Null leaves end-to-end encryption
    /// off: encrypted events stay encrypted, and sending to an encrypted
    /// room fails with `error.EncryptionUnavailable`.
    pickle_key: ?[]const u8 = null,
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
    /// The server failed, or answered in a way the client cannot read.
    ServerError,
    BadResponse,
    InvalidUrl,
    UnknownRoom,
    /// The room is encrypted and the client was made with no pickle key.
    EncryptionUnavailable,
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
    var client: Client = .{
        .gpa = gpa,
        .io = io,
        .http = .{ .allocator = gpa, .io = io },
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
    client.store.close();
    client.* = undefined;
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
    client.user_ids.deinit(gpa);
    client.recipients.deinit(gpa);
    client.unshared.deinit(gpa);
    client.sent.deinit(gpa);
    client.encrypted.deinit();
    if (client.crypto) |*m| m.deinit();
    gpa.free(client.filter);
    gpa.free(client.decompress_buffer);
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
    try client.store.loadAccountData(0, struct {
        client: *Client,
        pub fn accountData(v: @This(), event_type: []const u8, content: []const u8) !void {
            _ = try Room.putAccountData(v.client.gpa, &v.client.account_data, event_type, content);
        }
    }{ .client = client });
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
    room.notification_count = @intCast(row.notifications);
    room.highlight_count = @intCast(row.highlights);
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
            _ = try c.applyMember(v.room, user_id, e.content);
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

// Requests.

/// Starts the URL of a request with the homeserver and `path`.
fn beginUrl(client: *Client, path: []const u8) ApiError!*Io.Writer {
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
fn writeSegment(w: *Io.Writer, s: []const u8) Io.Writer.Error!void {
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

const Auth = enum { none, token };

/// Sends the request whose URL is in `url`, and puts the response's body
/// in `body`. A response that is not a success fills `diagnostics` and
/// fails with the error its `errcode` names.
fn send(client: *Client, method: std.http.Method, payload: ?[]const u8, auth: Auth) !void {
    client.body.clearRetainingCapacity();
    const uri = std.Uri.parse(client.url.written()) catch return error.InvalidUrl;
    const authorization: std.http.Client.Request.Headers.Value = switch (auth) {
        .none => .omit,
        .token => .{ .override = client.authorization orelse return error.NotLoggedIn },
    };
    const result = try client.http.fetch(.{
        .location = .{ .uri = uri },
        .method = method,
        .payload = payload,
        .response_writer = &client.body.writer,
        .redirect_buffer = &client.redirect_buffer,
        .decompress_buffer = client.decompress_buffer,
        .headers = .{
            .authorization = authorization,
            .content_type = if (payload != null) .{ .override = "application/json" } else .default,
        },
    });
    if (result.status.class() == .success) return;
    return client.fail(@backingInt(result.status), client.body.written());
}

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
    if (status == 401) return error.Unauthorized;
    if (status == 403) return error.Forbidden;
    if (status == 429) return error.RateLimited;
    if (status >= 500) return error.ServerError;
    return error.BadResponse;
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
fn readBody(client: *Client) json.Reader {
    return .init(client.gpa, client.body.written(), client.json_stack, client.arena.allocator());
}

/// Reads the string field `name` of the latest response's top-level
/// object, which stays valid until the next request.
fn bodyString(client: *Client, name: []const u8) !?[]const u8 {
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

/// Logs in with a password and keeps the session in the store.
pub fn login(client: *Client, options: LoginOptions) !void {
    _ = try client.beginUrl("/_matrix/client/v3/login");
    client.payload.clearRetainingCapacity();
    const w = &client.payload.writer;
    w.writeAll("{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":") catch return error.OutOfMemory;
    json.writeString(w, options.user) catch return error.OutOfMemory;
    w.writeAll("},\"password\":") catch return error.OutOfMemory;
    json.writeString(w, options.password) catch return error.OutOfMemory;
    w.writeAll(",\"initial_device_display_name\":") catch return error.OutOfMemory;
    json.writeString(w, client.options.device_display_name) catch return error.OutOfMemory;
    if (options.device_id) |id| {
        w.writeAll(",\"device_id\":") catch return error.OutOfMemory;
        json.writeString(w, id) catch return error.OutOfMemory;
    }
    w.writeByte('}') catch return error.OutOfMemory;
    try client.send(.POST, client.payload.written(), .none);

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
    try client.store.begin();
    errdefer client.store.rollback();
    try client.store.putValue("user_id", user_id);
    try client.store.putValue("device_id", device_id);
    try client.store.putValue("access_token", access_token);
    // A restart then knows where the session lives, however the client
    // learnt it.
    if (client.homeserver) |url| try client.store.putValue("homeserver", url);
    try client.store.commit();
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
    try client.store.begin();
    errdefer client.store.rollback();
    try client.store.deleteValue("access_token");
    try client.store.deleteValue("device_id");
    try client.store.commit();
    client.clearSession();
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
    try client.send(.GET, null, .token);
    const changes = try client.processSync();
    if (client.crypto) |*m| if (m.needsUpload()) {
        client.uploadKeys() catch |err| log.warn("could not upload the device's keys: {t}", .{err});
    };
    return changes;
}

/// Files the sync response in `body`.
fn processSync(client: *Client) !*const Changes {
    const gpa = client.gpa;
    defer _ = client.arena.reset(.retain_capacity);
    for (client.changes.rooms.items) |change| change.room.change_index = null;
    client.changes.rooms.clearRetainingCapacity();
    client.changes.has_account_data = false;
    client.changes.is_initial = !client.has_next_batch;

    var r = client.readBody();
    defer client.json_stack = r.finish();
    try client.store.begin();
    errdefer client.store.rollback();
    const result = try client.parser.parse(gpa, &r, SyncSink{ .client = client });
    const next_batch = result.next_batch orelse return error.BadResponse;
    if (client.crypto) |*m| m.noteKeyCounts(result.one_time_keys, result.has_unused_fallback);
    try client.store.putValue("next_batch", next_batch);
    try client.store.commit();
    client.next_batch.clearRetainingCapacity();
    try client.next_batch.appendSlice(gpa, next_batch);
    client.has_next_batch = true;
    return &client.changes;
}

/// Records that `room` changed in the sync being processed.
fn noteChange(client: *Client, room: *Room, what: Changes.What, new_events: u32) Allocator.Error!void {
    if (what.isEmpty()) return;
    if (room.change_index) |i| {
        const change = &client.changes.rooms.items[i];
        change.what = change.what.merge(what);
        change.new_events += new_events;
        return;
    }
    room.change_index = @intCast(client.changes.rooms.items.len);
    try client.changes.rooms.append(client.gpa, .{ .room = room, .what = what, .new_events = new_events });
}

/// Records that `count` events of `room` already in its timeline decrypted
/// in the sync being processed.
fn noteDecrypted(client: *Client, room: *Room, count: u32) Allocator.Error!void {
    try client.noteChange(room, .{ .decrypted = true }, 0);
    client.changes.rooms.items[room.change_index.?].decrypted_events += count;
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
/// the events that waited for them.
fn applyToDevice(client: *Client, events: []const Event) !void {
    const m = if (client.crypto) |*m| m else return;
    for (events) |e| {
        const key = (try m.receiveToDevice(&client.store, e)) orelse continue;
        const r = client.rooms.get(key.room_id) orelse continue;
        try client.decryptWaiting(r, &key.session_id);
    }
}

/// An event that waited for a room key, as a range of `stored_json` that
/// holds its id and then its JSON.
const Waiting = struct { start: usize, id_len: usize, len: usize };

/// Decrypts the events of `r` that waited for the Megolm session
/// `session_id`, in the store and in the timeline, and reports those of
/// the timeline as a change of the room.
fn decryptWaiting(client: *Client, r: *Room, session_id: []const u8) !void {
    const gpa = client.gpa;
    const m = &client.crypto.?;
    // The rows are read before any changes, since a statement that steps
    // over an index may skip a row whose key changes under it.
    client.stored_json.clearRetainingCapacity();
    client.waiting.clearRetainingCapacity();
    try client.store.loadMissing(r.store_id, session_id, struct {
        client: *Client,
        pub fn event(v: @This(), event_id: []const u8, raw: []const u8) !void {
            const c = v.client;
            try c.waiting.append(c.gpa, .{ .start = c.stored_json.items.len, .id_len = event_id.len, .len = raw.len });
            try c.stored_json.appendSlice(c.gpa, event_id);
            try c.stored_json.appendSlice(c.gpa, raw);
        }
    }{ .client = client });
    const arena = client.arena.allocator();
    var count: u32 = 0;
    for (client.waiting.items) |w| {
        const bytes = client.stored_json.items[w.start..];
        const event_id = bytes[0..w.id_len];
        const raw = bytes[w.id_len..][0..w.len];
        // The sync's reader is reading, so this one keeps its own nesting.
        var nesting: json.Nesting = .{};
        var reader = nesting.reader(raw, arena);
        const e = Event.read(&reader) catch continue;
        const d = switch (try m.decryptRoomEvent(&client.store, r.id, e.sender, e.content)) {
            .decrypted => |d| d,
            .missing_session => continue,
            .failed => |failure| {
                log.debug("{s} of {s} does not decrypt: {t}", .{ event_id, r.id, failure });
                continue;
            },
        };
        try client.store.setEventDecrypted(r.store_id, event_id, d.plaintext);
        const index = r.timeline.find(event_id, r.timeline.len()) orelse continue;
        const relation = try client.readRelation(d.content);
        try r.timeline.setDecrypted(gpa, index, .{
            .encryption = .decrypted,
            .plaintext = d.plaintext,
            .type = d.type,
            .content = d.content,
        }, if (relation.kind != .none) relation else null);
        count += 1;
    }
    if (count != 0) try client.noteDecrypted(r, count);
}

/// Files the global account data of a sync.
fn applyAccountData(client: *Client, events: []const Event) !void {
    for (events) |e| {
        if (e.type.len == 0) continue;
        if (try Room.putAccountData(client.gpa, &client.account_data, e.type, e.content)) {
            try client.store.putAccountData(0, e.type, e.content);
            client.changes.has_account_data = true;
        }
    }
}

/// Files one room of a sync.
fn applyRoom(client: *Client, update: *const sync_.RoomUpdate) !void {
    const gpa = client.gpa;
    var what: Changes.What = .{};
    const r, const is_new = try client.getOrAddRoom(update.id);
    if (is_new or r.membership != update.membership) {
        r.membership = update.membership;
        switch (update.membership) {
            .join => what.joined = true,
            .invite => what.invited = true,
            .leave, .ban => what.left = true,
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
    try client.noteChange(r, what, new_events);
}

fn getOrAddRoom(client: *Client, room_id: []const u8) !struct { *Room, bool } {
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

/// Writes the row of `r` to the store.
fn writeRoom(client: *Client, r: *Room, latest_event: ?[]const u8) !void {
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
        .notifications = r.notification_count,
        .highlights = r.highlight_count,
        .latest_ts = r.latest_ts,
        .chunk = r.chunk,
        .next_index = r.next_index,
    }, latest_event);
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
        if (try client.applyMember(r, state_key, e.content)) what.members = true;
        if (client.user_id) |me| if (std.mem.eql(u8, me, state_key)) {
            const fields = try client.readStateFields(e.content);
            if (fields.membership) |m| if (Room.Membership.parse(m)) |membership| {
                if (membership != r.membership and r.membership != .join) what.joined = membership == .join;
            };
        };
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

fn applyMember(client: *Client, r: *Room, user_id: []const u8, content: []const u8) !bool {
    const fields = try client.readStateFields(content);
    const membership = if (fields.membership) |m| Room.Membership.parse(m) orelse .leave else .leave;
    return r.setMember(client.gpa, user_id, membership, fields.displayname, fields.avatar_url);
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
    for (update.timeline) |e| {
        if (e.id.len == 0) continue;
        if (e.transaction_id) |txn| {
            if (r.timeline.findLocal(txn)) |local| r.timeline.remove(local);
        }
        if (may_repeat and r.timeline.find(e.id, 2 * update.timeline.len) != null) continue;
        const position: Timeline.Position = .{ .chunk = r.chunk, .index = r.next_index };
        const d = try client.decryptEvent(r, e);
        if (!try client.store.putEvent(r.store_id, r.chunk, r.next_index, e.id, e.raw, d.forStore())) continue;
        r.next_index += 1;
        try r.timeline.append(gpa, e, try client.relationOf(e.content, d.clear), position, d.clear);
        r.latest_ts = @max(r.latest_ts, e.origin_server_ts);
        added += 1;
        if (e.state_key != null) try client.applyState(r, e, what);
        if (std.mem.eql(u8, e.type, "m.room.redaction")) try client.applyRedaction(r, e);
    }
    if (added != 0) what.timeline = true;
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

    /// What the store keeps of it, valid while `d` and the decrypted
    /// plaintext are.
    fn forStore(d: *const Decrypting) Store.Decryption {
        return .{
            .decrypted = if (d.clear.encryption == .decrypted) d.clear.plaintext else null,
            .missing_session = if (d.missing_session) |*id| id else null,
        };
    }
};

/// Decrypts `e` when it came encrypted. What it decrypted to stays valid
/// until the next decryption.
fn decryptEvent(client: *Client, r: *const Room, e: Event) !Decrypting {
    if (!e.isEncrypted()) return .{};
    const m = if (client.crypto) |*m| m else {
        // The event waits for a client that decrypts.
        var d: Decrypting = .{ .clear = .{ .encryption = .missing_session } };
        const id = Machine.sessionIdOf(e.content, client.arena.allocator()) orelse return d;
        if (id.len == @sizeOf(EncodedKey)) d.missing_session = id[0..@sizeOf(EncodedKey)].*;
        return d;
    };
    return switch (try m.decryptRoomEvent(&client.store, r.id, e.sender, e.content)) {
        .decrypted => |d| .{ .clear = .{ .encryption = .decrypted, .plaintext = d.plaintext, .type = d.type, .content = d.content } },
        .missing_session => |id| .{ .clear = .{ .encryption = .missing_session }, .missing_session = id },
        .failed => |failure| failed: {
            log.debug("{s} of {s} does not decrypt: {t}", .{ e.id, r.id, failure });
            break :failed .{ .clear = .{ .encryption = .failed } };
        },
    };
}

/// The relation an event declares in its content, or for an encrypted
/// event that declares none outside, in what it decrypted to.
fn relationOf(client: *Client, content: []const u8, clear: Timeline.Clear) !Relation {
    const relation = try client.readRelation(content);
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
};

/// Keeps what an event of a page decrypted to until the page is read.
fn addPending(client: *Client, clear: Timeline.Clear) !void {
    const gpa = client.gpa;
    var p: PendingClear = .{ .encryption = clear.encryption };
    if (clear.encryption == .decrypted) {
        const base = client.plain_bytes.items.len;
        try client.plain_bytes.appendSlice(gpa, clear.plaintext);
        p.plaintext = .{ .start = @intCast(base), .len = @intCast(clear.plaintext.len) };
        p.type = try client.keepField(base, clear.plaintext, clear.type);
        p.content = try client.keepField(base, clear.plaintext, clear.content);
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
    });
}

/// The `type` and `content` of a plaintext the store kept, which the client
/// decrypted before.
fn clearOf(client: *Client, plaintext: []const u8) Timeline.Clear {
    var clear: Timeline.Clear = .{ .encryption = .decrypted, .plaintext = plaintext, .content = "{}" };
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
    if (std.mem.find(u8, content, "m.relates_to") == null) return .{};
    var nesting: json.Nesting = .{};
    var r = nesting.reader(content, client.arena.allocator());
    // Content that cannot be read relates to nothing.
    return Relation.read(&r) catch .{};
}

/// Removes the content of the event that `redaction` redacts, in memory
/// and in the store.
fn applyRedaction(client: *Client, r: *Room, redaction: Event) !void {
    const gpa = client.gpa;
    const arena = client.arena.allocator();
    const target = (event.redactsId(redaction, arena) catch return) orelse return;
    if (r.timeline.find(target, r.timeline.len())) |index| {
        const entry = r.timeline.get(index);
        const original: Event = .{
            .raw = entry.raw,
            .id = entry.id,
            .type = entry.type,
            .sender = entry.sender,
            .state_key = entry.state_key,
            .origin_server_ts = entry.origin_server_ts,
            .content = entry.content,
        };
        client.scratch.clearRetainingCapacity();
        event.writeRedacted(&client.scratch.writer, original, redaction.id, arena) catch |err| switch (err) {
            error.WriteFailed, error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        try r.timeline.redact(gpa, index, client.scratch.written());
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
fn newTransactionId(client: *Client, buffer: []u8) []const u8 {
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
/// device of its joined members, as the devices' signed keys name them, and
/// returns it. The session changes first when the room's settings or a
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
    for (r.members.keys(), r.members.values()) |user_id, member| {
        if (member.membership == .join) try client.user_ids.append(gpa, user_id);
    }
    {
        try store.begin();
        errdefer store.rollback();
        try m.trackUsers(store, client.user_ids.items);
        try store.commit();
    }
    client.payload.clearRetainingCapacity();
    if (try m.writeKeysQuery(store, &client.payload.writer, client.user_ids.items) != 0) {
        _ = try client.beginUrl("/_matrix/client/v3/keys/query");
        try client.send(.POST, client.payload.written(), .token);
        try store.begin();
        errdefer store.rollback();
        try m.receiveKeysQuery(store, client.body.written());
        try store.commit();
    }

    client.recipients.clearRetainingCapacity();
    for (client.user_ids.items) |user_id| {
        const user = try m.getUser(store, user_id);
        for (user.devices.items) |*device| try client.recipients.append(gpa, .{ .user_id = user_id, .device = device });
    }
    const out = out: {
        try store.begin();
        errdefer store.rollback();
        const out = try m.outboundSession(store, r.id, settings, client.recipients.items);
        try store.commit();
        break :out out;
    };
    client.unshared.clearRetainingCapacity();
    for (client.recipients.items) |rc| {
        if (!try Machine.isShared(out, rc, &client.stored_json, gpa)) try client.unshared.append(gpa, rc);
    }
    if (client.unshared.items.len == 0) return out;

    client.payload.clearRetainingCapacity();
    if (try m.writeKeysClaim(store, &client.payload.writer, client.unshared.items) != 0) {
        _ = try client.beginUrl("/_matrix/client/v3/keys/claim");
        try client.send(.POST, client.payload.written(), .token);
        try store.begin();
        errdefer store.rollback();
        try m.receiveKeysClaim(store, client.body.written());
        try store.commit();
    }
    client.payload.clearRetainingCapacity();
    {
        try store.begin();
        errdefer store.rollback();
        try m.writeRoomKeyMessages(store, &client.payload.writer, out, client.unshared.items, &client.sent);
        try store.commit();
    }
    if (client.sent.items.len == 0) return out;
    var txn_buffer: [64]u8 = undefined;
    const txn = client.newTransactionId(&txn_buffer);
    const w = try client.beginUrl("/_matrix/client/v3/sendToDevice/m.room.encrypted/");
    writeSegment(w, txn) catch return error.OutOfMemory;
    try client.send(.PUT, client.payload.written(), .token);
    try store.begin();
    errdefer store.rollback();
    try m.markShared(store, out, client.sent.items);
    try store.commit();
    return out;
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
    try client.store.begin();
    errdefer client.store.rollback();
    for (client.events.items) |e| {
        const key = e.state_key orelse continue;
        if (!std.mem.eql(u8, e.type, "m.room.member")) continue;
        try client.store.putState(r.store_id, e.type, key, e.raw);
        _ = try client.applyMember(r, key, e.content);
    }
    try client.store.commit();
    r.has_all_members = true;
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
        pub fn event(v: @This(), index: i64, raw: []const u8, decrypted: ?[]const u8) !void {
            const c = v.client;
            const plaintext = decrypted orelse "";
            try c.loaded.append(c.gpa, .{
                .start = c.stored_json.items.len,
                .len = raw.len,
                .plaintext_len = plaintext.len,
                .index = index,
                .is_decrypted = decrypted != null,
            });
            try c.stored_json.appendSlice(c.gpa, raw);
            try c.stored_json.appendSlice(c.gpa, plaintext);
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
    for (client.loaded.items) |loaded| {
        const raw = client.stored_json.items[loaded.start..][0..loaded.len];
        var reader: json.Reader = .init(gpa, raw, client.json_stack, arena);
        const read = Event.read(&reader);
        client.json_stack = reader.finish();
        const e = try read;
        try client.events.append(gpa, e);
        try client.positions.append(gpa, .{ .chunk = oldest.chunk, .index = loaded.index });
        if (loaded.is_decrypted) {
            try client.addPending(client.clearOf(client.stored_json.items[loaded.start + loaded.len ..][0..loaded.plaintext_len]));
        } else if (e.isEncrypted()) {
            // An event the store holds encrypted decrypts now when its
            // session came while its room was not in memory.
            const d = try client.decryptEvent(r, e);
            if (d.clear.encryption == .decrypted) try client.store.setEventDecrypted(r.store_id, e.id, d.clear.plaintext);
            try client.addPending(d.clear);
        } else try client.addPending(.{});
    }
    try client.buildClears();
    for (client.events.items, client.clears.items) |e, clear| try client.relations.append(gpa, try client.relationOf(e.content, clear));
    try r.timeline.prepend(gpa, client.events.items, client.relations.items, client.positions.items, client.clears.items);
    return client.events.items.len;
}

/// An event `loadFromStore` read, as a range of `stored_json` that holds
/// its JSON and then what it decrypted to.
const Loaded = struct {
    start: usize,
    len: usize,
    plaintext_len: usize,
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

    try client.store.begin();
    errdefer client.store.rollback();
    var kept: usize = 0;
    var merged = false;
    client.relations.clearRetainingCapacity();
    client.positions.clearRetainingCapacity();
    client.pending.clearRetainingCapacity();
    client.plain_bytes.clearRetainingCapacity();
    for (client.events.items) |e| {
        if (e.id.len == 0) continue;
        const index = oldest.index - 1 - @as(i64, @intCast(kept));
        const d = try client.decryptEvent(r, e);
        if (!try client.store.putEvent(r.store_id, oldest.chunk, index, e.id, e.raw, d.forStore())) {
            // The store has this event: the gap is closed. An older chunk
            // that holds it joins this one.
            const found = (try client.store.findEvent(r.store_id, e.id, gpa, null)).?;
            if (found.chunk != oldest.chunk) {
                try client.store.mergeChunks(gpa, found.chunk, oldest.chunk);
                merged = true;
            }
            break;
        }
        client.events.items[kept] = e;
        try client.addPending(d.clear);
        try client.positions.append(gpa, .{ .chunk = oldest.chunk, .index = index });
        kept += 1;
    }
    const is_start = !merged and end == null;
    if (!merged) try client.store.setChunkToken(oldest.chunk, end);
    for (client.parser.state.items) |e| {
        const key = e.state_key orelse continue;
        if (!std.mem.eql(u8, e.type, "m.room.member")) continue;
        try client.store.addState(r.store_id, e.type, key, e.raw);
        if (r.members.get(key) == null) _ = try client.applyMember(r, key, e.content);
    }
    try client.store.commit();
    try client.buildClears();
    for (client.events.items[0..kept], client.clears.items) |e, clear| try client.relations.append(gpa, try client.relationOf(e.content, clear));
    try r.timeline.prepend(gpa, client.events.items[0..kept], client.relations.items, client.positions.items, client.clears.items);
    return .{ .count = kept, .is_start = is_start, .merged = merged };
}

fn readEvents(gpa: Allocator, reader: *json.Reader, list: *std.ArrayList(Event)) !void {
    if (try reader.peek() != .array_begin) return reader.skip();
    try reader.beginArray();
    while (try reader.hasNextItem()) {
        if (try reader.peek() != .object_begin) {
            try reader.skip();
            continue;
        }
        try list.append(gpa, try Event.read(reader));
    }
}

// Media.

/// A file from the media repository.
pub const Media = struct {
    /// The type the server gave the file, valid until the next request.
    content_type: []const u8,
    size: usize,
};

pub const ThumbnailOptions = struct {
    width: u32,
    height: u32,
    method: enum { scale, crop } = .scale,
};

/// Downloads the file at the `mxc://` URI `uri` into `w`, through the
/// authenticated media API.
pub fn download(client: *Client, uri: []const u8, w: *Io.Writer) !Media {
    const server, const media_id = try parseMxc(uri);
    const url = try client.beginUrl("/_matrix/client/v1/media/download/");
    writeSegment(url, server) catch return error.OutOfMemory;
    url.writeByte('/') catch return error.OutOfMemory;
    writeSegment(url, media_id) catch return error.OutOfMemory;
    return client.fetchMedia(w);
}

/// Downloads a thumbnail of the file at `uri` into `w`.
pub fn downloadThumbnail(client: *Client, uri: []const u8, options: ThumbnailOptions, w: *Io.Writer) !Media {
    const server, const media_id = try parseMxc(uri);
    const url = try client.beginUrl("/_matrix/client/v1/media/thumbnail/");
    writeSegment(url, server) catch return error.OutOfMemory;
    url.writeByte('/') catch return error.OutOfMemory;
    writeSegment(url, media_id) catch return error.OutOfMemory;
    url.print("?width={d}&height={d}&method={t}", .{ options.width, options.height, options.method }) catch return error.OutOfMemory;
    return client.fetchMedia(w);
}

fn parseMxc(uri: []const u8) ApiError!struct { []const u8, []const u8 } {
    const prefix = "mxc://";
    if (!std.mem.startsWith(u8, uri, prefix)) return error.InvalidUrl;
    const rest = uri[prefix.len..];
    const slash = std.mem.findScalar(u8, rest, '/') orelse return error.InvalidUrl;
    if (slash == 0 or slash + 1 == rest.len) return error.InvalidUrl;
    return .{ rest[0..slash], rest[slash + 1 ..] };
}

fn fetchMedia(client: *Client, w: *Io.Writer) !Media {
    const uri = std.Uri.parse(client.url.written()) catch return error.InvalidUrl;
    var request = try client.http.request(.GET, uri, .{
        .headers = .{ .authorization = .{ .override = client.authorization orelse return error.NotLoggedIn } },
    });
    defer request.deinit();
    try request.sendBodiless();
    var response = try request.receiveHead(&client.redirect_buffer);
    const status = @backingInt(response.head.status);
    const content_type = response.head.content_type orelse "application/octet-stream";
    const n = @min(content_type.len, client.content_type.len);
    @memcpy(client.content_type[0..n], content_type[0..n]);
    var transfer: [64]u8 = undefined;
    const reader = response.reader(&transfer);
    if (response.head.status.class() != .success) {
        client.body.clearRetainingCapacity();
        _ = reader.streamRemaining(&client.body.writer) catch {};
        return client.fail(status, client.body.written());
    }
    const size = reader.streamRemaining(w) catch |err| switch (err) {
        error.ReadFailed => return response.bodyErr().?,
        error.WriteFailed => return error.WriteFailed,
    };
    return .{ .content_type = client.content_type[0..n], .size = size };
}

test parseMxc {
    const server, const id = try parseMxc("mxc://example.org/abc");
    try std.testing.expectEqualStrings("example.org", server);
    try std.testing.expectEqualStrings("abc", id);
    try std.testing.expectError(error.InvalidUrl, parseMxc("https://x/y"));
    try std.testing.expectError(error.InvalidUrl, parseMxc("mxc://x/"));
}
