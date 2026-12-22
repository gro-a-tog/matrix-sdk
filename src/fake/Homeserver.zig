//! A fake Matrix homeserver over HTTP, serving a `World` on 127.0.0.1, with a
//! few routes under `/_fake/` that tests and the benchmark drive it with. One
//! thread serves each connection, as `lib/std/http/test.zig` does, and a sync
//! with a timeout waits on a condition that any change of the world signals.

const Homeserver = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const http = std.http;
const World = @import("World.zig");
const Bots = @import("Bots.zig");
const trust = @import("trust.zig");

gpa: Allocator,
io: Io,
world: *World,
server: Io.net.Server,
mutex: Io.Mutex = .init,
changed: Io.Condition = .init,
accept_thread: ?std.Thread = null,
connections: std.ArrayList(*Connection) = .empty,
is_stopping: bool = false,
/// The next sync response stops halfway, and the connection closes, as
/// when a network fails.
drop_next_sync: bool = false,
/// The next sync response ends after its device parts, in a body that is
/// whole but is not JSON, so that a client takes its to-device messages
/// and then fails, as when a server sends a broken response.
corrupt_next_sync: bool = false,
/// The `since` of the latest sync, or null when it had none.
last_since: ?u64 = null,
sync_count: u32 = 0,
/// Each request on one line, method and target, when not null.
request_log: ?*Io.Writer = null,
/// The other users' devices of the encrypted benchmark world, which
/// `POST /_fake/share-room-keys` sends room keys from.
bots: ?*Bots = null,
/// Whether the server lacks the authenticated media API of v1.11 and
/// answers its routes with `M_UNRECOGNIZED`.
is_legacy_media: bool = false,
/// How many files and thumbnails it has served.
media_requests: u32 = 0,
/// Whether the next request with an access token is answered 429
/// `M_LIMIT_EXCEEDED`, as `POST /_fake/limit-next` asks.
limit_next: bool = false,
/// How many typing notices it took, and the timeout of the latest.
typing_requests: u32 = 0,
last_typing_timeout_ms: ?u64 = null,
/// Whether the connection of the next request ends once its answer has
/// gone, with nothing in the answer to say so, as a server or a proxy ends
/// a kept connection that waits longer than it keeps one.
end_after_next: bool = false,
/// Whether the next request is read whole and its connection ends with no
/// answer, as when a kept connection ends as a request crosses its end.
drop_next: bool = false,
/// How many connections `end_after_next` and `drop_next` ended.
ended_connections: std.atomic.Value(u32) = .init(0),
/// Whether the server reads the head of the next request and nothing more
/// while `is_holding`, which it sets, stays set, as a server that stops
/// reading, so that a long body fills the connection and its writes wait.
hold_next: bool = false,
is_holding: bool = false,

const Connection = struct {
    stream: Io.net.Stream,
    thread: std.Thread,
    is_done: std.atomic.Value(bool) = .init(false),
};

/// Listens on 127.0.0.1 at `port`, or any free port for 0, and serves
/// `world` until `stop`.
pub fn start(gpa: Allocator, io: Io, world: *World, port: u16) !*Homeserver {
    const address = try Io.net.IpAddress.parse("127.0.0.1", port);
    const hs = try gpa.create(Homeserver);
    errdefer gpa.destroy(hs);
    hs.* = .{
        .gpa = gpa,
        .io = io,
        .world = world,
        .server = try address.listen(io, .{ .reuse_address = true }),
    };
    errdefer hs.server.deinit(io);
    hs.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{hs});
    return hs;
}

/// The port it listens on.
pub fn getPort(hs: *const Homeserver) u16 {
    return hs.server.socket.address.getPort();
}

/// Writes the base URL of the server into `buffer`.
pub fn url(hs: *const Homeserver, buffer: []u8) []const u8 {
    return std.mem.print(buffer, "http://127.0.0.1:{d}", .{hs.getPort()}) catch unreachable;
}

/// Stops accepting, ends every connection and frees the server.
pub fn stop(hs: *Homeserver) void {
    const io = hs.io;
    hs.mutex.lockUncancelable(io);
    hs.is_stopping = true;
    hs.changed.broadcast(io);
    hs.mutex.unlock(io);
    // A connection to itself wakes the accepting thread.
    if (hs.server.socket.address.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
    if (hs.accept_thread) |t| t.join();
    for (hs.connections.items) |c| {
        c.stream.shutdown(io, .both) catch {};
        c.thread.join();
        c.stream.close(io);
        hs.gpa.destroy(c);
    }
    hs.connections.deinit(hs.gpa);
    hs.server.deinit(io);
    hs.gpa.destroy(hs);
}

/// Locks the world, for a test that changes it while the server runs.
/// `unlock` wakes any sync that waits.
pub fn lock(hs: *Homeserver) *World {
    hs.mutex.lockUncancelable(hs.io);
    return hs.world;
}

pub fn unlock(hs: *Homeserver) void {
    hs.changed.broadcast(hs.io);
    hs.mutex.unlock(hs.io);
}

fn acceptLoop(hs: *Homeserver) void {
    const io = hs.io;
    while (true) {
        const stream = hs.server.accept(io) catch |err| {
            std.log.err("fake homeserver: accept failed: {t}", .{err});
            return;
        };
        hs.mutex.lockUncancelable(io);
        const stopping = hs.is_stopping;
        hs.mutex.unlock(io);
        if (stopping) {
            stream.close(io);
            return;
        }
        hs.reapConnections();
        const c = hs.gpa.create(Connection) catch {
            stream.close(io);
            continue;
        };
        c.* = .{ .stream = stream, .thread = undefined };
        c.thread = std.Thread.spawn(.{}, serveConnection, .{ hs, c }) catch {
            stream.close(io);
            hs.gpa.destroy(c);
            continue;
        };
        hs.connections.append(hs.gpa, c) catch {
            c.stream.shutdown(io, .both) catch {};
            c.thread.join();
            c.stream.close(io);
            hs.gpa.destroy(c);
        };
    }
}

/// Frees the connections whose clients have gone.
fn reapConnections(hs: *Homeserver) void {
    var i: usize = 0;
    while (i < hs.connections.items.len) {
        const c = hs.connections.items[i];
        if (c.is_done.load(.acquire)) {
            c.thread.join();
            c.stream.close(hs.io);
            hs.gpa.destroy(c);
            _ = hs.connections.swapRemove(i);
        } else i += 1;
    }
}

fn serveConnection(hs: *Homeserver, c: *Connection) void {
    defer c.is_done.store(true, .release);
    const io = hs.io;
    // The peer sees the end of the stream as soon as the connection ends,
    // as when the client asked to close it, not when the accept loop
    // reaps it.
    defer c.stream.shutdown(io, .both) catch {};
    var recv_buffer: [16 * 1024]u8 = undefined;
    var send_buffer: [64 * 1024]u8 = undefined;
    var reader = c.stream.reader(io, &recv_buffer);
    var writer = c.stream.writer(io, &send_buffer);
    var server = http.Server.init(&reader.interface, &writer.interface);
    var response: Io.Writer.Allocating = .init(hs.gpa);
    defer response.deinit();
    var scratch: std.ArrayList([]const u8) = .empty;
    defer scratch.deinit(hs.gpa);
    while (server.reader.state == .ready) {
        var request = server.receiveHead() catch return;
        // Read now: once the handler has read a body, std's reader is ready
        // for the next request, even when this one asked to close.
        const keep_alive = request.head.keep_alive;
        if (hs.take(&hs.drop_next)) {
            if (request.head.method.requestHasBody()) {
                var body_buffer: [64]u8 = undefined;
                const body = request.readerExpectContinue(&body_buffer) catch return;
                _ = body.discardRemaining() catch return;
            }
            return hs.endConnection(c);
        }
        if (hs.take(&hs.hold_next)) hs.hold();
        const end_after = hs.take(&hs.end_after_next);
        // The target, copied before the body's reading reuses the buffer
        // that holds the head.
        var target_buffer: [256]u8 = undefined;
        const target_len = @min(request.head.target.len, target_buffer.len);
        @memcpy(target_buffer[0..target_len], request.head.target[0..target_len]);
        hs.handle(&request, &response, &scratch) catch |err| switch (err) {
            error.ConnectionDropped => return,
            else => {
                std.log.err("fake homeserver: {s} failed: {t}", .{ target_buffer[0..target_len], err });
                return;
            },
        };
        if (!keep_alive) return;
        if (end_after) return hs.endConnection(c);
    }
}

/// Reads and clears one of the switches that the caller sets with the
/// world locked.
fn take(hs: *Homeserver, flag: *bool) bool {
    hs.mutex.lockUncancelable(hs.io);
    defer hs.mutex.unlock(hs.io);
    defer flag.* = false;
    return flag.*;
}

/// Waits while `is_holding` stays set, which the caller clears with the
/// world locked, or until the server stops.
fn hold(hs: *Homeserver) void {
    const io = hs.io;
    hs.mutex.lockUncancelable(io);
    defer hs.mutex.unlock(io);
    hs.is_holding = true;
    while (hs.is_holding and !hs.is_stopping) hs.changed.waitUncancelable(io, &hs.mutex);
}

/// Ends `c` at once, so that its client sees the end before it next sends,
/// and counts it.
fn endConnection(hs: *Homeserver, c: *Connection) void {
    c.stream.shutdown(hs.io, .both) catch {};
    _ = hs.ended_connections.fetchAdd(1, .release);
}

/// The parts of a request's target.
const Target = struct {
    path: []const u8,
    query: []const u8,

    fn parse(target: []const u8) Target {
        const q = std.mem.findScalar(u8, target, '?') orelse return .{ .path = target, .query = "" };
        return .{ .path = target[0..q], .query = target[q + 1 ..] };
    }

    /// Whether one of the values of `name` in the query is `value`, as for
    /// a parameter given more than once, such as `via`.
    fn hasValue(t: Target, name: []const u8, value: []const u8) bool {
        var it = std.mem.splitScalar(u8, t.query, '&');
        while (it.next()) |pair| {
            const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
            if (!std.mem.eql(u8, pair[0..eq], name)) continue;
            var buffer: [256]u8 = undefined;
            const raw = pair[eq + 1 ..];
            if (raw.len > buffer.len) continue;
            @memcpy(buffer[0..raw.len], raw);
            if (std.mem.eql(u8, std.Uri.percentDecodeInPlace(buffer[0..raw.len]), value)) return true;
        }
        return false;
    }

    /// The value of `name` in the query, percent-decoded into `buffer`.
    fn param(t: Target, name: []const u8, buffer: []u8) ?[]const u8 {
        var it = std.mem.splitScalar(u8, t.query, '&');
        while (it.next()) |pair| {
            const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
            if (!std.mem.eql(u8, pair[0..eq], name)) continue;
            const value = pair[eq + 1 ..];
            if (value.len > buffer.len) return null;
            @memcpy(buffer[0..value.len], value);
            return std.Uri.percentDecodeInPlace(buffer[0..value.len]);
        }
        return null;
    }
};

/// Splits `path` after `prefix` into its segments, percent-decoded into
/// `buffer`.
fn segments(path: []const u8, prefix: []const u8, out: [][]const u8, buffer: []u8) ?[][]const u8 {
    if (!std.mem.startsWith(u8, path, prefix)) return null;
    var it = std.mem.splitScalar(u8, path[prefix.len..], '/');
    var n: usize = 0;
    var used: usize = 0;
    while (it.next()) |segment| {
        if (n == out.len or used + segment.len > buffer.len) return null;
        @memcpy(buffer[used..][0..segment.len], segment);
        out[n] = std.Uri.percentDecodeInPlace(buffer[used..][0..segment.len]);
        used += segment.len;
        n += 1;
    }
    return out[0..n];
}

const HandleError = error{ConnectionDropped} || Allocator.Error || Io.Writer.Error || http.Server.Request.ExpectContinueError || Io.Reader.Error || Io.Reader.LimitedAllocError;

fn handle(hs: *Homeserver, request: *http.Server.Request, response: *Io.Writer.Allocating, scratch: *std.ArrayList([]const u8)) HandleError!void {
    const io = hs.io;
    const head_target = Target.parse(request.head.target);
    const method = request.head.method;
    var auth_buffer: [128]u8 = undefined;
    const token: ?[]const u8 = blk: {
        var it = request.iterateHeaders();
        while (it.next()) |header| {
            if (!std.ascii.eqlIgnoreCase(header.name, "authorization")) continue;
            const prefix = "Bearer ";
            if (!std.mem.startsWith(u8, header.value, prefix)) break :blk null;
            const value = header.value[prefix.len..];
            if (value.len > auth_buffer.len) break :blk null;
            @memcpy(auth_buffer[0..value.len], value);
            break :blk auth_buffer[0..value.len];
        }
        break :blk null;
    };
    // The path and the query, copied before the body's reading reuses the
    // buffer that holds the head.
    var path_buffer: [1024]u8 = undefined;
    const path_len = @min(head_target.path.len, path_buffer.len);
    @memcpy(path_buffer[0..path_len], head_target.path[0..path_len]);
    const path = path_buffer[0..path_len];
    var query_buffer: [1024]u8 = undefined;
    const query_len = @min(head_target.query.len, query_buffer.len);
    @memcpy(query_buffer[0..query_len], head_target.query[0..query_len]);
    const target: Target = .{ .path = path, .query = query_buffer[0..query_len] };
    if (hs.request_log) |log| {
        hs.mutex.lockUncancelable(io);
        defer hs.mutex.unlock(io);
        log.print("{t} {s}\n", .{ method, request.head.target }) catch {};
        log.flush() catch {};
    }

    var content_type_buffer: [128]u8 = undefined;
    const content_type = blk: {
        const value = request.head.content_type orelse "application/octet-stream";
        const n = @min(value.len, content_type_buffer.len);
        @memcpy(content_type_buffer[0..n], value[0..n]);
        break :blk content_type_buffer[0..n];
    };
    const is_upload = std.mem.eql(u8, path, "/_matrix/media/v3/upload");

    // The body, read before the head's strings expire. An upload may be
    // as large as the media repository's limit, and a larger body is
    // refused, as Synapse refuses it. A body that ends with its connection
    // is a client gone.
    var body_buffer: [64]u8 = undefined;
    const body: []u8 = if (method == .POST or method == .PUT) read: {
        const reader = request.readerExpectContinue(&body_buffer) catch return error.ConnectionDropped;
        break :read reader.allocRemaining(hs.gpa, .limited(if (is_upload) max_upload else 1 << 20)) catch |err| switch (err) {
            error.StreamTooLong => return respondError(request, .payload_too_large, "M_TOO_LARGE", "The request is too large"),
            error.ReadFailed => return error.ConnectionDropped,
            error.OutOfMemory => |e| return e,
        };
    } else &.{};
    defer hs.gpa.free(body);

    response.clearRetainingCapacity();
    const w = &response.writer;
    var seg_out: [8][]const u8 = undefined;
    var seg_buffer: [1024]u8 = undefined;

    if (std.mem.eql(u8, path, "/.well-known/matrix/client")) {
        try w.print("{{\"m.homeserver\":{{\"base_url\":\"http://127.0.0.1:{d}\"}}}}", .{hs.getPort()});
        return respond(request, response.written(), .ok);
    }
    if (std.mem.eql(u8, path, "/_matrix/client/versions")) {
        return respond(request, "{\"versions\":[\"v1.11\",\"v1.12\",\"v1.13\"],\"unstable_features\":{}}", .ok);
    }
    if (std.mem.eql(u8, path, "/_matrix/client/v3/login")) {
        if (method == .GET) return respond(request, "{\"flows\":[{\"type\":\"m.login.password\"}]}", .ok);
        return hs.handleLogin(request, body, w);
    }
    if (std.mem.startsWith(u8, path, "/_fake/")) return hs.handleFake(request, target, path, body);
    // The old media routes take no access token.
    if (method == .GET) if (segments(path, "/_matrix/media/v3/", &seg_out, &seg_buffer)) |parts| {
        return hs.handleMedia(request, parts, target);
    };

    // An alias resolves with no access token, as the spec allows, and
    // matrix-rust-sdk asks it so before it joins by an alias.
    if (method == .GET) if (segments(path, "/_matrix/client/v3/directory/room/", &seg_out, &seg_buffer)) |parts| {
        if (parts.len != 1) return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized request");
        hs.mutex.lockUncancelable(io);
        defer hs.mutex.unlock(io);
        const room = hs.world.findAlias(parts[0]) orelse return respondError(request, .not_found, "M_NOT_FOUND", "Room alias not found");
        try w.print("{{\"room_id\":\"{s}\",\"servers\":[\"fake.local\"]}}", .{room.id});
        return respond(request, response.written(), .ok);
    };

    // A profile is read with no access token, as the specification has
    // it, and changed with one.
    if (segments(path, "/_matrix/client/v3/profile/", &seg_out, &seg_buffer)) |parts| {
        if (method == .GET) return hs.handleProfile(request, token, parts, w);
    }

    // Everything else needs a session.
    hs.mutex.lockUncancelable(io);
    const session = if (token) |t| hs.world.findSession(t) else null;
    hs.mutex.unlock(io);
    const s = session orelse return respondError(request, .unauthorized, "M_UNKNOWN_TOKEN", "Unknown access token");
    if (hs.takeLimit()) {
        return respond(request, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Too many requests\",\"retry_after_ms\":2000}", .too_many_requests);
    }

    if (std.mem.eql(u8, path, "/_matrix/client/v3/account/whoami")) {
        try w.print("{{\"user_id\":\"{s}\",\"device_id\":\"{s}\"}}", .{ s.user_id, s.device_id });
        return respond(request, response.written(), .ok);
    }
    if (std.mem.eql(u8, path, "/_matrix/client/v3/logout")) {
        hs.mutex.lockUncancelable(io);
        const done = hs.world.logout(s.token);
        hs.mutex.unlock(io);
        try done;
        return respond(request, "{}", .ok);
    }
    if (std.mem.eql(u8, path, "/_matrix/client/v3/sync")) return hs.handleSync(request, target, s, response, scratch);
    if (try hs.handleTrust(request, s, path, target.query, body, response)) return;
    if (std.mem.startsWith(u8, path, "/_matrix/client/v3/keys/")) {
        return hs.handleKeys(request, s, path["/_matrix/client/v3/keys/".len..], body, response);
    }
    if (segments(path, "/_matrix/client/v3/sendToDevice/", &seg_out, &seg_buffer)) |parts| {
        return hs.handleSendToDevice(request, s, parts, body);
    }
    if (segments(path, "/_matrix/client/v3/join/", &seg_out, &seg_buffer)) |parts| {
        if (parts.len == 1 and method == .POST) return hs.handleJoin(request, target, s, parts[0], response);
    }
    if (std.mem.eql(u8, path, "/_matrix/client/v3/createRoom") and method == .POST) return hs.handleCreateRoom(request, s, body, response);
    if (segments(path, "/_matrix/client/v3/rooms/", &seg_out, &seg_buffer)) |parts| {
        // The routes that change the user's own membership, which a user
        // who is not joined may ask.
        if (parts.len == 2 and method == .POST) {
            if (std.mem.eql(u8, parts[1], "join")) return hs.handleJoin(request, target, s, parts[0], response);
            if (std.mem.eql(u8, parts[1], "leave")) return hs.handleLeave(request, s, parts[0], body);
            if (std.mem.eql(u8, parts[1], "forget")) return hs.handleForget(request, s, parts[0]);
        }
        return hs.handleRoom(request, target, s, parts, body, response);
    }
    if (segments(path, "/_matrix/client/v1/media/", &seg_out, &seg_buffer)) |parts| {
        if (hs.is_legacy_media) return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized request");
        return hs.handleMedia(request, parts, target);
    }
    if (is_upload and method == .POST) {
        const world = hs.lock();
        defer hs.unlock();
        const id = try world.uploadMedia(content_type, body);
        try w.print("{{\"content_uri\":\"mxc://{s}/{s}\"}}", .{ world.server_name, id });
        return respond(request, response.written(), .ok);
    }
    if (segments(path, "/_matrix/client/v3/pushrules/global/", &seg_out, &seg_buffer)) |parts| {
        if (method == .PUT or method == .DELETE) return hs.handlePushRule(request, target, s, parts, method, body);
    }
    if (segments(path, "/_matrix/client/v3/user/", &seg_out, &seg_buffer)) |parts| {
        if (parts.len == 2 and std.mem.eql(u8, parts[1], "filter") and method == .POST) return respond(request, "{\"filter_id\":\"1\"}", .ok);
        if (parts.len >= 3 and std.mem.eql(u8, parts[1], "account_data")) return respondError(request, .not_found, "M_NOT_FOUND", "No account data");
    }
    if (std.mem.startsWith(u8, path, "/_matrix/client/v3/pushrules")) {
        hs.mutex.lockUncancelable(io);
        defer hs.mutex.unlock(io);
        return respond(request, hs.world.getAccountData(s.user_id, "m.push_rules") orelse "{\"global\":{}}", .ok);
    }
    if (segments(path, "/_matrix/client/v3/profile/", &seg_out, &seg_buffer)) |parts| {
        if (method == .PUT) return hs.handleSetProfile(request, s, parts, body);
    }
    if (std.mem.eql(u8, path, "/_matrix/client/v3/capabilities")) return respond(request, "{\"capabilities\":{}}", .ok);
    return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized request");
}

/// Whether the next request is to be refused as too many, which it then
/// no longer is.
fn takeLimit(hs: *Homeserver) bool {
    hs.mutex.lockUncancelable(hs.io);
    defer hs.mutex.unlock(hs.io);
    const is_limited = hs.limit_next;
    hs.limit_next = false;
    return is_limited;
}

fn respond(request: *http.Server.Request, body: []const u8, status: http.Status) HandleError!void {
    request.respond(body, .{
        .status = status,
        .extra_headers = &.{.{ .name = "content-type", .value = "application/json" }},
    }) catch return error.ConnectionDropped;
}

fn respondError(request: *http.Server.Request, status: http.Status, errcode: []const u8, message: []const u8) HandleError!void {
    var buffer: [256]u8 = undefined;
    const body = std.mem.print(&buffer, "{{\"errcode\":\"{s}\",\"error\":\"{s}\"}}", .{ errcode, message }) catch unreachable;
    return respond(request, body, status);
}

fn handleLogin(hs: *Homeserver, request: *http.Server.Request, body: []const u8, w: *Io.Writer) HandleError!void {
    const Login = struct {
        identifier: ?struct { user: ?[]const u8 = null } = null,
        user: ?[]const u8 = null,
        password: []const u8 = "",
        device_id: ?[]const u8 = null,
    };
    const parsed = std.json.parseFromSlice(Login, hs.gpa, body, .{ .ignore_unknown_fields = true }) catch
        return respondError(request, .bad_request, "M_BAD_JSON", "Bad login");
    defer parsed.deinit();
    const user = if (parsed.value.identifier) |i| i.user orelse parsed.value.user orelse "" else parsed.value.user orelse "";
    hs.mutex.lockUncancelable(hs.io);
    const session = try hs.world.login(user, parsed.value.password, parsed.value.device_id);
    hs.mutex.unlock(hs.io);
    const s = session orelse return respondError(request, .forbidden, "M_FORBIDDEN", "Invalid username or password");
    try w.print("{{\"user_id\":\"{s}\",\"access_token\":\"{s}\",\"device_id\":\"{s}\",\"home_server\":\"{s}\"}}", .{ s.user_id, s.token, s.device_id, hs.world.server_name });
    return respond(request, w.buffered(), .ok);
}

/// What a sync's filter asks of the response.
const SyncFilter = struct {
    timeline_limit: u32 = 10,
    lazy_load_members: bool = false,
    /// False for a filter whose `room.rooms` is an empty list, which asks
    /// for no room, as a client syncs only to send what it must first.
    has_rooms: bool = true,
};

fn readFilter(gpa: Allocator, text: []const u8) SyncFilter {
    const Filter = struct {
        room: ?struct {
            rooms: ?[]const []const u8 = null,
            timeline: ?struct { limit: ?u32 = null } = null,
            state: ?struct { lazy_load_members: ?bool = null } = null,
        } = null,
    };
    const parsed = std.json.parseFromSlice(Filter, gpa, text, .{ .ignore_unknown_fields = true }) catch return .{};
    defer parsed.deinit();
    const room = parsed.value.room orelse return .{};
    return .{
        .timeline_limit = if (room.timeline) |t| t.limit orelse 10 else 10,
        .lazy_load_members = if (room.state) |s| s.lazy_load_members orelse false else false,
        .has_rooms = if (room.rooms) |r| r.len != 0 else true,
    };
}

fn handleSync(hs: *Homeserver, request: *http.Server.Request, target: Target, session: World.Session, response: *Io.Writer.Allocating, scratch: *std.ArrayList([]const u8)) HandleError!void {
    const io = hs.io;
    var buffer: [512]u8 = undefined;
    const since: ?u64 = if (target.param("since", &buffer)) |s|
        (if (s.len > 1 and s[0] == 's') std.fmt.parseInt(u64, s[1..], 10) catch null else null)
    else
        null;
    const timeout_ms: u64 = if (target.param("timeout", &buffer)) |t| std.fmt.parseInt(u64, t, 10) catch 0 else 0;
    const filter: SyncFilter = if (target.param("filter", &buffer)) |f| readFilter(hs.gpa, f) else .{};

    hs.mutex.lockUncancelable(io);
    defer hs.mutex.unlock(io);
    hs.last_since = since;
    hs.sync_count += 1;
    if (since) |s| if (timeout_ms != 0) {
        const deadline = Io.Clock.awake.now(io).addDuration(.fromMilliseconds(@intCast(timeout_ms)));
        while (!hs.world.hasNews(session, s) and !hs.is_stopping) {
            hs.changed.waitTimeout(io, &hs.mutex, .{ .deadline = .{ .raw = deadline, .clock = .awake } }) catch break;
        }
    };
    response.clearRetainingCapacity();
    try hs.world.writeSync(&response.writer, .{ .session = session, .since = since, .timeline_limit = filter.timeline_limit, .lazy_load_members = filter.lazy_load_members, .has_rooms = filter.has_rooms }, scratch);
    if (hs.corrupt_next_sync) {
        hs.corrupt_next_sync = false;
        const rooms = std.mem.find(u8, response.written(), "\"rooms\":") orelse response.written().len;
        response.shrinkRetainingCapacity(rooms);
        try response.writer.writeAll("\"rooms\":]}");
    }
    if (hs.drop_next_sync) {
        hs.drop_next_sync = false;
        // The head promises the whole body, and half of it comes.
        const body = response.written();
        var stream = request.respondStreaming(&.{}, .{ .content_length = body.len }) catch return error.ConnectionDropped;
        stream.writer.writeAll(body[0 .. body.len / 2]) catch {};
        stream.flush() catch {};
        return error.ConnectionDropped;
    }
    return respond(request, response.written(), .ok);
}

fn handleRoom(hs: *Homeserver, request: *http.Server.Request, target: Target, session: World.Session, parts: []const []const u8, body: []const u8, response: *Io.Writer.Allocating) HandleError!void {
    const io = hs.io;
    hs.mutex.lockUncancelable(io);
    var locked = true;
    defer if (locked) hs.mutex.unlock(io);
    const room = hs.world.findRoom(parts[0]) orelse return respondError(request, .not_found, "M_NOT_FOUND", "Unknown room");
    const membership = room.membershipOf(session.user_id) orelse "leave";
    if (!std.mem.eql(u8, membership, "join")) return respondError(request, .forbidden, "M_FORBIDDEN", "You are not in this room");
    const w = &response.writer;
    response.clearRetainingCapacity();
    if (parts.len == 4 and std.mem.eql(u8, parts[1], "send") and request.head.method == .PUT) {
        const event_id = if (hs.world.findTransaction(room, session.token, parts[3])) |e| e.id else (try hs.world.addEvent(room, .{
            .type = parts[2],
            .sender = session.user_id,
            .content = if (body.len == 0) "{}" else body,
            .token = session.token,
            .transaction_id = parts[3],
        })).id;
        try w.print("{{\"event_id\":\"{s}\"}}", .{event_id});
        hs.changed.broadcast(io);
        return respond(request, response.written(), .ok);
    }
    if (parts.len == 4 and std.mem.eql(u8, parts[1], "redact") and request.head.method == .PUT) {
        const event_id = if (hs.world.findTransaction(room, session.token, parts[3])) |e| e.id else blk: {
            if (room.findEvent(parts[2]) == null) return respondError(request, .not_found, "M_NOT_FOUND", "Unknown event");
            const Reason = struct { reason: ?[]const u8 = null };
            const parsed = std.json.parseFromSlice(Reason, hs.gpa, if (body.len == 0) "{}" else body, .{ .ignore_unknown_fields = true }) catch
                return respondError(request, .bad_request, "M_BAD_JSON", "Bad redaction");
            defer parsed.deinit();
            break :blk (try hs.world.redact(room, parts[2], session.user_id, parsed.value.reason, session.token, parts[3])).id;
        };
        try w.print("{{\"event_id\":\"{s}\"}}", .{event_id});
        hs.changed.broadcast(io);
        return respond(request, response.written(), .ok);
    }
    if (parts.len == 2 and std.mem.eql(u8, parts[1], "invite") and request.head.method == .POST) {
        const Invite = struct { user_id: []const u8, reason: ?[]const u8 = null };
        const parsed = std.json.parseFromSlice(Invite, hs.gpa, body, .{ .ignore_unknown_fields = true }) catch
            return respondError(request, .bad_request, "M_BAD_JSON", "An invite names a user_id");
        defer parsed.deinit();
        const user_id = parsed.value.user_id;
        // A user the server does not know is invited all the same, as
        // Synapse invites them.
        if (!isUserId(user_id)) return respondError(request, .bad_request, "M_INVALID_PARAM", "Expected a user id of the form @localpart:domain");
        const theirs = room.membershipOf(user_id) orelse "leave";
        if (std.mem.eql(u8, theirs, "join")) return respondError(request, .forbidden, "M_FORBIDDEN", "The user is already in the room");
        if (std.mem.eql(u8, theirs, "ban")) return respondError(request, .forbidden, "M_FORBIDDEN", "The user is banned from the room");
        if (!std.mem.eql(u8, theirs, "invite")) {
            try hs.world.inviteWith(room, session.user_id, user_id, .{ .reason = parsed.value.reason });
            hs.changed.broadcast(io);
        }
        return respond(request, "{}", .ok);
    }
    if (parts.len == 2 and request.head.method == .POST) if (std.meta.stringToEnum(World.Sanction, parts[1])) |action| {
        try hs.sanction(request, room, session, body, action);
        return;
    };
    if (parts.len == 3 and std.mem.eql(u8, parts[1], "typing") and request.head.method == .PUT) {
        if (!std.mem.eql(u8, parts[2], session.user_id)) return respondError(request, .forbidden, "M_FORBIDDEN", "You may set only your own typing");
        const Typing = struct { typing: bool, timeout: ?u64 = null };
        const parsed = std.json.parseFromSlice(Typing, hs.gpa, body, .{ .ignore_unknown_fields = true }) catch
            return respondError(request, .bad_request, "M_BAD_JSON", "Say whether the user is typing");
        defer parsed.deinit();
        hs.typing_requests += 1;
        hs.last_typing_timeout_ms = parsed.value.timeout;
        try hs.world.setUserTyping(room, session.user_id, parsed.value.typing);
        hs.changed.broadcast(io);
        return respond(request, "{}", .ok);
    }
    if (parts.len == 4 and std.mem.eql(u8, parts[1], "receipt")) {
        try hs.world.addReceipt(room, session.user_id, parts[3]);
        hs.changed.broadcast(io);
        return respond(request, "{}", .ok);
    }
    if (parts.len == 2 and std.mem.eql(u8, parts[1], "messages")) {
        var buffer: [512]u8 = undefined;
        const from_text = target.param("from", &buffer) orelse "";
        const from: u64 = if (from_text.len > 1 and (from_text[0] == 't' or from_text[0] == 's'))
            std.fmt.parseInt(u64, from_text[1..], 10) catch (hs.world.stream + 1)
        else
            hs.world.stream + 1;
        const limit: u32 = if (target.param("limit", &buffer)) |l| std.fmt.parseInt(u32, l, 10) catch 10 else 10;
        const lazy = if (target.param("filter", &buffer)) |f| std.mem.find(u8, f, "\"lazy_load_members\":true") != null else false;
        try hs.world.writeMessages(w, room, from, limit, lazy, session.token);
        hs.mutex.unlock(io);
        locked = false;
        return respond(request, response.written(), .ok);
    }
    if (parts.len == 2 and std.mem.eql(u8, parts[1], "members")) {
        var buffer: [64]u8 = undefined;
        const not_membership = target.param("not_membership", &buffer);
        try w.writeAll("{\"chunk\":[");
        var first = true;
        for (room.state.items) |i| {
            const e = &room.events.items[i];
            if (!std.mem.eql(u8, e.type, "m.room.member")) continue;
            if (not_membership) |m| if (std.mem.eql(u8, room.membershipOf(e.state_key.?).?, m)) continue;
            if (!first) try w.writeByte(',');
            first = false;
            try World.writeEvent(w, e, null, room.id);
        }
        try w.writeAll("]}");
        return respond(request, response.written(), .ok);
    }
    if ((parts.len == 3 or parts.len == 4) and std.mem.eql(u8, parts[1], "state") and request.head.method == .PUT) {
        const state_key = if (parts.len == 4) parts[3] else "";
        const parsed = std.json.parseFromSlice(std.json.Value, hs.gpa, body, .{}) catch
            return respondError(request, .bad_request, "M_NOT_JSON", "The body is not JSON");
        defer parsed.deinit();
        if (parsed.value != .object) return respondError(request, .bad_request, "M_BAD_JSON", "The body is no object");
        if (!try room.allowsState(hs.gpa, session.user_id, parts[2], state_key)) {
            return respondError(request, .forbidden, "M_FORBIDDEN", "Your power level is too low");
        }
        const event = try hs.world.addEvent(room, .{ .type = parts[2], .sender = session.user_id, .state_key = state_key, .content = body });
        try w.print("{{\"event_id\":\"{s}\"}}", .{event.id});
        hs.changed.broadcast(io);
        return respond(request, response.written(), .ok);
    }
    if ((parts.len == 3 or parts.len == 4) and std.mem.eql(u8, parts[1], "state") and request.head.method == .GET) {
        const state_key = if (parts.len == 4) parts[3] else "";
        const e = room.getState(parts[2], state_key) orelse return respondError(request, .not_found, "M_NOT_FOUND", "Event not found");
        const from = (std.mem.find(u8, e.head, "\"content\":") orelse return respondError(request, .internal_server_error, "M_UNKNOWN", "No content")) + "\"content\":".len;
        const to = std.mem.findPos(u8, e.head, from, ",\"origin_server_ts\":") orelse return respondError(request, .internal_server_error, "M_UNKNOWN", "No content");
        return respond(request, e.head[from..to], .ok);
    }
    return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized room request");
}

/// `POST /join/{roomIdOrAlias}` and `POST /rooms/{roomId}/join`: joins a
/// room the user is invited to or that anyone may join, as named by its id
/// or an alias. A room on another server takes a `via` (or the older
/// `server_name`) that names this one, as the only server in it.
fn handleJoin(hs: *Homeserver, request: *http.Server.Request, target: Target, session: World.Session, id_or_alias: []const u8, response: *Io.Writer.Allocating) HandleError!void {
    const world = hs.lock();
    defer hs.unlock();
    const is_alias = id_or_alias.len != 0 and id_or_alias[0] == '#';
    const room = (if (is_alias) world.findAlias(id_or_alias) else world.findRoom(id_or_alias)) orelse
        return respondError(request, .not_found, "M_NOT_FOUND", if (is_alias) "Room alias not found" else "Unknown room");
    if (!is_alias) {
        const server = if (std.mem.findScalar(u8, id_or_alias, ':')) |colon| id_or_alias[colon + 1 ..] else "";
        if (!std.mem.eql(u8, server, world.server_name) and !target.hasValue("via", world.server_name) and !target.hasValue("server_name", world.server_name)) {
            return respondError(request, .not_found, "M_NOT_FOUND", "No known servers");
        }
    }
    const membership = room.membershipOf(session.user_id) orelse "leave";
    if (std.mem.eql(u8, membership, "ban")) return respondError(request, .forbidden, "M_FORBIDDEN", "You are banned from this room");
    const is_member = std.mem.eql(u8, membership, "join");
    if (!is_member and !std.mem.eql(u8, membership, "invite") and !room.isPublic()) {
        return respondError(request, .forbidden, "M_FORBIDDEN", "You are not invited to this room");
    }
    if (!is_member) try world.join(room, session.user_id);
    response.clearRetainingCapacity();
    try response.writer.writeAll("{\"room_id\":");
    try std.json.Stringify.encodeJsonString(room.id, .{}, &response.writer);
    try response.writer.writeByte('}');
    return respond(request, response.written(), .ok);
}

/// `POST /rooms/{roomId}/leave`: leaves a room, or declines its invite.
fn handleLeave(hs: *Homeserver, request: *http.Server.Request, session: World.Session, room_id: []const u8, body: []const u8) HandleError!void {
    const Leave = struct { reason: ?[]const u8 = null };
    const parsed = std.json.parseFromSlice(Leave, hs.gpa, if (body.len == 0) "{}" else body, .{ .ignore_unknown_fields = true }) catch
        return respondError(request, .bad_request, "M_BAD_JSON", "Bad leave");
    defer parsed.deinit();
    const world = hs.lock();
    defer hs.unlock();
    const room = world.findRoom(room_id) orelse return respondError(request, .not_found, "M_NOT_FOUND", "Unknown room");
    const membership = room.membershipOf(session.user_id) orelse return respondError(request, .forbidden, "M_FORBIDDEN", "You are not in this room");
    if (std.mem.eql(u8, membership, "ban")) return respondError(request, .forbidden, "M_FORBIDDEN", "You are banned from this room");
    if (!std.mem.eql(u8, membership, "leave")) try world.leave(room, session.user_id, parsed.value.reason);
    return respond(request, "{}", .ok);
}

/// `POST /rooms/{roomId}/kick`, `/ban` and `/unban`, from a member of the
/// room, which the caller holds locked: the checks of the target's
/// membership that Synapse makes before the rules of authorization, and
/// then the power levels, as those rules read them.
fn sanction(hs: *Homeserver, request: *http.Server.Request, room: *World.Room, session: World.Session, body: []const u8, action: World.Sanction) HandleError!void {
    const Member = struct { user_id: []const u8, reason: ?[]const u8 = null };
    const parsed = std.json.parseFromSlice(Member, hs.gpa, body, .{ .ignore_unknown_fields = true }) catch
        return respondError(request, .bad_request, "M_MISSING_PARAM", "Missing params: ['user_id']");
    defer parsed.deinit();
    const user_id = parsed.value.user_id;
    if (!isUserId(user_id)) return respondError(request, .bad_request, "M_INVALID_PARAM", "Expected a user id of the form @localpart:domain");
    const theirs = room.membershipOf(user_id) orelse "leave";
    const is_banned = std.mem.eql(u8, theirs, "ban");
    switch (action) {
        .unban => if (!is_banned) return respondError(request, .forbidden, "M_BAD_STATE", "Cannot unban user who was not banned"),
        .kick => {
            if (is_banned) return respondError(request, .forbidden, "M_BAD_STATE", "Cannot kick user who was banned");
            if (std.mem.eql(u8, theirs, "leave")) return respondError(request, .forbidden, "M_FORBIDDEN", "The target user is not in the room");
        },
        .ban => {},
    }
    if (!try room.allowsSanction(hs.gpa, session.user_id, user_id, action)) {
        return respondError(request, .forbidden, "M_FORBIDDEN", "Your power level is too low");
    }
    try hs.world.sanction(room, session.user_id, user_id, action, parsed.value.reason);
    hs.changed.broadcast(hs.io);
    return respond(request, "{}", .ok);
}

/// Whether `s` has the form of a user id, `@localpart:domain`.
fn isUserId(s: []const u8) bool {
    if (s.len < 4 or s[0] != '@') return false;
    const colon = std.mem.findScalar(u8, s, ':') orelse return false;
    return colon > 1 and colon + 1 < s.len;
}

/// `POST /rooms/{roomId}/forget`, for a room the user has left. The fake
/// keeps no record of it: a sync names a left room only in the first sync
/// after the leave, as Synapse does after a forget too, and the fake takes
/// no filter with `include_leave`.
fn handleForget(hs: *Homeserver, request: *http.Server.Request, session: World.Session, room_id: []const u8) HandleError!void {
    const world = hs.lock();
    defer hs.unlock();
    const room = world.findRoom(room_id) orelse return respondError(request, .not_found, "M_NOT_FOUND", "Unknown room");
    const membership = room.membershipOf(session.user_id) orelse return respondError(request, .not_found, "M_NOT_FOUND", "You were never in this room");
    if (std.mem.eql(u8, membership, "join") or std.mem.eql(u8, membership, "invite")) {
        return respondError(request, .bad_request, "M_UNKNOWN", "Leave the room before you forget it");
    }
    return respond(request, "{}", .ok);
}

/// `GET /profile/{userId}` and `GET /profile/{userId}/{keyName}`: the
/// profile of a user of the world, `M_NOT_FOUND` for a user it does not
/// have, or `M_FORBIDDEN` when `World.profiles_shared_only` hides it.
fn handleProfile(hs: *Homeserver, request: *http.Server.Request, token: ?[]const u8, parts: []const []const u8, w: *Io.Writer) HandleError!void {
    if (parts.len > 2) return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized request");
    const world = hs.lock();
    defer hs.unlock();
    if (world.profiles_shared_only) {
        const session = if (token) |t| world.findSession(t) else null;
        const may_see = if (session) |s| std.mem.eql(u8, s.user_id, parts[0]) or world.shareRoom(s.user_id, parts[0]) else false;
        if (!may_see) return respondError(request, .forbidden, "M_FORBIDDEN", "You share no room with this user");
    }
    const user = world.findUser(parts[0]) orelse return respondError(request, .not_found, "M_NOT_FOUND", "Profile was not found");
    const fields = [_]struct { []const u8, ?[]const u8 }{ .{ "displayname", user.display_name }, .{ "avatar_url", user.avatar_url } };
    try w.writeByte('{');
    var is_first = true;
    for (fields) |f| {
        const value = f[1] orelse continue;
        if (parts.len == 2 and !std.mem.eql(u8, parts[1], f[0])) continue;
        if (!is_first) try w.writeByte(',');
        is_first = false;
        try std.json.Stringify.encodeJsonString(f[0], .{}, w);
        try w.writeByte(':');
        try std.json.Stringify.encodeJsonString(value, .{}, w);
    }
    try w.writeByte('}');
    if (parts.len == 2 and is_first) return respondError(request, .not_found, "M_NOT_FOUND", "The profile has no such field");
    return respond(request, w.buffered(), .ok);
}

/// `PUT /profile/{userId}/displayname` and `PUT /profile/{userId}/avatar_url`,
/// which only the user may do, and which tell their rooms.
fn handleSetProfile(hs: *Homeserver, request: *http.Server.Request, session: World.Session, parts: []const []const u8, body: []const u8) HandleError!void {
    if (parts.len != 2) return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized request");
    const is_name = std.mem.eql(u8, parts[1], "displayname");
    if (!is_name and !std.mem.eql(u8, parts[1], "avatar_url")) return respondError(request, .bad_request, "M_INVALID_PARAM", "Unknown profile field");
    if (!std.mem.eql(u8, session.user_id, parts[0])) return respondError(request, .forbidden, "M_FORBIDDEN", "You may change only your own profile");
    var arena_state: std.heap.ArenaAllocator = .init(hs.gpa);
    defer arena_state.deinit();
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena_state.allocator(), body, .{}) catch
        return respondError(request, .bad_request, "M_NOT_JSON", "The body is not JSON");
    if (parsed != .object) return respondError(request, .bad_request, "M_BAD_JSON", "The body is no object");
    const value = stringField(parsed.object, parts[1]);
    const world = hs.lock();
    defer hs.unlock();
    const user = world.findUser(session.user_id).?;
    if (is_name) {
        try world.setProfile(user.id, value, user.avatar_url);
    } else {
        try world.setProfile(user.id, user.display_name, value);
    }
    return respond(request, "{}", .ok);
}

/// `POST /createRoom`: reads the request as the specification names its
/// fields and makes the room, or answers with the error the specification
/// gives: `M_ROOM_IN_USE` for an alias that is taken,
/// `M_UNSUPPORTED_ROOM_VERSION`, `M_INVALID_ROOM_STATE` for an
/// `initial_state` that sets the room's creation or a member, and
/// `M_NOT_JSON` or `M_BAD_JSON` for a body that is no such request.
fn handleCreateRoom(hs: *Homeserver, request: *http.Server.Request, session: World.Session, body: []const u8, response: *Io.Writer.Allocating) HandleError!void {
    var arena_state: std.heap.ArenaAllocator = .init(hs.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, if (body.len == 0) "{}" else body, .{}) catch
        return respondError(request, .bad_request, "M_NOT_JSON", "The body is not JSON");
    if (parsed != .object) return respondError(request, .bad_request, "M_BAD_JSON", "The body is no object");
    const fields = parsed.object;
    var options: World.CreateOptions = .{};
    const visibility = stringField(fields, "visibility") orelse "private";
    options.preset = if (std.mem.eql(u8, visibility, "public")) .public_chat else .private_chat;
    if (fields.get("preset")) |p| {
        if (p != .string) return respondError(request, .bad_request, "M_BAD_JSON", "The preset is a string");
        options.preset = std.meta.stringToEnum(World.CreateOptions.Preset, p.string) orelse
            return respondError(request, .bad_request, "M_BAD_JSON", "Unknown preset");
    }
    options.name = stringField(fields, "name");
    options.topic = stringField(fields, "topic");
    options.is_direct = if (fields.get("is_direct")) |d| d == .bool and d.bool else false;
    // Synapse 1.167 makes rooms of version 12 unless asked for another,
    // whose creators outrank every power level.
    options.room_version = "12";
    if (stringField(fields, "room_version")) |v| {
        const supported = [_][]const u8{ "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12" };
        for (supported) |known| {
            if (std.mem.eql(u8, known, v)) break;
        } else return respondError(request, .bad_request, "M_UNSUPPORTED_ROOM_VERSION", "Unsupported room version");
        options.room_version = v;
    }
    var invite: std.ArrayList([]const u8) = .empty;
    if (fields.get("invite")) |list| {
        if (list != .array) return respondError(request, .bad_request, "M_BAD_JSON", "invite is a list of user ids");
        for (list.array.items) |u| {
            if (u != .string) return respondError(request, .bad_request, "M_BAD_JSON", "invite is a list of user ids");
            try invite.append(arena, u.string);
        }
    }
    options.invite = invite.items;
    var state: std.ArrayList(World.CreateOptions.StateEvent) = .empty;
    if (fields.get("initial_state")) |list| {
        if (list != .array) return respondError(request, .bad_request, "M_BAD_JSON", "initial_state is a list of events");
        for (list.array.items) |e| {
            if (e != .object) return respondError(request, .bad_request, "M_BAD_JSON", "initial_state is a list of events");
            const event_type = stringField(e.object, "type") orelse return respondError(request, .bad_request, "M_BAD_JSON", "A state event has a type");
            const content = e.object.get("content") orelse return respondError(request, .bad_request, "M_BAD_JSON", "A state event has a content");
            if (std.mem.eql(u8, event_type, "m.room.create") or std.mem.eql(u8, event_type, "m.room.member")) {
                return respondError(request, .bad_request, "M_INVALID_ROOM_STATE", "initial_state sets neither the creation nor a member");
            }
            try state.append(arena, .{
                .type = event_type,
                .state_key = stringField(e.object, "state_key") orelse "",
                .content = try std.json.Stringify.valueAlloc(arena, content, .{}),
            });
        }
    }
    options.initial_state = state.items;
    const world = hs.lock();
    defer hs.unlock();
    for (options.invite) |u| if (!isUserId(u)) return respondError(request, .bad_request, "M_INVALID_PARAM", "Expected a user id of the form @localpart:domain");
    if (stringField(fields, "room_alias_name")) |name| {
        const alias = try std.fmt.allocPrint(arena, "#{s}:{s}", .{ name, world.server_name });
        if (world.findAlias(alias) != null) return respondError(request, .bad_request, "M_ROOM_IN_USE", "Room alias already taken");
        options.alias = alias;
    }
    const room = try world.createRoomAs(session.user_id, options);
    response.clearRetainingCapacity();
    try response.writer.writeAll("{\"room_id\":");
    try std.json.Stringify.encodeJsonString(room.id, .{}, &response.writer);
    try response.writer.writeByte('}');
    return respond(request, response.written(), .ok);
}

fn stringField(object: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const value = object.get(name) orelse return null;
    return if (value == .string) value.string else null;
}

/// `/keys/upload`, `/keys/query` and `/keys/claim`, whose bodies are read
/// into `std.json.Value` and whose keys are kept as the JSON std writes
/// back, which holds the same values and so the same signatures.
fn handleKeys(hs: *Homeserver, request: *http.Server.Request, session: World.Session, action: []const u8, body: []const u8, response: *Io.Writer.Allocating) HandleError!void {
    var arena_state: std.heap.ArenaAllocator = .init(hs.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, if (body.len == 0) "{}" else body, .{}) catch
        return respondError(request, .bad_request, "M_BAD_JSON", "Bad keys request");
    if (parsed != .object) return respondError(request, .bad_request, "M_BAD_JSON", "Bad keys request");
    const root = parsed.object;
    const world = hs.lock();
    defer hs.unlock();
    response.clearRetainingCapacity();
    const w = &response.writer;
    if (std.mem.eql(u8, action, "upload")) {
        const device = try world.getDevice(session.user_id, session.device_id);
        if (root.get("device_keys")) |keys| try world.setDeviceKeys(device, try std.json.Stringify.valueAlloc(arena, keys, .{}));
        if (root.get("one_time_keys")) |keys| if (keys == .object) {
            var it = keys.object.iterator();
            while (it.next()) |entry| try world.addOneTimeKey(device, entry.key_ptr.*, try std.json.Stringify.valueAlloc(arena, entry.value_ptr.*, .{}));
        };
        if (root.get("fallback_keys")) |keys| if (keys == .object) {
            var it = keys.object.iterator();
            if (it.next()) |entry| try world.setFallbackKey(device, entry.key_ptr.*, try std.json.Stringify.valueAlloc(arena, entry.value_ptr.*, .{}));
        };
        try w.print("{{\"one_time_key_counts\":{{\"signed_curve25519\":{d}}}}}", .{device.one_time_keys.items.len});
        return respond(request, response.written(), .ok);
    }
    if (std.mem.eql(u8, action, "query")) {
        try w.writeAll("{\"device_keys\":{");
        const wanted = root.get("device_keys") orelse std.json.Value{ .object = .empty };
        if (wanted == .object) {
            var it = wanted.object.iterator();
            var first_user = true;
            while (it.next()) |entry| {
                const user_id = entry.key_ptr.*;
                if (!first_user) try w.writeByte(',');
                first_user = false;
                try std.json.Stringify.encodeJsonString(user_id, .{}, w);
                try w.writeAll(":{");
                var first = true;
                for (world.devices.items) |d| {
                    if (!std.mem.eql(u8, d.user_id, user_id) or d.is_hidden) continue;
                    const keys = d.keys orelse continue;
                    if (entry.value_ptr.* == .array and entry.value_ptr.array.items.len != 0) {
                        for (entry.value_ptr.array.items) |id| {
                            if (id == .string and std.mem.eql(u8, id.string, d.device_id)) break;
                        } else continue;
                    }
                    if (!first) try w.writeByte(',');
                    first = false;
                    try std.json.Stringify.encodeJsonString(d.device_id, .{}, w);
                    try w.writeByte(':');
                    try w.writeAll(keys);
                }
                try w.writeByte('}');
            }
        }
        try w.writeByte('}');
        var users: std.ArrayList([]const u8) = .empty;
        if (wanted == .object) try users.appendSlice(arena, wanted.object.keys());
        try trust.writeQuerySections(world, arena, session.user_id, users.items, w);
        try w.writeAll(",\"failures\":{}}");
        return respond(request, response.written(), .ok);
    }
    if (std.mem.eql(u8, action, "claim")) {
        try w.writeAll("{\"one_time_keys\":{");
        const wanted = root.get("one_time_keys") orelse std.json.Value{ .object = .empty };
        if (wanted == .object) {
            var it = wanted.object.iterator();
            var first_user = true;
            while (it.next()) |entry| {
                if (entry.value_ptr.* != .object) continue;
                const user_id = entry.key_ptr.*;
                if (!first_user) try w.writeByte(',');
                first_user = false;
                try std.json.Stringify.encodeJsonString(user_id, .{}, w);
                try w.writeAll(":{");
                var first = true;
                var devices = entry.value_ptr.object.iterator();
                while (devices.next()) |d| {
                    const device = world.findDevice(user_id, d.key_ptr.*) orelse continue;
                    const key = world.claimKey(device) orelse continue;
                    if (!first) try w.writeByte(',');
                    first = false;
                    try std.json.Stringify.encodeJsonString(device.device_id, .{}, w);
                    try w.writeAll(":{");
                    try std.json.Stringify.encodeJsonString(key.id, .{}, w);
                    try w.writeByte(':');
                    try w.writeAll(key.json);
                    try w.writeByte('}');
                }
                try w.writeByte('}');
            }
        }
        try w.writeAll("},\"failures\":{}}");
        return respond(request, response.written(), .ok);
    }
    return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized keys request");
}

/// Answers a request of cross-signing, account data or key backup, which
/// `trust.zig` serves, and returns whether it was one.
fn handleTrust(hs: *Homeserver, request: *http.Server.Request, session: World.Session, path: []const u8, query: []const u8, body: []const u8, response: *Io.Writer.Allocating) HandleError!bool {
    var arena_state: std.heap.ArenaAllocator = .init(hs.gpa);
    defer arena_state.deinit();
    response.clearRetainingCapacity();
    const world = hs.lock();
    const answer = trust.handle(world, arena_state.allocator(), session.user_id, request.head.method, path, query, body, &response.writer);
    hs.unlock();
    const a = (try answer) orelse return false;
    if (a.errcode) |code| try respondError(request, a.status, code, a.message) else try respond(request, response.written(), a.status);
    return true;
}

/// `PUT /sendToDevice/{type}/{txn}`: queues each message for its device.
fn handleSendToDevice(hs: *Homeserver, request: *http.Server.Request, session: World.Session, parts: []const []const u8, body: []const u8) HandleError!void {
    if (parts.len != 2 or request.head.method != .PUT) return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized to-device request");
    var arena_state: std.heap.ArenaAllocator = .init(hs.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{}) catch
        return respondError(request, .bad_request, "M_BAD_JSON", "Bad to-device request");
    const messages = if (parsed == .object) parsed.object.get("messages") else null;
    const world = hs.lock();
    defer hs.unlock();
    if (try world.noteToDeviceTransaction(session.token, parts[1])) return respond(request, "{}", .ok);
    if (messages) |m| if (m == .object) {
        var users = m.object.iterator();
        while (users.next()) |user| {
            if (user.value_ptr.* != .object) continue;
            var devices = user.value_ptr.object.iterator();
            while (devices.next()) |device| {
                const content = try std.json.Stringify.valueAlloc(arena, device.value_ptr.*, .{});
                try world.sendToDevice(session.user_id, parts[0], user.key_ptr.*, device.key_ptr.*, content);
            }
        }
    };
    return respond(request, "{}", .ok);
}

/// The largest upload, which `/config` reports.
const max_upload = 100 * 1024 * 1024;

/// Serves a file, a thumbnail or the limits of the media repository, on
/// the routes of v1.11 and the old ones alike. A thumbnail is the file
/// `<id>-thumbnail` when the world has one, and else the file itself, as
/// the fake makes no pictures.
fn handleMedia(hs: *Homeserver, request: *http.Server.Request, parts: []const []const u8, target: Target) HandleError!void {
    if (parts.len == 1 and std.mem.eql(u8, parts[0], "config")) {
        var buffer: [64]u8 = undefined;
        return respond(request, std.mem.print(&buffer, "{{\"m.upload.size\":{d}}}", .{max_upload}) catch unreachable, .ok);
    }
    if (parts.len != 3) return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized media request");
    const is_thumbnail = std.mem.eql(u8, parts[0], "thumbnail");
    if (!is_thumbnail and !std.mem.eql(u8, parts[0], "download")) return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized media request");
    if (!std.mem.eql(u8, parts[1], hs.world.server_name)) return respondError(request, .not_found, "M_NOT_FOUND", "Unknown media");
    var name_buffer: [256]u8 = undefined;
    var thumbnail_name: ?[]const u8 = null;
    if (is_thumbnail) {
        var buffer: [32]u8 = undefined;
        for ([_][]const u8{ "width", "height" }) |param| {
            const value = target.param(param, &buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Thumbnails need a width and a height");
            _ = std.fmt.parseInt(u32, value, 10) catch return respondError(request, .bad_request, "M_INVALID_PARAM", "A width and a height are numbers");
        }
        if (target.param("method", &buffer)) |m| if (!std.mem.eql(u8, m, "scale") and !std.mem.eql(u8, m, "crop")) {
            return respondError(request, .bad_request, "M_INVALID_PARAM", "The method is scale or crop");
        };
        thumbnail_name = std.mem.print(&name_buffer, "{s}-thumbnail", .{parts[2]}) catch null;
    }
    hs.mutex.lockUncancelable(hs.io);
    const media = (if (thumbnail_name) |n| hs.world.findMedia(n) else null) orelse hs.world.findMedia(parts[2]);
    if (media != null) hs.media_requests += 1;
    hs.mutex.unlock(hs.io);
    const m = media orelse return respondError(request, .not_found, "M_NOT_FOUND", "Unknown media");
    request.respond(m.bytes, .{ .extra_headers = &.{.{ .name = "content-type", .value = m.content_type }} }) catch return error.ConnectionDropped;
}

/// Changes a push rule: `PUT` and `DELETE` of
/// `/_matrix/client/v3/pushrules/global/{kind}/{ruleId}`, and `PUT` of its
/// `/enabled` and `/actions`.
fn handlePushRule(hs: *Homeserver, request: *http.Server.Request, target: Target, session: World.Session, parts: []const []const u8, method: http.Method, body: []const u8) HandleError!void {
    if (parts.len < 2 or parts.len > 3) return respondError(request, .bad_request, "M_UNRECOGNIZED", "Unrecognized push rule request");
    const kind = parts[0];
    const kinds = [_][]const u8{ "override", "content", "room", "sender", "underride" };
    for (kinds) |k| {
        if (std.mem.eql(u8, k, kind)) break;
    } else return respondError(request, .bad_request, "M_INVALID_PARAM", "Unknown kind of push rule");
    var arena_state: std.heap.ArenaAllocator = .init(hs.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var before_buffer: [256]u8 = undefined;
    var after_buffer: [256]u8 = undefined;
    const change: World.PushRuleChange = if (parts.len == 2) switch (method) {
        .DELETE => .delete,
        else => .{ .put = .{ .rule = body, .before = target.param("before", &before_buffer), .after = target.param("after", &after_buffer) } },
    } else if (std.mem.eql(u8, parts[2], "enabled")) blk: {
        const Enabled = struct { enabled: bool };
        const parsed = std.json.parseFromSliceLeaky(Enabled, arena, body, .{ .ignore_unknown_fields = true }) catch return respondError(request, .bad_request, "M_BAD_JSON", "Give enabled");
        break :blk .{ .enabled = parsed.enabled };
    } else if (std.mem.eql(u8, parts[2], "actions")) blk: {
        const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{}) catch return respondError(request, .bad_request, "M_BAD_JSON", "Give actions");
        const actions = if (parsed == .object) parsed.object.get("actions") else null;
        const a = actions orelse return respondError(request, .bad_request, "M_BAD_JSON", "Give actions");
        break :blk .{ .actions = try std.json.Stringify.valueAlloc(arena, a, .{}) };
    } else return respondError(request, .bad_request, "M_UNRECOGNIZED", "Unrecognized push rule request");
    const world = hs.lock();
    defer hs.unlock();
    return switch (try world.changePushRule(session.user_id, kind, parts[1], change)) {
        .changed => respond(request, "{}", .ok),
        .not_found => respondError(request, .not_found, "M_NOT_FOUND", "No such push rule"),
        .bad_rule => respondError(request, .bad_request, "M_BAD_JSON", "The rule is not valid"),
    };
}

/// The routes that drive the fake, under `/_fake/`:
/// - `POST inject?events=N&rooms=M`: adds messages.
/// - `POST drop-next-sync`, `POST corrupt-next-sync`: cut the next sync's
///   response in half, or break it after its device parts.
/// - `POST share-room-keys?user=ID`: sends the benchmark world's room keys
///   to each device of the user that uploaded its keys.
/// - `GET to-device-count?sender=ID[&user=ID]`: the to-device messages the
///   sender sent, to anyone or to one user.
/// - `GET last-session?room=ID`: the session of the newest encrypted event.
/// - `GET media-requests`: the files and thumbnails served.
/// - `POST replay?room=ID`: the newest message again under a new event id,
///   as a hostile server may send it.
/// - `POST hold-to-device?user=ID`, `POST release-to-device`: keep the
///   user's to-device messages out of every sync, and let them through.
/// - `POST hide-keys?user=ID`, `POST show-keys?user=ID`: leave the user's
///   devices out of `/keys/query`, and put them back as a change.
/// - `POST rotation?room=ID&msgs=N`: N messages per Megolm session.
/// - `POST event?room=ID`: adds the event of the body, of `type`, `sender`,
///   `content` and an optional `state_key`.
/// - `PUT account-data?user=ID&type=TYPE`: sets the user's account data.
/// - `GET backup-count?user=ID`: the room keys of the current backup.
/// - `POST limit-next`: answers the next request with an access token 429
///   `M_LIMIT_EXCEEDED`.
/// - `POST require-password`: an upload of cross-signing keys asks for the
///   user's password.
fn handleFake(hs: *Homeserver, request: *http.Server.Request, target: Target, path: []const u8, body: []const u8) HandleError!void {
    var buffer: [32]u8 = undefined;
    if (std.mem.eql(u8, path, "/_fake/event")) {
        var room_buffer: [256]u8 = undefined;
        const room_id = target.param("room", &room_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the room");
        var arena_state: std.heap.ArenaAllocator = .init(hs.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{}) catch return respondError(request, .bad_request, "M_BAD_JSON", "Give an event");
        if (parsed != .object) return respondError(request, .bad_request, "M_BAD_JSON", "Give an event");
        const fields = parsed.object;
        const event_type = fields.get("type") orelse return respondError(request, .bad_request, "M_BAD_JSON", "Give a type");
        const sender = fields.get("sender") orelse return respondError(request, .bad_request, "M_BAD_JSON", "Give a sender");
        const content = fields.get("content") orelse return respondError(request, .bad_request, "M_BAD_JSON", "Give a content");
        if (event_type != .string or sender != .string) return respondError(request, .bad_request, "M_BAD_JSON", "A type and a sender are strings");
        const state_key: ?[]const u8 = if (fields.get("state_key")) |k| (if (k == .string) k.string else null) else null;
        const world = hs.lock();
        defer hs.unlock();
        const room = world.findRoom(room_id) orelse return respondError(request, .not_found, "M_NOT_FOUND", "Unknown room");
        const e = try world.addEvent(room, .{
            .type = event_type.string,
            .sender = sender.string,
            .state_key = state_key,
            .content = try std.json.Stringify.valueAlloc(arena, content, .{}),
        });
        var response: [128]u8 = undefined;
        return respond(request, std.mem.print(&response, "{{\"event_id\":\"{s}\"}}", .{e.id}) catch unreachable, .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/account-data")) {
        var user_buffer: [256]u8 = undefined;
        var type_buffer: [256]u8 = undefined;
        const user_id = target.param("user", &user_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the user");
        const event_type = target.param("type", &type_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the type");
        const world = hs.lock();
        defer hs.unlock();
        try world.setAccountData(null, user_id, event_type, body);
        return respond(request, "{}", .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/inject")) {
        const events = if (target.param("events", &buffer)) |n| std.fmt.parseInt(u32, n, 10) catch 20 else 20;
        const rooms = if (target.param("rooms", &buffer)) |n| std.fmt.parseInt(u32, n, 10) catch 10 else 10;
        const world = hs.lock();
        defer hs.unlock();
        try world.inject(events, rooms);
        return respond(request, "{}", .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/limit-next")) {
        _ = hs.lock();
        defer hs.unlock();
        hs.limit_next = true;
        return respond(request, "{}", .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/require-password")) {
        const world = hs.lock();
        defer hs.unlock();
        world.trust.is_password_required = true;
        return respond(request, "{}", .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/drop-next-sync")) {
        _ = hs.lock();
        defer hs.unlock();
        hs.drop_next_sync = true;
        return respond(request, "{}", .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/corrupt-next-sync")) {
        _ = hs.lock();
        defer hs.unlock();
        hs.corrupt_next_sync = true;
        return respond(request, "{}", .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/media-requests")) {
        const count = blk: {
            _ = hs.lock();
            defer hs.unlock();
            break :blk hs.media_requests;
        };
        var response: [64]u8 = undefined;
        return respond(request, std.mem.print(&response, "{{\"count\":{d}}}", .{count}) catch unreachable, .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/to-device-count")) {
        var user_buffer: [256]u8 = undefined;
        const sender = target.param("sender", &user_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the sender");
        var recipient_buffer: [256]u8 = undefined;
        const count = hs.lock().countToDeviceFor(sender, target.param("user", &recipient_buffer));
        hs.unlock();
        var response: [64]u8 = undefined;
        return respond(request, std.mem.print(&response, "{{\"count\":{d}}}", .{count}) catch unreachable, .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/last-session")) {
        var room_buffer: [256]u8 = undefined;
        const room_id = target.param("room", &room_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the room");
        const world = hs.lock();
        defer hs.unlock();
        const room = world.findRoom(room_id) orelse return respondError(request, .not_found, "M_NOT_FOUND", "Unknown room");
        var response: [128]u8 = undefined;
        return respond(request, std.mem.print(&response, "{{\"session_id\":\"{s}\"}}", .{World.lastSessionId(room) orelse ""}) catch unreachable, .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/backup-count")) {
        var user_buffer: [256]u8 = undefined;
        const user_id = target.param("user", &user_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the user");
        const count = trust.backupKeyCount(hs.lock(), user_id);
        hs.unlock();
        var response: [64]u8 = undefined;
        return respond(request, std.mem.print(&response, "{{\"count\":{d}}}", .{count}) catch unreachable, .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/replay")) {
        var room_buffer: [256]u8 = undefined;
        const room_id = target.param("room", &room_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the room");
        const world = hs.lock();
        defer hs.unlock();
        const room = world.findRoom(room_id) orelse return respondError(request, .not_found, "M_NOT_FOUND", "Unknown room");
        const replay = try world.repeatEvent(room) orelse return respondError(request, .bad_request, "M_UNKNOWN", "The room's newest event is no message");
        var response: [128]u8 = undefined;
        return respond(request, std.mem.print(&response, "{{\"event_id\":\"{s}\"}}", .{replay.id}) catch unreachable, .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/hold-to-device")) {
        var user_buffer: [256]u8 = undefined;
        const user_id = target.param("user", &user_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the user");
        const world = hs.lock();
        defer hs.unlock();
        try world.holdToDevice(user_id);
        return respond(request, "{}", .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/release-to-device")) {
        const world = hs.lock();
        defer hs.unlock();
        const count = try world.releaseToDevice();
        var response: [64]u8 = undefined;
        return respond(request, std.mem.print(&response, "{{\"released\":{d}}}", .{count}) catch unreachable, .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/hide-keys") or std.mem.eql(u8, path, "/_fake/show-keys")) {
        var user_buffer: [256]u8 = undefined;
        const user_id = target.param("user", &user_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the user");
        const world = hs.lock();
        defer hs.unlock();
        const count = if (std.mem.eql(u8, path, "/_fake/hide-keys")) world.hideKeys(user_id) else try world.showKeys(user_id);
        var response: [64]u8 = undefined;
        return respond(request, std.mem.print(&response, "{{\"devices\":{d}}}", .{count}) catch unreachable, .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/rotation")) {
        var room_buffer: [256]u8 = undefined;
        const room_id = target.param("room", &room_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the room");
        const msgs = if (target.param("msgs", &buffer)) |n| std.fmt.parseInt(u32, n, 10) catch return respondError(request, .bad_request, "M_INVALID_PARAM", "msgs is a count") else return respondError(request, .bad_request, "M_MISSING_PARAM", "Give msgs");
        const world = hs.lock();
        defer hs.unlock();
        const room = world.findRoom(room_id) orelse return respondError(request, .not_found, "M_NOT_FOUND", "Unknown room");
        try world.setRotation(room, "@alice:fake.local", msgs);
        return respond(request, "{}", .ok);
    }
    if (std.mem.eql(u8, path, "/_fake/share-room-keys")) {
        var user_buffer: [256]u8 = undefined;
        const bots = hs.bots orelse return respondError(request, .not_found, "M_NOT_FOUND", "This world has no room keys to share");
        const user_id = target.param("user", &user_buffer) orelse return respondError(request, .bad_request, "M_MISSING_PARAM", "Name the user");
        const world = hs.lock();
        const count = bots.shareRoomKeys(world, hs.io, user_id) catch |err| {
            hs.unlock();
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return respondError(request, .bad_request, "M_UNKNOWN", @errorName(err));
        };
        hs.unlock();
        var response: [64]u8 = undefined;
        return respond(request, std.mem.print(&response, "{{\"shared\":{d}}}", .{count}) catch unreachable, .ok);
    }
    return respondError(request, .not_found, "M_UNRECOGNIZED", "Unrecognized fake request");
}
