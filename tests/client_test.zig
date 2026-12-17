//! The client against the fake homeserver, one test for each call, over
//! real HTTP on 127.0.0.1. Each test starts a fresh world of
//! `fake.World.initSmall`: alice in "The Garden" (60 messages, a receipt,
//! typing, an unread count), the encrypted "Vault", a direct chat with
//! bob, and an invite to "Party".

const std = @import("std");
const matrix = @import("matrix");
const fake = @import("fake");
const ScanningAllocator = @import("ScanningAllocator.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;

const garden_id = "!garden:fake.local";
const vault_id = "!vault:fake.local";
const chat_id = "!chat:fake.local";
const party_id = "!party:fake.local";
const alice = "@alice:fake.local";
const bob = "@bob:fake.local";

/// A world served by a fake homeserver.
const Server = struct {
    world: fake.World,
    hs: *fake.Homeserver,
    url_buffer: [64]u8,

    fn start() !*Server {
        const s = try gpa.create(Server);
        errdefer gpa.destroy(s);
        s.world = try fake.World.initSmall(gpa);
        errdefer s.world.deinit();
        s.hs = try fake.Homeserver.start(gpa, io, &s.world, 0);
        return s;
    }

    fn stop(s: *Server) void {
        s.hs.stop();
        s.world.deinit();
        gpa.destroy(s);
    }

    fn url(s: *Server) []const u8 {
        return s.hs.url(&s.url_buffer);
    }

    /// A client that knows the server, with a store in memory.
    fn client(s: *Server, options: matrix.Client.Options) !matrix.Client {
        var o = options;
        o.homeserver = s.url();
        return matrix.Client.init(gpa, io, o);
    }

    /// Starts `c` as a client logged in as alice, after its first sync. It
    /// starts `c` in place, since a client that has made a request must not
    /// move.
    fn aliceClient(s: *Server, c: *matrix.Client, options: matrix.Client.Options) !void {
        c.* = try s.client(options);
        errdefer c.deinit();
        try c.login(.{ .user = "alice", .password = "wonderland" });
        _ = try c.sync(.{});
    }

    fn say(s: *Server, room_id: []const u8, sender: []const u8, body: []const u8) !void {
        const world = s.hs.lock();
        defer s.hs.unlock();
        _ = try world.say(world.findRoom(room_id).?, sender, body);
    }

    /// Sets one of the server's switches, `end_after_next` or `drop_next`.
    fn set(s: *Server, comptime name: []const u8) void {
        _ = s.hs.lock();
        defer s.hs.unlock();
        @field(s.hs, name) = true;
    }

    /// Waits until the server has ended `count` connections by its
    /// switches.
    fn waitEnded(s: *Server, count: u32) !void {
        for (0..1000) |_| {
            if (s.hs.ended_connections.load(.acquire) >= count) return;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.Timeout;
    }

    fn createdRooms(s: *Server) u32 {
        const world = s.hs.lock();
        defer s.hs.unlock();
        return world.created_count;
    }
};

/// The bodies of the text messages in `room`'s timeline, oldest first.
fn bodies(room: *const matrix.Room, out: *std.ArrayList([]const u8), arena: std.mem.Allocator) !void {
    for (0..room.timeline.len()) |i| {
        const entry = room.timeline.get(i);
        if (!std.mem.eql(u8, entry.type, "m.room.message")) continue;
        const body = (try matrix.json.findString(entry.content, &.{"body"}, arena)) orelse continue;
        try out.append(arena, body);
    }
}

fn countEvent(room: *const matrix.Room, event_id: []const u8) usize {
    var n: usize = 0;
    for (0..room.timeline.len()) |i| {
        if (std.mem.eql(u8, room.timeline.get(i).id, event_id)) n += 1;
    }
    return n;
}

test "discovery finds the homeserver through its well-known file" {
    const s = try Server.start();
    defer s.stop();
    var c = try matrix.Client.init(gpa, io, .{});
    defer c.deinit();
    try std.testing.expectError(error.NoHomeserver, c.login(.{ .user = "alice", .password = "wonderland" }));
    try c.discover(s.url());
    try expectEqualStrings(s.url(), c.homeserver.?);
}

/// A server that takes connections and never answers, as Synapse on plain
/// HTTP waits for the end of a request line that a TLS handshake never
/// sends. It accepts none: the kernel takes them. It closes after five
/// seconds at most, so that a client with no timeout fails rather than
/// waits forever.
const Silent = struct {
    server: std.Io.net.Server,
    is_done: std.Io.Event = .unset,
    closer: std.Thread,

    fn start(s: *Silent) !void {
        const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        s.* = .{ .server = try address.listen(io, .{}), .closer = undefined };
        errdefer s.server.deinit(io);
        s.closer = try std.Thread.spawn(.{}, close, .{s});
    }

    fn close(s: *Silent) void {
        s.is_done.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }) catch {};
        s.server.deinit(io);
    }

    fn stop(s: *Silent) void {
        s.is_done.set(io);
        s.closer.join();
    }

    fn port(s: *const Silent) u16 {
        return s.server.socket.address.getPort();
    }
};

test "a request the server never answers fails with error.Timeout, and says whether TLS waited" {
    var silent: Silent = undefined;
    try silent.start();
    defer silent.stop();
    var url_buffer: [64]u8 = undefined;
    const url = try std.mem.print(&url_buffer, "http://127.0.0.1:{d}", .{silent.port()});
    var c = try matrix.Client.init(gpa, io, .{ .homeserver = url, .request_timeout_ms = 200 });
    defer c.deinit();
    // The login sends its password as no other request does.
    try std.testing.expectError(error.Timeout, c.login(.{ .user = "alice", .password = "wonderland" }));
    try expectEqualStrings("no answer from the server within 200 ms", c.diagnostics.getMessage());
    try std.testing.expectError(error.Timeout, c.discover(url));
    // A bare name is asked over https, whose handshake gets no answer.
    var name_buffer: [32]u8 = undefined;
    try std.testing.expectError(error.Timeout, c.discover(try std.mem.print(&name_buffer, "127.0.0.1:{d}", .{silent.port()})));
    try expectEqualStrings("no answer to the TLS handshake within 200 ms: the server may speak plain HTTP", c.diagnostics.getMessage());
}

/// A server that answers the head of one request with `answer`, a head
/// and the start of a body, and then sends nothing more until it stops, or
/// five seconds pass, so that a client with no timeout fails rather than
/// waits forever.
const Stalling = struct {
    server: std.Io.net.Server,
    answer: []const u8,
    task: std.Io.Future(void),

    fn start(s: *Stalling, answer: []const u8) !void {
        const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        s.* = .{ .server = try address.listen(io, .{}), .answer = answer, .task = undefined };
        errdefer s.server.deinit(io);
        s.task = try io.concurrent(serve, .{s});
    }

    fn serve(s: *Stalling) void {
        const stream = s.server.accept(io) catch return;
        defer stream.close(io);
        var buffer: [4096]u8 = undefined;
        var reader = stream.reader(io, &buffer);
        while (true) {
            const line = reader.interface.takeDelimiterInclusive('\n') catch return;
            if (line.len <= 2) break;
        }
        var writer = stream.writer(io, &.{});
        writer.interface.writeAll(s.answer) catch return;
        io.sleep(.fromSeconds(5), .awake) catch return;
    }

    fn stop(s: *Stalling) void {
        s.task.cancel(io);
        s.server.deinit(io);
    }

    fn port(s: *const Stalling) u16 {
        return s.server.socket.address.getPort();
    }
};

test "a download whose body stops coming fails with error.Timeout" {
    var stalling: Stalling = undefined;
    try stalling.start("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 1000\r\n\r\nabc");
    defer stalling.stop();
    var url_buffer: [64]u8 = undefined;
    const url = try std.mem.print(&url_buffer, "http://127.0.0.1:{d}", .{stalling.port()});
    var c = try matrix.Client.init(gpa, io, .{ .homeserver = url, .request_timeout_ms = 200 });
    defer c.deinit();
    // The old media routes take no access token, so no login is needed.
    c.has_legacy_media = true;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try std.testing.expectError(error.Timeout, c.download("mxc://fake.local/stalled", &out.writer));
    try expectEqualStrings("no answer from the server within 200 ms", c.diagnostics.getMessage());
}

test "a sync waits its long poll on top of the request's timeout" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;
    try s.aliceClient(&c, .{ .request_timeout_ms = 100 });
    defer c.deinit();
    // The server holds this sync for 300 ms, with nothing to send.
    const changes = try c.sync(.{ .timeout_ms = 300 });
    try expectEqual(@as(usize, 0), changes.rooms.items.len);
}

test "a request after the server ended a kept connection goes out on a new one, whatever it asks" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;
    try s.aliceClient(&c, .{});
    defer c.deinit();
    // The server ends the connection after its answer, as one ends a
    // connection that waits too long, and says nothing of it.
    s.set("end_after_next");
    _ = try c.whoami();
    try s.waitEnded(1);
    try expectEqualStrings(alice, (try c.whoami()).user_id);
    // A request that the server must not take twice goes out as well,
    // since the client saw the end before it sent.
    s.set("end_after_next");
    _ = try c.whoami();
    try s.waitEnded(2);
    const created = s.createdRooms();
    _ = try c.createRoom(.{ .name = "after the end" });
    try expectEqual(created + 1, s.createdRooms());
}

test "a request that the server dropped unanswered goes out again only when the server may take it twice" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;
    try s.aliceClient(&c, .{});
    defer c.deinit();
    s.set("drop_next");
    try expectEqualStrings(alice, (try c.whoami()).user_id);
    try expectEqual(@as(u32, 1), s.hs.ended_connections.load(.acquire));
    // The server may have made the room before it ended the connection, so
    // the client does not ask again.
    s.set("drop_next");
    const created = s.createdRooms();
    try std.testing.expectError(error.HttpConnectionClosing, c.createRoom(.{ .name = "dropped" }));
    try expectEqual(created, s.createdRooms());
    // The next request goes out on a new connection.
    _ = try c.createRoom(.{ .name = "after the drop" });
    try expectEqual(created + 1, s.createdRooms());
}

test "a request that failed as it went out leaves its connection out of the pool" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;
    // A request that waits for the rest of another's body fails in a
    // second, not thirty.
    try s.aliceClient(&c, .{ .request_timeout_ms = 1000 });
    defer c.deinit();
    // An upload whose file ends before its size leaves the server waiting
    // for the rest of the body.
    var file: std.Io.Reader = .fixed("only the start");
    try std.testing.expectError(error.EndOfStream, c.upload(&file, 1000, .{ .content_type = "text/plain" }));
    try expectEqualStrings(alice, (try c.whoami()).user_id);
}

/// Sends `body` to alice's account data, as a request that a test cancels.
fn sendLong(c: *matrix.Client, body: []const u8) anyerror!void {
    _ = try c.beginUrl("/_matrix/client/v3/user/@alice:fake.local/account_data/m.long");
    try c.send(.PUT, body, .token);
}

test "a request cancelled as it went out leaves its connection out of the pool" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;
    // A request that waits for the rest of another's body fails in a
    // second, not thirty.
    try s.aliceClient(&c, .{ .request_timeout_ms = 1000 });
    defer c.deinit();
    // The server stops reading, and a body far larger than what the
    // connection holds waits in its write, where the app cancels it, as it
    // cancels a sync when the user asks for something.
    const body = try gpa.alloc(u8, 32 << 20);
    defer gpa.free(body);
    @memset(body, 'a');
    s.set("hold_next");
    var task = try io.concurrent(sendLong, .{ &c, body });
    for (0..1000) |_| {
        {
            _ = s.hs.lock();
            defer s.hs.unlock();
            if (s.hs.is_holding) break;
        }
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try io.sleep(.fromMilliseconds(50), .awake);
    // The writer reports the cancelled write as failed, as the app logged
    // it of a backup that its sync was making.
    try std.testing.expectError(error.WriteFailed, task.cancel(io));
    {
        _ = s.hs.lock();
        defer s.hs.unlock();
        s.hs.is_holding = false;
    }
    try expectEqualStrings(alice, (try c.whoami()).user_id);
}

test "login, whoami and logout" {
    const s = try Server.start();
    defer s.stop();
    var c = try s.client(.{});
    defer c.deinit();

    try std.testing.expectError(error.Forbidden, c.login(.{ .user = "alice", .password = "wrong" }));
    try expectEqualStrings("M_FORBIDDEN", c.diagnostics.getErrcode());
    try expectEqual(@as(u16, 403), c.diagnostics.status);

    try c.login(.{ .user = "alice", .password = "wonderland" });
    try expect(c.isLoggedIn());
    try expectEqualStrings(alice, c.user_id.?);
    const me = try c.whoami();
    try expectEqualStrings(alice, me.user_id);
    try expectEqualStrings(c.device_id.?, me.device_id.?);

    const token = try gpa.dupe(u8, c.access_token.?);
    defer gpa.free(token);
    try c.logout();
    try expect(!c.isLoggedIn());
    // The server forgot the token too.
    try c.setSession(alice, "OLD", token);
    try std.testing.expectError(error.Unauthorized, c.whoami());
    try expectEqualStrings("M_UNKNOWN_TOKEN", c.diagnostics.getErrcode());
}

/// A password with bytes that JSON escapes, so that its text and its JSON
/// differ, and with nothing in common with what else the client keeps.
const dodo_password = "caucus \"race\"\tall\\have\x01won, and all must have prizes";

test "a login leaves no copy of the password, whether the server takes it or not" {
    const s = try Server.start();
    defer s.stop();
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        _ = try world.addUser("dodo", dodo_password);
    }
    var scanning: ScanningAllocator = try .init(gpa, dodo_password);
    defer scanning.deinit();
    var c = try matrix.Client.init(scanning.allocator(), io, .{ .homeserver = s.url() });
    defer c.deinit();

    // No such user, so the server refuses the password.
    try std.testing.expectError(error.Forbidden, c.login(.{ .user = "lory", .password = dodo_password }));
    try expectEqual(0, scanning.found);
    try expectEqual(0, scanning.countHeld());

    try c.login(.{ .user = "dodo", .password = dodo_password });
    try expectEqualStrings("@dodo:fake.local", c.user_id.?);
    try expectEqual(0, scanning.found);
    try expectEqual(0, scanning.countHeld());
}

test "the first sync files rooms, state, members, receipts, typing, unread counts and account data" {
    const s = try Server.start();
    defer s.stop();
    var c = try s.client(.{ .timeline_limit = 20 });
    defer c.deinit();
    try c.login(.{ .user = "alice", .password = "wonderland" });
    const changes = try c.sync(.{});
    try expect(changes.is_initial);
    try expectEqual(@as(usize, 4), changes.rooms.items.len);
    try expect(changes.has_account_data);

    const garden = c.getRoom(garden_id).?;
    try expectEqualStrings("The Garden", garden.name.?);
    try expectEqualStrings("Flowers and \"weeds\"", garden.topic.?);
    try expectEqualStrings("mxc://fake.local/rose", garden.avatar_url.?);
    try expectEqual(matrix.Room.Membership.join, garden.membership);
    try expectEqual(@as(u32, 3), garden.joined_member_count);
    try expectEqual(@as(u32, 4), garden.notification_count);
    try expectEqual(@as(u32, 1), garden.highlight_count);
    try expectEqual(@as(usize, 20), garden.timeline.len());
    // The members are lazy-loaded: those who sent the timeline's events.
    try expect(garden.members.get(bob) != null);
    try expect(garden.members.get(alice) != null);
    const last = garden.timeline.last().?;
    try expectEqualStrings(last.id, garden.receipts.get(bob).?.event_id);
    try expectEqual(@as(usize, 1), garden.typing.items.len);
    try expectEqualStrings("@carol:fake.local", garden.typing.items[0]);
    try expect(std.mem.find(u8, garden.account_data.get("m.fully_read").?, last.id) != null);
    const garden_change = changes.get(garden).?;
    try expect(garden_change.what.joined and garden_change.what.timeline and garden_change.what.receipts and garden_change.what.typing);
    try expectEqual(@as(u32, 20), garden_change.new_events);

    const chat = c.getRoom(chat_id).?;
    try expectEqual(null, chat.name);
    try expectEqualStrings(bob, chat.heroes.items[0]);
    var name_buffer: [64]u8 = undefined;
    try expectEqualStrings("bob", try std.mem.print(&name_buffer, "{f}", .{chat}));

    const party = c.getRoom(party_id).?;
    try expectEqual(matrix.Room.Membership.invite, party.membership);
    try expectEqualStrings("Party", party.name.?);
    try expect(changes.get(party).?.what.invited);

    try expect(std.mem.find(u8, c.account_data.get("m.direct").?, chat_id) != null);
}

test "an encrypted room shows as encrypted and keeps its events undecrypted" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{});
    defer c.deinit();
    const vault = c.getRoom(vault_id).?;
    try expect(vault.isEncrypted());
    try expectEqualStrings("m.megolm.v1.aes-sha2", vault.encryption.?);
    const last = vault.timeline.last().?;
    try expect(last.isEncrypted());
    try expect(std.mem.find(u8, last.content, "\"ciphertext\"") != null);
    try expect(!c.getRoom(garden_id).?.isEncrypted());
}

test "an incremental sync reports only the rooms and parts that changed" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{});
    defer c.deinit();
    try s.say(chat_id, bob, "are you there?");
    const changes = try c.sync(.{});
    try expect(!changes.is_initial);
    try expectEqual(@as(usize, 1), changes.rooms.items.len);
    const change = changes.rooms.items[0];
    try expectEqualStrings(chat_id, change.room.id);
    try expect(change.what.timeline);
    try expect(!change.what.state and !change.what.receipts and !change.what.joined);
    try expectEqual(@as(u32, 1), change.new_events);

    // A sync with nothing new reports nothing.
    const quiet = try c.sync(.{});
    try expectEqual(@as(usize, 0), quiet.rooms.items.len);
}

test "a sync with a timeout waits for an event" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{});
    defer c.deinit();
    const Speaker = struct {
        fn run(server: *Server) void {
            io.sleep(.fromMilliseconds(100), .awake) catch {};
            server.say(garden_id, bob, "late news") catch {};
        }
    };
    const thread = try std.Thread.spawn(.{}, Speaker.run, .{s});
    defer thread.join();
    const changes = try c.sync(.{ .timeout_ms = 10_000 });
    try expectEqual(@as(usize, 1), changes.rooms.items.len);
    try expectEqualStrings(garden_id, changes.rooms.items[0].room.id);
}

test "a sync interrupted and resumed from its token loses and repeats nothing" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{});
    defer c.deinit();
    const token = try gpa.dupe(u8, c.next_batch.items);
    defer gpa.free(token);

    try s.say(garden_id, bob, "first after the cut");
    try s.say(garden_id, bob, "second after the cut");
    _ = s.hs.lock();
    s.hs.drop_next_sync = true;
    s.hs.unlock();
    if (c.sync(.{})) |_| return error.TestExpectedError else |_| {}
    // The failed sync moved nothing.
    try expectEqualStrings(token, c.next_batch.items);
    const garden = c.getRoom(garden_id).?;
    const before = garden.timeline.len();

    const changes = try c.sync(.{});
    try expectEqual(@as(?u64, try std.fmt.parseInt(u64, token[1..], 10)), s.hs.last_since);
    try expectEqual(@as(u32, 2), changes.get(garden).?.new_events);
    try expectEqual(before + 2, garden.timeline.len());
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var list: std.ArrayList([]const u8) = .empty;
    try bodies(garden, &list, arena.allocator());
    try expectEqualStrings("first after the cut", list.items[list.items.len - 2]);
    try expectEqualStrings("second after the cut", list.items[list.items.len - 1]);
}

test "a restart opens from the store before the first sync, and resumes from the stored token" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.mem.printSentinel(&path_buffer, ".zig-cache/tmp/{s}/alice.db", .{tmp.sub_path}, 0);
    var token_buffer: [32]u8 = undefined;
    var token: []const u8 = undefined;
    {
        var c = try s.client(.{ .store_path = path });
        defer c.deinit();
        try c.login(.{ .user = "alice", .password = "wonderland" });
        _ = try c.sync(.{});
        token = try std.mem.print(&token_buffer, "{s}", .{c.next_batch.items});
    }
    try s.say(garden_id, bob, "while you were away");

    var c = try matrix.Client.init(gpa, io, .{ .store_path = path });
    defer c.deinit();
    // Everything is there before any request.
    try expect(c.isLoggedIn());
    try expectEqualStrings(s.url(), c.homeserver.?);
    try expectEqual(@as(usize, 4), c.rooms.count());
    const garden = c.getRoom(garden_id).?;
    try expectEqualStrings("The Garden", garden.name.?);
    try expectEqual(@as(u32, 4), garden.notification_count);
    try expect(c.getRoom(vault_id).?.isEncrypted());
    try expectEqual(matrix.Room.Membership.invite, c.getRoom(party_id).?.membership);
    try c.load(garden);
    try expectEqual(@as(usize, 0), garden.timeline.len());
    try expect(garden.receipts.get(bob) != null);
    try expect(garden.members.get(bob) != null);
    // The timeline comes from the store, with no request.
    const syncs = s.hs.sync_count;
    const page = try c.paginateBack(garden, 10);
    try expectEqual(@as(usize, 10), page.count);
    try expectEqual(@as(usize, 10), garden.timeline.len());
    try expectEqual(syncs, s.hs.sync_count);

    // The first sync starts from the stored token and brings only what is new.
    const changes = try c.sync(.{});
    try expectEqual(@as(?u64, try std.fmt.parseInt(u64, token[1..], 10)), s.hs.last_since);
    try expect(!changes.is_initial);
    try expectEqual(@as(usize, 1), changes.rooms.items.len);
    try expectEqual(@as(u32, 1), changes.rooms.items[0].new_events);
}

test "a sent message shows at once, then once after the sync" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{});
    defer c.deinit();
    const chat = c.getRoom(chat_id).?;
    const before = chat.timeline.len();
    const sent = try gpa.dupe(u8, try c.sendText(chat, "hello bob", .{}));
    defer gpa.free(sent);
    try expectEqual(before + 1, chat.timeline.len());
    const echo = chat.timeline.last().?;
    try expectEqual(matrix.room.Timeline.SendState.sent, echo.send_state);
    try expectEqualStrings(sent, echo.id);

    // The sync brings the event with the transaction id, which turns the
    // echo into the server's event.
    const changes = try c.sync(.{});
    const change = changes.get(chat) orelse return error.EchoNotReplaced;
    try expectEqual(@as(u32, 1), change.new_events);
    try expectEqual(before + 1, chat.timeline.len());
    try expectEqual(@as(usize, 1), countEvent(chat, sent));
    try expectEqual(matrix.room.Timeline.SendState.remote, chat.timeline.last().?.send_state);
}

test "a retried send with the same transaction id makes one event" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{});
    defer c.deinit();
    const chat = c.getRoom(chat_id).?;
    const first = try gpa.dupe(u8, try c.sendText(chat, "only once", .{ .transaction_id = "retry-1" }));
    defer gpa.free(first);
    const second = try c.sendText(chat, "only once", .{ .transaction_id = "retry-1" });
    try expectEqualStrings(first, second);
    _ = try c.sync(.{});
    try expectEqual(@as(usize, 1), countEvent(chat, first));
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var list: std.ArrayList([]const u8) = .empty;
    try bodies(chat, &list, arena.allocator());
    var n: usize = 0;
    for (list.items) |b| if (std.mem.eql(u8, b, "only once")) {
        n += 1;
    };
    try expectEqual(@as(usize, 1), n);
}

test "a redaction removes the content in memory and in the store" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{});
    defer c.deinit();
    const chat = c.getRoom(chat_id).?;
    const target = try gpa.dupe(u8, try c.sendText(chat, "a secret", .{}));
    defer gpa.free(target);
    _ = try c.sync(.{});
    _ = try c.redact(chat, target, "oops");
    const changes = try c.sync(.{});
    try expect(changes.get(chat).?.what.timeline);
    for (0..chat.timeline.len()) |i| {
        const entry = chat.timeline.get(i);
        if (!std.mem.eql(u8, entry.id, target)) continue;
        try expect(entry.is_redacted);
        try expectEqualStrings("{}", entry.content);
    }
    var json: std.ArrayList(u8) = .empty;
    defer json.deinit(gpa);
    _ = (try c.store.findEvent(chat.store_id, target, gpa, &json)).?;
    try expect(std.mem.find(u8, json.items, "a secret") == null);
    try expect(std.mem.find(u8, json.items, "redacted_because") != null);
}

test "a reaction relates to the event it reacts to" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{});
    defer c.deinit();
    const chat = c.getRoom(chat_id).?;
    const target = try gpa.dupe(u8, chat.timeline.last().?.id);
    defer gpa.free(target);
    _ = try c.react(chat, target, "👍");
    _ = try c.sync(.{});
    const reaction = chat.timeline.last().?;
    try expectEqualStrings("m.reaction", reaction.type);
    try expectEqual(matrix.event.Relation.Kind.annotation, reaction.relation.kind);
    try expectEqualStrings(target, reaction.relation.event_id);
    try expectEqualStrings("👍", reaction.relation.key);
}

test "a read receipt the client sends comes back in the sync" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{});
    defer c.deinit();
    const chat = c.getRoom(chat_id).?;
    const target = try gpa.dupe(u8, chat.timeline.last().?.id);
    defer gpa.free(target);
    try c.sendReadReceipt(chat, target);
    const changes = try c.sync(.{});
    try expect(changes.get(chat).?.what.receipts);
    try expectEqualStrings(target, chat.receipts.get(alice).?.event_id);
}

test "paging back fills the timeline from the server and keeps it in the store" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{ .timeline_limit = 20 });
    defer c.deinit();
    const garden = c.getRoom(garden_id).?;
    try expectEqual(@as(usize, 20), garden.timeline.len());
    const first = try c.paginateBack(garden, 30);
    try expectEqual(@as(usize, 30), first.count);
    try expect(!first.is_start);
    const rest = try c.paginateBack(garden, 100);
    try expect(rest.is_start);
    // The garden holds 70 events, from its creation on.
    try expectEqual(@as(usize, 70), garden.timeline.len());
    try expectEqualStrings("m.room.create", garden.timeline.get(0).type);
    var previous: i64 = 0;
    for (0..garden.timeline.len()) |i| {
        const entry = garden.timeline.get(i);
        try expect(entry.origin_server_ts > previous);
        previous = entry.origin_server_ts;
    }
    // Paging back again finds the room's start in the store.
    const again = try c.paginateBack(garden, 10);
    try expectEqual(@as(usize, 0), again.count);
    try expect(again.is_start);
}

test "a limited sync starts a new chunk, and paging back closes the gap" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{ .timeline_limit = 20 });
    defer c.deinit();
    const garden = c.getRoom(garden_id).?;
    var buffer: [32]u8 = undefined;
    for (0..30) |i| try s.say(garden_id, bob, try std.mem.print(&buffer, "gap {d}", .{i}));
    const changes = try c.sync(.{});
    const change = changes.get(garden).?;
    try expect(change.what.timeline_reset);
    try expectEqual(@as(usize, 20), garden.timeline.len());

    // Ten events of the gap come from the server, then the older chunk
    // joins this one and the rest comes from the store.
    const page = try c.paginateBack(garden, 100);
    try expect(page.is_start);
    try expectEqual(@as(usize, 100), garden.timeline.len());
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var seen: std.hash_map.String(void) = .empty;
    var previous: i64 = 0;
    for (0..garden.timeline.len()) |i| {
        const entry = garden.timeline.get(i);
        try expect(try seen.fetchPut(arena.allocator(), entry.id, {}) == null);
        try expect(entry.origin_server_ts > previous);
        previous = entry.origin_server_ts;
    }
}

test "media downloads and thumbnails come through the authenticated API" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;

    try s.aliceClient(&c, .{});
    defer c.deinit();
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const media = try c.download("mxc://fake.local/rose", &out.writer);
    try expectEqualStrings("image/png", media.content_type);
    try expectEqualStrings("\x89PNG\r\n\x1a\nrose pixels", out.written());
    out.clearRetainingCapacity();
    const thumbnail = try c.downloadThumbnail("mxc://fake.local/rose", .{ .width = 32, .height = 32 }, &out.writer);
    try expectEqual(out.written().len, thumbnail.size);
    try expectEqualStrings("\x89PNG\r\n\x1a\nsmall rose", out.written());
    out.clearRetainingCapacity();
    try std.testing.expectError(error.NotFound, c.download("mxc://fake.local/none", &out.writer));
    try c.logout();
    try std.testing.expectError(error.NotLoggedIn, c.download("mxc://fake.local/rose", &out.writer));
}

test "a steady sync that changes nothing allocates nothing" {
    const s = try Server.start();
    defer s.stop();
    var counting: std.testing.FailingAllocator = .init(gpa, .{});
    var c = try matrix.Client.init(counting.allocator(), io, .{ .homeserver = s.url() });
    defer c.deinit();
    try c.login(.{ .user = "alice", .password = "wonderland" });
    _ = try c.sync(.{});
    // The first quiet sync may grow the buffers for a token in the URL.
    _ = try c.sync(.{});
    const allocations = counting.allocations;
    const bytes = counting.allocated_bytes;
    for (0..3) |_| {
        const changes = try c.sync(.{});
        try expectEqual(@as(usize, 0), changes.rooms.items.len);
    }
    try expectEqual(allocations, counting.allocations);
    try expectEqual(bytes, counting.allocated_bytes);
}

// End-to-end encryption: clients made with a pickle key, in the encrypted
// vault, where alice and bob are members.

const carol = "@carol:fake.local";

/// Starts `c` as an encrypting client of `user`, logged in and after its
/// first sync, with its keys on the server.
fn startCryptoClient(s: *Server, c: *matrix.Client, user: []const u8, password: []const u8, store_path: [:0]const u8) !void {
    c.* = try s.client(.{ .pickle_key = user, .store_path = store_path });
    errdefer c.deinit();
    try c.login(.{ .user = user, .password = password });
    _ = try c.sync(.{});
}

/// The body of the newest event of `room`, which must have decrypted.
fn lastDecryptedBody(room: *const matrix.Room, arena: std.mem.Allocator) ![]const u8 {
    const entry = room.timeline.last().?;
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, entry.encryption);
    try expectEqualStrings("m.room.message", entry.type);
    return (try matrix.json.findString(entry.content, &.{"body"}, arena)).?;
}

/// The session id of the newest event of `room_id` on the server.
fn lastSessionId(s: *Server, room_id: []const u8, out: *[43]u8) !void {
    const world = s.hs.lock();
    defer s.hs.unlock();
    const room = world.findRoom(room_id).?;
    const head = room.events.items[room.events.items.len - 1].head;
    const start = std.mem.find(u8, head, "\"session_id\":\"").? + "\"session_id\":\"".len;
    out.* = head[start..][0..43].*;
}

/// Changes the vault's settings to send `msgs` messages with one session.
fn setRotation(s: *Server, msgs: u32) !void {
    const world = s.hs.lock();
    defer s.hs.unlock();
    var buffer: [128]u8 = undefined;
    const content = try std.mem.print(&buffer, "{{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_msgs\":{d}}}", .{msgs});
    _ = try world.addEvent(world.findRoom(vault_id).?, .{ .type = "m.room.encryption", .sender = alice, .state_key = "", .content = content });
}

test "two clients in an encrypted room decrypt each other's messages" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: matrix.Client = undefined;
    try startCryptoClient(s, &b, "bob", "builder", ":memory:");
    defer b.deinit();
    try expect(a.identityKeys() != null);

    _ = try a.sendText(a.getRoom(vault_id).?, "hello bob", .{});
    _ = try b.sync(.{});
    try expectEqualStrings("hello bob", try lastDecryptedBody(b.getRoom(vault_id).?, arena.allocator()));
    // Bob's client knew none of alice's devices, and asked for them after
    // the sync that brought her first message.
    try expectEqualStrings(a.device_id.?, b.getRoom(vault_id).?.timeline.last().?.sender_device.?);

    _ = try b.sendText(b.getRoom(vault_id).?, "hello alice", .{});
    _ = try a.sync(.{});
    const vault = a.getRoom(vault_id).?;
    try expectEqualStrings("hello alice", try lastDecryptedBody(vault, arena.allocator()));
    // Alice's own message came back encrypted and decrypted too.
    const own = vault.timeline.get(vault.timeline.len() - 2);
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, own.encryption);
    try expectEqualStrings("hello bob", (try matrix.json.findString(own.content, &.{"body"}, arena.allocator())).?);
    // The server saw only ciphertext.
    const world = s.hs.lock();
    defer s.hs.unlock();
    for (world.findRoom(vault_id).?.events.items) |e| {
        try expect(std.mem.find(u8, e.head, "hello") == null);
    }
}

test "an event whose room key comes later decrypts when the key comes" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: matrix.Client = undefined;
    try startCryptoClient(s, &b, "bob", "builder", ":memory:");
    defer b.deinit();

    _ = try a.sendText(a.getRoom(vault_id).?, "late key", .{});
    // The room key waits on the server while the event goes to bob.
    var held: std.ArrayList(fake.World.ToDevice) = .empty;
    defer held.deinit(gpa);
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        var i: usize = 0;
        while (i < world.to_device.items.len) {
            if (std.mem.eql(u8, world.to_device.items[i].user_id, bob)) {
                try held.append(gpa, world.to_device.orderedRemove(i));
            } else i += 1;
        }
    }
    try expectEqual(@as(usize, 1), held.items.len);
    _ = try b.sync(.{});
    const vault = b.getRoom(vault_id).?;
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, vault.timeline.last().?.encryption);

    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        for (held.items) |m| {
            world.stream += 1;
            var late = m;
            late.pos = world.stream;
            try world.to_device.append(gpa, late);
        }
    }
    const changes = try b.sync(.{});
    // The key's coming is a change of the vault only, with no new event.
    try expectEqual(@as(usize, 1), changes.rooms.items.len);
    const change = changes.get(vault).?;
    try expect(change.what.decrypted and !change.what.timeline);
    try expectEqual(@as(u32, 1), change.decrypted_events);
    try expectEqual(@as(u32, 0), change.new_events);
    try expectEqualStrings("late key", try lastDecryptedBody(vault, arena.allocator()));
}

test "a restart keeps every session" {
    const s = try Server.start();
    defer s.stop();
    // One message to a session, so that the message after the restart
    // needs a new session, sent over the Olm session from before it.
    try setRotation(s, 1);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var alice_buffer: [256]u8 = undefined;
    const alice_path = try std.mem.printSentinel(&alice_buffer, ".zig-cache/tmp/{s}/alice.db", .{tmp.sub_path}, 0);
    var bob_buffer: [256]u8 = undefined;
    const bob_path = try std.mem.printSentinel(&bob_buffer, ".zig-cache/tmp/{s}/bob.db", .{tmp.sub_path}, 0);

    var bob_device_buffer: [32]u8 = undefined;
    var bob_device: []const u8 = undefined;
    {
        var a: matrix.Client = undefined;
        try startCryptoClient(s, &a, "alice", "wonderland", alice_path);
        defer a.deinit();
        var b: matrix.Client = undefined;
        try startCryptoClient(s, &b, "bob", "builder", bob_path);
        defer b.deinit();
        bob_device = try std.mem.print(&bob_device_buffer, "{s}", .{b.device_id.?});
        _ = try a.sendText(a.getRoom(vault_id).?, "before the restart", .{});
        _ = try b.sync(.{});
        try expectEqualStrings("before the restart", try lastDecryptedBody(b.getRoom(vault_id).?, arena.allocator()));
    }
    const world = s.hs.lock();
    const one_time_keys = world.findDevice(bob, bob_device).?.one_time_keys.items.len;
    const key_changes = world.key_changes.items.len;
    s.hs.unlock();

    var a = try matrix.Client.init(gpa, io, .{ .store_path = alice_path, .pickle_key = "alice" });
    defer a.deinit();
    var b = try matrix.Client.init(gpa, io, .{ .store_path = bob_path, .pickle_key = "bob" });
    defer b.deinit();
    try expect(a.identityKeys() != null);
    // What decrypted before the restart opens decrypted from the store.
    const vault = b.getRoom(vault_id).?;
    _ = try b.paginateBack(vault, 1);
    try expectEqualStrings("before the restart", try lastDecryptedBody(vault, arena.allocator()));

    _ = try a.sync(.{});
    _ = try a.sendText(a.getRoom(vault_id).?, "after the restart", .{});
    _ = try b.sync(.{});
    try expectEqualStrings("after the restart", try lastDecryptedBody(vault, arena.allocator()));
    // The new session went over the Olm session from before the restart,
    // which took no one-time key, and neither device uploaded its keys
    // again.
    _ = s.hs.lock();
    defer s.hs.unlock();
    try expectEqual(one_time_keys, world.findDevice(bob, bob_device).?.one_time_keys.items.len);
    try expectEqual(key_changes, world.key_changes.items.len);
}

/// The entry of `room` for the event `event_id`, which must be there.
fn entryOf(room: *const matrix.Room, event_id: []const u8) !matrix.room.Timeline.Entry {
    for (0..room.timeline.len()) |i| {
        const entry = room.timeline.get(i);
        if (std.mem.eql(u8, entry.id, event_id)) return entry;
    }
    return error.TestUnexpectedResult;
}

/// Checks that `entry` reads as an encrypted event a redaction emptied:
/// redacted, with nothing to decrypt and no failure.
fn expectRedactedEncrypted(entry: matrix.room.Timeline.Entry) !void {
    try expect(entry.is_redacted);
    try expectEqual(matrix.room.Timeline.Encryption.none, entry.encryption);
    try expectEqual(matrix.room.Timeline.Failure.none, entry.failure);
    try expectEqualStrings("m.room.encrypted", entry.type);
    try expectEqualStrings("{}", entry.content);
}

test "a redacted encrypted message reads as redacted, not as one that failed to decrypt" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const bob_path = try storePath(&tmp, "bob", &path_buffer);
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var target_buffer: [64]u8 = undefined;
    var target: []const u8 = undefined;
    {
        var b: matrix.Client = undefined;
        try startCryptoClient(s, &b, "bob", "builder", bob_path);
        defer b.deinit();
        const vault = a.getRoom(vault_id).?;
        target = try std.mem.print(&target_buffer, "{s}", .{try a.sendText(vault, "a secret", .{})});
        _ = try b.sync(.{});
        try expectEqual(matrix.room.Timeline.Encryption.decrypted, (try entryOf(b.getRoom(vault_id).?, target)).encryption);
        // The redaction comes after the message: the entry in memory.
        _ = try a.redact(vault, target, null);
        _ = try b.sync(.{});
        try expectRedactedEncrypted(try entryOf(b.getRoom(vault_id).?, target));
    }
    {
        // A device whose first sync brings the message already redacted.
        var c: matrix.Client = undefined;
        try startCryptoClient(s, &c, "bob", "builder", ":memory:");
        defer c.deinit();
        try expectRedactedEncrypted(try entryOf(c.getRoom(vault_id).?, target));
    }
    // The first device again, which loads the message from its store.
    var b = try matrix.Client.init(gpa, io, .{ .store_path = bob_path, .pickle_key = "bob" });
    defer b.deinit();
    const vault = b.getRoom(vault_id).?;
    _ = try b.paginateBack(vault, 5);
    try expectRedactedEncrypted(try entryOf(vault, target));
}

test "the room's session changes after its message count" {
    const s = try Server.start();
    defer s.stop();
    try setRotation(s, 2);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: matrix.Client = undefined;
    try startCryptoClient(s, &b, "bob", "builder", ":memory:");
    defer b.deinit();

    var ids: [3][43]u8 = undefined;
    for (&ids, 0..) |*id, i| {
        var buffer: [16]u8 = undefined;
        const body = try std.mem.print(&buffer, "message {d}", .{i});
        _ = try a.sendText(a.getRoom(vault_id).?, body, .{});
        try lastSessionId(s, vault_id, id);
        _ = try b.sync(.{});
        try expectEqualStrings(body, try lastDecryptedBody(b.getRoom(vault_id).?, arena.allocator()));
    }
    try expectEqualStrings(&ids[0], &ids[1]);
    try expect(!std.mem.eql(u8, &ids[1], &ids[2]));
}

test "a member who leaves gets no key to the next session" {
    const s = try Server.start();
    defer s.stop();
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try world.join(world.findRoom(vault_id).?, carol);
    }
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: matrix.Client = undefined;
    try startCryptoClient(s, &b, "bob", "builder", ":memory:");
    defer b.deinit();
    var c: matrix.Client = undefined;
    try startCryptoClient(s, &c, "carol", "singer", ":memory:");
    defer c.deinit();

    var first: [43]u8 = undefined;
    _ = try a.sendText(a.getRoom(vault_id).?, "all three of us", .{});
    try lastSessionId(s, vault_id, &first);
    _ = try c.sync(.{});
    try expectEqualStrings("all three of us", try lastDecryptedBody(c.getRoom(vault_id).?, arena.allocator()));

    var left_at: u64 = undefined;
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const vault = world.findRoom(vault_id).?;
        _ = try world.addEvent(vault, .{ .type = "m.room.member", .sender = carol, .state_key = carol, .content = "{\"membership\":\"leave\"}" });
        left_at = world.stream;
    }
    _ = try a.sync(.{});
    var second: [43]u8 = undefined;
    _ = try a.sendText(a.getRoom(vault_id).?, "just the two of us", .{});
    try lastSessionId(s, vault_id, &second);
    try expect(!std.mem.eql(u8, &first, &second));
    _ = try b.sync(.{});
    try expectEqualStrings("just the two of us", try lastDecryptedBody(b.getRoom(vault_id).?, arena.allocator()));
    // Nothing went to carol's device after she left.
    const world = s.hs.lock();
    defer s.hs.unlock();
    for (world.to_device.items) |m| {
        if (m.pos > left_at) try expect(!std.mem.eql(u8, m.user_id, carol));
    }
}

test "a steady sync with encryption allocates nothing" {
    const s = try Server.start();
    defer s.stop();
    var counting: std.testing.FailingAllocator = .init(gpa, .{});
    var c = try matrix.Client.init(counting.allocator(), io, .{ .homeserver = s.url(), .pickle_key = "alice" });
    defer c.deinit();
    try c.login(.{ .user = "alice", .password = "wonderland" });
    _ = try c.sync(.{});
    _ = try c.sync(.{});
    const allocations = counting.allocations;
    const bytes = counting.allocated_bytes;
    for (0..3) |_| {
        const changes = try c.sync(.{});
        try expectEqual(@as(usize, 0), changes.rooms.items.len);
    }
    try expectEqual(allocations, counting.allocations);
    try expectEqual(bytes, counting.allocated_bytes);
}

// What end-to-end encryption must refuse, and how it recovers.

/// The content of the event whose JSON without its closing brace is `head`,
/// as the fake renders events.
fn eventContent(head: []const u8) []const u8 {
    const start = std.mem.find(u8, head, "\"content\":").? + "\"content\":".len;
    const end = std.mem.find(u8, head, ",\"origin_server_ts\":").?;
    return head[start..end];
}

/// The path of a store named `name` in `tmp`, in `buffer`.
fn storePath(tmp: *const std.testing.TmpDir, name: []const u8, buffer: []u8) ![:0]const u8 {
    return std.mem.printSentinel(buffer, ".zig-cache/tmp/{s}/{s}.db", .{ tmp.sub_path, name }, 0);
}

/// Counts the to-device messages that `sender` has sent through the server.
fn countToDevice(s: *Server, sender: []const u8) usize {
    const world = s.hs.lock();
    defer s.hs.unlock();
    return world.countToDevice(sender);
}

/// Closes `c`, forgets its Olm sessions in its store at `path`, as a store
/// restored from a backup would, and opens it again. `is_open` says
/// whether `c` needs closing, when this fails half way.
fn loseOlmSessions(c: *matrix.Client, is_open: *bool, path: [:0]const u8, pickle_key: []const u8) !void {
    c.deinit();
    is_open.* = false;
    {
        var store = try matrix.Store.open(path, .{});
        defer store.close();
        try store.db.exec("DELETE FROM olm_session", null);
    }
    c.* = try matrix.Client.init(gpa, io, .{ .store_path = path, .pickle_key = pickle_key });
    is_open.* = true;
}

test "a Megolm message the server sends again under a new event id is refused, and the first still shows" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bob_buffer: [256]u8 = undefined;
    const bob_path = try storePath(&tmp, "bob", &bob_buffer);
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: matrix.Client = undefined;
    try startCryptoClient(s, &b, "bob", "builder", bob_path);
    var is_open = true;
    defer if (is_open) b.deinit();

    _ = try a.sendText(a.getRoom(vault_id).?, "pay bob ten", .{});
    _ = try b.sync(.{});
    try expectEqualStrings("pay bob ten", try lastDecryptedBody(b.getRoom(vault_id).?, arena.allocator()));

    // The server repeats the ciphertext as a new event, with a new id and
    // timestamp, as a hostile server could.
    var content: []const u8 = undefined;
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const room = world.findRoom(vault_id).?;
        content = try arena.allocator().dupe(u8, eventContent(room.events.items[room.events.items.len - 1].head));
        _ = try world.addEvent(room, .{ .type = "m.room.encrypted", .sender = alice, .content = content });
    }
    _ = try b.sync(.{});
    const vault = b.getRoom(vault_id).?;
    const replay = vault.timeline.last().?;
    try expectEqual(matrix.room.Timeline.Encryption.failed, replay.encryption);
    try expectEqual(matrix.room.Timeline.Failure.replayed, replay.failure);
    const first = vault.timeline.get(vault.timeline.len() - 2);
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, first.encryption);
    try expectEqualStrings("pay bob ten", (try matrix.json.findString(first.content, &.{"body"}, arena.allocator())).?);

    // What the session decrypted is in the store, so a restart refuses
    // the next copy too.
    b.deinit();
    is_open = false;
    b = try matrix.Client.init(gpa, io, .{ .store_path = bob_path, .pickle_key = "bob" });
    is_open = true;
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        _ = try world.addEvent(world.findRoom(vault_id).?, .{ .type = "m.room.encrypted", .sender = alice, .content = content });
    }
    _ = try b.sync(.{});
    const again = b.getRoom(vault_id).?.timeline.last().?;
    try expectEqual(matrix.room.Timeline.Failure.replayed, again.failure);
}

test "a room key whose claimed signing key is not its device's is refused" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    // A device of bob's that the test drives, and its session in the vault.
    var bots: fake.Bots = .init(gpa);
    defer bots.deinit();
    var writing = writing: {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const device = try bots.addDevice(world, io, bob, "BOBBOT", 4);
        break :writing try bots.startWriting(io, vault_id, device);
    };
    defer writing.deinit(gpa);
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    // Alice learns bob's devices when she shares her own room key.
    _ = try a.sendText(a.getRoom(vault_id).?, "hello bob", .{});
    const alice_ed25519 = a.identityKeys().?.ed25519;

    var content: std.Io.Writer.Allocating = .init(gpa);
    defer content.deinit();
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try writing.say(world, world.findRoom(vault_id).?, &content, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"from the bot\"}");
        // The key claims alice's signing key for the bot's device.
        try bots.sendRoomKey(world, io, &writing, alice, a.device_id.?, alice_ed25519);
    }
    _ = try a.sync(.{});
    const vault = a.getRoom(vault_id).?;
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, vault.timeline.last().?.encryption);

    // The same key with the device's own signing key is taken, and the
    // event names the device it came from.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try bots.sendRoomKey(world, io, &writing, alice, a.device_id.?, &writing.device.ed25519);
    }
    _ = try a.sync(.{});
    try expectEqualStrings("from the bot", try lastDecryptedBody(vault, arena.allocator()));
    try expectEqualStrings("BOBBOT", vault.timeline.last().?.sender_device.?);
}

test "a wedged Olm session mends through m.dummy, at most once an hour" {
    const s = try Server.start();
    defer s.stop();
    // Each message has a session of its own, whose key goes over Olm.
    try setRotation(s, 1);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bob_buffer: [256]u8 = undefined;
    const bob_path = try storePath(&tmp, "bob", &bob_buffer);
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: matrix.Client = undefined;
    try startCryptoClient(s, &b, "bob", "builder", bob_path);
    var is_open = true;
    defer if (is_open) b.deinit();

    _ = try a.sendText(a.getRoom(vault_id).?, "one", .{});
    _ = try b.sync(.{});
    try expectEqualStrings("one", try lastDecryptedBody(b.getRoom(vault_id).?, arena.allocator()));
    try expectEqual(@as(usize, 0), countToDevice(s, bob));

    // Bob's device loses its session with alice's, and the next key comes
    // over it.
    try loseOlmSessions(&b, &is_open, bob_path, "bob");
    _ = try a.sendText(a.getRoom(vault_id).?, "two", .{});
    _ = try b.sync(.{});
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, b.getRoom(vault_id).?.timeline.last().?.encryption);
    // Bob's device started a new session and sent m.dummy over it.
    try expectEqual(@as(usize, 1), countToDevice(s, bob));
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const m = world.to_device.items[world.to_device.items.len - 1];
        try expectEqualStrings(bob, m.sender);
        try expectEqualStrings(alice, m.user_id);
        try expect(std.mem.find(u8, m.json, "\"type\":\"m.room.encrypted\"") != null);
    }

    // Alice's device takes the new session, and the next key comes over it.
    _ = try a.sync(.{});
    _ = try a.sendText(a.getRoom(vault_id).?, "three", .{});
    _ = try b.sync(.{});
    try expectEqualStrings("three", try lastDecryptedBody(b.getRoom(vault_id).?, arena.allocator()));

    // Wedged again within the hour, bob's device sends no second m.dummy.
    try loseOlmSessions(&b, &is_open, bob_path, "bob");
    _ = try a.sendText(a.getRoom(vault_id).?, "four", .{});
    _ = try b.sync(.{});
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, b.getRoom(vault_id).?.timeline.last().?.encryption);
    try expectEqual(@as(usize, 1), countToDevice(s, bob));
}

test "a device with no one-time key left is told m.no_olm, and its event says why" {
    const s = try Server.start();
    defer s.stop();
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: matrix.Client = undefined;
    try startCryptoClient(s, &b, "bob", "builder", ":memory:");
    defer b.deinit();
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const device = world.findDevice(bob, b.device_id.?).?;
        device.one_time_keys.clearRetainingCapacity();
        device.fallback_key = null;
    }

    _ = try a.sendText(a.getRoom(vault_id).?, "no key for bob", .{});
    _ = try b.sync(.{});
    const entry = b.getRoom(vault_id).?.timeline.last().?;
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, entry.encryption);
    try expectEqual(matrix.room.Timeline.Withheld.no_olm, entry.withheld);

    // Alice's device tells bob's once, not with every message.
    _ = try a.sendText(a.getRoom(vault_id).?, "still no key", .{});
    const world = s.hs.lock();
    defer s.hs.unlock();
    var notices: usize = 0;
    for (world.to_device.items) |m| {
        if (std.mem.eql(u8, m.sender, alice) and std.mem.find(u8, m.json, "m.room_key.withheld") != null) {
            try expectEqualStrings(bob, m.user_id);
            try expect(std.mem.find(u8, m.json, "\"code\":\"m.no_olm\"") != null);
            notices += 1;
        }
    }
    try expectEqual(@as(usize, 1), notices);
}

test "after a sync whose transaction failed, the client decrypts again" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bob_buffer: [256]u8 = undefined;
    const bob_path = try storePath(&tmp, "bob", &bob_buffer);
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: matrix.Client = undefined;
    try startCryptoClient(s, &b, "bob", "builder", bob_path);
    var is_open = true;
    defer if (is_open) b.deinit();

    _ = try a.sendText(a.getRoom(vault_id).?, "first", .{});
    // The response breaks after bob's device has taken the Olm message and
    // the room key in it, and the sync's transaction rolls back.
    {
        _ = s.hs.lock();
        defer s.hs.unlock();
        s.hs.corrupt_next_sync = true;
    }
    if (b.sync(.{})) |_| return error.TestUnexpectedResult else |_| {}
    // The same messages come again, and decrypt from the state the store
    // has, as memory now has it too.
    _ = try b.sync(.{});
    try expectEqualStrings("first", try lastDecryptedBody(b.getRoom(vault_id).?, arena.allocator()));

    // After a restart, the session from the store decrypts the next message.
    b.deinit();
    is_open = false;
    b = try matrix.Client.init(gpa, io, .{ .store_path = bob_path, .pickle_key = "bob" });
    is_open = true;
    _ = try a.sendText(a.getRoom(vault_id).?, "second", .{});
    _ = try b.sync(.{});
    try expectEqualStrings("second", try lastDecryptedBody(b.getRoom(vault_id).?, arena.allocator()));
}

// Batch decryption, devices checked after their keys come, and late keys
// for rooms whose timeline is not in memory.

/// Bob's device "BOBBOT", driven by the test, and its Megolm session in the
/// vault, whose keys `/keys/query` leaves out while `is_hidden` says so.
fn startBot(s: *Server, bots: *fake.Bots, is_hidden: bool) !fake.Bots.Writing {
    const world = s.hs.lock();
    defer s.hs.unlock();
    const device = try bots.addDevice(world, io, bob, "BOBBOT", 4);
    if (is_hidden) _ = world.hideKeys(bob);
    return bots.startWriting(io, vault_id, device);
}

/// Has the bot say each of `bodies` in the vault, and then send its room
/// key to `c`, claiming `claimed_ed25519` as its signing key.
fn botSays(s: *Server, bots: *fake.Bots, writing: *fake.Bots.Writing, c: *const matrix.Client, claimed_ed25519: []const u8, messages: []const []const u8) !void {
    const world = s.hs.lock();
    defer s.hs.unlock();
    var content: std.Io.Writer.Allocating = .init(gpa);
    defer content.deinit();
    var buffer: [128]u8 = undefined;
    for (messages) |body| {
        const json = try std.mem.print(&buffer, "{{\"msgtype\":\"m.text\",\"body\":\"{s}\"}}", .{body});
        try writing.say(world, world.findRoom(vault_id).?, &content, "m.room.message", json);
    }
    try bots.sendRoomKey(world, io, writing, alice, c.device_id.?, claimed_ed25519);
}

fn showKeys(s: *Server, user_id: []const u8) !void {
    const world = s.hs.lock();
    defer s.hs.unlock();
    _ = try world.showKeys(user_id);
}

test "a sync of 500 encrypted messages decrypts them in batches, and refuses the one with a forged signature alone" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var bots: fake.Bots = .init(gpa);
    defer bots.deinit();
    var writing = try startBot(s, &bots, false);
    defer writing.deinit(gpa);
    // One sync brings all 500.
    var a = try s.client(.{ .pickle_key = "alice", .timeline_limit = 1000 });
    defer a.deinit();
    try a.login(.{ .user = "alice", .password = "wonderland" });
    _ = try a.sync(.{});

    const count = 500;
    const forged = 321;
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        var content: std.Io.Writer.Allocating = .init(gpa);
        defer content.deinit();
        var buffer: [128]u8 = undefined;
        for (0..count) |i| {
            const json = try std.mem.print(&buffer, "{{\"msgtype\":\"m.text\",\"body\":\"message {d}\"}}", .{i});
            const room = world.findRoom(vault_id).?;
            if (i == forged) {
                try writing.sayForged(world, room, &content, "m.room.message", json);
            } else try writing.say(world, room, &content, "m.room.message", json);
        }
        try bots.sendRoomKey(world, io, &writing, alice, a.device_id.?, &writing.device.ed25519);
    }
    const changes = try a.sync(.{});
    const vault = a.getRoom(vault_id).?;
    const first = vault.timeline.len() - count;
    var buffer: [32]u8 = undefined;
    for (0..count) |i| {
        const entry = vault.timeline.get(first + i);
        try expectEqualStrings(bob, entry.sender);
        if (i == forged) {
            try expectEqual(matrix.room.Timeline.Encryption.failed, entry.encryption);
            try expectEqual(matrix.room.Timeline.Failure.bad_message, entry.failure);
            try expectEqualStrings("m.room.encrypted", entry.type);
            continue;
        }
        // The rest decrypted, each to its own body, in order, and name
        // the device, whose keys the client asked for after the sync.
        try expectEqual(matrix.room.Timeline.Encryption.decrypted, entry.encryption);
        const body = (try matrix.json.findString(entry.content, &.{"body"}, arena.allocator())).?;
        try expectEqualStrings(try std.mem.print(&buffer, "message {d}", .{i}), body);
        try expectEqualStrings("BOBBOT", entry.sender_device.?);
    }
    const change = changes.get(vault).?;
    try expect(change.what.checked);
    try expectEqual(@as(u32, count - 1), change.checked_events);
    // The messages went through full batches.
    try expect(a.crypto.?.batch.items.capacity >= matrix.crypto.Machine.Batch.max_items);
}

test "a room key from a device not known yet names the device once its keys come" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const alice_path = try storePath(&tmp, "alice", &path_buffer);
    var bots: fake.Bots = .init(gpa);
    defer bots.deinit();
    var writing = try startBot(s, &bots, true);
    defer writing.deinit(gpa);
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", alice_path);
    var is_open = true;
    defer if (is_open) a.deinit();

    try botSays(s, &bots, &writing, &a, &writing.device.ed25519, &.{ "one", "two", "three" });
    const first_changes = try a.sync(.{});
    const vault = a.getRoom(vault_id).?;
    try expect(!first_changes.get(vault).?.what.checked);
    for (vault.timeline.len() - 3..vault.timeline.len()) |i| {
        try expectEqual(matrix.room.Timeline.Encryption.decrypted, vault.timeline.get(i).encryption);
        try expectEqual(null, vault.timeline.get(i).sender_device);
    }

    // The device's keys reach the server, and its list's change the sync.
    try showKeys(s, bob);
    const changes = try a.sync(.{});
    for (vault.timeline.len() - 3..vault.timeline.len()) |i| {
        try expectEqualStrings("BOBBOT", vault.timeline.get(i).sender_device orelse "");
    }
    const change = changes.get(vault).?;
    try expect(change.what.checked and !change.what.timeline);
    try expectEqual(@as(u32, 3), change.checked_events);

    // The store has the device too.
    a.deinit();
    is_open = false;
    a = try matrix.Client.init(gpa, io, .{ .store_path = alice_path, .pickle_key = "alice" });
    is_open = true;
    const stored = a.getRoom(vault_id).?;
    _ = try a.paginateBack(stored, 10);
    try expectEqualStrings("three", try lastDecryptedBody(stored, arena.allocator()));
    try expectEqualStrings("BOBBOT", stored.timeline.last().?.sender_device.?);
}

test "a room key whose claim the device's keys contradict when they come is refused, and its events fail" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const alice_path = try storePath(&tmp, "alice", &path_buffer);
    var bots: fake.Bots = .init(gpa);
    defer bots.deinit();
    var writing = try startBot(s, &bots, true);
    defer writing.deinit(gpa);
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", alice_path);
    var is_open = true;
    defer if (is_open) a.deinit();

    // The key claims alice's signing key for the bot's device, which the
    // client cannot tell while it knows none of bob's devices.
    const alice_ed25519 = a.identityKeys().?.ed25519;
    try botSays(s, &bots, &writing, &a, alice_ed25519, &.{ "trust me", "really" });
    _ = try a.sync(.{});
    const vault = a.getRoom(vault_id).?;
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, vault.timeline.last().?.encryption);

    try showKeys(s, bob);
    const changes = try a.sync(.{});
    const change = changes.get(vault).?;
    try expect(change.what.checked);
    try expectEqual(@as(u32, 2), change.checked_events);
    for (vault.timeline.len() - 2..vault.timeline.len()) |i| {
        const entry = vault.timeline.get(i);
        try expectEqual(matrix.room.Timeline.Encryption.failed, entry.encryption);
        try expectEqual(matrix.room.Timeline.Failure.mismatched, entry.failure);
        try expectEqualStrings("m.room.encrypted", entry.type);
        try expectEqual(null, entry.sender_device);
    }

    // The session's next message fails as well.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        var content: std.Io.Writer.Allocating = .init(gpa);
        defer content.deinit();
        try writing.say(world, world.findRoom(vault_id).?, &content, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"again\"}");
    }
    _ = try a.sync(.{});
    try expectEqual(matrix.room.Timeline.Failure.mismatched, vault.timeline.last().?.failure);

    // And so do the events the store holds, after a restart.
    a.deinit();
    is_open = false;
    a = try matrix.Client.init(gpa, io, .{ .store_path = alice_path, .pickle_key = "alice" });
    is_open = true;
    const stored = a.getRoom(vault_id).?;
    _ = try a.paginateBack(stored, 10);
    for (stored.timeline.len() - 3..stored.timeline.len()) |i| {
        try expectEqual(matrix.room.Timeline.Failure.mismatched, stored.timeline.get(i).failure);
    }
}

test "a late room key for a room whose timeline is not in memory raises decrypted" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const bob_path = try storePath(&tmp, "bob", &path_buffer);
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: matrix.Client = undefined;
    try startCryptoClient(s, &b, "bob", "builder", bob_path);
    var is_open = true;
    defer if (is_open) b.deinit();

    // The room key waits on the server while the event goes to bob.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try world.holdToDevice(bob);
    }
    _ = try a.sendText(a.getRoom(vault_id).?, "while you were out", .{});
    _ = try b.sync(.{});
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, b.getRoom(vault_id).?.timeline.last().?.encryption);

    // After a restart, the vault's timeline is not in memory.
    b.deinit();
    is_open = false;
    b = try matrix.Client.init(gpa, io, .{ .store_path = bob_path, .pickle_key = "bob" });
    is_open = true;
    const vault = b.getRoom(vault_id).?;
    try expectEqual(@as(usize, 0), vault.timeline.len());
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        _ = try world.releaseToDevice();
    }
    const changes = try b.sync(.{});
    const change = changes.get(vault).?;
    try expect(change.what.decrypted);
    try expectEqual(@as(u32, 1), change.decrypted_events);
    try expectEqual(@as(usize, 0), vault.timeline.len());
    // The event the store holds has decrypted.
    _ = try b.paginateBack(vault, 10);
    try expectEqualStrings("while you were out", try lastDecryptedBody(vault, arena.allocator()));
}

// Media: downloads through the cache on disk, uploads of each kind of
// file message, and encrypted attachments.

/// The path of a media cache named `name` in `tmp`, in `buffer`.
fn cachePath(tmp: *const std.testing.TmpDir, name: []const u8, buffer: []u8) ![]const u8 {
    return std.mem.print(buffer, ".zig-cache/tmp/{s}/{s}.media", .{ tmp.sub_path, name });
}

fn mediaRequests(s: *Server) u32 {
    _ = s.hs.lock();
    defer s.hs.unlock();
    return s.hs.media_requests;
}

test "a download, a thumbnail, and a download the cache serves" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    var c: matrix.Client = undefined;
    try s.aliceClient(&c, .{ .media_cache_path = try cachePath(&tmp, "alice", &path_buffer) });
    defer c.deinit();
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();

    const first = try c.download("mxc://fake.local/rose", &out.writer);
    try expect(!first.is_cached);
    try expectEqualStrings("image/png", first.content_type);
    try expectEqualStrings("\x89PNG\r\n\x1a\nrose pixels", out.written());
    out.clearRetainingCapacity();
    const thumbnail = try c.downloadThumbnail("mxc://fake.local/rose", .{ .width = 32, .height = 32, .method = .crop }, &out.writer);
    try expect(!thumbnail.is_cached);
    try expectEqualStrings("\x89PNG\r\n\x1a\nsmall rose", out.written());
    try expectEqual(@as(u32, 2), mediaRequests(s));

    // Both again, from disk: the server is asked nothing.
    out.clearRetainingCapacity();
    const again = try c.download("mxc://fake.local/rose", &out.writer);
    try expect(again.is_cached);
    try expectEqualStrings("image/png", again.content_type);
    try expectEqualStrings("\x89PNG\r\n\x1a\nrose pixels", out.written());
    out.clearRetainingCapacity();
    const small = try c.downloadThumbnail("mxc://fake.local/rose", .{ .width = 32, .height = 32, .method = .crop }, &out.writer);
    try expect(small.is_cached);
    try expectEqualStrings("\x89PNG\r\n\x1a\nsmall rose", out.written());
    try expectEqual(@as(u32, 2), mediaRequests(s));
    // Another size or method is another thumbnail.
    out.clearRetainingCapacity();
    _ = try c.downloadThumbnail("mxc://fake.local/rose", .{ .width = 32, .height = 32 }, &out.writer);
    try expectEqual(@as(u32, 3), mediaRequests(s));

    // Into a caller's buffer of the right size, from the cache.
    var buffer: [19]u8 = undefined;
    var fixed: std.Io.Writer = .fixed(&buffer);
    _ = try c.download("mxc://fake.local/rose", &fixed);
    try expectEqualStrings("\x89PNG\r\n\x1a\nrose pixels", fixed.buffered());
    // A buffer too small fails.
    var tiny: [4]u8 = undefined;
    var tiny_writer: std.Io.Writer = .fixed(&tiny);
    try std.testing.expectError(error.WriteFailed, c.download("mxc://fake.local/rose", &tiny_writer));

    // A client that opens the same cache later finds the files there.
    var later = try s.client(.{ .media_cache_path = try cachePath(&tmp, "alice", &path_buffer) });
    defer later.deinit();
    try later.login(.{ .user = "alice", .password = "wonderland" });
    out.clearRetainingCapacity();
    try expect((try later.download("mxc://fake.local/rose", &out.writer)).is_cached);
    try expectEqual(@as(u32, 3), mediaRequests(s));
}

test "a cache past its limit drops the file used longest ago" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const bytes: [1000]u8 = @splat('x');
        for ([_][]const u8{ "one", "two", "three" }) |id| try world.addMedia(id, "application/octet-stream", &bytes);
    }
    var path_buffer: [256]u8 = undefined;
    var c: matrix.Client = undefined;
    // Room for two files and their headers, not three.
    try s.aliceClient(&c, .{ .media_cache_path = try cachePath(&tmp, "alice", &path_buffer), .media_cache_max_bytes = 2100 });
    defer c.deinit();
    var sink: std.Io.Writer.Discarding = .init(&.{});
    _ = try c.download("mxc://fake.local/one", &sink.writer);
    _ = try c.download("mxc://fake.local/two", &sink.writer);
    // Using the first makes the second the oldest.
    try expect((try c.download("mxc://fake.local/one", &sink.writer)).is_cached);
    _ = try c.download("mxc://fake.local/three", &sink.writer);
    try expectEqual(@as(u32, 3), mediaRequests(s));
    try expect((try c.download("mxc://fake.local/one", &sink.writer)).is_cached);
    try expect((try c.download("mxc://fake.local/three", &sink.writer)).is_cached);
    try expect(!(try c.download("mxc://fake.local/two", &sink.writer)).is_cached);
    try expectEqual(@as(u32, 4), mediaRequests(s));
    // A file larger than the whole cache streams through and is not kept.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const big: [3000]u8 = @splat('y');
        try world.addMedia("big", "application/octet-stream", &big);
    }
    try expectEqual(@as(u64, 3000), (try c.download("mxc://fake.local/big", &sink.writer)).size);
    try expect(!(try c.download("mxc://fake.local/big", &sink.writer)).is_cached);
}

test "a server that lacks the authenticated media API is asked on the old routes" {
    const s = try Server.start();
    defer s.stop();
    s.hs.is_legacy_media = true;
    var c: matrix.Client = undefined;
    try s.aliceClient(&c, .{});
    defer c.deinit();
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try c.download("mxc://fake.local/rose", &out.writer);
    try expect(c.has_legacy_media);
    try expectEqualStrings("\x89PNG\r\n\x1a\nrose pixels", out.written());
    out.clearRetainingCapacity();
    _ = try c.downloadThumbnail("mxc://fake.local/rose", .{ .width = 8, .height = 8 }, &out.writer);
    try expectEqualStrings("\x89PNG\r\n\x1a\nsmall rose", out.written());
    try expectEqual(@as(?u64, 100 * 1024 * 1024), (try c.mediaConfig()).upload_size);

    // A server with both is asked on the new ones.
    var d: matrix.Client = undefined;
    s.hs.is_legacy_media = false;
    try s.aliceClient(&d, .{});
    defer d.deinit();
    try expectEqual(@as(?u64, 100 * 1024 * 1024), (try d.mediaConfig()).upload_size);
    try expect(!d.has_legacy_media);
}

test "an upload of each kind of file message" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var c: matrix.Client = undefined;
    try s.aliceClient(&c, .{});
    defer c.deinit();
    const garden = c.getRoom(garden_id).?;
    const kinds = [_]matrix.Client.MediaKind{ .image, .file, .video, .audio };
    const msgtypes = [_][]const u8{ "m.image", "m.file", "m.video", "m.audio" };
    const types = [_][]const u8{ "image/png", "application/pdf", "video/webm", "audio/ogg" };
    for (kinds, msgtypes, types, 0..) |kind, msgtype, content_type, i| {
        var bytes: [5000]u8 = undefined;
        for (&bytes, 0..) |*b, j| b.* = @truncate(j * 7 + i);
        var reader: std.Io.Reader = .fixed(&bytes);
        var thumbnail_reader: std.Io.Reader = .fixed("thumb");
        const has_thumbnail = kind == .image or kind == .video;
        _ = try c.sendMedia(garden, .{
            .kind = kind,
            .body = msgtypes[i],
            .filename = "the-file.bin",
            .content_type = content_type,
            .reader = &reader,
            .size = bytes.len,
            .width = if (has_thumbnail) 640 else null,
            .height = if (has_thumbnail) 480 else null,
            .duration_ms = if (kind == .video or kind == .audio) 1500 else null,
            .thumbnail = if (has_thumbnail) .{ .reader = &thumbnail_reader, .size = 5, .width = 64, .height = 48 } else null,
        }, .{});
        _ = try c.sync(.{});
        const entry = garden.timeline.last().?;
        try expectEqualStrings(msgtype, (try matrix.json.findString(entry.content, &.{"msgtype"}, a)).?);
        try expectEqualStrings(msgtype, (try matrix.json.findString(entry.content, &.{"body"}, a)).?);
        try expectEqualStrings("the-file.bin", (try matrix.json.findString(entry.content, &.{"filename"}, a)).?);
        try expectEqualStrings(content_type, (try matrix.json.findString(entry.content, &.{ "info", "mimetype" }, a)).?);
        try expectEqual(@as(?u64, bytes.len), try matrix.json.findInt(u64, entry.content, &.{ "info", "size" }, a));
        const url = (try matrix.json.findString(entry.content, &.{"url"}, a)).?;
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        const got = try c.download(url, &out.writer);
        try expectEqualStrings(content_type, got.content_type);
        try std.testing.expectEqualSlices(u8, &bytes, out.written());
        if (has_thumbnail) {
            try expectEqual(@as(?u64, 640), try matrix.json.findInt(u64, entry.content, &.{ "info", "w" }, a));
            try expectEqual(@as(?u64, 48), try matrix.json.findInt(u64, entry.content, &.{ "info", "thumbnail_info", "h" }, a));
            const thumbnail_url = (try matrix.json.findString(entry.content, &.{ "info", "thumbnail_url" }, a)).?;
            out.clearRetainingCapacity();
            _ = try c.download(thumbnail_url, &out.writer);
            try expectEqualStrings("thumb", out.written());
        } else {
            try expectEqual(@as(?[]const u8, null), try matrix.json.findString(entry.content, &.{ "info", "thumbnail_url" }, a));
        }
        if (kind == .video or kind == .audio) {
            try expectEqual(@as(?u64, 1500), try matrix.json.findInt(u64, entry.content, &.{ "info", "duration" }, a));
        }
    }
    // A reader shorter than the size it claims fails the upload.
    var short: std.Io.Reader = .fixed("abc");
    try std.testing.expectError(error.EndOfStream, c.upload(&short, 10, .{}));
}

/// Keeps what an upload told its context of how far it went, as
/// `Client.uploadContext` tells it.
const Heard = struct {
    buffer: [256]u64 = undefined,
    len: usize = 0,
    total: ?u64 = null,
    is_total_steady: bool = true,

    pub fn progress(heard: *Heard, sent: u64, total: u64) void {
        if (heard.total) |t| heard.is_total_steady = heard.is_total_steady and t == total;
        heard.total = total;
        if (heard.len == heard.buffer.len) return;
        heard.buffer[heard.len] = sent;
        heard.len += 1;
    }

    fn told(heard: *const Heard) []const u64 {
        return heard.buffer[0..heard.len];
    }

    /// Fails unless the upload told of `total` each time, and of more sent
    /// each time than the last, along the way and at last of all of it.
    fn expectRisingTo(heard: *const Heard, total: u64) !void {
        try expect(heard.is_total_steady);
        try expectEqual(@as(?u64, total), heard.total);
        try expect(heard.len > 2 and heard.len < heard.buffer.len);
        for (heard.told()[0 .. heard.len - 1], heard.told()[1..]) |before, after| try expect(before < after);
        try expectEqual(total, heard.told()[heard.len - 1]);
    }
};

test "an upload tells its context how far it went, from the bytes that left for the server" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;
    try startCryptoClient(s, &c, "alice", "wonderland", ":memory:");
    defer c.deinit();
    var file: [301_000]u8 = undefined;
    for (&file, 0..) |*byte, i| byte.* = @truncate((i *% 2654435761) >> 11);
    // The file comes in pieces, as a file on disk is read, smaller than
    // the buffer of the request's body. The first count is of more than
    // one piece, since the buffer held the first few until it passed them
    // on together.
    const piece = 5000;
    const pieces = [_]std.testing.Reader.Call{.{ .buffer = &file }};
    var no_buffer: [0]u8 = undefined;

    var reader: std.testing.Reader = .init(&no_buffer, &pieces);
    reader.artificial_limit = .limited(piece);
    var heard: Heard = .{};
    _ = try c.uploadContext(&reader.interface, file.len, .{}, &heard);
    try heard.expectRisingTo(file.len);
    try expect(heard.told()[0] > piece);

    // A message's thumbnail goes up whole before the first byte of its
    // file, and the two count as one, in the clear and encrypted.
    for ([_][]const u8{ garden_id, vault_id }) |room_id| {
        var file_reader: std.testing.Reader = .init(&no_buffer, &pieces);
        file_reader.artificial_limit = .limited(piece);
        var thumbnail_reader: std.Io.Reader = .fixed("a small picture");
        var heard_both: Heard = .{};
        _ = try c.sendMediaContext(c.getRoom(room_id).?, .{
            .kind = .image,
            .body = "picture.png",
            .content_type = "image/png",
            .reader = &file_reader.interface,
            .size = file.len,
            .thumbnail = .{ .reader = &thumbnail_reader, .size = 15, .content_type = "image/png" },
        }, .{}, &heard_both);
        try heard_both.expectRisingTo(15 + file.len);
        try expectEqual(15, heard_both.told()[0]);
        try expect(heard_both.told()[1] > 15 + piece);
    }
}

/// The content of the newest event of `room`, which must have decrypted.
fn lastDecryptedContent(room: *const matrix.Room) ![]const u8 {
    const entry = room.timeline.last().?;
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, entry.encryption);
    return entry.content;
}

/// The `EncryptedFile` at `path` of `content`.
fn encryptedFileAt(content: []const u8, path: []const []const u8, arena: std.mem.Allocator) !matrix.media.EncryptedFile {
    var nesting: matrix.json.Nesting = .{};
    var r = nesting.reader(content, arena);
    try r.beginObject();
    var rest = path;
    while (try r.nextKey()) |key| {
        if (!std.mem.eql(u8, key, rest[0])) {
            try r.skip();
            continue;
        }
        if (rest.len == 1) return matrix.media.EncryptedFile.read(&r);
        rest = rest[1..];
        try r.beginObject();
    }
    return error.TestUnexpectedResult;
}

test "an encrypted attachment that one client sends, another reads" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var path_buffer: [256]u8 = undefined;
    var b = try s.client(.{ .pickle_key = "bob", .media_cache_path = try cachePath(&tmp, "bob", &path_buffer) });
    defer b.deinit();
    try b.login(.{ .user = "bob", .password = "builder" });
    _ = try b.sync(.{});

    var picture: [70_000]u8 = undefined;
    for (&picture, 0..) |*byte, i| byte.* = @truncate((i *% 2654435761) >> 13);
    var reader: std.Io.Reader = .fixed(&picture);
    var thumbnail_reader: std.Io.Reader = .fixed("a small picture");
    _ = try a.sendMedia(a.getRoom(vault_id).?, .{
        .kind = .image,
        .body = "secret.png",
        .content_type = "image/png",
        .reader = &reader,
        .size = picture.len,
        .width = 100,
        .height = 100,
        .thumbnail = .{ .reader = &thumbnail_reader, .size = 15, .content_type = "image/png" },
    }, .{});
    _ = try b.sync(.{});
    const content = try lastDecryptedContent(b.getRoom(vault_id).?);
    try expectEqual(@as(?[]const u8, null), try matrix.json.findString(content, &.{"url"}, arena.allocator()));
    const file = try encryptedFileAt(content, &.{"file"}, arena.allocator());
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try expect(!(try b.downloadEncrypted(&file, &out.writer)).is_cached);
    try std.testing.expectEqualSlices(u8, &picture, out.written());
    // The second time, from the cache, checked again.
    out.clearRetainingCapacity();
    try expect((try b.downloadEncrypted(&file, &out.writer)).is_cached);
    try std.testing.expectEqualSlices(u8, &picture, out.written());
    const thumbnail = try encryptedFileAt(content, &.{ "info", "thumbnail_file" }, arena.allocator());
    out.clearRetainingCapacity();
    _ = try b.downloadEncrypted(&thumbnail, &out.writer);
    try expectEqualStrings("a small picture", out.written());
    // The same through the message, which names its files.
    const vault = b.getRoom(vault_id).?;
    out.clearRetainingCapacity();
    // The server holds only ciphertext, so the type is the message's.
    try expectEqualStrings("image/png", (try b.downloadEventMedia(vault, vault.timeline.len() - 1, .{ .width = 32, .height = 32 }, &out.writer)).content_type);
    try expectEqualStrings("a small picture", out.written());
    out.clearRetainingCapacity();
    try expectEqualStrings("image/png", (try b.downloadEventMedia(vault, vault.timeline.len() - 1, null, &out.writer)).content_type);
    try std.testing.expectEqualSlices(u8, &picture, out.written());
    try std.testing.expectError(error.NotFound, b.downloadEventMedia(vault, 0, null, &out.writer));

    // The server holds only ciphertext, and no name or type.
    const world = s.hs.lock();
    defer s.hs.unlock();
    const id = file.url["mxc://fake.local/".len..];
    const stored = world.findMedia(id).?;
    try expectEqual(picture.len, stored.bytes.len);
    try expect(!std.mem.eql(u8, &picture, stored.bytes));
    try expectEqualStrings("application/octet-stream", stored.content_type);
}

test "an attachment whose hash does not match is refused, and no plaintext comes out" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    var c: matrix.Client = undefined;
    try s.aliceClient(&c, .{ .media_cache_path = try cachePath(&tmp, "alice", &path_buffer) });
    defer c.deinit();
    const piece = "the plaintext that must never come out ";
    const secret: [piece.len * 100]u8 = comptime blk: {
        var bytes: [piece.len * 100]u8 = undefined;
        for (0..100) |i| bytes[i * piece.len ..][0..piece.len].* = piece.*;
        break :blk bytes;
    };
    var reader: std.Io.Reader = .fixed(&secret);
    const uploaded = try c.uploadEncrypted(&reader, secret.len);
    var url_buffer: [128]u8 = undefined;
    var file = uploaded;
    file.url = try std.mem.print(&url_buffer, "{s}", .{uploaded.url});

    // A server that changed one byte.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const stored = world.findMedia(file.url["mxc://fake.local/".len..]).?;
        @constCast(stored.bytes)[100] ^= 1;
    }
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try std.testing.expectError(error.HashMismatch, c.downloadEncrypted(&file, &out.writer));
    try expectEqual(@as(usize, 0), out.written().len);
    // Nothing was kept: the next try asks the server again.
    try std.testing.expectError(error.HashMismatch, c.downloadEncrypted(&file, &out.writer));
    try expectEqual(@as(u32, 2), mediaRequests(s));
    try expectEqual(@as(usize, 0), out.written().len);

    // A cached file changed on disk is refused too.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const stored = world.findMedia(file.url["mxc://fake.local/".len..]).?;
        @constCast(stored.bytes)[100] ^= 1;
    }
    _ = try c.downloadEncrypted(&file, &out.writer);
    try std.testing.expectEqualStrings(&secret, out.written());
    out.clearRetainingCapacity();
    var key_buffer: [256]u8 = undefined;
    const name = matrix.media.Cache.nameOf(try std.mem.print(&key_buffer, "download {s}", .{file.url}));
    {
        const dir = try c.media_cache.directory();
        const cached = try dir.openFile(io, &name, .{ .mode = .read_write });
        defer cached.close(io);
        try cached.writePositionalAll(io, "!", 200);
    }
    try std.testing.expectError(error.HashMismatch, c.downloadEncrypted(&file, &out.writer));
    try expectEqual(@as(usize, 0), out.written().len);
}

// Push rules: what each event of a sync decides, and the counts of each
// room.

/// Adds an event of `sender` to `room_id` on the server, and returns its id.
fn addEvent(s: *Server, room_id: []const u8, new: fake.World.NewEvent, id: *[64]u8) ![]const u8 {
    const world = s.hs.lock();
    defer s.hs.unlock();
    const e = try world.addEvent(world.findRoom(room_id).?, new);
    @memcpy(id[0..e.id.len], e.id);
    return id[0..e.id.len];
}

/// What the push rules decided for the event `event_id` of `room_id`.
fn actionsOf(c: *matrix.Client, room_id: []const u8, event_id: []const u8) !matrix.push.Actions {
    const r = c.getRoom(room_id).?;
    for (0..r.timeline.len()) |i| {
        if (std.mem.eql(u8, r.timeline.get(i).id, event_id)) return c.pushActions(r, i);
    }
    return error.TestUnexpectedResult;
}

const Decision = struct { notify: bool, highlight: bool = false, sound: ?[]const u8 = null };

fn expectDecision(expected: Decision, actual: matrix.push.Actions) !void {
    try expectEqual(expected.notify, actual.notify);
    try expectEqual(expected.highlight, actual.highlight);
    if (expected.sound) |sound| try expectEqualStrings(sound, actual.sound orelse "(none)") else try expectEqual(@as(?[]const u8, null), actual.sound);
}

test "each default rule decides the events of a sync, and each room counts them" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;
    try s.aliceClient(&c, .{});
    defer c.deinit();
    const Case = struct { room: []const u8, event: fake.World.NewEvent, decision: Decision };
    const cases = [_]Case{
        // `.m.rule.room_one_to_one`, in the chat of two.
        .{ .room = chat_id, .event = .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"hi there\"}" }, .decision = .{ .notify = true, .sound = "default" } },
        // `.m.rule.suppress_notices`.
        .{ .room = chat_id, .event = .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.notice\",\"body\":\"a bot says\"}" }, .decision = .{ .notify = false } },
        // `.m.rule.roomnotif`, from bob, whose power level allows it.
        .{ .room = chat_id, .event = .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"@room look\"}" }, .decision = .{ .notify = true, .highlight = true } },
        // `.m.rule.is_room_mention`.
        .{ .room = chat_id, .event = .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"look\",\"m.mentions\":{\"room\":true}}" }, .decision = .{ .notify = true, .highlight = true } },
        // `.m.rule.reaction`.
        .{ .room = chat_id, .event = .{ .type = "m.reaction", .sender = bob, .content = "{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$x\",\"key\":\"y\"}}" }, .decision = .{ .notify = false } },
        // `.m.rule.suppress_edits`.
        .{ .room = chat_id, .event = .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"* hi\",\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$x\"}}" }, .decision = .{ .notify = false } },
        // `.m.rule.room.server_acl`.
        .{ .room = chat_id, .event = .{ .type = "m.room.server_acl", .sender = bob, .state_key = "", .content = "{\"allow\":[\"*\"]}" }, .decision = .{ .notify = false } },
        // `.m.rule.member_event`, in the garden, so that the chat stays a
        // room of two.
        .{ .room = garden_id, .event = .{ .type = "m.room.member", .sender = bob, .state_key = "@dave:fake.local", .content = "{\"membership\":\"invite\"}" }, .decision = .{ .notify = false } },
        // `.m.rule.call`.
        .{ .room = chat_id, .event = .{ .type = "m.call.invite", .sender = bob, .content = "{\"call_id\":\"1\",\"version\":1}" }, .decision = .{ .notify = true, .sound = "ring" } },
        // `.m.rule.tombstone`.
        .{ .room = chat_id, .event = .{ .type = "m.room.tombstone", .sender = bob, .state_key = "", .content = "{\"body\":\"moved\",\"replacement_room\":\"!new:fake.local\"}" }, .decision = .{ .notify = true, .highlight = true } },
        // `.m.rule.message`, in the garden of three.
        .{ .room = garden_id, .event = .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"garden talk\"}" }, .decision = .{ .notify = true } },
        // `.m.rule.contains_display_name`, which matches a whole word.
        .{ .room = garden_id, .event = .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"hey Alice!\"}" }, .decision = .{ .notify = true, .highlight = true, .sound = "default" } },
        .{ .room = garden_id, .event = .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"malice\"}" }, .decision = .{ .notify = true } },
        // `.m.rule.is_user_mention`.
        .{ .room = garden_id, .event = .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"hello\",\"m.mentions\":{\"user_ids\":[\"@alice:fake.local\"]}}" }, .decision = .{ .notify = true, .highlight = true, .sound = "default" } },
        // `m.mentions` turns off the rules that read the body.
        .{ .room = garden_id, .event = .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"hey alice\",\"m.mentions\":{}}" }, .decision = .{ .notify = true } },
        // `@room` from carol, whose power level does not allow it.
        .{ .room = garden_id, .event = .{ .type = "m.room.message", .sender = carol, .content = "{\"msgtype\":\"m.text\",\"body\":\"@room look\"}" }, .decision = .{ .notify = true } },
        // The user's own events never notify.
        .{ .room = garden_id, .event = .{ .type = "m.room.message", .sender = alice, .content = "{\"msgtype\":\"m.text\",\"body\":\"alice here\"}" }, .decision = .{ .notify = false } },
    };
    var ids: [cases.len][64]u8 = undefined;
    var id_slices: [cases.len][]const u8 = undefined;
    for (cases, 0..) |case, i| id_slices[i] = try addEvent(s, case.room, case.event, &ids[i]);
    // After alice's own event, bob says her name once more.
    var last_id: [64]u8 = undefined;
    _ = try addEvent(s, garden_id, .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"alice?\"}" }, &last_id);
    _ = try c.sync(.{});
    for (cases, id_slices) |case, id| {
        expectDecision(case.decision, try actionsOf(&c, case.room, id)) catch |err| {
            std.debug.print("the event {s} of {s} decided wrong\n", .{ case.event.content, case.room });
            return err;
        };
    }
    // `.m.rule.encrypted_room_one_to_one`: the vault's event that the
    // client without keys cannot decrypt.
    const vault = c.getRoom(vault_id).?;
    try expectDecision(.{ .notify = true, .sound = "default" }, try c.pushActions(vault, vault.timeline.len() - 1));

    // The chat counts what notified since the user last read it, which is
    // never: "hi alice", which says her name, and the five of the cases
    // above that notify, three of which highlight.
    const chat = c.getRoom(chat_id).?;
    try expectEqual(@as(u32, 6), chat.push_notification_count);
    try expectEqual(@as(u32, 4), chat.push_highlight_count);
    // The garden counts after alice's own event: one, which highlights.
    const garden = c.getRoom(garden_id).?;
    try expectEqual(@as(u32, 1), garden.push_notification_count);
    try expectEqual(@as(u32, 1), garden.push_highlight_count);
    // Beside the server's own counts.
    try expectEqual(@as(u32, 4), garden.notification_count);

    // A read receipt of alice's for the newest event clears the count.
    _ = try c.sendReadReceipt(chat, chat.timeline.last().?.id);
    _ = try c.sync(.{});
    try expectEqual(@as(u32, 0), chat.push_notification_count);
    try expectEqual(@as(u32, 0), chat.push_highlight_count);
}

test "a room rule, a sender rule, and rules the user changes" {
    const s = try Server.start();
    defer s.stop();
    var c: matrix.Client = undefined;
    try s.aliceClient(&c, .{});
    defer c.deinit();
    var id: [64]u8 = undefined;

    // A room rule that silences the garden.
    try c.setPushRule(.room, garden_id, "{\"actions\":[]}", .{});
    // A sender rule that rings for carol.
    try c.setPushRule(.sender, carol, "{\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"ring\"}]}", .{});
    // A content rule of the user's: "pizza" highlights.
    try c.setPushRule(.content, "pizza", "{\"pattern\":\"pizza\",\"actions\":[\"notify\",{\"set_tweak\":\"highlight\"}]}", .{});
    _ = try c.sync(.{});
    const quiet = try addEvent(s, garden_id, .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"shh\"}" }, &id);
    _ = try c.sync(.{});
    try expectDecision(.{ .notify = false }, try actionsOf(&c, garden_id, quiet));
    var id2: [64]u8 = undefined;
    const ring = try addEvent(s, party_id, .{ .type = "m.room.message", .sender = carol, .content = "{\"msgtype\":\"m.text\",\"body\":\"come over\"}" }, &id2);
    _ = ring;
    var id3: [64]u8 = undefined;
    // Carol in the chat, which alice is in, rings.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try world.join(world.findRoom(chat_id).?, carol);
    }
    const rings = try addEvent(s, chat_id, .{ .type = "m.room.message", .sender = carol, .content = "{\"msgtype\":\"m.text\",\"body\":\"ding\"}" }, &id3);
    var id4: [64]u8 = undefined;
    const pizza = try addEvent(s, chat_id, .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"Pizza tonight?\"}" }, &id4);
    _ = try c.sync(.{});
    try expectDecision(.{ .notify = true, .sound = "ring" }, try actionsOf(&c, chat_id, rings));
    try expectDecision(.{ .notify = true, .highlight = true }, try actionsOf(&c, chat_id, pizza));

    // The user changes the pizza rule's actions, then turns it off, then
    // removes it, and each change decides the next event.
    try c.setPushRuleActions(.content, "pizza", "[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"chime\"}]");
    _ = try c.sync(.{});
    var id5: [64]u8 = undefined;
    const chime = try addEvent(s, garden_id, .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"pizza here too\"}" }, &id5);
    _ = try c.sync(.{});
    // The content rule comes before the room rule.
    try expectDecision(.{ .notify = true, .sound = "chime" }, try actionsOf(&c, garden_id, chime));
    try c.setPushRuleEnabled(.content, "pizza", false);
    _ = try c.sync(.{});
    var id6: [64]u8 = undefined;
    const off = try addEvent(s, garden_id, .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"pizza again\"}" }, &id6);
    _ = try c.sync(.{});
    try expectDecision(.{ .notify = false }, try actionsOf(&c, garden_id, off));
    try c.deletePushRule(.content, "pizza");
    try c.deletePushRule(.room, garden_id);
    _ = try c.sync(.{});
    var id7: [64]u8 = undefined;
    const back = try addEvent(s, garden_id, .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.text\",\"body\":\"pizza\"}" }, &id7);
    _ = try c.sync(.{});
    try expectDecision(.{ .notify = true }, try actionsOf(&c, garden_id, back));
    try std.testing.expectError(error.NotFound, c.deletePushRule(.content, "pizza"));

    // A default rule the user turned off, as the server sends it.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try world.setAccountData(null, alice, "m.push_rules",
            \\{"global":{"override":[{"rule_id":".m.rule.suppress_notices","default":true,"enabled":false,"conditions":[{"kind":"event_match","key":"content.msgtype","pattern":"m.notice"}],"actions":[]}]}}
        );
    }
    _ = try c.sync(.{});
    var id8: [64]u8 = undefined;
    const notice = try addEvent(s, chat_id, .{ .type = "m.room.message", .sender = bob, .content = "{\"msgtype\":\"m.notice\",\"body\":\"a bot\"}" }, &id8);
    _ = try c.sync(.{});
    // The notice falls through to `.m.rule.message`; the chat has three
    // members now.
    try expectDecision(.{ .notify = true }, try actionsOf(&c, chat_id, notice));
}

test "an event that decrypts to a mention highlights" {
    const s = try Server.start();
    defer s.stop();
    var a: matrix.Client = undefined;
    try startCryptoClient(s, &a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: matrix.Client = undefined;
    try startCryptoClient(s, &b, "bob", "builder", ":memory:");
    defer b.deinit();
    const vault = a.getRoom(vault_id).?;
    const before = vault.push_highlight_count;
    _ = try b.sendEvent(b.getRoom(vault_id).?, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"psst\",\"m.mentions\":{\"user_ids\":[\"@alice:fake.local\"]}}", .{});
    _ = try b.sendText(b.getRoom(vault_id).?, "and hello alice", .{});
    _ = try b.sendText(b.getRoom(vault_id).?, "and nothing", .{});
    _ = try a.sync(.{});
    const n = vault.timeline.len();
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, vault.timeline.get(n - 1).encryption);
    // A mention by `m.mentions`, and by the display name in the body.
    try expectDecision(.{ .notify = true, .highlight = true, .sound = "default" }, try a.pushActions(vault, n - 3));
    try expectDecision(.{ .notify = true, .highlight = true, .sound = "default" }, try a.pushActions(vault, n - 2));
    // The rest is a message in a room of two, as it decrypted to, not as
    // `m.room.encrypted`.
    try expectDecision(.{ .notify = true, .sound = "default" }, try a.pushActions(vault, n - 1));
    try expectEqual(before + 2, vault.push_highlight_count);
}

test {
    _ = @import("trust_test.zig");
    _ = @import("rooms_test.zig");
    _ = @import("room_info_test.zig");
    _ = ScanningAllocator;
}
