//! The client against the fake homeserver, one test for each call, over
//! real HTTP on 127.0.0.1. Each test starts a fresh world of
//! `fake.World.initSmall`: alice in "The Garden" (60 messages, a receipt,
//! typing, an unread count), the encrypted "Vault", a direct chat with
//! bob, and an invite to "Party".

const std = @import("std");
const matrix = @import("matrix");
const fake = @import("fake");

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
    var seen: std.StringHashMapUnmanaged(void) = .empty;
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

test {
    _ = @import("trust_test.zig");
}
