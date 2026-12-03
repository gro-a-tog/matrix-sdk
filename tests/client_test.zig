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
