//! Joining, leaving, inviting, making and forgetting rooms, and typing,
//! against the fake homeserver, with up to three clients: each call and the
//! errors the specification names for it, and how an encrypted room's keys
//! follow its members as they come and go. Each test starts a fresh world
//! of `fake.World.initSmall`, with alice, bob and carol.

const std = @import("std");
const matrix = @import("matrix");
const fake = @import("fake");

const gpa = std.testing.allocator;
const io = std.testing.io;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;

const Client = matrix.Client;
const Room = matrix.Room;

const garden_id = "!garden:fake.local";
const vault_id = "!vault:fake.local";
const party_id = "!party:fake.local";
const alice = "@alice:fake.local";
const bob = "@bob:fake.local";
const carol = "@carol:fake.local";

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

    /// Starts `c` logged in as `user`, after its first sync, encrypting
    /// when `options` has a pickle key. It starts `c` in place, since a
    /// client that has made a request must not move.
    fn startClient(s: *Server, c: *Client, user: []const u8, password: []const u8, options: Client.Options) !void {
        var o = options;
        o.homeserver = s.url();
        c.* = try .init(gpa, io, o);
        errdefer c.deinit();
        try c.login(.{ .user = user, .password = password });
        _ = try c.sync(.{});
    }

    /// Starts `c` as an encrypting client of `user`, with its store in
    /// memory.
    fn startCryptoClient(s: *Server, c: *Client, user: []const u8, password: []const u8) !void {
        return s.startClient(c, user, password, .{ .pickle_key = user });
    }

    /// Refuses the next request with `M_LIMIT_EXCEEDED`.
    fn limitNext(s: *Server) void {
        _ = s.hs.lock();
        defer s.hs.unlock();
        s.hs.limit_next = true;
    }

    /// The membership of `user_id` in `room_id` on the server.
    fn membershipOf(s: *Server, room_id: []const u8, user_id: []const u8, buffer: []u8) ![]const u8 {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const m = world.findRoom(room_id).?.membershipOf(user_id) orelse "none";
        @memcpy(buffer[0..m.len], m);
        return buffer[0..m.len];
    }

    /// The session id of the newest event of `room_id` on the server.
    fn lastSessionId(s: *Server, room_id: []const u8, out: *[43]u8) void {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const room = world.findRoom(room_id).?;
        const head = room.events.items[room.events.items.len - 1].head;
        const at = std.mem.find(u8, head, "\"session_id\":\"").? + "\"session_id\":\"".len;
        out.* = head[at..][0..43].*;
    }

    /// The position of the world's stream now.
    fn stream(s: *Server) u64 {
        const world = s.hs.lock();
        defer s.hs.unlock();
        return world.stream;
    }

    /// Whether the server holds a to-device message to `user_id` after
    /// `pos`, as a room key would be.
    fn hasToDeviceFor(s: *Server, user_id: []const u8, pos: u64) bool {
        const world = s.hs.lock();
        defer s.hs.unlock();
        for (world.to_device.items) |m| {
            if (m.pos > pos and std.mem.eql(u8, m.user_id, user_id)) return true;
        }
        return false;
    }

    fn say(s: *Server, room_id: []const u8, sender: []const u8, body: []const u8) !void {
        const world = s.hs.lock();
        defer s.hs.unlock();
        _ = try world.say(world.findRoom(room_id).?, sender, body);
    }

    fn typingRequests(s: *Server) u32 {
        _ = s.hs.lock();
        defer s.hs.unlock();
        return s.hs.typing_requests;
    }
};

/// The change the latest sync of `c` reported for `room_id`.
fn changeOf(c: *const Client, room_id: []const u8) ?matrix.Changes.What {
    for (c.changes.rooms.items) |change| {
        if (std.mem.eql(u8, change.room.id, room_id)) return change.what;
    }
    return null;
}

/// The body of the newest event of `room`, which must have decrypted.
fn lastDecryptedBody(room: *const Room, arena: std.mem.Allocator) ![]const u8 {
    const entry = room.timeline.last().?;
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, entry.encryption);
    try expectEqualStrings("m.room.message", entry.type);
    return (try matrix.json.findString(entry.content, &.{"body"}, arena)).?;
}

/// Whether `body` is among the decrypted messages of `room`.
fn hasDecrypted(room: *const Room, body: []const u8, arena: std.mem.Allocator) !bool {
    for (0..room.timeline.len()) |i| {
        const entry = room.timeline.get(i);
        if (entry.encryption != .decrypted or !std.mem.eql(u8, entry.type, "m.room.message")) continue;
        const text = (try matrix.json.findString(entry.content, &.{"body"}, arena)) orelse continue;
        if (std.mem.eql(u8, text, body)) return true;
    }
    return false;
}

/// Whether the content of `m.direct` names `room_id` among the rooms of
/// `user_id`.
fn isDirectWith(content: []const u8, user_id: []const u8, room_id: []const u8) !bool {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), content, .{});
    const rooms = parsed.object.get(user_id) orelse return false;
    for (rooms.array.items) |id| if (std.mem.eql(u8, id.string, room_id)) return true;
    return false;
}

/// The path of a store named `name` in `tmp`, in `buffer`.
fn storePath(tmp: *const std.testing.TmpDir, name: []const u8, buffer: []u8) ![:0]const u8 {
    return std.mem.printSentinel(buffer, ".zig-cache/tmp/{s}/{s}.db", .{ tmp.sub_path, name }, 0);
}

test "join by alias, by id through another server, and the errors of a join" {
    const s = try Server.start();
    defer s.stop();
    var lobby_id_buffer: [64]u8 = undefined;
    var lobby_id: []const u8 = undefined;
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const lobby = try world.createRoomAs(bob, .{ .preset = .public_chat, .name = "Lobby", .alias = "#lobby:fake.local" });
        lobby_id = try std.mem.print(&lobby_id_buffer, "{s}", .{lobby.id});
        const closed = try world.createRoomAs(bob, .{ .name = "Closed" });
        closed.id = "!closed:fake.local";
        const far = try world.createRoomAs(bob, .{ .preset = .public_chat });
        far.id = "!far:remote.example";
    }
    var c: Client = undefined;
    try s.startClient(&c, "alice", "wonderland", .{});
    defer c.deinit();

    try expectError(error.NotFound, c.join("#nowhere:fake.local", .{}));
    try expectEqualStrings("M_NOT_FOUND", c.diagnostics.getErrcode());
    try expectError(error.Forbidden, c.join("!closed:fake.local", .{}));
    try expectEqualStrings("M_FORBIDDEN", c.diagnostics.getErrcode());
    s.limitNext();
    try expectError(error.RateLimited, c.join("#lobby:fake.local", .{}));
    try expectEqualStrings("M_LIMIT_EXCEEDED", c.diagnostics.getErrcode());
    try expectEqual(@as(u16, 429), c.diagnostics.status);

    const lobby = try c.join("#lobby:fake.local", .{ .reason = "to talk" });
    try expectEqualStrings(lobby_id, lobby.id);
    try expectEqual(Room.Membership.join, lobby.membership);
    _ = try c.sync(.{});
    try expect(changeOf(&c, lobby_id).?.joined);
    try expectEqualStrings("Lobby", c.getRoom(lobby_id).?.name.?);
    try expect(lobby == c.getRoom(lobby_id).?);

    // A room on another server takes the servers to join through.
    try expectError(error.NotFound, c.join("!far:remote.example", .{}));
    const far = try c.join("!far:remote.example", .{ .via = &.{ "elsewhere.example", "fake.local" } });
    try expectEqualStrings("!far:remote.example", far.id);
    var buffer: [16]u8 = undefined;
    try expectEqualStrings("join", try s.membershipOf("!far:remote.example", alice, &buffer));
}

test "accepting an invite, declining one, and leaving" {
    const s = try Server.start();
    defer s.stop();
    var c: Client = undefined;
    try s.startClient(&c, "alice", "wonderland", .{});
    defer c.deinit();
    try expectEqual(Room.Membership.invite, c.getRoom(party_id).?.membership);

    const party = try c.join(party_id, .{});
    try expectEqual(Room.Membership.join, party.membership);
    _ = try c.sync(.{});
    try expect(changeOf(&c, party_id).?.joined);
    try expectEqual(Room.Membership.join, c.getRoom(party_id).?.membership);

    var buffer: [16]u8 = undefined;
    var den_id_buffer: [64]u8 = undefined;
    var den_id: []const u8 = undefined;
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const den = try world.createRoomAs(carol, .{ .name = "Den", .invite = &.{alice} });
        den_id = try std.mem.print(&den_id_buffer, "{s}", .{den.id});
    }
    _ = try c.sync(.{});
    const den = c.getRoom(den_id).?;
    try expectEqual(Room.Membership.invite, den.membership);
    try c.leave(den, "not now");
    try expectEqualStrings("leave", try s.membershipOf(den_id, alice, &buffer));
    _ = try c.sync(.{});
    try expect(changeOf(&c, den_id).?.left);
    try expectEqual(Room.Membership.leave, c.getRoom(den_id).?.membership);
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const member = world.findRoom(den_id).?.getState("m.room.member", alice).?;
        try expect(std.mem.find(u8, member.head, "\"reason\":\"not now\"") != null);
    }

    try c.leave(c.getRoom(garden_id).?, null);
    _ = try c.sync(.{});
    try expect(changeOf(&c, garden_id).?.left);
    // Leaving a room the server does not know is refused.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const room = world.findRoom(garden_id).?;
        room.id = "!gone:fake.local";
    }
    try expectError(error.NotFound, c.leave(c.getRoom(garden_id).?, null));
    try expectEqualStrings("M_NOT_FOUND", c.diagnostics.getErrcode());
}

test "inviting, and the errors of an invite" {
    const s = try Server.start();
    defer s.stop();
    const dave = blk: {
        const world = s.hs.lock();
        defer s.hs.unlock();
        break :blk try world.addUser("dave", "diver");
    };
    var c: Client = undefined;
    try s.startClient(&c, "alice", "wonderland", .{});
    defer c.deinit();
    const garden = c.getRoom(garden_id).?;

    // An address that is no user id is refused, and a user the server
    // does not know is invited all the same, as Synapse does.
    try expectError(error.BadRequest, c.invite(garden, "nobody", null));
    try expectEqualStrings("M_INVALID_PARAM", c.diagnostics.getErrcode());
    try c.invite(garden, "@nobody:fake.local", null);
    try expectError(error.Forbidden, c.invite(garden, bob, null));
    try expectEqualStrings("M_FORBIDDEN", c.diagnostics.getErrcode());
    s.limitNext();
    try expectError(error.RateLimited, c.invite(garden, dave, null));

    try c.invite(garden, dave, "come and see");
    try expectEqual(Room.Membership.invite, garden.members.get(dave).?.membership);
    var buffer: [16]u8 = undefined;
    try expectEqualStrings("invite", try s.membershipOf(garden_id, dave, &buffer));
    _ = try c.sync(.{});
    try expect(changeOf(&c, garden_id).?.members);
    try expectEqual(Room.Membership.invite, c.getRoom(garden_id).?.members.get(dave).?.membership);

    // Someone not in the room cannot invite to it.
    var d: Client = undefined;
    try s.startClient(&d, "dave", "diver", .{});
    defer d.deinit();
    const unseen, _ = try d.getOrAddRoom(garden_id);
    try expectError(error.Forbidden, d.invite(unseen, carol, null));
    try expectEqualStrings("M_FORBIDDEN", d.diagnostics.getErrcode());
}

/// Gives the garden the power levels `content`, as a state event of
/// alice's on the server.
fn setGardenLevels(s: *Server, content: []const u8) !void {
    const world = s.hs.lock();
    defer s.hs.unlock();
    _ = try world.addEvent(world.findRoom(garden_id).?, .{ .type = "m.room.power_levels", .sender = alice, .state_key = "", .content = content });
}

test "kicking, banning and unbanning, and the errors of each" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", .{});
    defer a.deinit();
    var b: Client = undefined;
    try s.startClient(&b, "bob", "builder", .{});
    defer b.deinit();
    var c: Client = undefined;
    try s.startClient(&c, "carol", "singer", .{});
    defer c.deinit();
    const garden = a.getRoom(garden_id).?;
    var buffer: [16]u8 = undefined;

    // Bob's level, 0, is below the kick and ban levels, 50, and the
    // server refuses him as his power levels tell.
    const levels = try b.getPowerLevels(b.getRoom(garden_id).?);
    try expect(!levels.allows(bob, .{ .kick = carol }));
    try expect(!levels.allows(bob, .{ .ban = carol }));
    try expectError(error.Forbidden, b.kick(b.getRoom(garden_id).?, carol, null));
    try expectEqualStrings("M_FORBIDDEN", b.diagnostics.getErrcode());
    try expectError(error.Forbidden, b.ban(b.getRoom(garden_id).?, carol, null));
    try expectEqualStrings("join", try s.membershipOf(garden_id, carol, &buffer));

    // Alice kicks carol, whom her client shows out at once, and the sync
    // brings the member event she sent, with its reason.
    try expect((try a.getPowerLevels(garden)).allows(alice, .{ .kick = carol }));
    try a.kick(garden, carol, "too loud");
    try expectEqual(Room.Membership.leave, garden.members.get(carol).?.membership);
    try expectEqualStrings(alice, garden.members.get(carol).?.sender.?);
    try expectEqualStrings("leave", try s.membershipOf(garden_id, carol, &buffer));
    _ = try a.sync(.{});
    try expect(changeOf(&a, garden_id).?.members);
    const kicked = garden.timeline.last().?;
    try expectEqualStrings("m.room.member", kicked.type);
    try expect(std.mem.find(u8, kicked.content, "\"reason\":\"too loud\"") != null);
    _ = try c.sync(.{});
    try expectEqual(Room.Membership.leave, c.getRoom(garden_id).?.membership);
    // Carol is no longer in the room to kick.
    try expectError(error.Forbidden, a.kick(garden, carol, null));
    try expectEqualStrings("M_FORBIDDEN", a.diagnostics.getErrcode());

    // A ban holds a user out whether or not they are in the room, and a
    // banned user is not kicked, nor invited, and cannot join.
    try a.ban(garden, carol, "for good");
    try expectEqual(Room.Membership.ban, garden.members.get(carol).?.membership);
    try expectEqualStrings("ban", try s.membershipOf(garden_id, carol, &buffer));
    try expectError(error.Forbidden, a.kick(garden, carol, null));
    try expectEqualStrings("M_BAD_STATE", a.diagnostics.getErrcode());
    try expectError(error.Forbidden, a.invite(garden, carol, null));
    try expectError(error.Forbidden, c.join(garden_id, .{}));

    // Bob's level, 60, now reaches the kick level but not the ban level,
    // 75, which an unban needs as well.
    try setGardenLevels(s, "{\"users\":{\"@alice:fake.local\":100,\"@bob:fake.local\":60},\"kick\":50,\"ban\":75}");
    _ = try b.sync(.{});
    const raised = try b.getPowerLevels(b.getRoom(garden_id).?);
    try expect(!raised.allows(bob, .{ .unban = carol }));
    try expectError(error.Forbidden, b.unban(b.getRoom(garden_id).?, carol, null));
    try expectEqualStrings("M_FORBIDDEN", b.diagnostics.getErrcode());
    try a.unban(garden, carol, null);
    try expectEqual(Room.Membership.leave, garden.members.get(carol).?.membership);
    try expectEqualStrings("leave", try s.membershipOf(garden_id, carol, &buffer));
    // A user who is not banned is not unbanned.
    try expectError(error.Forbidden, a.unban(garden, carol, null));
    try expectEqualStrings("M_BAD_STATE", a.diagnostics.getErrcode());

    // Bob may take back an invite, as a kick, but not ban, nor kick alice,
    // whose level is above his.
    try a.invite(garden, carol, null);
    try expect(raised.allows(bob, .{ .kick = carol }));
    try b.kick(b.getRoom(garden_id).?, carol, null);
    try expectEqualStrings("leave", try s.membershipOf(garden_id, carol, &buffer));
    try expectError(error.Forbidden, b.ban(b.getRoom(garden_id).?, carol, null));
    try expect(!raised.allows(bob, .{ .kick = alice }));
    try expectError(error.Forbidden, b.kick(b.getRoom(garden_id).?, alice, null));

    // With the ban level within bob's reach and the kick level beyond it,
    // he may ban but not lift the ban, which needs both.
    try setGardenLevels(s, "{\"users\":{\"@alice:fake.local\":100,\"@bob:fake.local\":60},\"kick\":70,\"ban\":50}");
    _ = try b.sync(.{});
    const split = try b.getPowerLevels(b.getRoom(garden_id).?);
    try expect(split.allows(bob, .{ .ban = carol }) and !split.allows(bob, .{ .unban = carol }));
    try b.ban(b.getRoom(garden_id).?, carol, null);
    try expectError(error.Forbidden, b.unban(b.getRoom(garden_id).?, carol, null));
    try expectEqualStrings("M_FORBIDDEN", b.diagnostics.getErrcode());
    // An address that is no user id is refused.
    try expectError(error.BadRequest, a.ban(garden, "nobody", null));
    try expectEqualStrings("M_INVALID_PARAM", a.diagnostics.getErrcode());
}

test "a kicked or banned member gets no key of what is sent after, though no sync came between" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a: Client = undefined;
    try s.startCryptoClient(&a, "alice", "wonderland");
    defer a.deinit();
    var b: Client = undefined;
    try s.startCryptoClient(&b, "bob", "builder");
    defer b.deinit();
    var c: Client = undefined;
    try s.startCryptoClient(&c, "carol", "singer");
    defer c.deinit();

    const room = try a.createRoom(.{ .name = "Secrets", .invite = &.{ bob, carol } });
    const room_id = try gpa.dupe(u8, room.id);
    defer gpa.free(room_id);
    _ = try b.sync(.{});
    _ = try b.join(room_id, .{});
    _ = try c.sync(.{});
    _ = try c.join(room_id, .{});
    _ = try a.sync(.{});
    _ = try a.sendText(a.getRoom(room_id).?, "all three of us", .{});
    var first: [43]u8 = undefined;
    s.lastSessionId(room_id, &first);
    _ = try b.sync(.{});
    try expectEqualStrings("all three of us", try lastDecryptedBody(b.getRoom(room_id).?, arena.allocator()));

    try a.kick(a.getRoom(room_id).?, bob, null);
    const kicked_at = s.stream();
    _ = try a.sendText(a.getRoom(room_id).?, "after bob was kicked", .{});
    var second: [43]u8 = undefined;
    s.lastSessionId(room_id, &second);
    try expect(!std.mem.eql(u8, &first, &second));
    try expect(!s.hasToDeviceFor(bob, kicked_at));

    try a.ban(a.getRoom(room_id).?, carol, null);
    const banned_at = s.stream();
    _ = try a.sendText(a.getRoom(room_id).?, "after carol was banned", .{});
    var third: [43]u8 = undefined;
    s.lastSessionId(room_id, &third);
    try expect(!std.mem.eql(u8, &second, &third));
    try expect(!s.hasToDeviceFor(carol, banned_at));
    // The room of a ban comes among those left, and carol's own member
    // event tells the ban.
    _ = try c.sync(.{});
    const out = c.getRoom(room_id).?;
    try expectEqual(Room.Membership.leave, out.membership);
    try expectEqual(Room.Membership.ban, out.members.get(carol).?.membership);
    try expect(!try hasDecrypted(out, "after carol was banned", arena.allocator()));
}

test "making rooms, and the errors of making one" {
    const s = try Server.start();
    defer s.stop();
    var c: Client = undefined;
    try s.startClient(&c, "alice", "wonderland", .{});
    defer c.deinit();

    const plain = try c.createRoom(.{ .name = "Plans", .topic = "What next" });
    try expect(plain.isEncrypted());
    try expectEqualStrings("Plans", plain.name.?);
    try expectEqual(Room.Membership.join, plain.membership);
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const room = world.findRoom(plain.id).?;
        try expect(std.mem.find(u8, room.getState("m.room.encryption", "").?.head, "m.megolm.v1.aes-sha2") != null);
        try expect(std.mem.find(u8, room.getState("m.room.join_rules", "").?.head, "\"invite\"") != null);
    }
    const plain_id = try gpa.dupe(u8, plain.id);
    defer gpa.free(plain_id);
    _ = try c.sync(.{});
    try expect(changeOf(&c, plain_id).?.joined);
    try expectEqualStrings("What next", c.getRoom(plain_id).?.topic.?);

    const public = try c.createRoom(.{ .preset = .public_chat, .visibility = .public, .alias_name = "square" });
    try expect(!public.isEncrypted());
    // The caller's own m.room.encryption encrypts a public room from its
    // first message, before any sync, so that a client without the keys
    // refuses to send there rather than send in the clear.
    const sealed = try c.createRoom(.{ .preset = .public_chat, .initial_state = &.{
        .{ .type = "m.room.encryption", .content = "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_msgs\":10}" },
    } });
    try expect(sealed.isEncrypted());
    try expectEqualStrings("m.megolm.v1.aes-sha2", sealed.encryption.?);
    try expectError(error.EncryptionUnavailable, c.sendText(sealed, "in the clear?", .{}));
    try expectError(error.RoomInUse, c.createRoom(.{ .preset = .public_chat, .alias_name = "square" }));
    try expectEqualStrings("M_ROOM_IN_USE", c.diagnostics.getErrcode());
    try expectError(error.UnsupportedRoomVersion, c.createRoom(.{ .room_version = "99" }));
    try expectEqualStrings("M_UNSUPPORTED_ROOM_VERSION", c.diagnostics.getErrcode());
    try expectError(error.InvalidRoomState, c.createRoom(.{ .initial_state = &.{.{ .type = "m.room.create", .content = "{}" }} }));
    try expectEqualStrings("M_INVALID_ROOM_STATE", c.diagnostics.getErrcode());
    try expectError(error.BadRequest, c.createRoom(.{ .invite = &.{"nobody"} }));
    try expectEqualStrings("M_INVALID_PARAM", c.diagnostics.getErrcode());
    try expectError(error.BadRequest, c.createRoom(.{ .initial_state = &.{.{ .type = "m.room.topic", .content = "not json" }} }));
    try expectEqual(@as(u16, 400), c.diagnostics.status);
    s.limitNext();
    try expectError(error.RateLimited, c.createRoom(.{}));
    _ = try c.sync(.{});
    // Only the rooms the server made are there.
    try expectEqual(@as(usize, 7), c.rooms.count());
}

test "an encrypted room's key goes to whoever is invited or joins, and not to whoever left" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a: Client = undefined;
    try s.startCryptoClient(&a, "alice", "wonderland");
    defer a.deinit();
    var b: Client = undefined;
    try s.startCryptoClient(&b, "bob", "builder");
    defer b.deinit();
    var c: Client = undefined;
    try s.startCryptoClient(&c, "carol", "singer");
    defer c.deinit();

    const room = try a.createRoom(.{ .name = "Secrets", .invite = &.{carol} });
    const room_id = try gpa.dupe(u8, room.id);
    defer gpa.free(room_id);
    _ = try a.sendText(room, "the first message", .{});
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const head = world.findRoom(room_id).?.events.getLast().head;
        try expect(std.mem.find(u8, head, "\"type\":\"m.room.encrypted\"") != null);
    }

    // Bob is invited after alice sent, and the next message reaches him
    // though no sync of alice's has brought his invite.
    try a.invite(room, bob, null);
    _ = try a.sendText(room, "sent while bob was invited", .{});
    _ = try b.sync(.{});
    try expectEqual(Room.Membership.invite, b.getRoom(room_id).?.membership);
    _ = try b.join(room_id, .{});
    _ = try b.sync(.{});
    try expect(try hasDecrypted(b.getRoom(room_id).?, "sent while bob was invited", arena.allocator()));
    // Bob follows the devices of the room's members from his join on.
    try expect(b.crypto.?.isTracking(&.{ alice, carol }));

    _ = try c.sync(.{});
    _ = try c.join(room_id, .{});
    _ = try c.sync(.{});
    try expect(try hasDecrypted(c.getRoom(room_id).?, "the first message", arena.allocator()));

    _ = try a.sync(.{});
    _ = try a.sendText(a.getRoom(room_id).?, "all three of us", .{});
    var first: [43]u8 = undefined;
    s.lastSessionId(room_id, &first);
    _ = try b.sync(.{});
    _ = try c.sync(.{});
    try expectEqualStrings("all three of us", try lastDecryptedBody(b.getRoom(room_id).?, arena.allocator()));
    try expectEqualStrings("all three of us", try lastDecryptedBody(c.getRoom(room_id).?, arena.allocator()));

    try c.leave(c.getRoom(room_id).?, null);
    const left_at = s.stream();
    _ = try a.sync(.{});
    _ = try a.sendText(a.getRoom(room_id).?, "after carol left", .{});
    var second: [43]u8 = undefined;
    s.lastSessionId(room_id, &second);
    try expect(!std.mem.eql(u8, &first, &second));
    _ = try b.sync(.{});
    try expectEqualStrings("after carol left", try lastDecryptedBody(b.getRoom(room_id).?, arena.allocator()));
    // Nothing went to carol's devices after she left, and she reads
    // nothing sent after.
    try expect(!s.hasToDeviceFor(carol, left_at));
    _ = try c.sync(.{});
    try expect(!try hasDecrypted(c.getRoom(room_id).?, "after carol left", arena.allocator()));
}

test "a room whose history only the joined see gives its key to no one invited" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a: Client = undefined;
    try s.startCryptoClient(&a, "alice", "wonderland");
    defer a.deinit();
    var b: Client = undefined;
    try s.startCryptoClient(&b, "bob", "builder");
    defer b.deinit();

    // Alice writes before any sync brings the room's state, so the
    // visibility she asked for counts from the room's making.
    const invited_at = s.stream();
    const room = try a.createRoom(.{ .name = "Members only", .invite = &.{bob}, .initial_state = &.{
        .{ .type = "m.room.history_visibility", .content = "{\"history_visibility\":\"joined\"}" },
    } });
    const room_id = try gpa.dupe(u8, room.id);
    defer gpa.free(room_id);
    _ = try a.sendText(room, "before bob joined", .{});
    try expect(!s.hasToDeviceFor(bob, invited_at));

    _ = try b.sync(.{});
    _ = try b.join(room_id, .{});
    _ = try b.sync(.{});
    try expect(!try hasDecrypted(b.getRoom(room_id).?, "before bob joined", arena.allocator()));

    _ = try a.sync(.{});
    _ = try a.sendText(a.getRoom(room_id).?, "after bob joined", .{});
    _ = try b.sync(.{});
    try expectEqualStrings("after bob joined", try lastDecryptedBody(b.getRoom(room_id).?, arena.allocator()));
}

test "leaving drops the room's session, so that a return starts a new one" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a: Client = undefined;
    try s.startCryptoClient(&a, "alice", "wonderland");
    defer a.deinit();
    var b: Client = undefined;
    try s.startCryptoClient(&b, "bob", "builder");
    defer b.deinit();

    _ = try b.sendText(b.getRoom(vault_id).?, "before bob left", .{});
    var first: [43]u8 = undefined;
    s.lastSessionId(vault_id, &first);
    try b.leave(b.getRoom(vault_id).?, null);
    _ = try b.sync(.{});
    try a.invite(a.getRoom(vault_id).?, bob, null);
    _ = try b.sync(.{});
    _ = try b.join(vault_id, .{});
    _ = try b.sync(.{});
    _ = try b.sendText(b.getRoom(vault_id).?, "after bob came back", .{});
    var second: [43]u8 = undefined;
    s.lastSessionId(vault_id, &second);
    try expect(!std.mem.eql(u8, &first, &second));
    _ = try a.sync(.{});
    try expectEqualStrings("after bob came back", try lastDecryptedBody(a.getRoom(vault_id).?, arena.allocator()));
}

test "a direct chat lands in m.direct for both" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.startCryptoClient(&a, "alice", "wonderland");
    defer a.deinit();
    var c: Client = undefined;
    try s.startCryptoClient(&c, "carol", "singer");
    defer c.deinit();

    const room = try a.createRoom(.{ .preset = .trusted_private_chat, .invite = &.{carol}, .is_direct = true });
    const room_id = try gpa.dupe(u8, room.id);
    defer gpa.free(room_id);
    // Alice's earlier direct chat with bob stays.
    try expect(try isDirectWith(a.account_data.get("m.direct").?, carol, room_id));
    try expect(try isDirectWith(a.account_data.get("m.direct").?, bob, "!chat:fake.local"));
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try expect(try isDirectWith(world.getAccountData(alice, "m.direct").?, carol, room_id));
        const invite = world.findRoom(room_id).?.getState("m.room.member", carol).?;
        try expect(std.mem.find(u8, invite.head, "\"is_direct\":true") != null);
    }
    _ = try a.sync(.{});
    try expect(try isDirectWith(a.account_data.get("m.direct").?, carol, room_id));

    _ = try c.sync(.{});
    _ = try c.join(room_id, .{});
    try expect(try isDirectWith(c.account_data.get("m.direct").?, alice, room_id));
    _ = try c.sync(.{});
    try expect(try isDirectWith(c.account_data.get("m.direct").?, alice, room_id));
    const world = s.hs.lock();
    defer s.hs.unlock();
    try expect(try isDirectWith(world.getAccountData(carol, "m.direct").?, alice, room_id));
}

test "typing renews while the user types and stops when told" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", .{ .typing_timeout_ms = 600 });
    defer a.deinit();
    var b: Client = undefined;
    try s.startClient(&b, "bob", "builder", .{});
    defer b.deinit();
    const garden = a.getRoom(garden_id).?;

    try a.setTyping(garden, true);
    try expectEqual(@as(u32, 1), s.typingRequests());
    {
        _ = s.hs.lock();
        defer s.hs.unlock();
        try expectEqual(@as(?u64, 600), s.hs.last_typing_timeout_ms);
    }
    _ = try b.sync(.{});
    try expect(changeOf(&b, garden_id).?.typing);
    try expectEqualStrings(alice, b.getRoom(garden_id).?.typing.getLast());

    // Keystrokes within half the timeout send nothing; one after renews.
    try a.setTyping(garden, true);
    try a.setTyping(garden, true);
    try expectEqual(@as(u32, 1), s.typingRequests());
    try io.sleep(.fromMilliseconds(350), .awake);
    try a.setTyping(garden, true);
    try expectEqual(@as(u32, 2), s.typingRequests());

    try a.setTyping(garden, false);
    try expectEqual(@as(u32, 3), s.typingRequests());
    try a.setTyping(garden, false);
    try expectEqual(@as(u32, 3), s.typingRequests());
    _ = try b.sync(.{});
    for (b.getRoom(garden_id).?.typing.items) |user_id| try expect(!std.mem.eql(u8, user_id, alice));

    // A notice that lapsed needs no stop, and a request that fails is
    // asked again by the next call.
    try a.setTyping(garden, true);
    try expectEqual(@as(u32, 4), s.typingRequests());
    try io.sleep(.fromMilliseconds(650), .awake);
    try a.setTyping(garden, false);
    try expectEqual(@as(u32, 4), s.typingRequests());
    s.limitNext();
    try expectError(error.RateLimited, a.setTyping(garden, true));
    try a.setTyping(garden, true);
    try expectEqual(@as(u32, 5), s.typingRequests());
}

test "a forgotten room leaves the store and does not come back" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try storePath(&tmp, "alice", &path_buffer);
    {
        var c: Client = undefined;
        try s.startClient(&c, "alice", "wonderland", .{ .store_path = path });
        defer c.deinit();
        const garden = c.getRoom(garden_id).?;
        try expectError(error.BadRequest, c.forget(garden));
        try expectEqualStrings("M_UNKNOWN", c.diagnostics.getErrcode());
        try c.leave(garden, null);
        _ = try c.sync(.{});
        try expect(changeOf(&c, garden_id) != null);
        try c.forget(c.getRoom(garden_id).?);
        try expect(c.getRoom(garden_id) == null);
        // The changes of the sync no longer name it, and the rest stay
        // where they say.
        for (c.changes.rooms.items, 0..) |change, i| {
            try expect(!std.mem.eql(u8, change.room.id, garden_id));
            try expectEqual(@as(u32, @intCast(i)), change.room.change_index);
        }
        try s.say(garden_id, bob, "after alice forgot");
        _ = try c.sync(.{});
        try expect(c.getRoom(garden_id) == null);
    }
    var c = try Client.init(gpa, io, .{ .store_path = path, .homeserver = s.url() });
    defer c.deinit();
    try expect(c.getRoom(garden_id) == null);
    try expect(c.getRoom(vault_id) != null);
    _ = try c.sync(.{});
    try expect(c.getRoom(garden_id) == null);
}

test "a room forgotten before the sync that brings its leave does not come back, nor after a restart" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try storePath(&tmp, "alice", &path_buffer);
    {
        // A leave and a forget with no sync between, as Element's "Forget
        // room" does: the next sync brings the leave all the same, as
        // Synapse sends it.
        var c: Client = undefined;
        try s.startClient(&c, "alice", "wonderland", .{});
        defer c.deinit();
        try c.leave(c.getRoom(garden_id).?, null);
        try c.forget(c.getRoom(garden_id).?);
        const changes = try c.sync(.{});
        try expect(c.getRoom(garden_id) == null);
        for (changes.rooms.items) |change| try expect(!std.mem.eql(u8, change.room.id, garden_id));
    }
    {
        // A forget before a restart: the store keeps it for the sync after.
        var c: Client = undefined;
        try s.startClient(&c, "alice", "wonderland", .{ .store_path = path });
        defer c.deinit();
        try c.leave(c.getRoom(vault_id).?, null);
        try c.forget(c.getRoom(vault_id).?);
    }
    var c = try Client.init(gpa, io, .{ .store_path = path, .homeserver = s.url() });
    defer c.deinit();
    _ = try c.sync(.{});
    try expect(c.getRoom(vault_id) == null);
    // A later leave of a room the user did not forget comes as before.
    try c.leave(c.getRoom(party_id) orelse return error.NoParty, null);
    _ = try c.sync(.{});
    try expectEqual(Room.Membership.leave, c.getRoom(party_id).?.membership);
}
