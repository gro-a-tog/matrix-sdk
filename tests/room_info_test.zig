//! What a room tells of its people, against the fake homeserver: inviters,
//! power levels and profiles. Each test starts a fresh world of
//! `fake.World.initSmall`, with alice, bob and carol.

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
const PowerLevels = matrix.room.PowerLevels;

const garden_id = "!garden:fake.local";
const party_id = "!party:fake.local";
const alice = "@alice:fake.local";
const bob = "@bob:fake.local";
const carol = "@carol:fake.local";
const dave = "@dave:fake.local";

/// What the tests read for an inviter or a member's sender that is missing,
/// so that a test fails on its value rather than on a null.
const no_one = "no one";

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

    /// Starts `c` logged in as `user`, after its first sync, with its
    /// store at `store_path`, which may be ":memory:". It starts `c` in
    /// place, since a client that has made a request must not move.
    fn startClient(s: *Server, c: *Client, user: []const u8, password: []const u8, store_path: [:0]const u8) !void {
        c.* = try .init(gpa, io, .{ .homeserver = s.url(), .store_path = store_path });
        errdefer c.deinit();
        try c.login(.{ .user = user, .password = password });
        _ = try c.sync(.{});
    }

    /// Adds a state event to `room_id` from `sender`, as another device of
    /// theirs would send it.
    fn putState(s: *Server, room_id: []const u8, sender: []const u8, event_type: []const u8, content: []const u8) !void {
        return s.putKeyedState(room_id, sender, event_type, "", content);
    }

    fn putKeyedState(s: *Server, room_id: []const u8, sender: []const u8, event_type: []const u8, state_key: []const u8, content: []const u8) !void {
        const world = s.hs.lock();
        defer s.hs.unlock();
        _ = try world.addEvent(world.findRoom(room_id).?, .{ .type = event_type, .sender = sender, .state_key = state_key, .content = content });
    }

    fn say(s: *Server, room_id: []const u8, sender: []const u8, body: []const u8) !void {
        const world = s.hs.lock();
        defer s.hs.unlock();
        _ = try world.say(world.findRoom(room_id).?, sender, body);
    }

    /// Makes `!plain:fake.local`, which carol created and alice and bob
    /// joined, and which has no `m.room.power_levels`.
    fn addRoomWithoutLevels(s: *Server) !void {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const room = try world.addRoom("plain");
        _ = try world.addEvent(room, .{ .type = "m.room.create", .sender = carol, .state_key = "", .content = "{\"room_version\":\"11\"}" });
        try world.join(room, carol);
        _ = try world.addEvent(room, .{ .type = "m.room.join_rules", .sender = carol, .state_key = "", .content = "{\"join_rule\":\"public\"}" });
        try world.join(room, alice);
        try world.join(room, bob);
    }

    fn setProfile(s: *Server, user_id: []const u8, display_name: ?[]const u8, avatar_url: ?[]const u8) !void {
        _ = s.hs.lock();
        defer s.hs.unlock();
        try s.world.setProfile(user_id, display_name, avatar_url);
    }

    /// Changes the display name of `user_id` without telling their rooms,
    /// as a server does that keeps profiles apart from rooms.
    fn renameQuietly(s: *Server, user_id: []const u8, display_name: []const u8) void {
        _ = s.hs.lock();
        defer s.hs.unlock();
        s.world.findUser(user_id).?.display_name = display_name;
    }

    fn addUser(s: *Server, name: []const u8) !void {
        _ = s.hs.lock();
        defer s.hs.unlock();
        _ = try s.world.addUser(name, "password");
    }

    fn setProfilesSharedOnly(s: *Server, is_shared_only: bool) void {
        _ = s.hs.lock();
        defer s.hs.unlock();
        s.world.profiles_shared_only = is_shared_only;
    }
};

/// The change the latest sync of `c` reported for `room_id`.
fn changeOf(c: *const Client, room_id: []const u8) ?matrix.Changes.What {
    for (c.changes.rooms.items) |change| {
        if (std.mem.eql(u8, change.room.id, room_id)) return change.what;
    }
    return null;
}

test "an invite names who sent it, in the sync of the one invited and after a restart" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.mem.printSentinel(&path_buffer, ".zig-cache/tmp/{s}/carol.db", .{tmp.sub_path}, 0);

    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    // The world's party is carol's, who invited alice.
    const party = a.getRoom(party_id).?;
    try expectEqual(Room.Membership.invite, party.membership);
    try expectEqualStrings(carol, a.getInviter(party) orelse no_one);
    try expectEqualStrings(carol, party.members.get(alice).?.sender orelse no_one);
    try expectEqual(@as(?[]const u8, null), a.getInviter(a.getRoom(garden_id).?));

    const den = try a.createRoom(.{ .name = "Den", .is_encrypted = false });
    const den_id = try gpa.dupe(u8, den.id);
    defer gpa.free(den_id);
    try a.invite(den, carol, null);
    try expectEqualStrings(alice, den.members.get(carol).?.sender orelse no_one);
    {
        var c: Client = undefined;
        try s.startClient(&c, "carol", "singer", path);
        defer c.deinit();
        const invited = c.getRoom(den_id).?;
        try expectEqual(Room.Membership.invite, invited.membership);
        try expectEqualStrings(alice, c.getInviter(invited) orelse no_one);
    }
    var c = try Client.init(gpa, io, .{ .store_path = path });
    defer c.deinit();
    const stored = c.getRoom(den_id).?;
    try expectEqual(@as(?[]const u8, null), c.getInviter(stored));
    try c.load(stored);
    try expectEqualStrings(alice, c.getInviter(stored) orelse no_one);

    _ = try c.join(den_id, .{});
    try expectEqual(@as(?[]const u8, null), c.getInviter(stored));
    try expectEqual(@as(?[]const u8, null), stored.members.get(carol).?.sender);
    _ = try a.sync(.{});
    try expectEqual(Room.Membership.join, den.members.get(carol).?.membership);
    try expectEqual(@as(?[]const u8, null), den.members.get(carol).?.sender);
}

test "a member keeps who kicked or banned them" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const garden = world.findRoom(garden_id).?;
        _ = try world.addEvent(garden, .{ .type = "m.room.member", .sender = alice, .state_key = carol, .content = "{\"membership\":\"ban\",\"reason\":\"noise\"}" });
        _ = try world.addEvent(garden, .{ .type = "m.room.member", .sender = alice, .state_key = bob, .content = "{\"membership\":\"leave\"}" });
    }
    _ = try a.sync(.{});
    const garden = a.getRoom(garden_id).?;
    try expectEqual(Room.Membership.ban, garden.members.get(carol).?.membership);
    try expectEqualStrings(alice, garden.members.get(carol).?.sender orelse no_one);
    try expectEqual(Room.Membership.leave, garden.members.get(bob).?.membership);
    try expectEqualStrings(alice, garden.members.get(bob).?.sender orelse no_one);
}

const den_levels =
    \\{"users":{"@alice:fake.local":100,"@bob:fake.local":50},"users_default":10,
    \\"events":{"m.room.name":80},"events_default":5,"state_default":60,
    \\"invite":20,"kick":60,"ban":70,"redact":40,"notifications":{"room":30}}
;

test "power levels a room's creator sets give each member the level and rights the specification says" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: Client = undefined;
    try s.startClient(&b, "bob", "builder", ":memory:");
    defer b.deinit();
    // A room of version 11, whose levels name its creator; version 12 has a
    // test of its own below.
    const den = try a.createRoom(.{
        .name = "Den",
        .invite = &.{ bob, carol },
        .is_encrypted = false,
        .room_version = "11",
        .initial_state = &.{.{ .type = "m.room.power_levels", .content = den_levels }},
    });
    const den_id = try gpa.dupe(u8, den.id);
    defer gpa.free(den_id);
    const room = try b.join(den_id, .{});
    _ = try b.sync(.{});
    _ = try a.sync(.{});

    for ([_]struct { *Client, *Room }{ .{ &a, den }, .{ &b, room } }) |pair| {
        const levels = try pair[0].getPowerLevels(pair[1]);
        try expect(levels.has_event);
        try expectEqual(@as(i64, 100), levels.getUserLevel(alice));
        try expectEqual(@as(i64, 50), levels.getUserLevel(bob));
        // Carol is not named, so she has users_default.
        try expectEqual(@as(i64, 10), levels.getUserLevel(carol));
        try expect(levels.allows(bob, .invite));
        try expect(!levels.allows(carol, .invite));
        // Kicking needs the level and a target below one's own.
        try expect(!levels.allows(bob, .{ .kick = carol }));
        try expect(levels.allows(alice, .{ .kick = bob }));
        try expect(!levels.allows(bob, .{ .kick = alice }));
        try expect(levels.allows(alice, .{ .ban = null }));
        try expect(!levels.allows(bob, .{ .ban = null }));
        // Lifting a ban needs the higher of ban and kick.
        try expectEqual(@as(?i64, 70), levels.getActionLevel(.{ .unban = null }));
        try expect(levels.allows(carol, .{ .send_message = "m.room.message" }));
        try expect(!levels.allows(bob, .{ .send_state = "m.room.name" }));
        try expect(!levels.allows(bob, .{ .send_state = "m.room.topic" }));
        try expect(levels.allows(alice, .{ .send_state = "m.room.topic" }));
        try expect(levels.allows(bob, .redact_own));
        try expect(levels.allows(bob, .redact_other));
        try expect(!levels.allows(carol, .redact_other));
        try expect(levels.allows(bob, .{ .notify = "room" }));
        try expect(!levels.allows(carol, .{ .notify = "room" }));
    }
}

test "a change of power levels reaches the next sync, and a sync without one keeps the levels" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    const garden = a.getRoom(garden_id).?;
    const before = try a.getPowerLevels(garden);
    try expectEqual(@as(i64, 100), before.getUserLevel(alice));
    try expectEqual(@as(i64, 0), before.getUserLevel(carol));
    try expect(!before.allows(carol, .{ .notify = "room" }));

    try s.say(garden_id, bob, "nothing new");
    _ = try a.sync(.{});
    try expect(!changeOf(&a, garden_id).?.power_levels);
    try expectEqual(before, garden.power_levels.?);
    try expectEqual(before, try a.getPowerLevels(garden));

    // Carol's `@room` does not highlight while her level is below the
    // room's notification level.
    const highlights = garden.push_highlight_count;
    try s.say(garden_id, carol, "@room look");
    _ = try a.sync(.{});
    try expectEqual(highlights, garden.push_highlight_count);

    try s.putState(garden_id, alice, "m.room.power_levels",
        \\{"users":{"@alice:fake.local":100,"@carol:fake.local":75},"users_default":20,"kick":60}
    );
    _ = try a.sync(.{});
    try expect(changeOf(&a, garden_id).?.power_levels);
    try expectEqual(@as(?*PowerLevels, null), garden.power_levels);
    const after = try a.getPowerLevels(garden);
    try expectEqual(@as(i64, 75), after.getUserLevel(carol));
    try expectEqual(@as(i64, 20), after.getUserLevel(bob));
    try expect(after.allows(carol, .{ .kick = bob }));
    try expect(!after.allows(bob, .{ .kick = carol }));
    try expect(after.allows(carol, .{ .notify = "room" }));

    try s.say(garden_id, carol, "@room look again");
    _ = try a.sync(.{});
    try expectEqual(highlights + 1, garden.push_highlight_count);
}

/// Writes each state event it visits as a line of its key, a tab and the
/// `name` of its content.
const StateList = struct {
    out: *std.Io.Writer,

    pub fn state(list: StateList, state_key: []const u8, json: []const u8) !void {
        const parsed = try std.json.parseFromSlice(struct {
            content: struct { name: []const u8 = "none" },
        }, gpa, json, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();
        try list.out.print("{s}\t{s}\n", .{ state_key, parsed.value.content.name });
    }
};

test "the state events of one type list by key, after a restart and before the room loads" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.mem.printSentinel(&path_buffer, ".zig-cache/tmp/{s}/alice.db", .{tmp.sub_path}, 0);
    try s.putKeyedState(garden_id, alice, "org.example.pack", "cats", "{\"name\":\"Cats\"}");
    try s.putKeyedState(garden_id, bob, "org.example.pack", "", "{\"name\":\"Room\"}");
    try s.putKeyedState(garden_id, alice, "org.example.packs", "dogs", "{\"name\":\"Dogs\"}");
    {
        var a: Client = undefined;
        try s.startClient(&a, "alice", "wonderland", path);
        defer a.deinit();

        try s.say(garden_id, bob, "nothing new");
        _ = try a.sync(.{});
        try expect(!changeOf(&a, garden_id).?.other_state);
        try s.putState(garden_id, alice, "m.room.topic", "{\"topic\":\"Roses\"}");
        _ = try a.sync(.{});
        try expect(!changeOf(&a, garden_id).?.other_state);
        // The key names one event, whose later content replaces it.
        try s.putKeyedState(garden_id, alice, "org.example.pack", "cats", "{\"name\":\"Big cats\"}");
        _ = try a.sync(.{});
        const what = changeOf(&a, garden_id).?;
        try expect(what.other_state);
        try expect(!what.state);
    }

    var a: Client = try .init(gpa, io, .{ .store_path = path });
    defer a.deinit();
    var list: std.Io.Writer.Allocating = .init(gpa);
    defer list.deinit();
    try a.store.loadState(a.getRoom(garden_id).?.store_id, "org.example.pack", StateList{ .out = &list.writer });
    try expectEqualStrings("\tRoom\ncats\tBig cats\n", list.written());
    list.clearRetainingCapacity();
    try a.store.loadState(a.getRoom(garden_id).?.store_id, "org.example.none", StateList{ .out = &list.writer });
    try expectEqualStrings("", list.written());
}

test "a client sends a state event, reads what the server holds, and is refused below its level" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    var b: Client = undefined;
    try s.startClient(&b, "bob", "builder", ":memory:");
    defer b.deinit();
    const garden = a.getRoom(garden_id).?;

    try expectEqual(null, try a.fetchState(garden, "org.example.pack", "cats"));
    // Each part of the path is escaped, so that a key may hold any text.
    for ([_][]const u8{ "cats", "", "big cats/50%?" }) |state_key| {
        try expect((try a.sendState(garden, "org.example.pack", state_key, "{\"name\":\"Cats\"}"))[0] == '$');
        try expectEqualStrings("{\"name\":\"Cats\"}", (try a.fetchState(garden, "org.example.pack", state_key)).?);
    }
    _ = try b.sync(.{});
    try expect(changeOf(&b, garden_id).?.other_state);

    // Another device changes it, and the server's is read before a sync.
    try s.putKeyedState(garden_id, alice, "org.example.pack", "cats", "{\"name\":\"Big cats\"}");
    try expectEqualStrings("{\"name\":\"Big cats\"}", (try a.fetchState(garden, "org.example.pack", "cats")).?);

    // Bob's level is 0, and state needs 50 where the room names no level.
    const theirs = b.getRoom(garden_id).?;
    try expectError(error.Forbidden, b.sendState(theirs, "org.example.pack", "cats", "{}"));
    try expectEqualStrings("M_FORBIDDEN", b.diagnostics.getErrcode());
    try s.putState(garden_id, alice, "m.room.power_levels", "{\"events\":{\"org.example.pack\":0},\"users\":{\"@alice:fake.local\":100}}");
    _ = try b.sendState(theirs, "org.example.pack", "cats", "{}");
    // A key that names a user is that user's own.
    try expectError(error.Forbidden, b.sendState(theirs, "org.example.pack", alice, "{}"));
    _ = try b.sendState(theirs, "org.example.pack", bob, "{}");
    try expectError(error.BadRequest, b.sendState(theirs, "org.example.pack", "cats", "[]"));
}

test "a state event goes in the clear to an encrypted room" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    const vault = a.getRoom("!vault:fake.local").?;
    try expect(vault.isEncrypted());
    _ = try a.sendState(vault, "org.example.pack", "", "{\"name\":\"Cats\"}");
    try expectEqualStrings("{\"name\":\"Cats\"}", (try a.fetchState(vault, "org.example.pack", "")).?);
}

test "global account data goes to the server, reads back, and comes with the next sync" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", ":memory:");
    defer a.deinit();

    try expectEqual(null, try a.fetchAccountData("org.example.packs"));
    try a.setAccountData("org.example.packs", "{\"rooms\":{}}");
    try expectEqualStrings("{\"rooms\":{}}", (try a.fetchAccountData("org.example.packs")).?);
    try expectEqual(null, a.account_data.get("org.example.packs"));
    _ = try a.sync(.{});
    try expectEqualStrings("{\"rooms\":{}}", a.account_data.get("org.example.packs").?);
    try expectError(error.NotLoggedIn, fetchWithoutSession(s));
}

fn fetchWithoutSession(s: *Server) !?[]const u8 {
    var c: Client = try .init(gpa, io, .{ .homeserver = s.url(), .store_path = ":memory:" });
    defer c.deinit();
    return c.fetchAccountData("org.example.packs");
}

test "a room without power levels gives its creator 100 and everyone else 0" {
    const s = try Server.start();
    defer s.stop();
    try s.addRoomWithoutLevels();
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    const plain = a.getRoom("!plain:fake.local").?;
    const levels = try a.getPowerLevels(plain);
    try expect(!levels.has_event);
    try expectEqual(@as(i64, 100), levels.getUserLevel(carol));
    try expectEqual(@as(i64, 0), levels.getUserLevel(alice));
    try expect(levels.allows(alice, .{ .send_message = "m.room.message" }));
    // State needs 50 even without the event.
    try expect(!levels.allows(alice, .{ .send_state = "m.room.topic" }));
    try expect(levels.allows(carol, .{ .send_state = "m.room.topic" }));
    try expect(levels.allows(carol, .{ .ban = alice }));
    try expect(!levels.allows(bob, .{ .kick = alice }));
    try expect(levels.allows(bob, .invite));
}

test "the creators of a room of version 12 outrank every level" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", ":memory:");
    defer a.deinit();
    const room = try a.createRoom(.{ .preset = .trusted_private_chat, .room_version = "12", .invite = &.{bob}, .is_encrypted = false });
    try a.invite(room, carol, null);
    _ = try a.sync(.{});
    const levels = try a.getPowerLevels(room);
    try expect(levels.has_privileged_creators);
    try expect(levels.isCreator(alice));
    try expect(levels.isCreator(bob));
    try expectEqual(PowerLevels.infinite, levels.getUserLevel(alice));
    try expectEqual(PowerLevels.infinite, levels.getUserLevel(bob));
    try expectEqual(@as(i64, 0), levels.getUserLevel(carol));
    try expectEqual(@as(?i64, 150), levels.getActionLevel(.{ .send_state = "m.room.tombstone" }));
    try expect(levels.allows(alice, .{ .send_state = "m.room.tombstone" }));
    // A creator cannot kick another, whose level is as high.
    try expect(!levels.allows(alice, .{ .kick = bob }));
    try expect(levels.allows(bob, .{ .kick = carol }));

    // A room made with no version asked for is of version 12, as Synapse
    // makes them.
    const plain = try a.createRoom(.{ .is_encrypted = false });
    _ = try a.sync(.{});
    const plain_levels = try a.getPowerLevels(plain);
    try expect(plain_levels.has_privileged_creators);
    try expectEqual(PowerLevels.infinite, plain_levels.getUserLevel(alice));
}

test "a profile call: a user's profile, its errors, and one with no session" {
    const s = try Server.start();
    defer s.stop();
    try s.addUser("dave");
    var a: Client = undefined;
    try s.startClient(&a, "alice", "wonderland", ":memory:");
    defer a.deinit();

    const plain = try a.fetchProfile(bob);
    try expectEqualStrings("bob", plain.display_name.?);
    try expectEqual(@as(?[]const u8, null), plain.avatar_url);

    try s.setProfile(bob, "Bob the Builder", "mxc://fake.local/hat");
    const set = try a.fetchProfile(bob);
    try expectEqualStrings("Bob the Builder", set.display_name.?);
    try expectEqualStrings("mxc://fake.local/hat", set.avatar_url.?);

    try expectError(error.NotFound, a.fetchProfile("@nobody:fake.local"));
    // Dave shares no room with alice, which a server may hold against her.
    _ = try a.fetchProfile(dave);
    s.setProfilesSharedOnly(true);
    try expectError(error.Forbidden, a.fetchProfile(dave));
    try expectEqualStrings("Bob the Builder", (try a.fetchProfile(bob)).display_name.?);
    s.setProfilesSharedOnly(false);

    // A profile needs no session.
    var guest = try Client.init(gpa, io, .{ .homeserver = s.url() });
    defer guest.deinit();
    try expectEqualStrings("Bob the Builder", (try guest.fetchProfile(bob)).display_name.?);
}

test "the user's own profile follows their display-name change, and the store keeps it" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.mem.printSentinel(&path_buffer, ".zig-cache/tmp/{s}/alice.db", .{tmp.sub_path}, 0);
    {
        var a: Client = undefined;
        try s.startClient(&a, "alice", "wonderland", path);
        defer a.deinit();
        // The first sync's joins carry it.
        try expect(a.changes.has_profile);
        try expectEqualStrings("alice", a.profile.profile.display_name.?);
        try expectEqual(@as(?[]const u8, null), a.profile.profile.avatar_url);

        // Each of her rooms tells of the rename, and the client takes it once.
        try s.setProfile(alice, "Alice Liddell", "mxc://fake.local/alice");
        _ = try a.sync(.{});
        try expect(a.changes.has_profile);
        try expectEqualStrings("Alice Liddell", a.profile.profile.display_name.?);
        try expectEqualStrings("mxc://fake.local/alice", a.profile.profile.avatar_url.?);
        try expectEqualStrings("Alice Liddell", a.getRoom(garden_id).?.members.get(alice).?.display_name.?);

        try s.say(garden_id, bob, "hello");
        _ = try a.sync(.{});
        try expect(!a.changes.has_profile);

        s.renameQuietly(alice, "Alice");
        try expectEqualStrings("Alice", (try a.fetchProfile(alice)).display_name.?);
        try expectEqualStrings("Alice", a.profile.profile.display_name.?);
    }
    // An older join does not undo what the store keeps.
    var a = try Client.init(gpa, io, .{ .store_path = path });
    defer a.deinit();
    try expectEqualStrings("Alice", a.profile.profile.display_name.?);
    try expectEqualStrings("mxc://fake.local/alice", a.profile.profile.avatar_url.?);
    try s.say(garden_id, bob, "welcome back");
    _ = try a.sync(.{});
    try expect(!a.changes.has_profile);
    try expectEqualStrings("Alice", a.profile.profile.display_name.?);

    try a.logout();
    try expectEqual(@as(?[]const u8, null), a.profile.profile.display_name);
}

/// The newest member event of `user_id` in `room`'s timeline, whole.
fn newestMember(room: *const Room, user_id: []const u8) ?[]const u8 {
    var i = room.timeline.len();
    while (i > 0) {
        i -= 1;
        const e = room.timeline.get(i);
        if (std.mem.eql(u8, e.type, "m.room.member") and std.mem.eql(u8, e.state_key orelse continue, user_id)) return e.raw;
    }
    return null;
}

test "a member event that changes a name carries the content before it, as Synapse sends it" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var b: Client = undefined;
    try s.startClient(&b, "bob", "builder", ":memory:");
    defer b.deinit();
    const garden = b.getRoom(garden_id).?;
    // A copy, since the sync frees the name it replaces.
    const before = try arena.allocator().dupe(u8, garden.members.get(alice).?.display_name.?);

    try s.setProfile(alice, "Alice Liddell", null);
    _ = try b.sync(.{});
    const raw = newestMember(garden, alice).?;
    const a = arena.allocator();
    // A field that is missing reads as empty, so that the test fails
    // rather than stops.
    try expectEqualStrings("join", (try matrix.json.findString(raw, &.{ "unsigned", "prev_content", "membership" }, a)) orelse "");
    try expectEqualStrings(before, (try matrix.json.findString(raw, &.{ "unsigned", "prev_content", "displayname" }, a)) orelse "");
    try expectEqualStrings(alice, (try matrix.json.findString(raw, &.{ "unsigned", "prev_sender" }, a)) orelse "");
    try expect((try matrix.json.findString(raw, &.{ "unsigned", "replaces_state" }, a)) != null);

    // A first join replaced nothing, and carries none.
    try s.addUser("dave");
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try world.join(world.findRoom(garden_id).?, dave);
    }
    _ = try b.sync(.{});
    const join = newestMember(garden, dave).?;
    try expect((try matrix.json.findString(join, &.{ "unsigned", "replaces_state" }, a)) == null);
}
