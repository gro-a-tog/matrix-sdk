//! What `Client` does to the user's place in rooms: it joins rooms and
//! accepts invites, leaves rooms and declines invites, invites, kicks, bans
//! and unbans others, makes rooms, and forgets the rooms the user left.
//!
//! The functions take the client and are its methods: `Client` names each
//! (`pub const join = membership.join`), as it names the calls of
//! `trust.zig`. Each call changes what the client holds of the room as far
//! as the server's answer says, and writes the room's row, so that a send
//! right after it works; the next sync brings the rest, the room's state
//! and timeline, and reports the membership as a change.
//!
//! Modelled on `Client.zig`: each request is written into the client's
//! buffers, and each change to the store is one transaction. The options
//! follow `std.http.Client.FetchOptions`: one struct a call, each field
//! with its default.

const std = @import("std");
const Io = std.Io;
const json = @import("../json.zig");
const Client = @import("../Client.zig");
const Room = @import("../Room.zig");

const writeSegment = Client.writeSegment;

/// The algorithm of the `m.room.encryption` event of a room that
/// `createRoom` encrypts.
pub const megolm_algorithm = "m.megolm.v1.aes-sha2";

pub const JoinOptions = struct {
    /// Servers in the room to join through, for a room that the user's
    /// server is not in, as a link to the room names them.
    via: []const []const u8 = &.{},
    /// Why the user joins, which the member event carries.
    reason: ?[]const u8 = null,
};

/// Joins the room `id_or_alias`, such as `!abc:example.org` or
/// `#lobby:example.org`, or accepts the invite to it, and returns the
/// room. When the invite called the room a direct chat, the room goes
/// into the user's `m.direct` under the user who invited.
pub fn join(client: *Client, id_or_alias: []const u8, options: JoinOptions) !*Room {
    const invited = if (client.rooms.get(id_or_alias)) |r| (if (r.membership == .invite) r else null) else null;
    if (invited != null and options.via.len == 0) {
        const w = try client.beginUrl("/_matrix/client/v3/rooms/");
        writeSegment(w, id_or_alias) catch return error.OutOfMemory;
        w.writeAll("/join") catch return error.OutOfMemory;
    } else {
        const w = try client.beginUrl("/_matrix/client/v3/join/");
        writeSegment(w, id_or_alias) catch return error.OutOfMemory;
        // Servers before version 1.12 of the specification read
        // `server_name`, and later ones `via`.
        for (options.via, 0..) |server, i| {
            w.writeAll(if (i == 0) "?via=" else "&via=") catch return error.OutOfMemory;
            writeSegment(w, server) catch return error.OutOfMemory;
        }
        for (options.via) |server| {
            w.writeAll("&server_name=") catch return error.OutOfMemory;
            writeSegment(w, server) catch return error.OutOfMemory;
        }
    }
    try writeReason(client, options.reason);
    try client.unsynced_rooms.ensureUnusedCapacity(client.gpa, 1);
    try client.send(.POST, client.payload.written(), .token);
    const room_id = (try client.bodyString("room_id")) orelse return error.BadResponse;
    const r, _ = try client.getOrAddRoom(room_id);
    r.membership = .join;
    try setOwnMember(client, r, .join);
    client.noteUnsynced(r);
    try writeRoom(client, r);
    if (invited) |room| if (try readInvite(client, room)) |inviter| {
        try addDirect(client, &.{inviter}, room.id);
    };
    return r;
}

/// Leaves `r`, or declines the invite to it, with a reason that the
/// member event carries. The room's Megolm session for sending goes at
/// once, so that a message after a return starts a new one, which no one
/// who joined in between reads. The room stays, as left, until `forget`.
pub fn leave(client: *Client, r: *Room, reason: ?[]const u8) !void {
    const w = try client.beginUrl("/_matrix/client/v3/rooms/");
    writeSegment(w, r.id) catch return error.OutOfMemory;
    w.writeAll("/leave") catch return error.OutOfMemory;
    try writeReason(client, reason);
    try client.unsynced_rooms.ensureUnusedCapacity(client.gpa, 1);
    try client.send(.POST, client.payload.written(), .token);
    r.membership = .leave;
    try setOwnMember(client, r, .leave);
    client.noteUnsynced(r);
    try client.begin();
    errdefer client.rollback();
    try client.noteLeft(r);
    try client.writeRoom(r, null);
    try client.commit();
}

/// Invites `user_id` to `r`, with a reason that the member event carries.
/// In an encrypted room the user gets the room's key with the next
/// message, though no sync has brought the invite yet.
pub fn invite(client: *Client, r: *Room, user_id: []const u8, reason: ?[]const u8) !void {
    try sendMembership(client, r, "/invite", user_id, reason);
    if (r.members.get(user_id)) |m| if (m.membership == .join) return;
    try setOtherMember(client, r, user_id, .invite);
}

/// Kicks `user_id` out of `r`, or takes back their invite, with a reason
/// that the member event carries. The server refuses with
/// `error.Forbidden` a user whose power level is below the kick level or
/// not above the target's, which `PowerLevels.allows` with `.kick` tells
/// beforehand, and a target who is not in the room. In an encrypted room
/// the next message starts a new Megolm session, which the target does not
/// get.
pub fn kick(client: *Client, r: *Room, user_id: []const u8, reason: ?[]const u8) !void {
    try sendMembership(client, r, "/kick", user_id, reason);
    try setOtherMember(client, r, user_id, .leave);
}

/// Bans `user_id` from `r`, whether or not they are in it, with a reason
/// that the member event carries, so that they cannot join until unbanned.
/// The server refuses with `error.Forbidden` a user whose power level is
/// below the ban level or not above the target's, as `PowerLevels.allows`
/// with `.ban` tells. In an encrypted room the next message starts a new
/// Megolm session, which the target does not get.
pub fn ban(client: *Client, r: *Room, user_id: []const u8, reason: ?[]const u8) !void {
    try sendMembership(client, r, "/ban", user_id, reason);
    try setOtherMember(client, r, user_id, .ban);
}

/// Lifts the ban of `user_id` from `r`, with a reason that the member
/// event carries, so that they may join again as anyone may. The server
/// refuses with `error.Forbidden` a user whose power level is below the
/// ban or the kick level or not above the target's, as `PowerLevels.allows`
/// with `.unban` tells, and a target who is not banned.
pub fn unban(client: *Client, r: *Room, user_id: []const u8, reason: ?[]const u8) !void {
    try sendMembership(client, r, "/unban", user_id, reason);
    try setOtherMember(client, r, user_id, .leave);
}

/// Sends the request `action` of `r`, such as `/kick`, with the body of
/// `user_id` and `reason` that invites, kicks, bans and unbans share.
fn sendMembership(client: *Client, r: *Room, action: []const u8, user_id: []const u8, reason: ?[]const u8) !void {
    const w = try client.beginUrl("/_matrix/client/v3/rooms/");
    writeSegment(w, r.id) catch return error.OutOfMemory;
    w.writeAll(action) catch return error.OutOfMemory;
    client.payload.clearRetainingCapacity();
    const p = &client.payload.writer;
    p.writeAll("{\"user_id\":") catch return error.OutOfMemory;
    json.writeString(p, user_id) catch return error.OutOfMemory;
    if (reason) |text| {
        p.writeAll(",\"reason\":") catch return error.OutOfMemory;
        json.writeString(p, text) catch return error.OutOfMemory;
    }
    p.writeByte('}') catch return error.OutOfMemory;
    try client.send(.POST, client.payload.written(), .token);
}

/// Records the `membership` that the user gave `user_id` in `r`, before
/// the sync that brings its member event, with the profile the room knew
/// them by, so that a message sent before that sync reaches whom it must
/// and no one else.
fn setOtherMember(client: *Client, r: *Room, user_id: []const u8, membership: Room.Membership) !void {
    const me = client.user_id orelse return;
    const member = r.members.get(user_id);
    const display_name = if (member) |m| m.display_name else null;
    const avatar_url = if (member) |m| m.avatar_url else null;
    _ = try r.setMember(client.gpa, user_id, me, membership, display_name, avatar_url);
}

/// Records the user's own `membership` of `r`, which they changed
/// themself, before the sync that brings their member event, with the
/// profile the room knew them by, or their own.
fn setOwnMember(client: *Client, r: *Room, membership: Room.Membership) !void {
    const me = client.user_id orelse return;
    const member = r.members.get(me);
    const display_name = if (member) |m| m.display_name else client.profile.profile.display_name;
    const avatar_url = if (member) |m| m.avatar_url else client.profile.profile.avatar_url;
    _ = try r.setMember(client.gpa, me, me, membership, display_name, avatar_url);
}

/// Forgets `r`, which the user left: the server sends it no more, and the
/// client drops it from memory and from the store, with its timeline,
/// state and receipts. The room keys it received stay, as matrix-rust-sdk
/// keeps them. `r` is freed, and so is its entry in the changes of the
/// latest sync. A leave that the next sync brings all the same, as
/// Synapse sends one that came after the sync's token, the client skips.
pub fn forget(client: *Client, r: *Room) !void {
    const w = try client.beginUrl("/_matrix/client/v3/rooms/");
    writeSegment(w, r.id) catch return error.OutOfMemory;
    w.writeAll("/forget") catch return error.OutOfMemory;
    try client.send(.POST, "{}", .token);
    try client.forgotten_rooms.ensureUnusedCapacity(client.gpa, 1);
    const id = try client.gpa.dupe(u8, r.id);
    errdefer client.gpa.free(id);
    {
        try client.begin();
        errdefer client.rollback();
        if (client.crypto) |*m| try m.discardOutbound(&client.store, r.id);
        try client.store.deleteRoom(r.store_id);
        try client.saveForgottenRooms(id);
        try client.commit();
    }
    client.forgotten_rooms.appendAssumeCapacity(id);
    for (client.unsynced_rooms.items, 0..) |u, i| if (u == r) {
        _ = client.unsynced_rooms.swapRemove(i);
        break;
    };
    const changes = &client.changes.rooms;
    if (r.change_index != Room.no_change) {
        const i = r.change_index;
        _ = changes.orderedRemove(i);
        for (changes.items[i..], i..) |change, j| change.room.change_index = @intCast(j);
    }
    _ = client.rooms.orderedRemove(r.id);
    r.deinit(client.gpa);
}

/// Who may join a new room and see its history.
pub const Preset = enum {
    /// Those invited join, and see the history from their invite on.
    private_chat,
    /// As `private_chat`, and those invited have the creator's power.
    trusted_private_chat,
    /// Anyone joins, and sees the history from their join on.
    public_chat,
};

/// Whether the server's room directory lists a new room.
pub const Visibility = enum { private, public };

/// A state event that a new room starts with.
pub const StateEvent = struct {
    type: []const u8,
    state_key: []const u8 = "",
    /// The content, as JSON.
    content: []const u8,
};

pub const CreateOptions = struct {
    preset: Preset = .private_chat,
    visibility: Visibility = .private,
    name: ?[]const u8 = null,
    topic: ?[]const u8 = null,
    /// The local part of the room's alias, such as "lobby" for
    /// `#lobby:example.org`.
    alias_name: ?[]const u8 = null,
    /// The users to invite.
    invite: []const []const u8 = &.{},
    /// Whether the room is a direct chat with those invited, which it
    /// then is in the `m.direct` of the user and, once they join, of each
    /// of them.
    is_direct: bool = false,
    /// Whether the room's messages are encrypted from the first. Null
    /// encrypts a private room and leaves a public one in the clear, as
    /// Element does. An `m.room.encryption` in `initial_state` encrypts
    /// the room whatever this says.
    is_encrypted: ?bool = null,
    /// More state the room starts with.
    initial_state: []const StateEvent = &.{},
    /// The room version, or null for the server's default.
    room_version: ?[]const u8 = null,
};

/// Makes a room and returns it, with the user joined and those named
/// invited. An encrypted room carries `m.room.encryption` from its
/// creation, and its first message goes out encrypted.
pub fn createRoom(client: *Client, options: CreateOptions) !*Room {
    const gpa = client.gpa;
    const own_encryption = ownState(options.initial_state, "m.room.encryption");
    const is_encrypted = own_encryption != null or (options.is_encrypted orelse (options.preset != .public_chat));
    _ = try client.beginUrl("/_matrix/client/v3/createRoom");
    client.payload.clearRetainingCapacity();
    writeCreate(&client.payload.writer, options, is_encrypted) catch return error.OutOfMemory;
    try client.unsynced_rooms.ensureUnusedCapacity(client.gpa, 1);
    try client.send(.POST, client.payload.written(), .token);
    const room_id = (try client.bodyString("room_id")) orelse return error.BadResponse;
    const r, _ = try client.getOrAddRoom(room_id);
    r.membership = .join;
    client.noteUnsynced(r);
    _ = try Room.setString(gpa, &r.name, options.name);
    _ = try Room.setString(gpa, &r.topic, options.topic);
    if (is_encrypted) {
        // The caller's own event names the algorithm, which the room's
        // state then holds, as the sync would read it.
        defer _ = client.arena.reset(.retain_capacity);
        const algorithm = if (own_encryption) |content|
            (json.findString(content, &.{"algorithm"}, client.arena.allocator()) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => null,
            }) orelse "unknown"
        else
            megolm_algorithm;
        _ = try Room.setString(gpa, &r.encryption, algorithm);
    }
    if (client.user_id) |me| {
        for (options.invite) |user_id| _ = try r.setMember(gpa, user_id, me, .invite, null, null);
    }
    try setOwnMember(client, r, .join);
    {
        try client.begin();
        errdefer client.rollback();
        try client.writeRoom(r, null);
        // Whether those invited get the room's key follows the visibility
        // of its history, as the store holds it, and a message may go out
        // before the sync that brings the room's state.
        if (ownState(options.initial_state, "m.room.history_visibility")) |content| {
            client.scratch.clearRetainingCapacity();
            const w = &client.scratch.writer;
            w.print("{{\"type\":\"m.room.history_visibility\",\"state_key\":\"\",\"content\":{s}}}", .{content}) catch return error.OutOfMemory;
            try client.store.putState(r.store_id, "m.room.history_visibility", "", client.scratch.written());
        }
        try client.commit();
    }
    if (options.is_direct and options.invite.len != 0) try addDirect(client, options.invite, r.id);
    return r;
}

/// The content of the room's state event of `event_type` among
/// `initial_state`, if the caller gave one.
fn ownState(initial_state: []const StateEvent, event_type: []const u8) ?[]const u8 {
    for (initial_state) |e| {
        if (std.mem.eql(u8, e.type, event_type) and e.state_key.len == 0) return e.content;
    }
    return null;
}

fn writeCreate(w: *Io.Writer, options: CreateOptions, is_encrypted: bool) Io.Writer.Error!void {
    try w.print("{{\"preset\":\"{t}\",\"visibility\":\"{t}\"", .{ options.preset, options.visibility });
    if (options.name) |name| {
        try w.writeAll(",\"name\":");
        try json.writeString(w, name);
    }
    if (options.topic) |topic| {
        try w.writeAll(",\"topic\":");
        try json.writeString(w, topic);
    }
    if (options.alias_name) |alias| {
        try w.writeAll(",\"room_alias_name\":");
        try json.writeString(w, alias);
    }
    if (options.room_version) |version| {
        try w.writeAll(",\"room_version\":");
        try json.writeString(w, version);
    }
    if (options.is_direct) try w.writeAll(",\"is_direct\":true");
    if (options.invite.len != 0) {
        try w.writeAll(",\"invite\":[");
        for (options.invite, 0..) |user_id, i| {
            if (i != 0) try w.writeByte(',');
            try json.writeString(w, user_id);
        }
        try w.writeByte(']');
    }
    const adds_encryption = is_encrypted and ownState(options.initial_state, "m.room.encryption") == null;
    if (adds_encryption or options.initial_state.len != 0) {
        try w.writeAll(",\"initial_state\":[");
        if (adds_encryption) {
            try w.writeAll("{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"content\":{\"algorithm\":\"" ++ megolm_algorithm ++ "\"}}");
        }
        for (options.initial_state, 0..) |e, i| {
            if (adds_encryption or i != 0) try w.writeByte(',');
            try w.writeAll("{\"type\":");
            try json.writeString(w, e.type);
            try w.writeAll(",\"state_key\":");
            try json.writeString(w, e.state_key);
            try w.writeAll(",\"content\":");
            try w.writeAll(e.content);
            try w.writeByte('}');
        }
        try w.writeByte(']');
    }
    try w.writeByte('}');
}

/// Writes `{"reason":…}`, or `{}` with no reason, as the payload.
fn writeReason(client: *Client, reason: ?[]const u8) !void {
    client.payload.clearRetainingCapacity();
    const p = &client.payload.writer;
    if (reason) |text| {
        p.writeAll("{\"reason\":") catch return error.OutOfMemory;
        json.writeString(p, text) catch return error.OutOfMemory;
        p.writeByte('}') catch return error.OutOfMemory;
    } else p.writeAll("{}") catch return error.OutOfMemory;
}

/// Writes the row of `r` in its own transaction.
fn writeRoom(client: *Client, r: *Room) !void {
    try client.begin();
    errdefer client.rollback();
    try client.writeRoom(r, null);
    try client.commit();
}

/// The user who invited the user to `r`, when the invite called the room a
/// direct chat, as the user's member event in the store says, valid until
/// the next request.
fn readInvite(client: *Client, r: *const Room) !?[]const u8 {
    const me = client.user_id orelse return null;
    if (!try client.store.getState(r.store_id, "m.room.member", me, client.gpa, &client.stored_json)) return null;
    var nesting: json.Nesting = .{};
    var reader = nesting.reader(client.stored_json.items, client.arena.allocator());
    var sender: ?[]const u8 = null;
    var is_direct = false;
    readMember(&reader, &sender, &is_direct) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return null,
    };
    if (!is_direct) return null;
    return sender;
}

fn readMember(r: *json.Reader, sender: *?[]const u8, is_direct: *bool) json.Error!void {
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "sender")) {
            sender.* = try r.optionalString();
        } else if (std.mem.eql(u8, key, "content") and try r.peek() == .object_begin) {
            try r.beginObject();
            while (try r.nextKey()) |field| {
                if (std.mem.eql(u8, field, "is_direct")) is_direct.* = try r.boolean() else try r.skip();
            }
        } else try r.skip();
    }
}

/// Adds `room_id` to the user's `m.direct` under each of `user_ids`, on
/// the server and in the client's account data, keeping every room the
/// event names already.
fn addDirect(client: *Client, user_ids: []const []const u8, room_id: []const u8) !void {
    const gpa = client.gpa;
    const me = client.user_id orelse return error.NotLoggedIn;
    defer _ = client.arena.reset(.retain_capacity);
    // The request's own buffers hold the response that named the room, and
    // the content is built before the URL.
    const room_copy = try client.arena.allocator().dupe(u8, room_id);
    const seen = try client.arena.allocator().alloc(bool, user_ids.len);
    @memset(seen, false);
    var content: Io.Writer.Allocating = .init(gpa);
    defer content.deinit();
    const old = client.account_data.get("m.direct") orelse "{}";
    writeDirect(&content.writer, old, user_ids, room_copy, seen, client.arena.allocator()) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        // Content that does not read as an object starts again.
        else => {
            content.clearRetainingCapacity();
            @memset(seen, false);
            writeDirect(&content.writer, "{}", user_ids, room_copy, seen, client.arena.allocator()) catch return error.OutOfMemory;
        },
    };
    const w = try client.beginUrl("/_matrix/client/v3/user/");
    writeSegment(w, me) catch return error.OutOfMemory;
    w.writeAll("/account_data/m.direct") catch return error.OutOfMemory;
    try client.send(.PUT, content.written(), .token);
    try client.begin();
    errdefer client.rollback();
    if (try Room.putAccountData(gpa, &client.account_data, "m.direct", content.written())) {
        try client.store.putAccountData(0, "m.direct", content.written());
    }
    try client.commit();
}

/// Writes the content of `m.direct` that is `old` with `room_id` among the
/// rooms of each of `user_ids`.
fn writeDirect(w: *Io.Writer, old: []const u8, user_ids: []const []const u8, room_id: []const u8, seen: []bool, arena: std.mem.Allocator) (json.Error || Io.Writer.Error)!void {
    var nesting: json.Nesting = .{};
    var r = nesting.reader(old, arena);
    try r.beginObject();
    try w.writeByte('{');
    var is_first = true;
    while (try r.nextKey()) |key| {
        if (!is_first) try w.writeByte(',');
        is_first = false;
        try json.writeString(w, key);
        try w.writeByte(':');
        const index = for (user_ids, 0..) |user_id, i| {
            if (std.mem.eql(u8, user_id, key)) break i;
        } else null;
        if (index == null or seen[index.?] or try r.peek() != .array_begin) {
            try w.writeAll(try r.raw());
            continue;
        }
        seen[index.?] = true;
        try r.beginArray();
        try w.writeByte('[');
        var has_room = false;
        var count: usize = 0;
        while (try r.nextItem()) |item| : (count += 1) {
            if (count != 0) try w.writeByte(',');
            if (item == .string) {
                const id = try r.string();
                if (std.mem.eql(u8, id, room_id)) has_room = true;
                try json.writeString(w, id);
            } else try w.writeAll(try r.raw());
        }
        if (!has_room) {
            if (count != 0) try w.writeByte(',');
            try json.writeString(w, room_id);
        }
        try w.writeByte(']');
    }
    for (user_ids, seen, 0..) |user_id, was_seen, i| {
        if (was_seen) continue;
        // A user named twice gets one entry.
        if (for (user_ids[0..i]) |earlier| {
            if (std.mem.eql(u8, earlier, user_id)) break true;
        } else false) continue;
        if (!is_first) try w.writeByte(',');
        is_first = false;
        try json.writeString(w, user_id);
        try w.writeAll(":[");
        try json.writeString(w, room_id);
        try w.writeByte(']');
    }
    try w.writeByte('}');
}

test writeDirect {
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var seen: [2]bool = @splat(false);
    try writeDirect(&out.writer, "{\"@a:x\":[\"!old:x\"],\"@c:x\":[\"!c:x\"]}", &.{ "@a:x", "@b:x" }, "!new:x", &seen, arena.allocator());
    try std.testing.expectEqualStrings("{\"@a:x\":[\"!old:x\",\"!new:x\"],\"@c:x\":[\"!c:x\"],\"@b:x\":[\"!new:x\"]}", out.written());

    // A room already there is not named twice.
    out.clearRetainingCapacity();
    seen = @splat(false);
    try writeDirect(&out.writer, "{\"@a:x\":[\"!new:x\"]}", &.{"@a:x"}, "!new:x", seen[0..1], arena.allocator());
    try std.testing.expectEqualStrings("{\"@a:x\":[\"!new:x\"]}", out.written());
}

test writeCreate {
    var out: Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try writeCreate(&out.writer, .{
        .preset = .trusted_private_chat,
        .name = "Chat",
        .invite = &.{"@b:x"},
        .is_direct = true,
        .initial_state = &.{.{ .type = "m.room.guest_access", .content = "{\"guest_access\":\"forbidden\"}" }},
    }, true);
    try std.testing.expectEqualStrings(
        "{\"preset\":\"trusted_private_chat\",\"visibility\":\"private\",\"name\":\"Chat\",\"is_direct\":true," ++
            "\"invite\":[\"@b:x\"],\"initial_state\":[{\"type\":\"m.room.encryption\",\"state_key\":\"\"," ++
            "\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}},{\"type\":\"m.room.guest_access\",\"state_key\":\"\"," ++
            "\"content\":{\"guest_access\":\"forbidden\"}}]}",
        out.written(),
    );
}
