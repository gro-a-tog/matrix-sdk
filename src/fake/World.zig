//! What the fake homeserver knows: users, rooms and their events in the
//! order of one stream, account data, media, and the keys and to-device
//! messages of encryption. A sync token is `s` and a stream position, and a
//! token that pages back is `t` and the position of the oldest event held.

const World = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

gpa: Allocator,
/// Event JSON and the strings of the world, which live as long as it.
arena: std.heap.ArenaAllocator,
server_name: []const u8 = "fake.local",
users: std.ArrayList(User) = .empty,
sessions: std.ArrayList(Session) = .empty,
rooms: std.ArrayList(*Room) = .empty,
/// The latest stream position.
stream: u64 = 0,
media: std.ArrayList(Media) = .empty,
/// How many files were uploaded, which names the next.
upload_count: u32 = 0,
/// The global account data of each user.
account_data: std.ArrayList(AccountData) = .empty,
/// The time of position 0, in milliseconds since the epoch.
ts_base: i64 = 1_700_000_000_000,
/// The clock that dates new events, for a client that checks how old an
/// event is, as one does a verification request; null dates each by its
/// position after `ts_base`.
clock: ?std.Io = null,
/// Cross-signing keys, signatures and key backups (`trust.zig`).
trust: @import("trust.zig").State = .{},
session_counter: u32 = 0,
/// The devices that uploaded keys, in the order they first did.
devices: std.ArrayList(*Device) = .empty,
/// To-device messages, in the order of the stream. A sync carries those
/// after its `since`, as Synapse forgets those a later sync acknowledged.
to_device: std.ArrayList(ToDevice) = .empty,
/// The user whose to-device messages wait in `held_to_device`, kept from
/// every sync until `releaseToDevice`, as a server slow to pass on a room
/// key would.
held_user: ?[]const u8 = null,
held_to_device: std.ArrayList(ToDevice) = .empty,
/// Each upload of a device's keys, which `device_lists.changed` reports.
key_changes: std.ArrayList(KeyChange) = .empty,
/// The `/sendToDevice` transactions done, as the token and the id joined.
to_device_transactions: std.ArrayList([]const u8) = .empty,
/// The rooms' aliases, which `/join` takes in place of a room id.
aliases: std.ArrayList(Alias) = .empty,
/// How many rooms `/createRoom` made, which names the next.
created_count: u32 = 0,
/// Whether a user may see the profile only of those who share a room with
/// them, as Synapse's `limit_profile_requests_to_users_who_share_rooms`
/// has it: any other profile request fails with `M_FORBIDDEN`.
profiles_shared_only: bool = false,

pub const User = struct {
    id: []const u8,
    password: []const u8,
    /// The user's profile, which their joins carry. The display name is
    /// their localpart until they set one.
    display_name: ?[]const u8 = null,
    avatar_url: ?[]const u8 = null,
};

pub const Session = struct { token: []const u8, user_id: []const u8, device_id: []const u8 };

pub const Media = struct { id: []const u8, content_type: []const u8, bytes: []const u8 };

pub const AccountData = struct { pos: u64, user_id: []const u8, type: []const u8, content: []const u8 };

/// A device's end-to-end keys, as it uploaded them.
pub const Device = struct {
    user_id: []const u8,
    device_id: []const u8,
    /// The signed device keys, as JSON, once uploaded.
    keys: ?[]const u8 = null,
    one_time_keys: std.ArrayList(OneTimeKey) = .empty,
    fallback_key: ?OneTimeKey = null,
    /// Whether a claim has handed out the fallback key, which the server
    /// then reports as no longer unused.
    is_fallback_used: bool = false,
    /// Whether `/keys/query` leaves the device out, as a server does
    /// before a new device's keys have reached it.
    is_hidden: bool = false,
};

/// A signed key, with its name such as `signed_curve25519:AAAAAQ`.
pub const OneTimeKey = struct { id: []const u8, json: []const u8 };

/// A message for one device: the whole event, as JSON.
pub const ToDevice = struct { pos: u64, sender: []const u8, user_id: []const u8, device_id: []const u8, json: []const u8 };

pub const KeyChange = struct { pos: u64, user_id: []const u8 };

pub const Event = struct {
    pos: u64,
    id: []const u8,
    type: []const u8,
    sender: []const u8,
    state_key: ?[]const u8,
    /// The event's JSON without its closing brace, so that a response can
    /// add `unsigned` or `room_id`.
    head: []const u8,
    /// The content, a slice of `head`.
    content: []const u8,
    /// What `unsigned` says of the state event this one replaced, as
    /// Synapse writes it: `"prev_content":…,"prev_sender":…,"replaces_state":…`,
    /// or empty for a state event that replaced none and for a message.
    /// A client reads it to tell a change of a member's name from a join.
    prev: []const u8 = "",
    /// The session that sent it and the transaction id it sent it with.
    token: ?[]const u8 = null,
    transaction_id: ?[]const u8 = null,
    redacted_because: ?[]const u8 = null,
};

pub const Receipt = struct { pos: u64, event_id: []const u8, user_id: []const u8, ts: i64 };

/// An alias such as `#den:fake.local`, and the room it names.
pub const Alias = struct { alias: []const u8, room: *Room };

pub const Room = struct {
    id: []const u8,
    events: std.ArrayList(Event) = .empty,
    /// The current state: indices into `events`.
    state: std.ArrayList(u32) = .empty,
    receipts: std.ArrayList(Receipt) = .empty,
    typing: []const []const u8 = &.{},
    typing_pos: u64 = 0,
    account_data: std.ArrayList(AccountData) = .empty,
    notification_count: u32 = 0,
    highlight_count: u32 = 0,
    unread_pos: u64 = 0,

    /// The current state event of `event_type` and `state_key`.
    pub fn getState(room: *const Room, event_type: []const u8, state_key: []const u8) ?*const Event {
        for (room.state.items) |i| {
            const e = &room.events.items[i];
            if (std.mem.eql(u8, e.type, event_type) and std.mem.eql(u8, e.state_key.?, state_key)) return e;
        }
        return null;
    }

    /// The membership of `user_id`, from the current state.
    pub fn membershipOf(room: *const Room, user_id: []const u8) ?[]const u8 {
        const e = room.getState("m.room.member", user_id) orelse return null;
        if (std.mem.find(u8, e.head, "\"membership\":\"join\"") != null) return "join";
        if (std.mem.find(u8, e.head, "\"membership\":\"invite\"") != null) return "invite";
        if (std.mem.find(u8, e.head, "\"membership\":\"ban\"") != null) return "ban";
        return "leave";
    }

    pub fn findEvent(room: *const Room, event_id: []const u8) ?usize {
        for (room.events.items, 0..) |e, i| if (std.mem.eql(u8, e.id, event_id)) return i;
        return null;
    }

    /// Whether the room's join rule lets anyone join.
    pub fn isPublic(room: *const Room) bool {
        const e = room.getState("m.room.join_rules", "") orelse return false;
        return std.mem.find(u8, e.head, "\"join_rule\":\"public\"") != null;
    }

    /// Whether `sender` may kick, ban or unban `target`, as the
    /// specification's rules of authorization decide from the room's power
    /// levels: the kick or the ban level, both for an unban, and a level
    /// above the target's.
    pub fn allowsSanction(room: *const Room, gpa: Allocator, sender: []const u8, target: []const u8, action: Sanction) Allocator.Error!bool {
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const level = try room.getUserLevel(arena, sender);
        if (try room.getUserLevel(arena, target) >= level) return false;
        const ban = try room.getLevel(arena, "ban", 50);
        const kick = try room.getLevel(arena, "kick", 50);
        return switch (action) {
            .kick => level >= kick,
            .ban => level >= ban,
            .unban => level >= ban and level >= kick,
        };
    }

    /// Whether `sender` may send a state event of `event_type` under
    /// `state_key`: the level that `events` gives the type, or
    /// `state_default`, and a key that names a user is that user's own. The
    /// further rules of members and power levels are not checked.
    pub fn allowsState(room: *const Room, gpa: Allocator, sender: []const u8, event_type: []const u8, state_key: []const u8) Allocator.Error!bool {
        if (state_key.len != 0 and state_key[0] == '@' and !std.mem.eql(u8, state_key, sender)) return false;
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const default = try room.getLevel(arena, "state_default", 50);
        const needed = if (room.getState("m.room.power_levels", "")) |levels| level: {
            const object = try parseObject(arena, levels.content) orelse break :level default;
            const events = object.get("events") orelse break :level default;
            break :level if (events == .object) integerField(events.object, event_type, default) else default;
        } else default;
        return try room.getUserLevel(arena, sender) >= needed;
    }

    /// The power level of `user_id`: a creator of a room of version 12
    /// outranks every level, and a room with no power levels gives its
    /// creator 100 and everyone else 0.
    fn getUserLevel(room: *const Room, arena: Allocator, user_id: []const u8) Allocator.Error!i64 {
        const create = room.getState("m.room.create", "");
        if (create) |e| if (try isPrivilegedCreator(arena, e, user_id)) return std.math.maxInt(i64);
        const levels = room.getState("m.room.power_levels", "") orelse {
            const creator = if (create) |e| e.sender else "";
            return if (std.mem.eql(u8, creator, user_id)) 100 else 0;
        };
        const object = try parseObject(arena, levels.content) orelse return 0;
        if (object.get("users")) |users| if (users == .object) if (users.object.get(user_id)) |l| if (l == .integer) return l.integer;
        return integerField(object, "users_default", 0);
    }

    /// The level that the field `name` of the power levels sets, or
    /// `default` when they set none.
    fn getLevel(room: *const Room, arena: Allocator, name: []const u8, default: i64) Allocator.Error!i64 {
        const levels = room.getState("m.room.power_levels", "") orelse return default;
        const object = try parseObject(arena, levels.content) orelse return default;
        return integerField(object, name, default);
    }

    fn deinit(room: *Room, gpa: Allocator) void {
        room.events.deinit(gpa);
        room.state.deinit(gpa);
        room.receipts.deinit(gpa);
        room.account_data.deinit(gpa);
        gpa.destroy(room);
    }
};

/// Whether `user_id` created the room of the creation event `create`, or
/// is among its `additional_creators`, in a room of version 12, whose
/// creators outrank every power level.
fn isPrivilegedCreator(arena: Allocator, create: *const Event, user_id: []const u8) Allocator.Error!bool {
    const object = try parseObject(arena, create.content) orelse return false;
    const version = object.get("room_version") orelse return false;
    if (version != .string or !std.mem.eql(u8, version.string, "12")) return false;
    if (std.mem.eql(u8, create.sender, user_id)) return true;
    const others = object.get("additional_creators") orelse return false;
    if (others != .array) return false;
    for (others.array.items) |u| if (u == .string and std.mem.eql(u8, u.string, user_id)) return true;
    return false;
}

fn parseObject(arena: Allocator, text: []const u8) Allocator.Error!?std.json.ObjectMap {
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, text, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    return if (value == .object) value.object else null;
}

fn integerField(object: std.json.ObjectMap, name: []const u8, default: i64) i64 {
    const value = object.get(name) orelse return default;
    return if (value == .integer) value.integer else default;
}

pub fn init(gpa: Allocator) World {
    return .{ .gpa = gpa, .arena = .init(gpa) };
}

pub fn deinit(world: *World) void {
    const gpa = world.gpa;
    for (world.rooms.items) |room| room.deinit(gpa);
    world.rooms.deinit(gpa);
    world.users.deinit(gpa);
    world.sessions.deinit(gpa);
    world.media.deinit(gpa);
    world.account_data.deinit(gpa);
    for (world.devices.items) |d| {
        d.one_time_keys.deinit(gpa);
        gpa.destroy(d);
    }
    world.devices.deinit(gpa);
    world.to_device.deinit(gpa);
    world.held_to_device.deinit(gpa);
    world.key_changes.deinit(gpa);
    world.to_device_transactions.deinit(gpa);
    world.aliases.deinit(gpa);
    world.trust.deinit(gpa);
    world.arena.deinit();
    world.* = undefined;
}

fn dupe(world: *World, s: []const u8) Allocator.Error![]const u8 {
    return world.arena.allocator().dupe(u8, s);
}

fn print(world: *World, comptime fmt: []const u8, args: anytype) Allocator.Error![]const u8 {
    return world.arena.allocator().print(fmt, args);
}

/// The id of the user with localpart `name` on this server.
pub fn userId(world: *World, name: []const u8) Allocator.Error![]const u8 {
    return world.print("@{s}:{s}", .{ name, world.server_name });
}

pub fn addUser(world: *World, name: []const u8, password: []const u8) Allocator.Error![]const u8 {
    const id = try world.userId(name);
    try world.users.append(world.gpa, .{ .id = id, .password = try world.dupe(password), .display_name = id[1..][0..name.len] });
    return id;
}

/// The user with `user_id`, or null when the world has none.
pub fn findUser(world: *const World, user_id: []const u8) ?*User {
    for (world.users.items) |*u| if (std.mem.eql(u8, u.id, user_id)) return u;
    return null;
}

/// Sets the profile of `user_id`, a user of the world, and tells each room
/// they are joined to with a join that carries it, as Synapse does.
pub fn setProfile(world: *World, user_id: []const u8, display_name: ?[]const u8, avatar_url: ?[]const u8) Allocator.Error!void {
    const user = world.findUser(user_id).?;
    user.display_name = if (display_name) |n| try world.dupe(n) else null;
    user.avatar_url = if (avatar_url) |u| try world.dupe(u) else null;
    for (world.rooms.items) |room| {
        const m = room.membershipOf(user_id) orelse continue;
        if (!std.mem.eql(u8, m, "join")) continue;
        _ = try world.addEvent(room, .{ .type = "m.room.member", .sender = user_id, .state_key = user_id, .content = try world.memberContent("join", user_id) });
    }
}

/// Checks a password login. `user` is a localpart or a full user id.
pub fn login(world: *World, user: []const u8, password: []const u8, device_id: ?[]const u8) Allocator.Error!?Session {
    for (world.users.items) |u| {
        const matches = std.mem.eql(u8, u.id, user) or
            (u.id.len > user.len + 1 and u.id[0] == '@' and std.mem.eql(u8, u.id[1..][0..user.len], user) and u.id[1 + user.len] == ':');
        if (!matches or !std.mem.eql(u8, u.password, password)) continue;
        world.session_counter += 1;
        const session: Session = .{
            .token = try world.print("token{d}", .{world.session_counter}),
            .user_id = u.id,
            .device_id = if (device_id) |d| try world.dupe(d) else try world.print("DEVICE{d}", .{world.session_counter}),
        };
        try world.sessions.append(world.gpa, session);
        return session;
    }
    return null;
}

pub fn findSession(world: *const World, token: []const u8) ?Session {
    for (world.sessions.items) |s| if (std.mem.eql(u8, s.token, token)) return s;
    return null;
}

/// Ends the session of `token` and deletes its device with the device's
/// keys, as Synapse does, so that the device list of its user changes for
/// those who share a room with them.
pub fn logout(world: *World, token: []const u8) Allocator.Error!void {
    const session = for (world.sessions.items, 0..) |s, i| {
        if (std.mem.eql(u8, s.token, token)) break world.sessions.swapRemove(i);
    } else return;
    for (world.devices.items, 0..) |d, i| {
        if (!std.mem.eql(u8, d.user_id, session.user_id) or !std.mem.eql(u8, d.device_id, session.device_id)) continue;
        _ = world.devices.orderedRemove(i);
        const had_keys = d.keys != null;
        d.one_time_keys.deinit(world.gpa);
        world.gpa.destroy(d);
        if (had_keys) {
            world.stream += 1;
            try world.key_changes.append(world.gpa, .{ .pos = world.stream, .user_id = session.user_id });
        }
        return;
    }
}

pub fn addRoom(world: *World, local: []const u8) Allocator.Error!*Room {
    const room = try world.gpa.create(Room);
    errdefer world.gpa.destroy(room);
    room.* = .{ .id = try world.print("!{s}:{s}", .{ local, world.server_name }) };
    try world.rooms.append(world.gpa, room);
    return room;
}

pub fn findRoom(world: *const World, room_id: []const u8) ?*Room {
    for (world.rooms.items) |room| if (std.mem.eql(u8, room.id, room_id)) return room;
    return null;
}

/// What `addEvent` adds.
pub const NewEvent = struct {
    type: []const u8,
    sender: []const u8,
    state_key: ?[]const u8 = null,
    /// The content as JSON.
    content: []const u8,
    /// The session and transaction id that sent it, for its echo.
    token: ?[]const u8 = null,
    transaction_id: ?[]const u8 = null,
    /// A top-level `redacts`, which redactions carry too in rooms before
    /// version 11.
    redacts: ?[]const u8 = null,
};

/// Adds an event at the next stream position and returns it.
pub fn addEvent(world: *World, room: *Room, new: NewEvent) Allocator.Error!*const Event {
    world.stream += 1;
    const pos = world.stream;
    const id = try world.eventId(pos);
    const ts = if (world.clock) |io| std.Io.Clock.real.now(io).toMilliseconds() else world.ts_base + @as(i64, @intCast(pos)) * 1000;
    const head, const content = try world.renderHead(id, new.type, new.sender, new.state_key, ts, new.content, new.redacts);
    try room.events.append(world.gpa, .{
        .pos = pos,
        .id = id,
        .type = try world.dupe(new.type),
        .sender = try world.dupe(new.sender),
        .state_key = if (new.state_key) |k| try world.dupe(k) else null,
        .head = head,
        .content = content,
        .token = if (new.token) |t| try world.dupe(t) else null,
        .transaction_id = if (new.transaction_id) |t| try world.dupe(t) else null,
    });
    const index: u32 = @intCast(room.events.items.len - 1);
    if (new.state_key) |key| {
        for (room.state.items) |*i| {
            const e = room.events.items[i.*];
            if (std.mem.eql(u8, e.type, new.type) and std.mem.eql(u8, e.state_key.?, key)) {
                room.events.items[index].prev = try world.renderPrev(&e);
                i.* = index;
                break;
            }
        } else try room.state.append(world.gpa, index);
    }
    return &room.events.items[index];
}

/// The members of `unsigned` that name `replaced`, the state event a new
/// one replaces.
fn renderPrev(world: *World, replaced: *const Event) Allocator.Error![]const u8 {
    var w: Writer.Allocating = .init(world.arena.allocator());
    const out = &w.writer;
    out.writeAll("\"prev_content\":") catch return error.OutOfMemory;
    out.writeAll(replaced.content) catch return error.OutOfMemory;
    out.writeAll(",\"prev_sender\":") catch return error.OutOfMemory;
    writeString(out, replaced.sender) catch return error.OutOfMemory;
    out.writeAll(",\"replaces_state\":") catch return error.OutOfMemory;
    writeString(out, replaced.id) catch return error.OutOfMemory;
    return w.written();
}

/// The id of the event at `pos`: `$` and 43 characters of base64, as the
/// ids of room versions 4 and later look.
fn eventId(world: *World, pos: u64) Allocator.Error![]const u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(std.mem.asBytes(&pos), &digest, .{});
    var text: [44]u8 = undefined;
    text[0] = '$';
    _ = std.base64.url_safe_no_pad.Encoder.encode(text[1..], &digest);
    return world.dupe(&text);
}

/// The head of an event, and its content within it.
fn renderHead(world: *World, id: []const u8, event_type: []const u8, sender: []const u8, state_key: ?[]const u8, ts: i64, content: []const u8, redacts: ?[]const u8) Allocator.Error!struct { []const u8, []const u8 } {
    var w: Writer.Allocating = .init(world.arena.allocator());
    const out = &w.writer;
    const start = renderHeadTo(out, id, event_type, sender, state_key, ts, content, redacts) catch return error.OutOfMemory;
    const head = w.written();
    return .{ head, head[start..][0..content.len] };
}

/// Writes the head of an event, and returns where its content starts.
fn renderHeadTo(out: *Writer, id: []const u8, event_type: []const u8, sender: []const u8, state_key: ?[]const u8, ts: i64, content: []const u8, redacts: ?[]const u8) Writer.Error!usize {
    const start = out.end;
    try out.writeAll("{\"type\":");
    try writeString(out, event_type);
    try out.writeAll(",\"sender\":");
    try writeString(out, sender);
    if (state_key) |key| {
        try out.writeAll(",\"state_key\":");
        try writeString(out, key);
    }
    try out.writeAll(",\"content\":");
    const content_start = out.end - start;
    try out.writeAll(content);
    if (redacts) |target| {
        try out.writeAll(",\"redacts\":");
        try writeString(out, target);
    }
    try out.print(",\"origin_server_ts\":{d},\"event_id\":", .{ts});
    try writeString(out, id);
    return content_start;
}

fn writeString(w: *Writer, s: []const u8) Writer.Error!void {
    return std.json.Stringify.encodeJsonString(s, .{}, w);
}

/// Redacts the event `target` of `room` with a new redaction event.
pub fn redact(world: *World, room: *Room, target: []const u8, sender: []const u8, reason: ?[]const u8, token: ?[]const u8, transaction_id: ?[]const u8) !*const Event {
    var content: Writer.Allocating = .init(world.gpa);
    defer content.deinit();
    try content.writer.writeAll("{\"redacts\":");
    try writeString(&content.writer, target);
    if (reason) |r| {
        try content.writer.writeAll(",\"reason\":");
        try writeString(&content.writer, r);
    }
    try content.writer.writeByte('}');
    const redaction = try world.addEvent(room, .{
        .type = "m.room.redaction",
        .sender = sender,
        .content = content.written(),
        .token = token,
        .transaction_id = transaction_id,
        .redacts = target,
    });
    const redaction_id = redaction.id;
    if (room.findEvent(target)) |i| {
        const e = &room.events.items[i];
        e.redacted_because = redaction_id;
        e.head, e.content = try world.renderHead(e.id, e.type, e.sender, e.state_key, world.ts_base + @as(i64, @intCast(e.pos)) * 1000, "{}", null);
    }
    return &room.events.items[room.events.items.len - 1];
}

/// Adds the newest event of `room` again under a new id and timestamp,
/// with its type, sender and content, as a hostile server may send an old
/// message again. Returns null when the room has no event, or its newest
/// is a state event or a redaction.
pub fn repeatEvent(world: *World, room: *Room) Allocator.Error!?*const Event {
    const newest = room.events.last() orelse return null;
    if (newest.state_key != null or std.mem.eql(u8, newest.type, "m.room.redaction")) return null;
    // A key outside a string has bare quotes, so the first ,"content": is
    // the event's own, and the last ,"origin_server_ts": ends the content.
    _, const rest = std.mem.cut(u8, newest.head, ",\"content\":").?;
    const content, _ = std.mem.cutLast(u8, rest, ",\"origin_server_ts\":").?;
    return try world.addEvent(room, .{ .type = newest.type, .sender = newest.sender, .content = content });
}

pub fn addReceipt(world: *World, room: *Room, user_id: []const u8, event_id: []const u8) Allocator.Error!void {
    world.stream += 1;
    try room.receipts.append(world.gpa, .{
        .pos = world.stream,
        .event_id = try world.dupe(event_id),
        .user_id = try world.dupe(user_id),
        .ts = world.ts_base + @as(i64, @intCast(world.stream)) * 1000,
    });
}

pub fn setTyping(world: *World, room: *Room, user_ids: []const []const u8) Allocator.Error!void {
    world.stream += 1;
    const list = try world.arena.allocator().alloc([]const u8, user_ids.len);
    for (list, user_ids) |*d, s| d.* = try world.dupe(s);
    room.typing = list;
    room.typing_pos = world.stream;
}

/// Adds `user_id` to the users typing in `room`, or takes them out, as
/// `PUT /rooms/{roomId}/typing/{userId}` asks. The fake keeps them typing
/// until they say they stopped, whatever the timeout.
pub fn setUserTyping(world: *World, room: *Room, user_id: []const u8, is_typing: bool) Allocator.Error!void {
    const arena = world.arena.allocator();
    var list: std.ArrayList([]const u8) = .empty;
    for (room.typing) |u| if (!std.mem.eql(u8, u, user_id)) try list.append(arena, u);
    if (is_typing) try list.append(arena, try world.dupe(user_id));
    world.stream += 1;
    room.typing = list.items;
    room.typing_pos = world.stream;
}

pub fn setUnread(world: *World, room: *Room, notifications: u32, highlights: u32) void {
    world.stream += 1;
    room.notification_count = notifications;
    room.highlight_count = highlights;
    room.unread_pos = world.stream;
}

/// Sets account data of `user_id`, global for a null room, in place of
/// what it held of the type, as a server keeps one of each.
pub fn setAccountData(world: *World, room: ?*Room, user_id: []const u8, event_type: []const u8, content: []const u8) Allocator.Error!void {
    world.stream += 1;
    const list = if (room) |r| &r.account_data else &world.account_data;
    for (list.items) |*a| {
        if (!std.mem.eql(u8, a.user_id, user_id) or !std.mem.eql(u8, a.type, event_type)) continue;
        a.pos = world.stream;
        a.content = try world.dupe(content);
        return;
    }
    const data: AccountData = .{
        .pos = world.stream,
        .user_id = try world.dupe(user_id),
        .type = try world.dupe(event_type),
        .content = try world.dupe(content),
    };
    try list.append(world.gpa, data);
}

/// The global account data of `user_id` of `event_type`, as JSON.
pub fn getAccountData(world: *const World, user_id: []const u8, event_type: []const u8) ?[]const u8 {
    for (world.account_data.items) |a| {
        if (std.mem.eql(u8, a.user_id, user_id) and std.mem.eql(u8, a.type, event_type)) return a.content;
    }
    return null;
}

pub fn addMedia(world: *World, id: []const u8, content_type: []const u8, bytes: []const u8) Allocator.Error!void {
    try world.media.append(world.gpa, .{ .id = try world.dupe(id), .content_type = try world.dupe(content_type), .bytes = try world.dupe(bytes) });
}

/// Keeps an uploaded file under a new id, which it returns.
pub fn uploadMedia(world: *World, content_type: []const u8, bytes: []const u8) Allocator.Error![]const u8 {
    world.upload_count += 1;
    var buffer: [32]u8 = undefined;
    const id = std.mem.print(&buffer, "upload{d}", .{world.upload_count}) catch unreachable;
    try world.addMedia(id, content_type, bytes);
    return world.media.items[world.media.items.len - 1].id;
}

/// A change of a push rule, as the push rules API makes one.
pub const PushRuleChange = union(enum) {
    /// Adds the rule, or replaces it, with `rule` holding its actions and
    /// its conditions or pattern, before or after the rule with the id
    /// given, or first among the user's rules.
    put: struct { rule: []const u8, before: ?[]const u8 = null, after: ?[]const u8 = null },
    delete,
    enabled: bool,
    /// The rule's actions, as a JSON array.
    actions: []const u8,
};

/// What `changePushRule` found.
pub const PushRuleResult = enum { changed, not_found, bad_rule };

/// Changes the push rule of `kind` with `rule_id` in the account data
/// `m.push_rules` of `user_id`, which the next sync sends. The user's rules
/// come before the server's of their kind, and `.m.rule.master` before
/// them all.
pub fn changePushRule(world: *World, user_id: []const u8, kind: []const u8, rule_id: []const u8, change: PushRuleChange) !PushRuleResult {
    var arena_state: std.heap.ArenaAllocator = .init(world.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Value = std.json.Value;
    var root = std.json.parseFromSliceLeaky(Value, arena, world.getAccountData(user_id, "m.push_rules") orelse "{}", .{}) catch return .bad_rule;
    if (root != .object) root = .{ .object = .empty };
    const global = blk: {
        const entry = try root.object.getOrPut(arena, "global");
        if (!entry.found_existing or entry.value_ptr.* != .object) entry.value_ptr.* = .{ .object = .empty };
        break :blk &entry.value_ptr.object;
    };
    const rules = blk: {
        const entry = try global.getOrPut(arena, kind);
        if (!entry.found_existing or entry.value_ptr.* != .array) entry.value_ptr.* = .{ .array = .empty };
        break :blk &entry.value_ptr.array;
    };
    const found: ?usize = for (rules.items, 0..) |rule, i| {
        if (rule != .object) continue;
        const id = rule.object.get("rule_id") orelse continue;
        if (id == .string and std.mem.eql(u8, id.string, rule_id)) break i;
    } else null;
    switch (change) {
        .put => |put| {
            var rule = std.json.parseFromSliceLeaky(Value, arena, put.rule, .{}) catch return .bad_rule;
            if (rule != .object) return .bad_rule;
            try rule.object.put(arena, "rule_id", .{ .string = rule_id });
            try rule.object.put(arena, "default", .{ .bool = false });
            try rule.object.put(arena, "enabled", .{ .bool = true });
            if (found) |i| _ = rules.orderedRemove(i);
            const place = if (put.before orelse put.after) |anchor| blk: {
                const at = for (rules.items, 0..) |r, i| {
                    const id = r.object.get("rule_id") orelse continue;
                    if (id == .string and std.mem.eql(u8, id.string, anchor)) break i;
                } else return .not_found;
                break :blk if (put.before != null) at else at + 1;
            } else blk: {
                var at: usize = 0;
                while (at < rules.items.len) : (at += 1) {
                    const id = rules.items[at].object.get("rule_id") orelse break;
                    if (id != .string or !std.mem.eql(u8, id.string, ".m.rule.master")) break;
                }
                break :blk at;
            };
            try rules.insert(arena, place, rule);
        },
        .delete => {
            const i = found orelse return .not_found;
            _ = rules.orderedRemove(i);
        },
        .enabled => |is_enabled| {
            const i = found orelse return .not_found;
            try rules.items[i].object.put(arena, "enabled", .{ .bool = is_enabled });
        },
        .actions => |actions| {
            const i = found orelse return .not_found;
            const value = std.json.parseFromSliceLeaky(Value, arena, actions, .{}) catch return .bad_rule;
            if (value != .array) return .bad_rule;
            try rules.items[i].object.put(arena, "actions", value);
        },
    }
    const content = try std.json.Stringify.valueAlloc(arena, root, .{});
    try world.setAccountData(null, user_id, "m.push_rules", content);
    return .changed;
}

pub fn findMedia(world: *const World, id: []const u8) ?Media {
    for (world.media.items) |m| if (std.mem.eql(u8, m.id, id)) return m;
    return null;
}

/// Finds the event that `token` sent with `transaction_id`, so that a
/// retried send returns it instead of a second event.
pub fn findTransaction(world: *const World, room: *const Room, token: []const u8, transaction_id: []const u8) ?*const Event {
    _ = world;
    for (room.events.items) |*e| {
        const t = e.token orelse continue;
        if (std.mem.eql(u8, t, token) and std.mem.eql(u8, e.transaction_id.?, transaction_id)) return e;
    }
    return null;
}

// End-to-end encryption.

pub fn findDevice(world: *const World, user_id: []const u8, device_id: []const u8) ?*Device {
    for (world.devices.items) |d| {
        if (std.mem.eql(u8, d.user_id, user_id) and std.mem.eql(u8, d.device_id, device_id)) return d;
    }
    return null;
}

/// The device `device_id` of `user_id`, added when it is new.
pub fn getDevice(world: *World, user_id: []const u8, device_id: []const u8) Allocator.Error!*Device {
    if (world.findDevice(user_id, device_id)) |d| return d;
    const gpa = world.gpa;
    try world.devices.ensureUnusedCapacity(gpa, 1);
    const d = try gpa.create(Device);
    d.* = .{ .user_id = try world.dupe(user_id), .device_id = try world.dupe(device_id) };
    world.devices.appendAssumeCapacity(d);
    return d;
}

/// Keeps the signed keys of `device`, and reports the change of its
/// user's device list when they are new.
pub fn setDeviceKeys(world: *World, device: *Device, keys: []const u8) Allocator.Error!void {
    if (device.keys) |old| if (std.mem.eql(u8, old, keys)) return;
    device.keys = try world.dupe(keys);
    world.stream += 1;
    try world.key_changes.append(world.gpa, .{ .pos = world.stream, .user_id = device.user_id });
}

/// Leaves the devices of `user_id` out of `/keys/query` from now on, until
/// `showKeys`, and returns how many.
pub fn hideKeys(world: *World, user_id: []const u8) usize {
    var count: usize = 0;
    for (world.devices.items) |d| {
        if (!std.mem.eql(u8, d.user_id, user_id)) continue;
        d.is_hidden = true;
        count += 1;
    }
    return count;
}

/// Puts the devices of `user_id` back in `/keys/query`, reports the change
/// of the user's device list, and returns how many came back.
pub fn showKeys(world: *World, user_id: []const u8) Allocator.Error!usize {
    var count: usize = 0;
    var owned: []const u8 = undefined;
    for (world.devices.items) |d| {
        if (!std.mem.eql(u8, d.user_id, user_id) or !d.is_hidden) continue;
        d.is_hidden = false;
        owned = d.user_id;
        count += 1;
    }
    if (count == 0) return 0;
    world.stream += 1;
    try world.key_changes.append(world.gpa, .{ .pos = world.stream, .user_id = owned });
    return count;
}

pub fn addOneTimeKey(world: *World, device: *Device, id: []const u8, json: []const u8) Allocator.Error!void {
    for (device.one_time_keys.items) |k| if (std.mem.eql(u8, k.id, id)) return;
    try device.one_time_keys.append(world.gpa, .{ .id = try world.dupe(id), .json = try world.dupe(json) });
}

pub fn setFallbackKey(world: *World, device: *Device, id: []const u8, json: []const u8) Allocator.Error!void {
    if (device.fallback_key) |old| if (std.mem.eql(u8, old.id, id)) return;
    device.fallback_key = .{ .id = try world.dupe(id), .json = try world.dupe(json) };
    device.is_fallback_used = false;
}

/// Hands out a one-time key of `device`, or its fallback key when it has
/// none left, as `/keys/claim` does.
pub fn claimKey(world: *World, device: *Device) ?OneTimeKey {
    _ = world;
    if (device.one_time_keys.pop()) |key| return key;
    const fallback = device.fallback_key orelse return null;
    device.is_fallback_used = true;
    return fallback;
}

/// Queues an event of `event_type` from `sender` for `device_id` of
/// `user_id`, or for every device of theirs when it is "*".
pub fn sendToDevice(world: *World, sender: []const u8, event_type: []const u8, user_id: []const u8, device_id: []const u8, content: []const u8) Allocator.Error!void {
    var w: Writer.Allocating = .init(world.arena.allocator());
    w.writer.writeAll("{\"type\":") catch return error.OutOfMemory;
    writeString(&w.writer, event_type) catch return error.OutOfMemory;
    w.writer.writeAll(",\"sender\":") catch return error.OutOfMemory;
    writeString(&w.writer, sender) catch return error.OutOfMemory;
    w.writer.writeAll(",\"content\":") catch return error.OutOfMemory;
    w.writer.writeAll(content) catch return error.OutOfMemory;
    w.writer.writeByte('}') catch return error.OutOfMemory;
    const json = w.written();
    const user = try world.dupe(user_id);
    const from = try world.dupe(sender);
    if (!std.mem.eql(u8, device_id, "*")) {
        return world.queueToDevice(.{ .pos = 0, .sender = from, .user_id = user, .device_id = try world.dupe(device_id), .json = json });
    }
    for (world.devices.items) |d| {
        if (!std.mem.eql(u8, d.user_id, user_id)) continue;
        try world.queueToDevice(.{ .pos = 0, .sender = from, .user_id = user, .device_id = d.device_id, .json = json });
    }
}

/// Puts `message` in the stream, or in `held_to_device` when its user's
/// messages are held.
fn queueToDevice(world: *World, message: ToDevice) Allocator.Error!void {
    if (world.held_user) |held| if (std.mem.eql(u8, held, message.user_id)) {
        return world.held_to_device.append(world.gpa, message);
    };
    world.stream += 1;
    var sent = message;
    sent.pos = world.stream;
    try world.to_device.append(world.gpa, sent);
}

/// Keeps the to-device messages sent to `user_id` from now on out of every
/// sync, until `releaseToDevice`.
pub fn holdToDevice(world: *World, user_id: []const u8) Allocator.Error!void {
    world.held_user = try world.dupe(user_id);
}

/// Puts the held to-device messages in the stream after everything sent
/// so far, holds no more, and returns how many there were.
pub fn releaseToDevice(world: *World) Allocator.Error!usize {
    world.held_user = null;
    const count = world.held_to_device.items.len;
    for (world.held_to_device.items) |m| try world.queueToDevice(m);
    world.held_to_device.clearRetainingCapacity();
    return count;
}

/// Sets the Megolm settings of `room` to give each session `msgs`
/// messages, with a new `m.room.encryption` from `sender`.
pub fn setRotation(world: *World, room: *Room, sender: []const u8, msgs: u32) Allocator.Error!void {
    var buffer: [128]u8 = undefined;
    const content = std.mem.print(&buffer, "{{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_ms\":604800000,\"rotation_period_msgs\":{d}}}", .{msgs}) catch unreachable;
    _ = try world.addEvent(room, .{ .type = "m.room.encryption", .sender = sender, .state_key = "", .content = content });
}

/// How many to-device messages `sender` has sent.
pub fn countToDevice(world: *const World, sender: []const u8) usize {
    return world.countToDeviceFor(sender, null);
}

/// How many to-device messages `sender` has sent to `user_id`, or to
/// anyone for null.
pub fn countToDeviceFor(world: *const World, sender: []const u8, user_id: ?[]const u8) usize {
    var count: usize = 0;
    for (world.to_device.items) |m| {
        if (!std.mem.eql(u8, m.sender, sender)) continue;
        if (user_id) |u| if (!std.mem.eql(u8, m.user_id, u)) continue;
        count += 1;
    }
    return count;
}

/// The Megolm session of the newest encrypted event of `room`, or null.
pub fn lastSessionId(room: *const Room) ?[]const u8 {
    const key = "\"session_id\":\"";
    var i = room.events.items.len;
    while (i > 0) {
        i -= 1;
        const e = &room.events.items[i];
        if (!std.mem.eql(u8, e.type, "m.room.encrypted")) continue;
        const start = (std.mem.find(u8, e.head, key) orelse continue) + key.len;
        const end = std.mem.findScalarPos(u8, e.head, start, '"') orelse continue;
        return e.head[start..end];
    }
    return null;
}

/// Records a `/sendToDevice` transaction, and returns whether it was done
/// before.
pub fn noteToDeviceTransaction(world: *World, token: []const u8, transaction_id: []const u8) Allocator.Error!bool {
    for (world.to_device_transactions.items) |t| {
        if (t.len == token.len + 1 + transaction_id.len and std.mem.startsWith(u8, t, token) and std.mem.endsWith(u8, t, transaction_id)) return true;
    }
    try world.to_device_transactions.append(world.gpa, try world.print("{s} {s}", .{ token, transaction_id }));
    return false;
}

/// The room that `alias` names, or null.
pub fn findAlias(world: *const World, alias: []const u8) ?*Room {
    for (world.aliases.items) |a| if (std.mem.eql(u8, a.alias, alias)) return a.room;
    return null;
}

/// Whether `a` and `b` are both joined to some room.
pub fn shareRoom(world: *const World, a: []const u8, b: []const u8) bool {
    for (world.rooms.items) |room| {
        const ma = room.membershipOf(a) orelse continue;
        const mb = room.membershipOf(b) orelse continue;
        if (std.mem.eql(u8, ma, "join") and std.mem.eql(u8, mb, "join")) return true;
    }
    return false;
}

fn hasDeviceNews(world: *const World, session: Session, since: u64) bool {
    for (world.to_device.items) |m| {
        if (m.pos > since and std.mem.eql(u8, m.user_id, session.user_id) and std.mem.eql(u8, m.device_id, session.device_id)) return true;
    }
    for (world.key_changes.items) |c| {
        if (c.pos > since and world.shareRoom(c.user_id, session.user_id)) return true;
    }
    return false;
}

/// Writes the parts of a sync for end-to-end encryption: the to-device
/// messages, the users whose devices changed or who no longer share a room,
/// and how many keys the device has left on the server.
fn writeDeviceParts(world: *const World, w: *Writer, request: SyncRequest, scratch: *std.ArrayList([]const u8)) !void {
    const session = request.session;
    const since = request.since orelse 0;
    try w.writeAll("\"to_device\":{\"events\":[");
    var first = true;
    for (world.to_device.items) |m| {
        if (m.pos <= since or !std.mem.eql(u8, m.user_id, session.user_id) or !std.mem.eql(u8, m.device_id, session.device_id)) continue;
        if (!first) try w.writeByte(',');
        first = false;
        try w.writeAll(m.json);
    }
    try w.writeAll("]},\"device_lists\":{\"changed\":[");
    scratch.clearRetainingCapacity();
    if (request.since != null) {
        for (world.key_changes.items) |c| {
            if (c.pos <= since or !world.shareRoom(c.user_id, session.user_id)) continue;
            try appendOnce(world.gpa, scratch, c.user_id);
        }
        // A user who joins a room shared with this one has devices that
        // are new to it.
        for (world.rooms.items) |room| {
            const own = room.membershipOf(session.user_id) orelse continue;
            if (!std.mem.eql(u8, own, "join")) continue;
            for (room.state.items) |i| {
                const e = &room.events.items[i];
                if (e.pos <= since or !std.mem.eql(u8, e.type, "m.room.member")) continue;
                if (std.mem.eql(u8, room.membershipOf(e.state_key.?).?, "join")) try appendOnce(world.gpa, scratch, e.state_key.?);
            }
        }
    }
    for (scratch.items, 0..) |user_id, i| {
        if (i != 0) try w.writeByte(',');
        try writeString(w, user_id);
    }
    try w.writeAll("],\"left\":[");
    scratch.clearRetainingCapacity();
    if (request.since != null) for (world.rooms.items) |room| {
        const own = room.membershipOf(session.user_id) orelse continue;
        if (!std.mem.eql(u8, own, "join")) continue;
        for (room.state.items) |i| {
            const e = &room.events.items[i];
            if (e.pos <= since or !std.mem.eql(u8, e.type, "m.room.member")) continue;
            const user_id = e.state_key.?;
            if (std.mem.eql(u8, room.membershipOf(user_id).?, "join") or world.shareRoom(user_id, session.user_id)) continue;
            try appendOnce(world.gpa, scratch, user_id);
        }
    };
    for (scratch.items, 0..) |user_id, i| {
        if (i != 0) try w.writeByte(',');
        try writeString(w, user_id);
    }
    const device = world.findDevice(session.user_id, session.device_id);
    const count = if (device) |d| d.one_time_keys.items.len else 0;
    try w.print("]}},\"device_one_time_keys_count\":{{\"signed_curve25519\":{d}}},\"device_unused_fallback_key_types\":[", .{count});
    if (device) |d| if (d.fallback_key != null and !d.is_fallback_used) try w.writeAll("\"signed_curve25519\"");
    try w.writeAll("],");
}

fn appendOnce(gpa: Allocator, list: *std.ArrayList([]const u8), s: []const u8) Allocator.Error!void {
    for (list.items) |item| if (std.mem.eql(u8, item, s)) return;
    try list.append(gpa, s);
}

// Responses.

/// Writes an event as a response carries it. `token` is the session asking,
/// which sees the transaction id of the events it sent.
pub fn writeEvent(w: *Writer, e: *const Event, token: ?[]const u8, room_id: ?[]const u8) Writer.Error!void {
    try w.writeAll(e.head);
    if (room_id) |id| {
        try w.writeAll(",\"room_id\":");
        try writeString(w, id);
    }
    const own = if (e.token) |t| if (token) |asking| std.mem.eql(u8, t, asking) else false else false;
    if (own or e.redacted_because != null or e.prev.len != 0) {
        try w.writeAll(",\"unsigned\":{");
        var first = true;
        if (own) {
            try w.writeAll("\"transaction_id\":");
            try writeString(w, e.transaction_id.?);
            first = false;
        }
        if (e.redacted_because) |r| {
            if (!first) try w.writeByte(',');
            try w.writeAll("\"redacted_because\":{\"event_id\":");
            try writeString(w, r);
            try w.writeAll(",\"type\":\"m.room.redaction\"}");
            first = false;
        }
        if (e.prev.len != 0) {
            if (!first) try w.writeByte(',');
            try w.writeAll(e.prev);
        }
        try w.writeByte('}');
    }
    try w.writeByte('}');
}

/// Writes `e` as the stripped state of an invite: its type, state key,
/// sender and content, as Synapse writes the room's state beside the
/// invite.
fn writeStripped(w: *Writer, e: *const Event) Writer.Error!void {
    try w.writeAll("{\"type\":");
    try writeString(w, e.type);
    try w.writeAll(",\"state_key\":");
    try writeString(w, e.state_key.?);
    try w.writeAll(",\"sender\":");
    try writeString(w, e.sender);
    try w.writeAll(",\"content\":");
    try w.writeAll(e.content);
    try w.writeByte('}');
}

/// What a sync request asks for.
pub const SyncRequest = struct {
    session: Session,
    since: ?u64,
    timeline_limit: u32 = 10,
    lazy_load_members: bool = false,
    /// Whether the filter lets any room through.
    has_rooms: bool = true,
};

/// Whether a sync from `since` has anything to say to `session`.
pub fn hasNews(world: *const World, session: Session, since: u64) bool {
    if (world.stream <= since) return false;
    const user_id = session.user_id;
    if (world.hasDeviceNews(session, since)) return true;
    for (world.account_data.items) |a| if (a.pos > since and std.mem.eql(u8, a.user_id, user_id)) return true;
    for (world.rooms.items) |room| {
        const membership = room.membershipOf(user_id) orelse continue;
        if (!std.mem.eql(u8, membership, "join") and !std.mem.eql(u8, membership, "invite")) {
            // A room the user left reports the leave once, in the first
            // sync after it, even when the user forgot the room since, as
            // Synapse does.
            const e = room.getState("m.room.member", user_id).?;
            if (e.pos > since) return true;
            continue;
        }
        if (room.events.items.len != 0 and room.events.items[room.events.items.len - 1].pos > since) return true;
        if (room.typing_pos > since or room.unread_pos > since) return true;
        for (room.receipts.items) |r| if (r.pos > since) return true;
        for (room.account_data.items) |a| if (a.pos > since and std.mem.eql(u8, a.user_id, user_id)) return true;
    }
    return false;
}

/// Writes the response of a sync.
pub fn writeSync(world: *const World, w: *Writer, request: SyncRequest, scratch: *std.ArrayList([]const u8)) !void {
    const user_id = request.session.user_id;
    const since = request.since orelse 0;
    const is_initial = request.since == null;
    // The account data and the to-device messages come before the rooms,
    // as Synapse writes them, so that the push rules and a room key reach
    // a client before the events they apply to.
    try w.print("{{\"next_batch\":\"s{d}\",\"account_data\":{{\"events\":[", .{world.stream});
    var first_data = true;
    for (world.account_data.items) |a| {
        if (a.pos <= since or !std.mem.eql(u8, a.user_id, user_id)) continue;
        if (!first_data) try w.writeByte(',');
        first_data = false;
        try writeAccountData(w, a);
    }
    try w.writeAll("]},");
    try world.writeDeviceParts(w, request, scratch);
    try w.writeAll("\"rooms\":{\"join\":{");
    var first_room = true;
    if (request.has_rooms) for (world.rooms.items) |room| {
        const membership = room.membershipOf(user_id) orelse continue;
        if (!std.mem.eql(u8, membership, "join")) continue;
        if (!is_initial and !roomHasNews(room, user_id, since)) continue;
        if (!first_room) try w.writeByte(',');
        first_room = false;
        try writeString(w, room.id);
        try w.writeByte(':');
        try world.writeJoinedRoom(w, room, request, scratch);
    };
    try w.writeAll("},\"invite\":{");
    first_room = true;
    for (world.rooms.items) |room| {
        const membership = room.membershipOf(user_id) orelse continue;
        if (!std.mem.eql(u8, membership, "invite")) continue;
        const member = room.getState("m.room.member", user_id).?;
        if (!is_initial and member.pos <= since) continue;
        if (!first_room) try w.writeByte(',');
        first_room = false;
        try writeString(w, room.id);
        try w.writeAll(":{\"invite_state\":{\"events\":[");
        var first = true;
        for (room.state.items) |i| {
            const e = &room.events.items[i];
            const wanted = std.mem.eql(u8, e.type, "m.room.name") or std.mem.eql(u8, e.type, "m.room.avatar") or
                std.mem.eql(u8, e.type, "m.room.create") or std.mem.eql(u8, e.type, "m.room.join_rules") or
                std.mem.eql(u8, e.type, "m.room.encryption") or std.mem.eql(u8, e.type, "m.room.canonical_alias") or
                (std.mem.eql(u8, e.type, "m.room.member") and std.mem.eql(u8, e.state_key.?, user_id));
            if (!wanted) continue;
            if (!first) try w.writeByte(',');
            first = false;
            // The invite itself comes whole, and the rest stripped.
            if (e == member) try writeEvent(w, e, null, null) else try writeStripped(w, e);
        }
        try w.writeAll("]}}");
    }
    try w.writeAll("},\"leave\":{");
    first_room = true;
    if (!is_initial) for (world.rooms.items) |room| {
        const membership = room.membershipOf(user_id) orelse continue;
        if (std.mem.eql(u8, membership, "join") or std.mem.eql(u8, membership, "invite")) continue;
        const member = room.getState("m.room.member", user_id).?;
        if (member.pos <= since) continue;
        if (!first_room) try w.writeByte(',');
        first_room = false;
        try writeString(w, room.id);
        try w.writeAll(":{\"timeline\":{\"events\":[");
        try writeEvent(w, member, request.session.token, null);
        try w.writeAll("],\"limited\":false}}");
    };
    try w.writeAll("}}}");
}

fn roomHasNews(room: *const Room, user_id: []const u8, since: u64) bool {
    if (room.events.items.len != 0 and room.events.items[room.events.items.len - 1].pos > since) return true;
    if (room.typing_pos > since or room.unread_pos > since) return true;
    for (room.receipts.items) |r| if (r.pos > since) return true;
    for (room.account_data.items) |a| if (a.pos > since and std.mem.eql(u8, a.user_id, user_id)) return true;
    return false;
}

fn writeAccountData(w: *Writer, a: AccountData) Writer.Error!void {
    try w.writeAll("{\"type\":");
    try writeString(w, a.type);
    try w.writeAll(",\"content\":");
    try w.writeAll(a.content);
    try w.writeByte('}');
}

fn writeJoinedRoom(world: *const World, w: *Writer, room: *const Room, request: SyncRequest, scratch: *std.ArrayList([]const u8)) !void {
    const user_id = request.session.user_id;
    // A room the user joined since the last sync comes whole, its state and
    // its latest events, as in a first sync and as Synapse sends it.
    const is_initial = if (request.since) |since| room.getState("m.room.member", user_id).?.pos > since else true;
    const since = if (is_initial) 0 else request.since.?;
    const events = room.events.items;
    // The new events, and the window of them that the timeline carries.
    var new_start: usize = events.len;
    while (new_start > 0 and events[new_start - 1].pos > since) new_start -= 1;
    const window_start = @max(new_start, events.len -| request.timeline_limit);
    const is_limited = window_start > new_start or (is_initial and window_start > 0);
    const window = events[window_start..];

    try w.writeAll("{");
    const has_new_members = for (events[new_start..]) |e| {
        if (std.mem.eql(u8, e.type, "m.room.member")) break true;
    } else false;
    if (is_initial or has_new_members) {
        // The summary: who names the room, and how many are in it, in the
        // first sync and whenever the members change, as Synapse sends it.
        var joined: u32 = 0;
        var invited: u32 = 0;
        scratch.clearRetainingCapacity();
        for (room.state.items) |i| {
            const e = &events[i];
            if (!std.mem.eql(u8, e.type, "m.room.member")) continue;
            const key = e.state_key.?;
            if (std.mem.find(u8, e.head, "\"membership\":\"join\"") != null) {
                joined += 1;
                if (!std.mem.eql(u8, key, user_id) and scratch.items.len < 5) try scratch.append(world.gpa, key);
            } else if (std.mem.find(u8, e.head, "\"membership\":\"invite\"") != null) invited += 1;
        }
        try w.writeAll("\"summary\":{\"m.heroes\":[");
        // Only rooms with no name have heroes.
        if (room.getState("m.room.name", "") == null) for (scratch.items, 0..) |hero, i| {
            if (i != 0) try w.writeByte(',');
            try writeString(w, hero);
        };
        try w.print("],\"m.joined_member_count\":{d},\"m.invited_member_count\":{d}}},", .{ joined, invited });
    }

    // The state before the window: all of it on an initial sync, and on a
    // limited incremental one what changed in the gap.
    try w.writeAll("\"state\":{\"events\":[");
    var first = true;
    if (is_initial or is_limited) for (room.state.items) |i| {
        const e = &events[i];
        if (i >= window_start) continue;
        if (!is_initial and e.pos <= since) continue;
        if (request.lazy_load_members and std.mem.eql(u8, e.type, "m.room.member")) {
            const key = e.state_key.?;
            if (!std.mem.eql(u8, key, user_id) and !sentIn(window, key)) continue;
        }
        if (!first) try w.writeByte(',');
        first = false;
        try writeEvent(w, e, request.session.token, null);
    };
    try w.writeAll("]},\"timeline\":{\"events\":[");
    for (window, 0..) |*e, i| {
        if (i != 0) try w.writeByte(',');
        try writeEvent(w, e, request.session.token, null);
    }
    const prev_pos = if (window.len != 0) window[0].pos else world.stream + 1;
    try w.print("],\"limited\":{},\"prev_batch\":\"t{d}\"}},", .{ is_limited, prev_pos });

    try w.writeAll("\"ephemeral\":{\"events\":[");
    first = true;
    var has_receipts = false;
    for (room.receipts.items) |r| if (r.pos > since) {
        has_receipts = true;
        break;
    };
    if (has_receipts) {
        first = false;
        // Each user's newest receipt, as one m.receipt event.
        try w.writeAll("{\"type\":\"m.receipt\",\"content\":{");
        var first_receipt = true;
        for (room.receipts.items, 0..) |r, i| {
            if (r.pos <= since) continue;
            var is_newest = true;
            for (room.receipts.items[i + 1 ..]) |later| if (std.mem.eql(u8, later.user_id, r.user_id)) {
                is_newest = false;
                break;
            };
            if (!is_newest) continue;
            if (!first_receipt) try w.writeByte(',');
            first_receipt = false;
            try writeString(w, r.event_id);
            try w.writeAll(":{\"m.read\":{");
            try writeString(w, r.user_id);
            try w.print(":{{\"ts\":{d}}}}}}}", .{r.ts});
        }
        try w.writeAll("}}");
    }
    if (room.typing_pos > since or (is_initial and room.typing.len != 0)) {
        if (!first) try w.writeByte(',');
        try w.writeAll("{\"type\":\"m.typing\",\"content\":{\"user_ids\":[");
        for (room.typing, 0..) |u, i| {
            if (i != 0) try w.writeByte(',');
            try writeString(w, u);
        }
        try w.writeAll("]}}");
    }
    try w.writeAll("]},\"account_data\":{\"events\":[");
    first = true;
    for (room.account_data.items) |a| {
        if (a.pos <= since or !std.mem.eql(u8, a.user_id, user_id)) continue;
        if (!first) try w.writeByte(',');
        first = false;
        try writeAccountData(w, a);
    }
    try w.print("]}},\"unread_notifications\":{{\"notification_count\":{d},\"highlight_count\":{d}}}}}", .{ room.notification_count, room.highlight_count });
}

fn sentIn(events: []const Event, user_id: []const u8) bool {
    for (events) |e| if (std.mem.eql(u8, e.sender, user_id)) return true;
    return false;
}

/// Writes the response of `/messages` going back from the position `from`.
pub fn writeMessages(world: *const World, w: *Writer, room: *const Room, from: u64, limit: u32, lazy_load_members: bool, token: []const u8) !void {
    _ = world;
    const events = room.events.items;
    var end = events.len;
    while (end > 0 and events[end - 1].pos >= from) end -= 1;
    const start = end -| limit;
    try w.print("{{\"start\":\"t{d}\",\"chunk\":[", .{from});
    var i = end;
    while (i > start) {
        i -= 1;
        if (i + 1 != end) try w.writeByte(',');
        try writeEvent(w, &events[i], token, room.id);
    }
    try w.writeAll("],\"state\":[");
    if (lazy_load_members) {
        var first = true;
        for (room.state.items) |s| {
            const e = &events[s];
            if (!std.mem.eql(u8, e.type, "m.room.member")) continue;
            if (!sentIn(events[start..end], e.state_key.?)) continue;
            if (!first) try w.writeByte(',');
            first = false;
            try writeEvent(w, e, null, room.id);
        }
    }
    try w.writeByte(']');
    if (start > 0) try w.print(",\"end\":\"t{d}\"", .{events[start].pos});
    try w.writeByte('}');
}

// Fixtures.

/// The content of a member event of `user_id` with `membership`, which
/// carries their profile: that of the world's user, or their localpart
/// for a user the world does not know.
fn memberContent(world: *World, membership: []const u8, user_id: []const u8) Allocator.Error![]const u8 {
    var content: Writer.Allocating = .init(world.arena.allocator());
    const w = &content.writer;
    const user = world.findUser(user_id);
    const display_name = if (user) |u| u.display_name else user_id[1..std.mem.findScalar(u8, user_id, ':').?];
    w.print("{{\"membership\":\"{s}\"", .{membership}) catch return error.OutOfMemory;
    if (display_name) |n| {
        w.writeAll(",\"displayname\":") catch return error.OutOfMemory;
        writeString(w, n) catch return error.OutOfMemory;
    }
    if (if (user) |u| u.avatar_url else null) |url| {
        w.writeAll(",\"avatar_url\":") catch return error.OutOfMemory;
        writeString(w, url) catch return error.OutOfMemory;
    }
    w.writeByte('}') catch return error.OutOfMemory;
    return content.written();
}

/// Creates a room with the usual first state events, created by `creator`.
pub fn createRoom(world: *World, local: []const u8, creator: []const u8) Allocator.Error!*Room {
    const room = try world.addRoom(local);
    _ = try world.addEvent(room, .{ .type = "m.room.create", .sender = creator, .state_key = "", .content = try world.print("{{\"room_version\":\"11\",\"creator\":\"{s}\"}}", .{creator}) });
    _ = try world.addEvent(room, .{ .type = "m.room.member", .sender = creator, .state_key = creator, .content = try world.memberContent("join", creator) });
    _ = try world.addEvent(room, .{ .type = "m.room.power_levels", .sender = creator, .state_key = "", .content = try world.print("{{\"users\":{{\"{s}\":100}},\"users_default\":0,\"events_default\":0,\"state_default\":50}}", .{creator}) });
    _ = try world.addEvent(room, .{ .type = "m.room.join_rules", .sender = creator, .state_key = "", .content = "{\"join_rule\":\"invite\"}" });
    _ = try world.addEvent(room, .{ .type = "m.room.history_visibility", .sender = creator, .state_key = "", .content = "{\"history_visibility\":\"shared\"}" });
    return room;
}

pub fn join(world: *World, room: *Room, user_id: []const u8) Allocator.Error!void {
    _ = try world.addEvent(room, .{ .type = "m.room.member", .sender = user_id, .state_key = user_id, .content = try world.memberContent("join", user_id) });
}

pub fn invite(world: *World, room: *Room, sender: []const u8, user_id: []const u8) Allocator.Error!void {
    return world.inviteWith(room, sender, user_id, .{});
}

/// What an invite says beyond who sent it to whom.
pub const InviteOptions = struct {
    reason: ?[]const u8 = null,
    /// Whether the room is a direct chat with the sender, as `/createRoom`
    /// with `is_direct` marks its invites.
    is_direct: bool = false,
};

pub fn inviteWith(world: *World, room: *Room, sender: []const u8, user_id: []const u8, options: InviteOptions) Allocator.Error!void {
    const local = user_id[1..std.mem.findScalar(u8, user_id, ':').?];
    var content: Writer.Allocating = .init(world.gpa);
    defer content.deinit();
    const w = &content.writer;
    w.print("{{\"membership\":\"invite\",\"displayname\":\"{s}\"", .{local}) catch return error.OutOfMemory;
    if (options.is_direct) w.writeAll(",\"is_direct\":true") catch return error.OutOfMemory;
    if (options.reason) |r| {
        w.writeAll(",\"reason\":") catch return error.OutOfMemory;
        writeString(w, r) catch return error.OutOfMemory;
    }
    w.writeByte('}') catch return error.OutOfMemory;
    _ = try world.addEvent(room, .{ .type = "m.room.member", .sender = sender, .state_key = user_id, .content = content.written() });
}

/// Ends `user_id`'s membership of `room`: a leave, or the decline of an
/// invite, with an optional reason.
pub fn leave(world: *World, room: *Room, user_id: []const u8, reason: ?[]const u8) Allocator.Error!void {
    return world.endMembership(room, user_id, user_id, "leave", reason);
}

/// What `/kick`, `/ban` and `/unban` do to a user.
pub const Sanction = enum { kick, ban, unban };

/// Records that `sender` kicked, banned or unbanned `user_id`, with an
/// optional reason, in a member event that carries no profile, as Synapse
/// writes it. `Room.allowsSanction` tells whether the sender may.
pub fn sanction(world: *World, room: *Room, sender: []const u8, user_id: []const u8, action: Sanction, reason: ?[]const u8) Allocator.Error!void {
    return world.endMembership(room, sender, user_id, if (action == .ban) "ban" else "leave", reason);
}

fn endMembership(world: *World, room: *Room, sender: []const u8, user_id: []const u8, membership: []const u8, reason: ?[]const u8) Allocator.Error!void {
    var content: Writer.Allocating = .init(world.gpa);
    defer content.deinit();
    const w = &content.writer;
    w.print("{{\"membership\":\"{s}\"", .{membership}) catch return error.OutOfMemory;
    if (reason) |r| {
        w.writeAll(",\"reason\":") catch return error.OutOfMemory;
        writeString(w, r) catch return error.OutOfMemory;
    }
    w.writeByte('}') catch return error.OutOfMemory;
    _ = try world.addEvent(room, .{ .type = "m.room.member", .sender = sender, .state_key = user_id, .content = content.written() });
}

/// What `POST /createRoom` asks for, as the homeserver read it.
pub const CreateOptions = struct {
    preset: Preset = .private_chat,
    name: ?[]const u8 = null,
    topic: ?[]const u8 = null,
    invite: []const []const u8 = &.{},
    is_direct: bool = false,
    /// The whole alias, such as `#den:fake.local`.
    alias: ?[]const u8 = null,
    room_version: []const u8 = "11",
    /// State events after the preset's, as JSON objects of `type`,
    /// `state_key` and `content`.
    initial_state: []const StateEvent = &.{},

    pub const Preset = enum { private_chat, trusted_private_chat, public_chat };
    pub const StateEvent = struct { type: []const u8, state_key: []const u8, content: []const u8 };
};

/// Makes a room as `/createRoom` does, in the specification's order: the
/// creation, the creator's join, the power levels, the alias, the preset's
/// rules, `initial_state`, the name and topic, and the invites. A
/// `trusted_private_chat` of room version 12 makes the invitees creators.
/// Power levels in `initial_state` replace the usual ones, as in Synapse.
/// The caller checks that the alias is free.
pub fn createRoomAs(world: *World, creator: []const u8, options: CreateOptions) Allocator.Error!*Room {
    world.created_count += 1;
    var local: [32]u8 = undefined;
    const room = try world.addRoom(std.mem.print(&local, "made{d}", .{world.created_count}) catch unreachable);
    const arena = world.arena.allocator();
    const has_privileged_creators = std.mem.eql(u8, options.room_version, "12");
    const trusts_invitees = options.preset == .trusted_private_chat;
    var create: Writer.Allocating = .init(arena);
    create.writer.print("{{\"room_version\":\"{s}\"", .{options.room_version}) catch return error.OutOfMemory;
    if (!has_privileged_creators) {
        create.writer.print(",\"creator\":\"{s}\"", .{creator}) catch return error.OutOfMemory;
    } else if (trusts_invitees and options.invite.len != 0) {
        create.writer.writeAll(",\"additional_creators\":[") catch return error.OutOfMemory;
        for (options.invite, 0..) |u, i| create.writer.print("{s}\"{s}\"", .{ if (i == 0) "" else ",", u }) catch return error.OutOfMemory;
        create.writer.writeByte(']') catch return error.OutOfMemory;
    }
    create.writer.writeByte('}') catch return error.OutOfMemory;
    _ = try world.addEvent(room, .{ .type = "m.room.create", .sender = creator, .state_key = "", .content = create.written() });
    _ = try world.addEvent(room, .{ .type = "m.room.member", .sender = creator, .state_key = creator, .content = try world.memberContent("join", creator) });
    const has_own_levels = for (options.initial_state) |e| {
        if (std.mem.eql(u8, e.type, "m.room.power_levels") and e.state_key.len == 0) break true;
    } else false;
    if (!has_own_levels) {
        var levels: Writer.Allocating = .init(arena);
        const w = &levels.writer;
        if (has_privileged_creators) {
            // A creator may not be named, and the upgrade of the room
            // needs more than the other state, as Synapse sets it.
            w.writeAll("{\"users\":{}") catch return error.OutOfMemory;
            w.writeAll(",\"events\":{\"m.room.tombstone\":150}") catch return error.OutOfMemory;
        } else {
            w.print("{{\"users\":{{\"{s}\":100", .{creator}) catch return error.OutOfMemory;
            if (trusts_invitees) for (options.invite) |u| {
                w.print(",\"{s}\":100", .{u}) catch return error.OutOfMemory;
            };
            w.writeByte('}') catch return error.OutOfMemory;
        }
        w.writeAll(",\"users_default\":0,\"events_default\":0,\"state_default\":50,\"invite\":0}") catch return error.OutOfMemory;
        _ = try world.addEvent(room, .{ .type = "m.room.power_levels", .sender = creator, .state_key = "", .content = levels.written() });
    }
    if (options.alias) |alias| {
        const copy = try world.dupe(alias);
        try world.aliases.append(world.gpa, .{ .alias = copy, .room = room });
        _ = try world.addEvent(room, .{ .type = "m.room.canonical_alias", .sender = creator, .state_key = "", .content = try world.print("{{\"alias\":\"{s}\"}}", .{copy}) });
    }
    const is_public = options.preset == .public_chat;
    _ = try world.addEvent(room, .{ .type = "m.room.join_rules", .sender = creator, .state_key = "", .content = if (is_public) "{\"join_rule\":\"public\"}" else "{\"join_rule\":\"invite\"}" });
    _ = try world.addEvent(room, .{ .type = "m.room.history_visibility", .sender = creator, .state_key = "", .content = "{\"history_visibility\":\"shared\"}" });
    _ = try world.addEvent(room, .{ .type = "m.room.guest_access", .sender = creator, .state_key = "", .content = if (is_public) "{\"guest_access\":\"forbidden\"}" else "{\"guest_access\":\"can_join\"}" });
    for (options.initial_state) |e| _ = try world.addEvent(room, .{ .type = e.type, .sender = creator, .state_key = e.state_key, .content = e.content });
    if (options.name) |name| {
        var content: Writer.Allocating = .init(arena);
        content.writer.writeAll("{\"name\":") catch return error.OutOfMemory;
        writeString(&content.writer, name) catch return error.OutOfMemory;
        content.writer.writeByte('}') catch return error.OutOfMemory;
        _ = try world.addEvent(room, .{ .type = "m.room.name", .sender = creator, .state_key = "", .content = content.written() });
    }
    if (options.topic) |topic| {
        var content: Writer.Allocating = .init(arena);
        content.writer.writeAll("{\"topic\":") catch return error.OutOfMemory;
        writeString(&content.writer, topic) catch return error.OutOfMemory;
        content.writer.writeByte('}') catch return error.OutOfMemory;
        _ = try world.addEvent(room, .{ .type = "m.room.topic", .sender = creator, .state_key = "", .content = content.written() });
    }
    for (options.invite) |u| try world.inviteWith(room, creator, u, .{ .is_direct = options.is_direct });
    return room;
}

/// Whether the world has a user with `user_id`.
pub fn hasUser(world: *const World, user_id: []const u8) bool {
    for (world.users.items) |u| if (std.mem.eql(u8, u.id, user_id)) return true;
    return false;
}

pub fn say(world: *World, room: *Room, sender: []const u8, body: []const u8) Allocator.Error!*const Event {
    var content: Writer.Allocating = .init(world.gpa);
    defer content.deinit();
    content.writer.writeAll("{\"msgtype\":\"m.text\",\"body\":") catch return error.OutOfMemory;
    writeString(&content.writer, body) catch return error.OutOfMemory;
    content.writer.writeByte('}') catch return error.OutOfMemory;
    return world.addEvent(room, .{ .type = "m.room.message", .sender = sender, .content = content.written() });
}

/// The world the tests use: alice, whose password is "wonderland", in a
/// named room with a topic and an avatar, an encrypted room and a direct
/// chat with bob, and invited to a fourth room. The garden has 60 messages,
/// more than one sync's timeline holds, receipts and alice's unread count.
pub fn initSmall(gpa: Allocator) Allocator.Error!World {
    var world: World = .init(gpa);
    errdefer world.deinit();
    const alice = try world.addUser("alice", "wonderland");
    const bob = try world.addUser("bob", "builder");
    const carol = try world.addUser("carol", "singer");

    const garden = try world.createRoom("garden", alice);
    _ = try world.addEvent(garden, .{ .type = "m.room.name", .sender = alice, .state_key = "", .content = "{\"name\":\"The Garden\"}" });
    _ = try world.addEvent(garden, .{ .type = "m.room.topic", .sender = alice, .state_key = "", .content = "{\"topic\":\"Flowers and \\\"weeds\\\"\"}" });
    _ = try world.addEvent(garden, .{ .type = "m.room.avatar", .sender = alice, .state_key = "", .content = "{\"url\":\"mxc://fake.local/rose\"}" });
    try world.join(garden, bob);
    try world.join(garden, carol);
    var buffer: [64]u8 = undefined;
    for (0..60) |i| {
        const sender = if (i % 3 == 0) bob else if (i % 3 == 1) carol else alice;
        _ = try world.say(garden, sender, std.mem.print(&buffer, "garden message {d}", .{i}) catch unreachable);
    }
    const last = garden.events.items[garden.events.items.len - 1].id;
    try world.addReceipt(garden, bob, last);
    world.setUnread(garden, 4, 1);
    try world.setAccountData(garden, alice, "m.fully_read", try world.print("{{\"event_id\":\"{s}\"}}", .{last}));
    try world.setTyping(garden, &.{carol});

    const vault = try world.createRoom("vault", alice);
    _ = try world.addEvent(vault, .{ .type = "m.room.name", .sender = alice, .state_key = "", .content = "{\"name\":\"Vault\"}" });
    _ = try world.addEvent(vault, .{ .type = "m.room.encryption", .sender = alice, .state_key = "", .content = "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}" });
    try world.join(vault, bob);
    _ = try world.addEvent(vault, .{ .type = "m.room.encrypted", .sender = bob, .content = "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"ciphertext\":\"AwgAEnACgAkLmt6qF84IK++J7UDH2Za1YVchHyprqTqsg\",\"device_id\":\"BOBDEVICE\",\"sender_key\":\"Sz0GvLtv2LsZ8vVR2qPgFxl3+8XpXZR6XFC7nuaJ4n0\",\"session_id\":\"X3lUlvLELLYxeTx4yOVu6UDpasGEVO0Jbu+QFnm0cKQ\"}" });

    const chat = try world.createRoom("chat", bob);
    try world.join(chat, alice);
    _ = try world.say(chat, bob, "hi alice");

    const party = try world.createRoom("party", carol);
    _ = try world.addEvent(party, .{ .type = "m.room.name", .sender = carol, .state_key = "", .content = "{\"name\":\"Party\"}" });
    try world.invite(party, carol, alice);

    try world.setAccountData(null, alice, "m.direct", try world.print("{{\"{s}\":[\"{s}\"]}}", .{ bob, chat.id }));
    try world.addMedia("rose", "image/png", "\x89PNG\r\n\x1a\nrose pixels");
    try world.addMedia("rose-thumbnail", "image/png", "\x89PNG\r\n\x1a\nsmall rose");
    return world;
}

/// The sizes of the benchmark's world.
pub const BenchOptions = struct {
    rooms: u32 = 500,
    /// Messages in every room after its state.
    messages: u32 = 150,
    /// Messages in the first room, which is paged back.
    deep_messages: u32 = 1200,
    members: u32 = 20,
    seed: u64 = 0x6d61747269780a,
};

const words = [_][]const u8{
    "the",  "garden",  "is",    "quiet",    "tonight", "and",    "we",    "should", "meet",    "at",
    "noon", "maybe",   "bring", "coffee",   "build",   "fails",  "on",    "master", "again",   "fixed",
    "it",   "with",    "a",     "patch",    "review",  "please", "looks", "good",   "to",      "me",
    "ship", "release", "notes", "tomorrow", "lunch",   "anyone", "rain",  "sun",    "weekend", "plans",
    "zig",  "matrix",  "rooms", "sync",     "faster",  "than",   "rust",  "really", "nice",    "work",
};

fn sentence(world: *World, random: std.Random, w: *Writer) !void {
    _ = world;
    const n = 4 + random.uintLessThan(u32, 24);
    for (0..n) |i| {
        if (i != 0) try w.writeByte(' ');
        try w.writeAll(words[random.uintLessThan(usize, words.len)]);
    }
}

/// The world of the benchmark: `rooms` rooms of `members` members each,
/// a tenth of them encrypted, with a name, a topic and an avatar on some,
/// and `messages` events after their state, of which most are text and the
/// rest replies, reactions, edits and images. Its user is alice, whose
/// password is "wonderland".
pub fn initBench(gpa: Allocator, options: BenchOptions) !World {
    var world: World = .init(gpa);
    errdefer world.deinit();
    var prng: std.Random.DefaultPrng = .init(options.seed);
    const random = prng.random();
    const alice = try world.addUser("alice", "wonderland");
    var people: std.ArrayList([]const u8) = .empty;
    defer people.deinit(gpa);
    for (0..options.members * 4) |i| {
        var name: [16]u8 = undefined;
        try people.append(gpa, try world.addUser(std.mem.print(&name, "user{d}", .{i}) catch unreachable, "password"));
    }
    var content: Writer.Allocating = .init(gpa);
    defer content.deinit();
    for (0..options.rooms) |room_index| {
        var local: [16]u8 = undefined;
        const room = try world.createRoom(std.mem.print(&local, "room{d}", .{room_index}) catch unreachable, alice);
        const is_encrypted = room_index % 10 == 9;
        if (room_index % 5 != 4) _ = try world.addEvent(room, .{ .type = "m.room.name", .sender = alice, .state_key = "", .content = try world.print("{{\"name\":\"Room {d}\"}}", .{room_index}) });
        if (room_index % 2 == 0) _ = try world.addEvent(room, .{ .type = "m.room.topic", .sender = alice, .state_key = "", .content = try world.print("{{\"topic\":\"Talk about topic {d}, and more\"}}", .{room_index}) });
        if (room_index % 3 == 0) _ = try world.addEvent(room, .{ .type = "m.room.avatar", .sender = alice, .state_key = "", .content = try world.print("{{\"url\":\"mxc://fake.local/avatar{d}\"}}", .{room_index}) });
        if (is_encrypted) _ = try world.addEvent(room, .{ .type = "m.room.encryption", .sender = alice, .state_key = "", .content = "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_ms\":604800000}" });
        const offset = random.uintLessThan(usize, people.items.len - options.members);
        const members = people.items[offset..][0 .. options.members - 1];
        for (members) |m| try world.join(room, m);

        const count = if (room_index == 0) options.deep_messages else options.messages;
        for (0..count) |i| {
            const sender = members[random.uintLessThan(usize, @min(members.len, 6))];
            content.clearRetainingCapacity();
            const w = &content.writer;
            const roll = random.uintLessThan(u32, 100);
            const events = room.events.items;
            const recent = events[events.len - 1 - random.uintLessThan(usize, @min(i + 1, 10))].id;
            if (is_encrypted) {
                var cipher: [240]u8 = undefined;
                random.bytes(&cipher);
                var text: [320]u8 = undefined;
                const encoded = std.base64.standard_no_pad.Encoder.encode(&text, &cipher);
                try w.print("{{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"ciphertext\":\"{s}\",\"device_id\":\"DEVICE{d}\",\"sender_key\":\"Sz0GvLtv2LsZ8vVR2qPgFxl3+8XpXZR6XFC7nuaJ4n0\",\"session_id\":\"X3lUlvLELLYxeTx4yOVu6UDpasGEVO0Jbu+QFnm0cKQ\"}}", .{ encoded, room_index });
                _ = try world.addEvent(room, .{ .type = "m.room.encrypted", .sender = sender, .content = content.written() });
            } else if (roll < 8) {
                const keys = [_][]const u8{ "👍", "❤️", "😂", "🎉" };
                try w.print("{{\"m.relates_to\":{{\"rel_type\":\"m.annotation\",\"event_id\":\"{s}\",\"key\":\"{s}\"}}}}", .{ recent, keys[random.uintLessThan(usize, keys.len)] });
                _ = try world.addEvent(room, .{ .type = "m.reaction", .sender = sender, .content = content.written() });
            } else if (roll < 13) {
                try w.writeAll("{\"msgtype\":\"m.text\",\"body\":\"");
                try sentence(&world, random, w);
                try w.print("\",\"m.relates_to\":{{\"m.in_reply_to\":{{\"event_id\":\"{s}\"}}}}}}", .{recent});
                _ = try world.addEvent(room, .{ .type = "m.room.message", .sender = sender, .content = content.written() });
            } else if (roll < 15) {
                try w.writeAll("{\"msgtype\":\"m.text\",\"body\":\" * ");
                try sentence(&world, random, w);
                try w.writeAll("\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"");
                try sentence(&world, random, w);
                try w.print("\"}},\"m.relates_to\":{{\"rel_type\":\"m.replace\",\"event_id\":\"{s}\"}}}}", .{recent});
                _ = try world.addEvent(room, .{ .type = "m.room.message", .sender = sender, .content = content.written() });
            } else if (roll < 20) {
                try w.print("{{\"msgtype\":\"m.image\",\"body\":\"photo{d}.jpg\",\"url\":\"mxc://fake.local/photo{d}\",\"info\":{{\"mimetype\":\"image/jpeg\",\"size\":{d},\"w\":1024,\"h\":768}}}}", .{ i, i, 100000 + random.uintLessThan(u32, 900000) });
                _ = try world.addEvent(room, .{ .type = "m.room.message", .sender = sender, .content = content.written() });
            } else if (roll < 30) {
                try w.writeAll("{\"msgtype\":\"m.text\",\"body\":\"");
                try sentence(&world, random, w);
                try w.writeAll("\",\"format\":\"org.matrix.custom.html\",\"formatted_body\":\"<b>");
                try sentence(&world, random, w);
                try w.writeAll("</b>\"}");
                _ = try world.addEvent(room, .{ .type = "m.room.message", .sender = sender, .content = content.written() });
            } else {
                try w.writeAll("{\"msgtype\":\"m.text\",\"body\":\"");
                try sentence(&world, random, w);
                try w.writeAll("\"}");
                _ = try world.addEvent(room, .{ .type = "m.room.message", .sender = sender, .content = content.written() });
            }
        }
        const events = room.events.items;
        for (members[0..3], 0..) |m, k| try world.addReceipt(room, m, events[events.len - 1 - k].id);
        world.setUnread(room, random.uintLessThan(u32, 20), random.uintLessThan(u32, 3));
        try world.setAccountData(room, alice, "m.fully_read", try world.print("{{\"event_id\":\"{s}\"}}", .{events[events.len - 1].id}));
        if (room_index % 10 == 0) try world.setAccountData(room, alice, "m.tag", "{\"tags\":{\"m.favourite\":{\"order\":0.5}}}");
    }
    try world.setAccountData(null, alice, "m.push_rules", "{\"global\":{}}");
    // The first picture, of a megabyte, and its thumbnail, of 32 KiB, for
    // the benchmark of the media cache.
    const picture = try gpa.alloc(u8, 1024 * 1024);
    defer gpa.free(picture);
    random.bytes(picture);
    try world.addMedia("photo0", "image/jpeg", picture);
    try world.addMedia("photo0-thumbnail", "image/jpeg", picture[0 .. 32 * 1024]);
    return world;
}

/// Adds `count` messages spread over the first `rooms` rooms, from their
/// members, and moves a receipt in each, as the benchmark's incremental
/// sync carries.
pub fn inject(world: *World, count: u32, rooms: u32) !void {
    var buffer: [64]u8 = undefined;
    for (0..count) |i| {
        const room = world.rooms.items[i % @min(rooms, world.rooms.items.len)];
        const sender = room.events.items[room.events.items.len - 1].sender;
        _ = try world.say(room, sender, std.mem.print(&buffer, "new message {d} since the last sync", .{i}) catch unreachable);
    }
    for (world.rooms.items[0..@min(rooms, world.rooms.items.len)]) |room| {
        const last = room.events.items[room.events.items.len - 1];
        try world.addReceipt(room, last.sender, last.id);
    }
}

test initSmall {
    var world = try initSmall(std.testing.allocator);
    defer world.deinit();
    const session = (try world.login("alice", "wonderland", null)).?;
    try std.testing.expectEqual(null, try world.login("alice", "wrong", null));
    var out: Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    var scratch: std.ArrayList([]const u8) = .empty;
    defer scratch.deinit(std.testing.allocator);
    try world.writeSync(&out.writer, .{ .session = session, .since = null, .timeline_limit = 20, .lazy_load_members = true }, &scratch);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, out.written(), .{});
    defer parsed.deinit();
    const join_rooms = parsed.value.object.get("rooms").?.object.get("join").?.object;
    try std.testing.expectEqual(@as(usize, 3), join_rooms.count());
    const garden = join_rooms.get("!garden:fake.local").?.object;
    try std.testing.expectEqual(@as(usize, 20), garden.get("timeline").?.object.get("events").?.array.items.len);
    try std.testing.expect(garden.get("timeline").?.object.get("limited").?.bool);
}

test repeatEvent {
    var world = try initSmall(std.testing.allocator);
    defer world.deinit();
    const room = world.findRoom("!garden:fake.local").?;
    const first = try world.addEvent(room, .{ .type = "m.room.message", .sender = "@alice:fake.local", .content = "{\"body\":\"hello\",\"origin_server_ts\":1}" });
    const first_id = first.id;
    const first_head = first.head;
    const again = (try world.repeatEvent(room)).?;
    try std.testing.expect(!std.mem.eql(u8, first_id, again.id));
    try std.testing.expectEqualStrings("@alice:fake.local", again.sender);
    try std.testing.expect(std.mem.find(u8, again.head, ",\"content\":{\"body\":\"hello\",\"origin_server_ts\":1},") != null);
    try std.testing.expect(!std.mem.eql(u8, first_head, again.head));
    _ = try world.addEvent(room, .{ .type = "m.room.topic", .sender = "@alice:fake.local", .state_key = "", .content = "{\"topic\":\"t\"}" });
    try std.testing.expectEqual(null, try world.repeatEvent(room));
}

test holdToDevice {
    var world = try initSmall(std.testing.allocator);
    defer world.deinit();
    try world.sendToDevice("@alice:fake.local", "m.dummy", "@bob:fake.local", "BOB", "{}");
    try world.holdToDevice("@bob:fake.local");
    try world.sendToDevice("@alice:fake.local", "m.room_key", "@bob:fake.local", "BOB", "{}");
    try world.sendToDevice("@bob:fake.local", "m.dummy", "@alice:fake.local", "ALICE", "{}");
    try std.testing.expectEqual(@as(usize, 2), world.to_device.items.len);
    const before = world.stream;
    try std.testing.expectEqual(@as(usize, 1), try world.releaseToDevice());
    const released = world.to_device.items[2];
    try std.testing.expectEqualStrings("@bob:fake.local", released.user_id);
    try std.testing.expect(std.mem.find(u8, released.json, "m.room_key") != null);
    try std.testing.expect(released.pos > before);
    try world.sendToDevice("@alice:fake.local", "m.dummy", "@bob:fake.local", "BOB", "{}");
    try std.testing.expectEqual(@as(usize, 4), world.to_device.items.len);
}

test initBench {
    var world = try initBench(std.testing.allocator, .{ .rooms = 10, .messages = 20, .deep_messages = 50, .members = 8 });
    defer world.deinit();
    try std.testing.expectEqual(@as(usize, 10), world.rooms.items.len);
    const session = (try world.login("alice", "wonderland", null)).?;
    var out: Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    var scratch: std.ArrayList([]const u8) = .empty;
    defer scratch.deinit(std.testing.allocator);
    try world.writeSync(&out.writer, .{ .session = session, .since = null, .timeline_limit = 20 }, &scratch);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, out.written(), .{});
    defer parsed.deinit();
    const before = world.stream;
    try world.inject(20, 10);
    try std.testing.expect(world.hasNews(session, before));
}
