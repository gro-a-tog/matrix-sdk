//! A room as the client knows it: its state, its summary, its unread
//! counts, receipts, typing and account data, and its timeline. The client
//! owns every room and changes it only in `Client.sync`, `Client.load` and
//! the calls that send or page back.

const Room = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Timeline = @import("room/Timeline.zig");
const PowerLevels = @import("room/PowerLevels.zig");
const RoomSettings = @import("crypto/Machine.zig").RoomSettings;

/// The room's id, such as `!abc:example.org`.
id: []const u8,
/// The row of the room in the store.
store_id: i64 = 0,
membership: Membership = .join,
/// `m.room.name`
name: ?[]const u8 = null,
/// `m.room.topic`
topic: ?[]const u8 = null,
/// `m.room.avatar`, an `mxc://` URI.
avatar_url: ?[]const u8 = null,
/// `m.room.canonical_alias`
canonical_alias: ?[]const u8 = null,
/// The algorithm of `m.room.encryption`, null while the room is not
/// encrypted. Its events decrypt as they come, with the Megolm sessions
/// the client holds, and those whose session is missing decrypt when it
/// comes.
encryption: ?[]const u8 = null,
/// How often the room's Megolm session for sending changes, read from its
/// `m.room.encryption` event when the client first sends there, and
/// forgotten when that event changes.
encryption_settings: ?RoomSettings = null,
/// `m.heroes` of the summary: the members that name a room with no name.
heroes: std.ArrayList([]const u8) = .empty,
joined_member_count: u32 = 0,
invited_member_count: u32 = 0,
/// The server's unread counts, from the sync's `unread_notifications`.
notification_count: u32 = 0,
highlight_count: u32 = 0,
/// The client's own unread counts, by the user's push rules: the events
/// after the user's latest read receipt, or their own latest event, that
/// notify, and of those the ones that highlight.
push_notification_count: u32 = 0,
push_highlight_count: u32 = 0,
/// The members the client has seen, by user id. With lazy-loaded members
/// these are the senders of the events it holds, not the whole room.
members: std.array_hash_map.String(Member) = .empty,
/// The latest read receipt of each user, by user id.
receipts: std.array_hash_map.String(Receipt) = .empty,
/// The users typing now.
typing: std.ArrayList([]const u8) = .empty,
/// The room's account data, by event type, as JSON content.
account_data: std.array_hash_map.String([]const u8) = .empty,
timeline: Timeline = .empty,
/// The time of the newest event, in milliseconds since the epoch, for
/// ordering a room list.
latest_ts: i64 = 0,
/// The newest chunk of the room in the store, which a sync appends to,
/// and the index its next event takes.
chunk: i64 = 0,
next_index: i64 = 0,
/// Whether the timeline and members were read from the store, or came in
/// a sync of this session.
is_loaded: bool = false,
/// Whether the client has asked the server for every member, as it does
/// before it first shares an encrypted room's key, which goes to every
/// device of every joined member. Syncs keep the list current after.
has_all_members: bool = false,
/// Where the room's entry is in the changes of the sync being processed,
/// or `no_change`. No optional, whose flag would grow every room by eight
/// bytes, as for `typing_notice_until`; those eight bytes hold
/// `power_levels`.
change_index: u32 = no_change,
/// When the server's notice that the user types in the room lapses, in
/// milliseconds of `std.Io.Clock.awake`, or 0 when the client has not said
/// the user types, or said last that the user stopped. No optional, whose
/// flag would grow every room by eight bytes for the rooms the user types
/// in; the awake clock is past 0 from the boot on.
typing_notice_until: i64 = 0,
/// The Megolm sessions that events of the room wait for, as far as this
/// client noted them, with the store's rows of the first and the last of
/// those events, so that a sync of many waiting events writes one row for
/// each session.
waiting_sessions: std.ArrayList(WaitingSession) = .empty,
/// The room's power levels as `Client.getPowerLevels` read them from the
/// store, kept until a sync brings a new `m.room.power_levels` or
/// `m.room.create`, or null until asked. A room no one asks about costs
/// no more than a pointer.
power_levels: ?*PowerLevels = null,

/// The `change_index` of a room the sync being processed has not changed.
pub const no_change = std.math.maxInt(u32);

/// A Megolm session that events of a room wait for.
pub const WaitingSession = struct {
    /// The session's id in base64.
    session_id: [43]u8,
    /// The store's row of the first event that waits.
    first_event: i64,
    /// The store's row of the last event that waits.
    last_event: i64,
    /// Whether the store has these rows.
    is_saved: bool,
};

pub const Membership = enum(u8) {
    join,
    invite,
    leave,
    knock,
    ban,

    pub fn parse(s: []const u8) ?Membership {
        return std.meta.stringToEnum(Membership, s);
    }
};

pub const Member = struct {
    membership: Membership = .join,
    display_name: ?[]const u8 = null,
    avatar_url: ?[]const u8 = null,
    /// Who changed the membership, the sender of the member event, when
    /// it was not the member: who invited them, kicked them, banned them or
    /// lifted their ban. Null when the member changed it themself.
    sender: ?[]const u8 = null,

    fn deinit(member: *Member, gpa: Allocator) void {
        for ([_]?[]const u8{ member.display_name, member.avatar_url, member.sender }) |field| {
            if (field) |s| gpa.free(s);
        }
        member.* = undefined;
    }
};

/// Where a user has read to.
pub const Receipt = struct {
    event_id: []const u8,
    ts: i64,
    /// Whether it is `m.read.private`, which only the user's own clients see.
    is_private: bool,
};

pub fn init(gpa: Allocator, id: []const u8) Allocator.Error!*Room {
    const room = try gpa.create(Room);
    errdefer gpa.destroy(room);
    room.* = .{ .id = try gpa.dupe(u8, id) };
    return room;
}

pub fn deinit(room: *Room, gpa: Allocator) void {
    gpa.free(room.id);
    for ([_]?[]const u8{ room.name, room.topic, room.avatar_url, room.canonical_alias, room.encryption }) |s| {
        if (s) |v| gpa.free(v);
    }
    for (room.heroes.items) |h| gpa.free(h);
    room.heroes.deinit(gpa);
    for (room.members.keys(), room.members.values()) |k, *v| {
        gpa.free(k);
        v.deinit(gpa);
    }
    room.members.deinit(gpa);
    for (room.receipts.keys(), room.receipts.values()) |k, v| {
        gpa.free(k);
        gpa.free(v.event_id);
    }
    room.receipts.deinit(gpa);
    for (room.typing.items) |u| gpa.free(u);
    room.typing.deinit(gpa);
    for (room.account_data.keys(), room.account_data.values()) |k, v| {
        gpa.free(k);
        gpa.free(v);
    }
    room.account_data.deinit(gpa);
    room.timeline.deinit(gpa);
    room.waiting_sessions.deinit(gpa);
    room.clearPowerLevels(gpa);
    gpa.destroy(room);
}

pub fn isEncrypted(room: *const Room) bool {
    return room.encryption != null;
}

/// Replaces the string `field` by a copy of `value`, or clears it for null.
/// Returns whether it changed.
pub fn setString(gpa: Allocator, field: *?[]const u8, value: ?[]const u8) Allocator.Error!bool {
    if (field.*) |old| {
        if (value) |new| if (std.mem.eql(u8, old, new)) return false;
    } else if (value == null) return false;
    const copy = if (value) |v| try gpa.dupe(u8, v) else null;
    if (field.*) |old| gpa.free(old);
    field.* = copy;
    return true;
}

/// Records the member event of `user_id`, which `sender` sent. Returns
/// whether it changed.
pub fn setMember(room: *Room, gpa: Allocator, user_id: []const u8, sender: []const u8, membership: Membership, display_name: ?[]const u8, avatar_url: ?[]const u8) Allocator.Error!bool {
    const gop = try room.members.getOrPut(gpa, user_id);
    if (!gop.found_existing) {
        gop.key_ptr.* = gpa.dupe(u8, user_id) catch |err| {
            room.members.swapRemoveAt(gop.index);
            return err;
        };
        gop.value_ptr.* = .{};
    }
    const member = gop.value_ptr;
    var changed = !gop.found_existing or member.membership != membership;
    member.membership = membership;
    if (try setString(gpa, &member.display_name, display_name)) changed = true;
    if (try setString(gpa, &member.avatar_url, avatar_url)) changed = true;
    const by_other = if (std.mem.eql(u8, sender, user_id)) null else sender;
    if (try setString(gpa, &member.sender, by_other)) changed = true;
    return changed;
}

/// Forgets the power levels `Client.getPowerLevels` read, which the next
/// call reads again.
pub fn clearPowerLevels(room: *Room, gpa: Allocator) void {
    const levels = room.power_levels orelse return;
    levels.deinit(gpa);
    room.power_levels = null;
}

/// Records the read receipt of `user_id`, unless it has a newer one.
/// Returns whether it changed.
pub fn setReceipt(room: *Room, gpa: Allocator, user_id: []const u8, event_id: []const u8, ts: i64, is_private: bool) Allocator.Error!bool {
    const gop = try room.receipts.getOrPut(gpa, user_id);
    if (gop.found_existing) {
        const old = gop.value_ptr;
        if (old.ts > ts) return false;
        if (old.is_private == is_private and std.mem.eql(u8, old.event_id, event_id)) return false;
        const copy = try gpa.dupe(u8, event_id);
        gpa.free(old.event_id);
        old.* = .{ .event_id = copy, .ts = ts, .is_private = is_private };
        return true;
    }
    errdefer room.receipts.swapRemoveAt(gop.index);
    const key = try gpa.dupe(u8, user_id);
    errdefer gpa.free(key);
    gop.key_ptr.* = key;
    gop.value_ptr.* = .{ .event_id = try gpa.dupe(u8, event_id), .ts = ts, .is_private = is_private };
    return true;
}

/// Sets the users typing. Returns whether the list changed.
pub fn setTyping(room: *Room, gpa: Allocator, user_ids: []const []const u8) Allocator.Error!bool {
    if (user_ids.len == room.typing.items.len) {
        for (user_ids, room.typing.items) |a, b| {
            if (!std.mem.eql(u8, a, b)) break;
        } else return false;
    }
    try room.typing.ensureTotalCapacity(gpa, user_ids.len);
    for (room.typing.items) |u| gpa.free(u);
    room.typing.clearRetainingCapacity();
    for (user_ids) |u| room.typing.appendAssumeCapacity(try gpa.dupe(u8, u));
    return true;
}

/// Sets the account data of `event_type`. Returns whether it changed.
pub fn setAccountData(room: *Room, gpa: Allocator, event_type: []const u8, content: []const u8) Allocator.Error!bool {
    return putAccountData(gpa, &room.account_data, event_type, content);
}

/// Sets `content` for `event_type` in `map`, which owns its keys and
/// values. Returns whether it changed.
pub fn putAccountData(gpa: Allocator, map: *std.array_hash_map.String([]const u8), event_type: []const u8, content: []const u8) Allocator.Error!bool {
    const gop = try map.getOrPut(gpa, event_type);
    if (gop.found_existing) {
        if (std.mem.eql(u8, gop.value_ptr.*, content)) return false;
        const copy = try gpa.dupe(u8, content);
        gpa.free(gop.value_ptr.*);
        gop.value_ptr.* = copy;
        return true;
    }
    errdefer map.swapRemoveAt(gop.index);
    const key = try gpa.dupe(u8, event_type);
    errdefer gpa.free(key);
    gop.key_ptr.* = key;
    gop.value_ptr.* = try gpa.dupe(u8, content);
    return true;
}

/// Sets the heroes of the summary. Returns whether they changed.
pub fn setHeroes(room: *Room, gpa: Allocator, heroes: []const []const u8) Allocator.Error!bool {
    if (heroes.len == room.heroes.items.len) {
        for (heroes, room.heroes.items) |a, b| {
            if (!std.mem.eql(u8, a, b)) break;
        } else return false;
    }
    try room.heroes.ensureTotalCapacity(gpa, heroes.len);
    for (room.heroes.items) |h| gpa.free(h);
    room.heroes.clearRetainingCapacity();
    for (heroes) |h| room.heroes.appendAssumeCapacity(try gpa.dupe(u8, h));
    return true;
}

/// Writes the name a room list shows, as the specification computes it:
/// the room's name, else its canonical alias, else its heroes, else
/// "Empty Room".
pub fn writeDisplayName(room: *const Room, w: *std.Io.Writer) std.Io.Writer.Error!void {
    if (room.name) |name| if (name.len != 0) return w.writeAll(name);
    if (room.canonical_alias) |alias| if (alias.len != 0) return w.writeAll(alias);
    if (room.heroes.items.len != 0) {
        for (room.heroes.items, 0..) |hero, i| {
            if (i != 0) try w.writeAll(if (i + 1 == room.heroes.items.len) " and " else ", ");
            const name = if (room.members.get(hero)) |m| m.display_name orelse hero else hero;
            try w.writeAll(name);
        }
        const others = (room.joined_member_count + room.invited_member_count) -| @as(u32, @intCast(room.heroes.items.len + 1));
        if (others > 0) try w.print(" and {d} others", .{others});
        return;
    }
    try w.writeAll("Empty Room");
}

/// Formats the display name, for `{f}`.
pub fn format(room: *const Room, w: *std.Io.Writer) std.Io.Writer.Error!void {
    return room.writeDisplayName(w);
}

test writeDisplayName {
    const gpa = std.testing.allocator;
    const room = try Room.init(gpa, "!r:x");
    defer room.deinit(gpa);
    try std.testing.expectFmt("Empty Room", "{f}", .{room});
    _ = try room.setHeroes(gpa, &.{ "@bob:x", "@carol:x" });
    _ = try room.setMember(gpa, "@bob:x", "@bob:x", .join, "Bob", null);
    room.joined_member_count = 3;
    try std.testing.expectFmt("Bob and @carol:x", "{f}", .{room});
    room.joined_member_count = 5;
    try std.testing.expectFmt("Bob and @carol:x and 2 others", "{f}", .{room});
    _ = try setString(gpa, &room.name, "Garden");
    try std.testing.expectFmt("Garden", "{f}", .{room});
}

test setMember {
    const gpa = std.testing.allocator;
    const room = try Room.init(gpa, "!r:x");
    defer room.deinit(gpa);
    try std.testing.expect(try room.setMember(gpa, "@bob:x", "@alice:x", .invite, "Bob", null));
    try std.testing.expectEqualStrings("@alice:x", room.members.get("@bob:x").?.sender.?);
    try std.testing.expect(!try room.setMember(gpa, "@bob:x", "@alice:x", .invite, "Bob", null));
    // Bob joins by himself.
    try std.testing.expect(try room.setMember(gpa, "@bob:x", "@bob:x", .join, "Bob", null));
    try std.testing.expectEqual(null, room.members.get("@bob:x").?.sender);
    try std.testing.expect(try room.setMember(gpa, "@bob:x", "@mod:x", .ban, null, null));
    try std.testing.expectEqualStrings("@mod:x", room.members.get("@bob:x").?.sender.?);
}

test setReceipt {
    const gpa = std.testing.allocator;
    const room = try Room.init(gpa, "!r:x");
    defer room.deinit(gpa);
    try std.testing.expect(try room.setReceipt(gpa, "@a:x", "$1", 10, false));
    try std.testing.expect(!try room.setReceipt(gpa, "@a:x", "$1", 10, false));
    try std.testing.expect(!try room.setReceipt(gpa, "@a:x", "$0", 5, false));
    try std.testing.expect(try room.setReceipt(gpa, "@a:x", "$2", 20, false));
    try std.testing.expectEqualStrings("$2", room.receipts.get("@a:x").?.event_id);
}
