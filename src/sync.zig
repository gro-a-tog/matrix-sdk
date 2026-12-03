//! The response of `/sync`, read in one pass, and the changes it made.
//!
//! The parser hands each room to a sink as soon as the room's object ends,
//! with its sections in the order they must be applied: the summary, the
//! state before the timeline, the timeline, then receipts, typing, account
//! data and unread counts. The server may send a room's keys in any order,
//! so the parser gathers a room's events in lists it keeps between syncs,
//! and a steady sync allocates nothing.

const std = @import("std");
const Allocator = std.mem.Allocator;
const json = @import("json.zig");
const Event = @import("event.zig").Event;
const Room = @import("Room.zig");

/// What one sync changed, which `Client.sync` returns. A view rebuilds for
/// the rooms listed here, and in each only for what `what` names.
pub const Changes = struct {
    rooms: std.ArrayList(Change) = .empty,
    /// Whether the global account data changed.
    has_account_data: bool = false,
    /// Whether this was the first sync, with no token.
    is_initial: bool = false,

    pub const Change = struct {
        room: *Room,
        what: What,
        /// How many events the timeline gained.
        new_events: u32 = 0,
    };

    /// What changed in a room.
    pub const What = bitpack struct(u16) {
        /// The room is new to the client, or the user joined it.
        joined: bool = false,
        /// The user was invited.
        invited: bool = false,
        /// The user left or was removed.
        left: bool = false,
        /// The timeline gained events.
        timeline: bool = false,
        /// The server skipped events: the timeline lost what it held, and
        /// paging back fills the gap.
        timeline_reset: bool = false,
        /// The name, topic, avatar, alias or encryption.
        state: bool = false,
        /// The members, or the summary's heroes and counts.
        members: bool = false,
        receipts: bool = false,
        typing: bool = false,
        /// The unread notification or highlight count.
        unread: bool = false,
        account_data: bool = false,
        _: u5 = 0,

        pub fn isEmpty(what: What) bool {
            return @as(u16, @bitCast(what)) == 0;
        }

        pub fn merge(a: What, b: What) What {
            return @bitCast(@as(u16, @bitCast(a)) | @as(u16, @bitCast(b)));
        }

        /// Writes the names of the flags that are set, joined by commas.
        pub fn format(what: What, w: *std.Io.Writer) std.Io.Writer.Error!void {
            var is_first = true;
            inline for (comptime std.meta.fieldNames(What)) |name| {
                if (comptime name[0] == '_') continue;
                if (@field(what, name)) {
                    if (!is_first) try w.writeByte(',');
                    is_first = false;
                    try w.writeAll(name);
                }
            }
        }
    };

    pub fn deinit(changes: *Changes, gpa: Allocator) void {
        changes.rooms.deinit(gpa);
        changes.* = undefined;
    }

    /// The change of `room`, or null when the sync left it alone.
    pub fn get(changes: *const Changes, room: *const Room) ?Change {
        for (changes.rooms.items) |change| if (change.room == room) return change;
        return null;
    }
};

/// One room of a sync response, as the parser hands it to the sink. Its
/// slices live until the sink returns.
pub const RoomUpdate = struct {
    id: []const u8,
    membership: Room.Membership,
    heroes: ?[]const []const u8 = null,
    joined_member_count: ?u32 = null,
    invited_member_count: ?u32 = null,
    /// The state at the start of the timeline, or the stripped state of an
    /// invite.
    state: []const Event = &.{},
    timeline: []const Event = &.{},
    /// Whether the server left events out between the previous sync and
    /// this timeline.
    is_limited: bool = false,
    prev_batch: ?[]const u8 = null,
    /// Receipts and typing.
    ephemeral: []const Event = &.{},
    account_data: []const Event = &.{},
    notification_count: ?u32 = null,
    highlight_count: ?u32 = null,
};

/// The lists a parse fills, kept between syncs.
pub const Parser = struct {
    state: std.ArrayList(Event) = .empty,
    timeline: std.ArrayList(Event) = .empty,
    ephemeral: std.ArrayList(Event) = .empty,
    account_data: std.ArrayList(Event) = .empty,
    heroes: std.ArrayList([]const u8) = .empty,

    pub fn deinit(p: *Parser, gpa: Allocator) void {
        p.state.deinit(gpa);
        p.timeline.deinit(gpa);
        p.ephemeral.deinit(gpa);
        p.account_data.deinit(gpa);
        p.heroes.deinit(gpa);
        p.* = undefined;
    }

    /// Reads a sync response and calls the sink for each room, as
    /// `sink.room(*const RoomUpdate)`, and for the global account data, as
    /// `sink.accountData([]const Event)`. Returns `next_batch`, a slice of
    /// the response.
    pub fn parse(p: *Parser, gpa: Allocator, r: *json.Reader, sink: anytype) !?[]const u8 {
        var next_batch: ?[]const u8 = null;
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "next_batch")) {
                next_batch = try r.optionalString();
            } else if (std.mem.eql(u8, key, "rooms")) {
                try p.parseRooms(gpa, r, sink);
            } else if (std.mem.eql(u8, key, "account_data")) {
                p.account_data.clearRetainingCapacity();
                try p.parseEventList(gpa, r, &p.account_data);
                if (p.account_data.items.len != 0) try sink.accountData(p.account_data.items);
            } else {
                try r.skip();
            }
        }
        return next_batch;
    }

    fn parseRooms(p: *Parser, gpa: Allocator, r: *json.Reader, sink: anytype) !void {
        if (try r.peek() != .object_begin) return r.skip();
        try r.beginObject();
        while (try r.nextKey()) |section| {
            const membership: Room.Membership = if (std.mem.eql(u8, section, "join"))
                .join
            else if (std.mem.eql(u8, section, "invite"))
                .invite
            else if (std.mem.eql(u8, section, "leave"))
                .leave
            else if (std.mem.eql(u8, section, "knock"))
                .knock
            else {
                try r.skip();
                continue;
            };
            if (try r.peek() != .object_begin) {
                try r.skip();
                continue;
            }
            try r.beginObject();
            while (try r.nextKey()) |room_id| {
                const update = try p.parseRoom(gpa, r, room_id, membership);
                try sink.room(&update);
            }
        }
    }

    fn parseRoom(p: *Parser, gpa: Allocator, r: *json.Reader, room_id: []const u8, membership: Room.Membership) !RoomUpdate {
        p.state.clearRetainingCapacity();
        p.timeline.clearRetainingCapacity();
        p.ephemeral.clearRetainingCapacity();
        p.account_data.clearRetainingCapacity();
        p.heroes.clearRetainingCapacity();
        var update: RoomUpdate = .{ .id = room_id, .membership = membership };
        if (try r.peek() != .object_begin) {
            try r.skip();
            return update;
        }
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "timeline")) {
                try p.parseTimeline(gpa, r, &update);
            } else if (std.mem.eql(u8, key, "state") or std.mem.eql(u8, key, "invite_state") or std.mem.eql(u8, key, "knock_state")) {
                try p.parseEventList(gpa, r, &p.state);
            } else if (std.mem.eql(u8, key, "ephemeral")) {
                try p.parseEventList(gpa, r, &p.ephemeral);
            } else if (std.mem.eql(u8, key, "account_data")) {
                try p.parseEventList(gpa, r, &p.account_data);
            } else if (std.mem.eql(u8, key, "summary")) {
                try p.parseSummary(gpa, r, &update);
            } else if (std.mem.eql(u8, key, "unread_notifications")) {
                if (try r.peek() != .object_begin) {
                    try r.skip();
                    continue;
                }
                try r.beginObject();
                while (try r.nextKey()) |field| {
                    if (std.mem.eql(u8, field, "notification_count")) {
                        update.notification_count = try r.optionalInt(u32);
                    } else if (std.mem.eql(u8, field, "highlight_count")) {
                        update.highlight_count = try r.optionalInt(u32);
                    } else try r.skip();
                }
            } else {
                try r.skip();
            }
        }
        update.state = p.state.items;
        update.timeline = p.timeline.items;
        update.ephemeral = p.ephemeral.items;
        update.account_data = p.account_data.items;
        return update;
    }

    fn parseTimeline(p: *Parser, gpa: Allocator, r: *json.Reader, update: *RoomUpdate) !void {
        if (try r.peek() != .object_begin) return r.skip();
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "events")) {
                try p.parseEvents(gpa, r, &p.timeline);
            } else if (std.mem.eql(u8, key, "limited")) {
                update.is_limited = try r.boolean();
            } else if (std.mem.eql(u8, key, "prev_batch")) {
                update.prev_batch = try r.optionalString();
            } else try r.skip();
        }
    }

    fn parseSummary(p: *Parser, gpa: Allocator, r: *json.Reader, update: *RoomUpdate) !void {
        if (try r.peek() != .object_begin) return r.skip();
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "m.heroes")) {
                if (try r.peek() != .array_begin) {
                    try r.skip();
                    continue;
                }
                try r.beginArray();
                while (try r.hasNextItem()) {
                    if (try r.optionalString()) |hero| try p.heroes.append(gpa, hero);
                }
                update.heroes = p.heroes.items;
            } else if (std.mem.eql(u8, key, "m.joined_member_count")) {
                update.joined_member_count = try r.optionalInt(u32);
            } else if (std.mem.eql(u8, key, "m.invited_member_count")) {
                update.invited_member_count = try r.optionalInt(u32);
            } else try r.skip();
        }
    }

    /// Reads `{"events": [...]}` into `list`.
    fn parseEventList(p: *Parser, gpa: Allocator, r: *json.Reader, list: *std.ArrayList(Event)) !void {
        if (try r.peek() != .object_begin) return r.skip();
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "events")) {
                try p.parseEvents(gpa, r, list);
            } else try r.skip();
        }
    }

    fn parseEvents(p: *Parser, gpa: Allocator, r: *json.Reader, list: *std.ArrayList(Event)) !void {
        _ = p;
        if (try r.peek() != .array_begin) return r.skip();
        try r.beginArray();
        while (try r.hasNextItem()) {
            if (try r.peek() != .object_begin) {
                try r.skip();
                continue;
            }
            try list.append(gpa, try Event.read(r));
        }
    }
};

test Parser {
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var parser: Parser = .{};
    defer parser.deinit(gpa);
    // The timeline's `limited` comes after its events, as Synapse sends it,
    // and the state comes after the timeline.
    const body =
        \\{"rooms":{"join":{"!a:x":{
        \\  "timeline":{"events":[{"event_id":"$2","type":"m.room.message","sender":"@b:x","content":{"body":"hi"}}],
        \\              "limited":true,"prev_batch":"p1"},
        \\  "state":{"events":[{"event_id":"$1","type":"m.room.name","state_key":"","sender":"@b:x","content":{"name":"A"}}]},
        \\  "summary":{"m.heroes":["@b:x"],"m.joined_member_count":2},
        \\  "unread_notifications":{"notification_count":3,"highlight_count":1}}},
        \\  "invite":{"!b:x":{"invite_state":{"events":[{"type":"m.room.name","state_key":"","sender":"@c:x","content":{"name":"B"}}]}}}},
        \\ "account_data":{"events":[{"type":"m.direct","content":{}}]},
        \\ "next_batch":"s2"}
    ;
    const Sink = struct {
        rooms: usize = 0,
        account_data: usize = 0,
        fn room(s: *@This(), update: *const RoomUpdate) !void {
            s.rooms += 1;
            if (update.membership == .join) {
                try std.testing.expectEqualStrings("!a:x", update.id);
                try std.testing.expect(update.is_limited);
                try std.testing.expectEqualStrings("p1", update.prev_batch.?);
                try std.testing.expectEqual(@as(usize, 1), update.state.len);
                try std.testing.expectEqualStrings("$2", update.timeline[0].id);
                try std.testing.expectEqual(@as(?u32, 2), update.joined_member_count);
                try std.testing.expectEqualStrings("@b:x", update.heroes.?[0]);
                try std.testing.expectEqual(@as(?u32, 3), update.notification_count);
            } else {
                try std.testing.expectEqual(Room.Membership.invite, update.membership);
                try std.testing.expectEqualStrings("B", (try json.findString(update.state[0].content, &.{"name"}, std.testing.allocator)).?);
            }
        }
        fn accountData(s: *@This(), events: []const Event) !void {
            s.account_data += events.len;
        }
    };
    var sink: Sink = .{};
    var r: json.Reader = .init(gpa, body, .empty, arena.allocator());
    const next_batch = try parser.parse(gpa, &r, &sink);
    var stack = r.finish();
    stack.deinit(gpa);
    try std.testing.expectEqualStrings("s2", next_batch.?);
    try std.testing.expectEqual(@as(usize, 2), sink.rooms);
    try std.testing.expectEqual(@as(usize, 1), sink.account_data);
}

test "What.format" {
    var buffer: [64]u8 = undefined;
    const what: Changes.What = .{ .timeline = true, .receipts = true };
    try std.testing.expectEqualStrings("timeline,receipts", try std.mem.print(&buffer, "{f}", .{what}));
    try std.testing.expectEqualStrings("", try std.mem.print(&buffer, "{f}", .{Changes.What{}}));
}
