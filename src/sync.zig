//! The response of `/sync`, read in one pass, and the changes it made.
//!
//! The parser hands each room to a sink as soon as the room's object ends,
//! with its sections in the order they must be applied: the summary, the
//! state before the timeline, the timeline, then receipts, typing, account
//! data and unread counts. It hands the to-device events and the changed
//! device lists to the sink as it reads them; a server that sends them
//! before the rooms, as Synapse does, lets a room key decrypt the events
//! of the same sync as they are filed. The server may send a room's keys in any order,
//! so the parser gathers a room's events in lists it keeps between syncs,
//! and a steady sync allocates nothing.

const std = @import("std");
const Allocator = std.mem.Allocator;
const json = @import("json.zig");
const Event = @import("event.zig").Event;
const Room = @import("Room.zig");
const push = @import("push/root.zig");

/// What one sync changed, which `Client.sync` returns. A view rebuilds for
/// the rooms listed here, and in each only for what `what` names.
pub const Changes = struct {
    rooms: std.ArrayList(Change) = .empty,
    /// Whether the global account data changed.
    has_account_data: bool = false,
    /// Whether this was the first sync, with no token.
    is_initial: bool = false,
    /// The users whose cross-signing identity changed in a way the app
    /// must hear of since the latest sync, or whose trust reads otherwise,
    /// which stay valid until the next one.
    identities: []const IdentityChange = &.{},
    /// Whether a verification by emoji came, moved or ended.
    has_verifications: bool = false,
    /// Whether the user's own profile, `Client.profile`, changed.
    has_profile: bool = false,

    pub const IdentityChange = struct {
        user_id: []const u8,
        kind: Kind,

        pub const Kind = enum {
            /// The user's master key is not the one the device first saw,
            /// and trusts nothing until the app accepts it.
            master_key_changed,
            /// A signature in the chain from the user's master key to a
            /// key or device does not hold, and the link trusts nothing.
            broken_chain,
            /// The trust of the user, or of one of the user's devices,
            /// reads otherwise than before: another device verified the
            /// user, the user's self-signing key signed a device, or a
            /// device came or went.
            trust_changed,
        };
    };

    pub const Change = struct {
        room: *Room,
        what: What,
        /// How many events the timeline gained.
        new_events: u32 = 0,
        /// How many stored events decrypted as their room key came, in
        /// the timeline or, for a room whose timeline does not hold them,
        /// in the store alone.
        decrypted_events: u32 = 0,
        /// How many decrypted events had their sender's device checked, as
        /// its keys came after them: each now names its device, or failed
        /// as `mismatched`.
        checked_events: u32 = 0,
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
        /// Events that waited for their room key decrypted, in the timeline
        /// or in the store.
        decrypted: bool = false,
        /// Events that wait for their room key learnt that its sender
        /// withheld it, and why.
        withheld: bool = false,
        /// Events that decrypted before their sender's device was known
        /// had it checked, once its keys came: they name the device, or
        /// failed as `mismatched` when its keys were not those the room
        /// key claimed.
        checked: bool = false,
        /// The room's `m.room.power_levels` or `m.room.create` came anew:
        /// `Client.getPowerLevels` reads the levels again.
        power_levels: bool = false,
        /// Events that wait for their room key learnt anew why it is
        /// missing: a key came that reaches only later messages.
        missing: bool = false,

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
    /// What the push rules read of each timeline event's content, which
    /// the parser noted in passing: none of it for an encrypted event.
    timeline_content: []const push.Content = &.{},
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

/// What a parse returns beside what it hands the sink.
pub const Result = struct {
    /// The token the next sync starts from, a slice of the response.
    next_batch: ?[]const u8 = null,
    /// `device_one_time_keys_count.signed_curve25519`.
    one_time_keys: ?u32 = null,
    /// Whether `device_unused_fallback_key_types` names
    /// `signed_curve25519`, or null when the response lacks it.
    has_unused_fallback: ?bool = null,
};

/// The lists a parse fills, kept between syncs.
pub const Parser = struct {
    state: std.ArrayList(Event) = .empty,
    timeline: std.ArrayList(Event) = .empty,
    timeline_content: std.ArrayList(push.Content) = .empty,
    ephemeral: std.ArrayList(Event) = .empty,
    account_data: std.ArrayList(Event) = .empty,
    heroes: std.ArrayList([]const u8) = .empty,
    to_device: std.ArrayList(Event) = .empty,
    changed: std.ArrayList([]const u8) = .empty,
    left: std.ArrayList([]const u8) = .empty,

    pub fn deinit(p: *Parser, gpa: Allocator) void {
        p.state.deinit(gpa);
        p.timeline.deinit(gpa);
        p.timeline_content.deinit(gpa);
        p.ephemeral.deinit(gpa);
        p.account_data.deinit(gpa);
        p.heroes.deinit(gpa);
        p.to_device.deinit(gpa);
        p.changed.deinit(gpa);
        p.left.deinit(gpa);
        p.* = undefined;
    }

    /// Reads a sync response and calls the sink for each room, as
    /// `sink.room(*const RoomUpdate)`, for the global account data, as
    /// `sink.accountData([]const Event)`, for the to-device events, as
    /// `sink.toDevice([]const Event)`, and for the users whose devices
    /// changed or who no longer share an encrypted room, as
    /// `sink.deviceLists(changed, left)`.
    pub fn parse(p: *Parser, gpa: Allocator, r: *json.Reader, sink: anytype) !Result {
        var result: Result = .{};
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "next_batch")) {
                result.next_batch = try r.optionalString();
            } else if (std.mem.eql(u8, key, "rooms")) {
                try p.parseRooms(gpa, r, sink);
            } else if (std.mem.eql(u8, key, "account_data")) {
                p.account_data.clearRetainingCapacity();
                try p.parseEventList(gpa, r, &p.account_data);
                if (p.account_data.items.len != 0) try sink.accountData(p.account_data.items);
            } else if (std.mem.eql(u8, key, "to_device")) {
                p.to_device.clearRetainingCapacity();
                try p.parseEventList(gpa, r, &p.to_device);
                if (p.to_device.items.len != 0) try sink.toDevice(p.to_device.items);
            } else if (std.mem.eql(u8, key, "device_lists")) {
                try p.parseDeviceLists(gpa, r);
                if (p.changed.items.len != 0 or p.left.items.len != 0) try sink.deviceLists(p.changed.items, p.left.items);
            } else if (std.mem.eql(u8, key, "device_one_time_keys_count")) {
                if (try r.peek() != .object_begin) {
                    try r.skip();
                    continue;
                }
                try r.beginObject();
                while (try r.nextKey()) |algorithm| {
                    if (std.mem.eql(u8, algorithm, "signed_curve25519")) {
                        result.one_time_keys = try r.optionalInt(u32);
                    } else try r.skip();
                }
                if (result.one_time_keys == null) result.one_time_keys = 0;
            } else if (std.mem.eql(u8, key, "device_unused_fallback_key_types")) {
                if (try r.peek() != .array_begin) {
                    try r.skip();
                    continue;
                }
                result.has_unused_fallback = false;
                try r.beginArray();
                while (try r.hasNextItem()) {
                    const algorithm = (try r.optionalString()) orelse continue;
                    if (std.mem.eql(u8, algorithm, "signed_curve25519")) result.has_unused_fallback = true;
                }
            } else {
                try r.skip();
            }
        }
        return result;
    }

    fn parseDeviceLists(p: *Parser, gpa: Allocator, r: *json.Reader) !void {
        p.changed.clearRetainingCapacity();
        p.left.clearRetainingCapacity();
        if (try r.peek() != .object_begin) return r.skip();
        try r.beginObject();
        while (try r.nextKey()) |key| {
            const list = if (std.mem.eql(u8, key, "changed")) &p.changed else if (std.mem.eql(u8, key, "left")) &p.left else {
                try r.skip();
                continue;
            };
            if (try r.peek() != .array_begin) {
                try r.skip();
                continue;
            }
            try r.beginArray();
            while (try r.hasNextItem()) {
                if (try r.optionalString()) |user_id| try list.append(gpa, user_id);
            }
        }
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
        p.timeline_content.clearRetainingCapacity();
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
        update.timeline_content = p.timeline_content.items;
        update.ephemeral = p.ephemeral.items;
        update.account_data = p.account_data.items;
        return update;
    }

    fn parseTimeline(p: *Parser, gpa: Allocator, r: *json.Reader, update: *RoomUpdate) !void {
        if (try r.peek() != .object_begin) return r.skip();
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "events")) {
                try p.parseTimelineEvents(gpa, r);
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

    /// Reads the timeline's events, and what the push rules read of each
    /// one's content beside it.
    fn parseTimelineEvents(p: *Parser, gpa: Allocator, r: *json.Reader) !void {
        if (try r.peek() != .array_begin) return r.skip();
        try r.beginArray();
        while (try r.nextItem()) |item| {
            if (item != .object_begin) {
                try r.skip();
                continue;
            }
            try p.timeline.ensureUnusedCapacity(gpa, 1);
            try p.timeline_content.ensureUnusedCapacity(gpa, 1);
            var content: push.Content = .{};
            p.timeline.appendAssumeCapacity(try Event.readNoting(r, &content));
            p.timeline_content.appendAssumeCapacity(content);
        }
    }

    fn parseEvents(p: *Parser, gpa: Allocator, r: *json.Reader, list: *std.ArrayList(Event)) !void {
        _ = p;
        if (try r.peek() != .array_begin) return r.skip();
        try r.beginArray();
        while (try r.nextItem()) |item| {
            if (item != .object_begin) {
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
        \\ "to_device":{"events":[{"type":"m.room.encrypted","sender":"@b:x","content":{}}]},
        \\ "device_lists":{"changed":["@b:x"],"left":[]},
        \\ "device_one_time_keys_count":{"signed_curve25519":12},
        \\ "device_unused_fallback_key_types":["signed_curve25519"],
        \\ "next_batch":"s2"}
    ;
    const Sink = struct {
        rooms: usize = 0,
        account_data: usize = 0,
        to_device: usize = 0,
        changed: usize = 0,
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
        fn toDevice(s: *@This(), events: []const Event) !void {
            s.to_device += events.len;
        }
        fn deviceLists(s: *@This(), changed: []const []const u8, left: []const []const u8) !void {
            s.changed += changed.len + left.len;
        }
    };
    var sink: Sink = .{};
    var r: json.Reader = .init(gpa, body, .empty, arena.allocator());
    const result = try parser.parse(gpa, &r, &sink);
    var stack = r.finish();
    stack.deinit(gpa);
    try std.testing.expectEqualStrings("s2", result.next_batch.?);
    try std.testing.expectEqual(@as(usize, 2), sink.rooms);
    try std.testing.expectEqual(@as(usize, 1), sink.account_data);
    try std.testing.expectEqual(@as(usize, 1), sink.to_device);
    try std.testing.expectEqual(@as(usize, 1), sink.changed);
    try std.testing.expectEqual(@as(?u32, 12), result.one_time_keys);
    try std.testing.expectEqual(@as(?bool, true), result.has_unused_fallback);
}

test "What.format" {
    var buffer: [64]u8 = undefined;
    const what: Changes.What = .{ .timeline = true, .receipts = true };
    try std.testing.expectEqualStrings("timeline,receipts", try std.mem.print(&buffer, "{f}", .{what}));
    try std.testing.expectEqualStrings("", try std.mem.print(&buffer, "{f}", .{Changes.What{}}));
}
