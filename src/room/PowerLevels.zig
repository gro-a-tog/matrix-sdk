//! The power levels of a room: the level of each user and the level each
//! action needs, as the room's `m.room.power_levels` sets them and the
//! specification's defaults fill in, with the room's creators from its
//! `m.room.create`. In room version 12 the creators rank above every level;
//! before it, a room with no `m.room.power_levels` gives its creator 100.
//!
//! `parse` reads both events into one block of memory: this header, then
//! its lists, then the strings they name, as `std.array_hash_map` keeps an
//! `IndexHeader` and its indexes in one allocation. `deinit` frees the
//! block, whose size the lists give, as `IndexHeader.free` computes its
//! own. The lists are sorted by name, so that a user's level is a binary
//! search, with `std.sort.binarySearch`.

const PowerLevels = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const json = @import("../json.zig");

/// The level of a creator of a room of version 12 and later, above every
/// level an event can give, which the specification bounds by 2^53 - 1.
pub const infinite: i64 = std.math.maxInt(i64);

/// The users that `users` names, sorted by user id.
users: []const Level = &.{},
/// The level of a user that `users` does not name.
users_default: i64 = 0,
/// The level that sending an event of each named type needs, sorted by
/// type.
events: []const Level = &.{},
/// The level that sending a message event of a type not named needs.
events_default: i64 = 0,
/// The level that sending a state event of a type not named needs.
state_default: i64 = 50,
invite: i64 = 0,
kick: i64 = 50,
ban: i64 = 50,
/// The level that redacting another user's event needs, beside the level
/// of sending `m.room.redaction`.
redact: i64 = 50,
/// The level that notifying the room for each named key needs, sorted by
/// key. "room", an `@room` mention, needs 50 when it is not named.
notifications: []const Level = &.{},
/// The sender of the room's `m.room.create`, and in room version 12 also
/// the users of its `additional_creators`.
creators: []const []const u8 = &.{},
/// Whether the creators rank above every level, as in room version 12.
has_privileged_creators: bool = false,
/// Whether the room has an `m.room.power_levels`.
has_event: bool = false,

/// A name, such as a user id, an event type or a notification key, and its
/// level.
pub const Level = struct {
    name: []const u8,
    level: i64,
};

/// The levels of a room of which neither event is known: the
/// specification's defaults, and no creator.
pub const none: PowerLevels = .{};

/// Something a user does in a room, whose level `getActionLevel` gives.
pub const Action = union(enum) {
    /// Banning a user, the one named or anyone: the ban level, and for a
    /// named user a level above theirs.
    ban: ?[]const u8,
    /// Lifting a user's ban, which needs both the ban and the kick level,
    /// and for a named user a level above theirs.
    unban: ?[]const u8,
    /// Kicking a user: the kick level, and for a named user a level above
    /// theirs.
    kick: ?[]const u8,
    invite,
    /// Redacting the user's own events: the level of sending
    /// `m.room.redaction`.
    redact_own,
    /// Redacting another user's events: the redact level and the level of
    /// sending `m.room.redaction`.
    redact_other,
    /// Sending a message event of the type given.
    send_message: []const u8,
    /// Sending a state event of the type given.
    send_state: []const u8,
    /// Notifying the room for the key of `notifications` given, such as
    /// "room".
    notify: []const u8,
};

/// What `parse` reads.
pub const Source = struct {
    /// The content of the room's `m.room.power_levels`, or null when the
    /// room has none.
    power_levels: ?[]const u8 = null,
    /// The content of the room's `m.room.create`, and its sender, or null
    /// when the client knows no such event.
    create: ?[]const u8 = null,
    creator: ?[]const u8 = null,
};

/// The room versions whose creators rank above every level: 12, and
/// `org.matrix.hydra.11`, its name before it was stable. Others, among
/// them the versions the client does not know, follow version 11, as
/// matrix-rust-sdk does.
const privileged_versions = [_][]const u8{ "12", "org.matrix.hydra.11" };

/// Reads the levels of `source` into one block of `gpa`, which `deinit`
/// frees, with `arena` for what the reading needs meanwhile. A content the
/// reader cannot read, such as one nested past the 512 levels of
/// `json.Nesting`, counts as `{}`, and a value that is not an integer, or
/// a string of one as rooms before version 10 allow, counts as absent.
pub fn parse(gpa: Allocator, arena: Allocator, source: Source) Allocator.Error!*PowerLevels {
    var parts: Parts = .{};
    if (source.create) |content| readCreate(&parts, content, source.creator, arena) catch |err| switch (err) {
        error.ArenaFull => return error.OutOfMemory,
        else => parts.creators = .empty,
    };
    if (source.creator) |creator| if (parts.creators.items.len == 0) {
        try parts.creators.append(arena, creator);
    };
    if (source.power_levels) |content| {
        parts.levels.has_event = true;
        readLevels(&parts, content, arena) catch |err| switch (err) {
            error.ArenaFull => return error.OutOfMemory,
            else => {
                const is_privileged = parts.levels.has_privileged_creators;
                parts.levels = .{ .has_event = true, .has_privileged_creators = is_privileged };
                parts.users.clearRetainingCapacity();
                parts.events.clearRetainingCapacity();
                parts.notifications.clearRetainingCapacity();
            },
        };
    }
    for ([_][]Level{ parts.users.items, parts.events.items, parts.notifications.items }) |list| {
        std.mem.sortUnstable(Level, list, {}, lessThan);
    }
    return pack(gpa, &parts);
}

/// The levels and the lists `parse` gathers before it packs them.
const Parts = struct {
    levels: PowerLevels = .{},
    users: std.ArrayList(Level) = .empty,
    events: std.ArrayList(Level) = .empty,
    notifications: std.ArrayList(Level) = .empty,
    creators: std.ArrayList([]const u8) = .empty,
};

/// What reading a content fails with: the reader's errors, which make the
/// content unreadable, and `ArenaFull` when a list did not grow, which
/// `parse` returns as `error.OutOfMemory`.
const ReadError = json.Error || error{ArenaFull};

fn readCreate(parts: *Parts, content: []const u8, creator: ?[]const u8, arena: Allocator) ReadError!void {
    var nesting: json.Nesting = .{};
    var r = nesting.reader(content, arena);
    if (try r.peek() != .object_begin) return;
    // The version comes first only by chance, so the additional creators
    // wait in a list of their own until the object ends.
    var version: []const u8 = "1";
    var additional: std.ArrayList([]const u8) = .empty;
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "room_version")) {
            version = (try r.optionalString()) orelse "1";
        } else if (std.mem.eql(u8, key, "additional_creators") and try r.peek() == .array_begin) {
            try r.beginArray();
            while (try r.nextItem()) |item| {
                if (item != .string) {
                    try r.skip();
                    continue;
                }
                additional.append(arena, try r.string()) catch return error.ArenaFull;
            }
        } else try r.skip();
    }
    for (privileged_versions) |v| if (std.mem.eql(u8, v, version)) {
        parts.levels.has_privileged_creators = true;
    };
    if (creator) |c| parts.creators.append(arena, c) catch return error.ArenaFull;
    if (!parts.levels.has_privileged_creators) return;
    for (additional.items) |user_id| {
        if (creator) |c| if (std.mem.eql(u8, c, user_id)) continue;
        parts.creators.append(arena, user_id) catch return error.ArenaFull;
    }
}

fn readLevels(parts: *Parts, content: []const u8, arena: Allocator) ReadError!void {
    var nesting: json.Nesting = .{};
    var r = nesting.reader(content, arena);
    if (try r.peek() != .object_begin) return;
    const levels = &parts.levels;
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "users")) {
            try readMap(&r, &parts.users, arena);
        } else if (std.mem.eql(u8, key, "events")) {
            try readMap(&r, &parts.events, arena);
        } else if (std.mem.eql(u8, key, "notifications")) {
            try readMap(&r, &parts.notifications, arena);
        } else {
            inline for (.{ "users_default", "events_default", "state_default", "invite", "kick", "ban", "redact" }) |name| {
                if (std.mem.eql(u8, key, name)) {
                    if (try readLevel(&r)) |level| @field(levels, name) = level;
                    break;
                }
            } else try r.skip();
        }
    }
}

/// Reads an object of levels into `list`, skipping the values that are
/// no level, or skips a value that is no object.
fn readMap(r: *json.Reader, list: *std.ArrayList(Level), arena: Allocator) ReadError!void {
    if (try r.peek() != .object_begin) return r.skip();
    try r.beginObject();
    while (try r.nextKey()) |name| {
        const level = (try readLevel(r)) orelse continue;
        list.append(arena, .{ .name = name, .level = level }) catch return error.ArenaFull;
    }
}

/// Reads a level: an integer, or a string of one, which rooms before
/// version 10 allow, as `push.PowerLevels` read them. Anything else, and a
/// number past the specification's bounds, is no level.
fn readLevel(r: *json.Reader) json.Error!?i64 {
    const level = switch (try r.peek()) {
        .number => try r.optionalInt(i64),
        .string => std.fmt.parseInt(i64, std.mem.trim(u8, try r.string(), " "), 10) catch null,
        else => blk: {
            try r.skip();
            break :blk null;
        },
    } orelse return null;
    const bound = (1 << 53) - 1;
    if (level < -bound or level > bound) return null;
    return level;
}

fn lessThan(_: void, a: Level, b: Level) bool {
    return std.mem.lessThan(u8, a.name, b.name);
}

/// Copies the levels and lists of `parts` into one block of `gpa`: the
/// header, the three lists of levels, the creators, and the bytes of every
/// name.
fn pack(gpa: Allocator, parts: *const Parts) Allocator.Error!*PowerLevels {
    const lists = [_][]const Level{ parts.users.items, parts.events.items, parts.notifications.items };
    var level_count: usize = 0;
    var string_bytes: usize = 0;
    for (lists) |list| {
        level_count += list.len;
        for (list) |l| string_bytes += l.name.len;
    }
    for (parts.creators.items) |c| string_bytes += c.len;
    const size = blockSize(level_count, parts.creators.items.len, string_bytes);
    const bytes = try gpa.alignedAlloc(u8, .of(PowerLevels), size);
    const levels: *PowerLevels = @ptrCast(bytes.ptr);
    levels.* = parts.levels;

    const level_start: [*]Level = @ptrCast(@alignCast(bytes.ptr + @sizeOf(PowerLevels)));
    const all_levels = level_start[0..level_count];
    const creator_start: [*][]const u8 = @ptrCast(@alignCast(bytes.ptr + @sizeOf(PowerLevels) + level_count * @sizeOf(Level)));
    const creators = creator_start[0..parts.creators.items.len];
    var strings = bytes[bytes.len - string_bytes ..];

    var at: usize = 0;
    var packed_lists: [3][]const Level = undefined;
    for (lists, &packed_lists) |list, *out| {
        for (list, all_levels[at..][0..list.len]) |l, *dest| {
            dest.* = .{ .name = takeString(&strings, l.name), .level = l.level };
        }
        out.* = all_levels[at..][0..list.len];
        at += list.len;
    }
    for (parts.creators.items, creators) |c, *dest| dest.* = takeString(&strings, c);
    std.lang.assert(strings.len == 0);
    levels.users = packed_lists[0];
    levels.events = packed_lists[1];
    levels.notifications = packed_lists[2];
    levels.creators = creators;
    return levels;
}

/// Copies `s` to the front of `strings`, and moves its front past it.
fn takeString(strings: *[]u8, s: []const u8) []const u8 {
    const dest = strings.*[0..s.len];
    @memcpy(dest, s);
    strings.* = strings.*[s.len..];
    return dest;
}

fn blockSize(level_count: usize, creator_count: usize, string_bytes: usize) usize {
    return @sizeOf(PowerLevels) + level_count * @sizeOf(Level) + creator_count * @sizeOf([]const u8) + string_bytes;
}

// The lists follow the header, and the creators the lists, without a gap.
comptime {
    std.lang.assert(@sizeOf(PowerLevels) % @alignOf(Level) == 0);
    std.lang.assert(@sizeOf(Level) % @alignOf([]const u8) == 0);
}

/// Frees the block `parse` made.
pub fn deinit(levels: *PowerLevels, gpa: Allocator) void {
    var string_bytes: usize = 0;
    for ([_][]const Level{ levels.users, levels.events, levels.notifications }) |list| {
        for (list) |l| string_bytes += l.name.len;
    }
    for (levels.creators) |c| string_bytes += c.len;
    const level_count = levels.users.len + levels.events.len + levels.notifications.len;
    const ptr: [*]align(@alignOf(PowerLevels)) u8 = @ptrCast(levels);
    gpa.free(ptr[0..blockSize(level_count, levels.creators.len, string_bytes)]);
}

/// The level of `name` in `list`, or null when the list does not name it.
fn find(list: []const Level, name: []const u8) ?i64 {
    const i = std.sort.binarySearch(Level, list, name, orderName) orelse return null;
    return list[i].level;
}

fn orderName(name: []const u8, item: Level) std.math.Order {
    return std.mem.order(u8, name, item.name);
}

/// Whether `user_id` created the room, as its `m.room.create` says.
pub fn isCreator(levels: *const PowerLevels, user_id: []const u8) bool {
    for (levels.creators) |c| if (std.mem.eql(u8, c, user_id)) return true;
    return false;
}

/// The level of `user_id`: `infinite` for a creator of a room of version
/// 12, else the level `users` gives, else the default; in a room with no
/// `m.room.power_levels`, 100 for its creator and 0 for everyone else.
pub fn getUserLevel(levels: *const PowerLevels, user_id: []const u8) i64 {
    if (levels.isCreator(user_id)) {
        if (levels.has_privileged_creators) return infinite;
        if (!levels.has_event) return 100;
    }
    return find(levels.users, user_id) orelse levels.users_default;
}

/// The level that `action` needs, whoever it is done to, or null for
/// notifying with a key the levels give no level for, which no one may,
/// as for matrix-rust-sdk.
pub fn getActionLevel(levels: *const PowerLevels, action: Action) ?i64 {
    return switch (action) {
        .ban => levels.ban,
        .unban => @max(levels.ban, levels.kick),
        .kick => levels.kick,
        .invite => levels.invite,
        .redact_own => levels.getEventLevel("m.room.redaction", false),
        .redact_other => @max(levels.redact, levels.getEventLevel("m.room.redaction", false)),
        .send_message => |event_type| levels.getEventLevel(event_type, false),
        .send_state => |event_type| levels.getEventLevel(event_type, true),
        .notify => |key| find(levels.notifications, key) orelse
            if (std.mem.eql(u8, key, "room")) 50 else null,
    };
}

/// The level that sending an event of `event_type` needs, a state event's
/// when `is_state`.
pub fn getEventLevel(levels: *const PowerLevels, event_type: []const u8, is_state: bool) i64 {
    return find(levels.events, event_type) orelse
        if (is_state) levels.state_default else levels.events_default;
}

/// Whether the power levels let `user_id` do `action`: whether the user's
/// level reaches the one the action needs, and for a ban, an unban or a
/// kick of a named user, whether it is above that user's. Membership is
/// not asked: the specification lets only a joined user do any of these.
pub fn allows(levels: *const PowerLevels, user_id: []const u8, action: Action) bool {
    const needed = levels.getActionLevel(action) orelse return false;
    const level = levels.getUserLevel(user_id);
    if (level < needed) return false;
    const target = switch (action) {
        .ban, .unban, .kick => |t| t orelse return true,
        else => return true,
    };
    return levels.getUserLevel(target) < level;
}

const testing = std.testing;

fn parseForTest(arena: *std.heap.ArenaAllocator, source: Source) !*PowerLevels {
    return parse(testing.allocator, arena.allocator(), source);
}

test getUserLevel {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const levels = try parseForTest(&arena, .{
        .power_levels = "{\"users\":{\"@mod:x\":50,\"@old:x\":\"75\",\"@odd:x\":1.5,\"@admin:x\":100},\"users_default\":10}",
        .create = "{\"room_version\":\"11\"}",
        .creator = "@admin:x",
    });
    defer levels.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 50), levels.getUserLevel("@mod:x"));
    try testing.expectEqual(@as(i64, 75), levels.getUserLevel("@old:x"));
    // A level that is no integer counts as absent.
    try testing.expectEqual(@as(i64, 10), levels.getUserLevel("@odd:x"));
    try testing.expectEqual(@as(i64, 10), levels.getUserLevel("@nobody:x"));
    try testing.expectEqual(@as(i64, 100), levels.getUserLevel("@admin:x"));
    try testing.expect(!levels.has_privileged_creators);
}

test "a room with no power levels gives its creator 100, or infinite from version 12" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const v11 = try parseForTest(&arena, .{ .create = "{\"room_version\":\"11\"}", .creator = "@c:x" });
    defer v11.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 100), v11.getUserLevel("@c:x"));
    try testing.expectEqual(@as(i64, 0), v11.getUserLevel("@d:x"));
    try testing.expectEqual(@as(?i64, 50), v11.getActionLevel(.{ .send_state = "m.room.name" }));
    try testing.expectEqual(@as(?i64, 0), v11.getActionLevel(.{ .send_message = "m.room.message" }));
    try testing.expectEqual(@as(?i64, 0), v11.getActionLevel(.invite));
    try testing.expect(v11.allows("@c:x", .{ .kick = "@d:x" }));
    try testing.expect(!v11.allows("@d:x", .{ .kick = null }));

    const v12 = try parseForTest(&arena, .{
        .create = "{\"room_version\":\"12\",\"additional_creators\":[\"@e:x\",7,\"@c:x\"]}",
        .creator = "@c:x",
        .power_levels = "{\"users\":{\"@c:x\":1,\"@m:x\":100}}",
    });
    defer v12.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), v12.creators.len);
    try testing.expectEqual(infinite, v12.getUserLevel("@c:x"));
    try testing.expectEqual(infinite, v12.getUserLevel("@e:x"));
    try testing.expectEqual(@as(i64, 100), v12.getUserLevel("@m:x"));
    // No one outranks a creator, not even another.
    try testing.expect(!v12.allows("@m:x", .{ .ban = "@c:x" }));
    try testing.expect(!v12.allows("@e:x", .{ .kick = "@c:x" }));
    try testing.expect(v12.allows("@e:x", .{ .kick = "@m:x" }));

    // Before version 12 the additional creators are no creators.
    const v11_more = try parseForTest(&arena, .{ .create = "{\"additional_creators\":[\"@e:x\"]}", .creator = "@c:x" });
    defer v11_more.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 0), v11_more.getUserLevel("@e:x"));
}

test getActionLevel {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const levels = try parseForTest(&arena, .{
        .power_levels = "{\"events\":{\"m.room.name\":100,\"m.room.redaction\":20,\"m.reaction\":5},\"events_default\":1,\"state_default\":60," ++
            "\"invite\":30,\"kick\":40,\"ban\":45,\"redact\":15,\"notifications\":{\"room\":70,\"other\":3},\"users\":[1,2]}",
    });
    defer levels.deinit(testing.allocator);
    try testing.expectEqual(@as(?i64, 100), levels.getActionLevel(.{ .send_state = "m.room.name" }));
    try testing.expectEqual(@as(?i64, 60), levels.getActionLevel(.{ .send_state = "m.room.topic" }));
    try testing.expectEqual(@as(?i64, 5), levels.getActionLevel(.{ .send_message = "m.reaction" }));
    try testing.expectEqual(@as(?i64, 1), levels.getActionLevel(.{ .send_message = "m.room.message" }));
    try testing.expectEqual(@as(?i64, 30), levels.getActionLevel(.invite));
    try testing.expectEqual(@as(?i64, 40), levels.getActionLevel(.{ .kick = null }));
    try testing.expectEqual(@as(?i64, 45), levels.getActionLevel(.{ .ban = null }));
    try testing.expectEqual(@as(?i64, 45), levels.getActionLevel(.{ .unban = null }));
    try testing.expectEqual(@as(?i64, 20), levels.getActionLevel(.redact_own));
    try testing.expectEqual(@as(?i64, 20), levels.getActionLevel(.redact_other));
    try testing.expectEqual(@as(?i64, 70), levels.getActionLevel(.{ .notify = "room" }));
    try testing.expectEqual(@as(?i64, 3), levels.getActionLevel(.{ .notify = "other" }));
    try testing.expectEqual(@as(?i64, null), levels.getActionLevel(.{ .notify = "unknown" }));
    // `users` that is no object names no one.
    try testing.expectEqual(@as(usize, 0), levels.users.len);
}

test allows {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const levels = try parseForTest(&arena, .{
        .power_levels = "{\"users\":{\"@admin:x\":100,\"@mod:x\":50,\"@peer:x\":50},\"kick\":50,\"ban\":50,\"redact\":50}",
    });
    defer levels.deinit(testing.allocator);
    try testing.expect(levels.allows("@mod:x", .{ .kick = "@user:x" }));
    // Not a peer, nor someone above.
    try testing.expect(!levels.allows("@mod:x", .{ .kick = "@peer:x" }));
    try testing.expect(!levels.allows("@mod:x", .{ .ban = "@admin:x" }));
    try testing.expect(levels.allows("@admin:x", .{ .ban = "@mod:x" }));
    try testing.expect(!levels.allows("@user:x", .{ .kick = null }));
    try testing.expect(levels.allows("@user:x", .invite));
    try testing.expect(levels.allows("@user:x", .redact_own));
    try testing.expect(!levels.allows("@user:x", .redact_other));
    try testing.expect(levels.allows("@mod:x", .redact_other));
    try testing.expect(levels.allows("@mod:x", .{ .notify = "room" }));
    try testing.expect(!levels.allows("@user:x", .{ .notify = "room" }));
    try testing.expect(!levels.allows("@admin:x", .{ .notify = "nothing" }));
}

test "unreadable content counts as empty" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const deep = "{\"users\":{\"@a:x\":99},\"x\":" ++ @as([600]u8, @splat('[')) ++ @as([600]u8, @splat(']')) ++ "}";
    const levels = try parseForTest(&arena, .{ .power_levels = deep, .creator = "@a:x" });
    defer levels.deinit(testing.allocator);
    try testing.expect(levels.has_event);
    try testing.expectEqual(@as(i64, 0), levels.getUserLevel("@a:x"));
    try testing.expectEqual(@as(i64, 50), levels.state_default);
}

test "a block holds every name, also those with escapes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const levels = try parseForTest(&arena, .{
        .power_levels = "{\"users\":{\"@b:x\":1,\"@a\\u0021:x\":2},\"events\":{\"z\":3,\"y\":4}}",
        .create = "{}",
        .creator = "@c:x",
    });
    // Nothing of the block points into the arena.
    arena.deinit();
    arena = .init(testing.allocator);
    defer levels.deinit(testing.allocator);
    try testing.expectEqualStrings("@a!:x", levels.users[0].name);
    try testing.expectEqual(@as(i64, 2), levels.getUserLevel("@a!:x"));
    try testing.expectEqualStrings("y", levels.events[0].name);
    try testing.expectEqualStrings("@c:x", levels.creators[0]);
}
