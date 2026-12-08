//! Push rules: which events notify the user, which of those highlight, and
//! which sound each plays, decided on the client by the rules the user
//! keeps in the account data `m.push_rules`, over the server's defaults,
//! as the client-server API's push module orders them.
//!
//!     var rules: push.Ruleset = try .parse(gpa, account_data_content, "@alice:example.org");
//!     defer rules.deinit();
//!     const actions = rules.evaluate(&event, &context);
//!     if (actions.highlight) ...
//!
//! An event is read for its rules as it is read for anything else: `Content`
//! notes the fields of its content that the default rules look at while
//! the reader passes over them, so that evaluating an event reads its
//! content no second time. A rule that looks elsewhere walks the event's
//! JSON for its key.

const std = @import("std");
const json = @import("../json.zig");

pub const glob = @import("glob.zig");
pub const Ruleset = @import("Ruleset.zig");

/// What the rules decided for an event.
pub const Actions = struct {
    notify: bool = false,
    /// Whether the event highlights: the tweak `highlight`, whose value is
    /// true when it has none.
    highlight: bool = false,
    /// The tweak `sound`, such as "default" or "ring", or null for none.
    /// It points into the ruleset that decided.
    sound: ?[]const u8 = null,
};

/// An event as the rules see it. For an event that decrypted, `type` and
/// `content` are what it decrypted to, and the rest is the event as it came.
pub const Event = struct {
    type: []const u8,
    sender: []const u8,
    state_key: ?[]const u8 = null,
    content: Content = .{},
    /// The whole event as JSON, for a key that names a field outside the
    /// content.
    raw: []const u8 = "{}",
};

/// The fields of an event's content that the default rules read, and the
/// content as JSON for any other.
pub const Content = struct {
    raw: []const u8 = "{}",
    msgtype: ?[]const u8 = null,
    body: ?[]const u8 = null,
    membership: ?[]const u8 = null,
    /// `m.relates_to.rel_type`.
    rel_type: ?[]const u8 = null,
    /// Whether the content has `m.mentions`, which turns off the rules
    /// that look for the user's name and `@room` in the body.
    has_mentions: bool = false,
    /// `m.mentions.room`, when it is a boolean.
    mentions_room: ?bool = null,
    /// `m.mentions.user_ids` as JSON, when it is an array.
    mentioned_user_ids: ?[]const u8 = null,

    /// Reads the content that starts at the reader's position, and keeps
    /// its bytes in `raw`. Content that is no object has none of the
    /// fields.
    pub fn read(r: *json.Reader) json.Error!Content {
        _ = try r.peek(); // Moves the cursor to the first byte of the value.
        const start = r.scanner.cursor;
        var content: Content = .{};
        if (try r.peek() != .object_begin) {
            try r.skip();
        } else {
            try r.beginObject();
            while (try r.nextKey()) |key| try content.readField(r, key);
        }
        content.raw = r.document()[start..r.scanner.cursor];
        return content;
    }

    /// Reads `content`, a document of its own, such as what an event
    /// decrypted to. Content nested too deep to read has none of the
    /// fields.
    pub fn readFrom(content: []const u8, arena: std.mem.Allocator) Content {
        var nesting: json.Nesting = .{};
        var r = nesting.reader(content, arena);
        var c = read(&r) catch Content{};
        c.raw = content;
        return c;
    }

    fn readField(content: *Content, r: *json.Reader, key: []const u8) json.Error!void {
        // A switch on the length rejects most keys with one compare, as
        // `event.fieldOf` does.
        switch (key.len) {
            4 => if (std.mem.eql(u8, key, "body")) {
                content.body = try r.optionalString();
                return;
            },
            7 => if (std.mem.eql(u8, key, "msgtype")) {
                content.msgtype = try r.optionalString();
                return;
            },
            10 => if (std.mem.eql(u8, key, "m.mentions")) {
                content.has_mentions = true;
                return content.readMentions(r);
            } else if (std.mem.eql(u8, key, "membership")) {
                content.membership = try r.optionalString();
                return;
            },
            12 => if (std.mem.eql(u8, key, "m.relates_to")) {
                if (try r.peek() != .object_begin) return r.skip();
                try r.beginObject();
                while (try r.nextKey()) |k| {
                    if (std.mem.eql(u8, k, "rel_type")) content.rel_type = try r.optionalString() else try r.skip();
                }
                return;
            },
            else => {},
        }
        try r.skip();
    }

    fn readMentions(content: *Content, r: *json.Reader) json.Error!void {
        if (try r.peek() != .object_begin) return r.skip();
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "room")) {
                content.mentions_room = switch (try r.peek()) {
                    .true, .false => try r.boolean(),
                    else => blk: {
                        try r.skip();
                        break :blk null;
                    },
                };
            } else if (std.mem.eql(u8, key, "user_ids")) {
                if (try r.peek() == .array_begin) content.mentioned_user_ids = try r.raw() else try r.skip();
            } else try r.skip();
        }
    }
};

/// The power levels of a room as `sender_notification_permission` reads
/// them, from the content of its `m.room.power_levels`.
pub const PowerLevels = struct {
    content: []const u8,

    /// Whether `sender` may notify the room for `key`, such as "room":
    /// whether their level, from `users` or else `users_default`, reaches
    /// the one `notifications` names, which is 50 for "room" when it names
    /// none. A key with no level is never allowed, as in ruma.
    pub fn allows(levels: PowerLevels, sender: []const u8, key: []const u8, arena: std.mem.Allocator) bool {
        var nesting: json.Nesting = .{};
        var r = nesting.reader(levels.content, arena);
        return allowsIn(&r, sender, key) catch false;
    }

    fn allowsIn(r: *json.Reader, sender: []const u8, key: []const u8) json.Error!bool {
        var user: ?i64 = null;
        var users_default: i64 = 0;
        var needed: ?i64 = if (std.mem.eql(u8, key, "room")) 50 else null;
        if (try r.peek() != .object_begin) return false;
        try r.beginObject();
        while (try r.nextKey()) |k| {
            if (std.mem.eql(u8, k, "users")) {
                if (try r.peek() != .object_begin) {
                    try r.skip();
                    continue;
                }
                try r.beginObject();
                while (try r.nextKey()) |id| {
                    if (std.mem.eql(u8, id, sender)) user = try readLevel(r) else try r.skip();
                }
            } else if (std.mem.eql(u8, k, "users_default")) {
                users_default = (try readLevel(r)) orelse 0;
            } else if (std.mem.eql(u8, k, "notifications")) {
                if (try r.peek() != .object_begin) {
                    try r.skip();
                    continue;
                }
                try r.beginObject();
                while (try r.nextKey()) |n| {
                    if (std.mem.eql(u8, n, key)) needed = (try readLevel(r)) orelse needed else try r.skip();
                }
            } else try r.skip();
        }
        const level = needed orelse return false;
        return (user orelse users_default) >= level;
    }

    /// A level, which rooms before version 10 may give as a string.
    fn readLevel(r: *json.Reader) json.Error!?i64 {
        return switch (try r.peek()) {
            .number => try r.optionalInt(i64),
            .string => std.fmt.parseInt(i64, std.mem.trim(u8, try r.string(), " "), 10) catch null,
            else => blk: {
                try r.skip();
                break :blk null;
            },
        };
    }
};

/// What an evaluation knows of the room, for the conditions that ask: a
/// plain context with the power levels at hand. A caller that loads the
/// power levels only when a rule asks passes its own type with the same
/// fields and `allowsNotification`.
pub const Context = struct {
    room_id: []const u8,
    user_id: []const u8,
    /// The user's display name in the room, or their localpart.
    display_name: []const u8,
    /// The joined and invited members, as matrix-rust-sdk counts them.
    member_count: u64,
    power_levels: ?PowerLevels = null,
    arena: std.mem.Allocator = .failing,

    pub fn allowsNotification(context: *const Context, sender: []const u8, key: []const u8) bool {
        const levels = context.power_levels orelse return false;
        return levels.allows(sender, key, context.arena);
    }
};

/// The localpart of a user id: `alice` of `@alice:example.org`.
pub fn localpart(user_id: []const u8) []const u8 {
    const rest = if (std.mem.startsWith(u8, user_id, "@")) user_id[1..] else user_id;
    return rest[0 .. std.mem.findScalar(u8, rest, ':') orelse rest.len];
}

test {
    _ = glob;
    _ = Ruleset;
}

test Content {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const c = Content.readFrom(
        \\{"msgtype":"m.text","body":"hi @room","m.mentions":{"user_ids":["@a:x"],"room":true},"m.relates_to":{"rel_type":"m.replace"},"x":[1]}
    , arena.allocator());
    try std.testing.expectEqualStrings("m.text", c.msgtype.?);
    try std.testing.expectEqualStrings("hi @room", c.body.?);
    try std.testing.expect(c.has_mentions);
    try std.testing.expectEqual(@as(?bool, true), c.mentions_room);
    try std.testing.expectEqualStrings("[\"@a:x\"]", c.mentioned_user_ids.?);
    try std.testing.expectEqualStrings("m.replace", c.rel_type.?);
}

test PowerLevels {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const levels: PowerLevels = .{ .content = "{\"users\":{\"@mod:x\":50,\"@old:x\":\"75\"},\"users_default\":0}" };
    try std.testing.expect(levels.allows("@mod:x", "room", a));
    try std.testing.expect(levels.allows("@old:x", "room", a));
    try std.testing.expect(!levels.allows("@any:x", "room", a));
    try std.testing.expect(!levels.allows("@mod:x", "other", a));
    const strict: PowerLevels = .{ .content = "{\"users\":{\"@mod:x\":50},\"notifications\":{\"room\":60}}" };
    try std.testing.expect(!strict.allows("@mod:x", "room", a));
}

test localpart {
    try std.testing.expectEqualStrings("alice", localpart("@alice:example.org"));
    try std.testing.expectEqualStrings("bob", localpart("bob"));
}
