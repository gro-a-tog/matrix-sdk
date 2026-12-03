//! Matrix events as the client reads them: the few top-level fields it
//! needs to file an event, and the event's bytes as they came, which the
//! store keeps and an app decodes further.
//!
//! Every slice in an `Event` points into the document it was read from, or
//! into the reader's arena for a string with escapes, so an `Event` lives
//! as long as that document.

const std = @import("std");
const json = @import("json.zig");

/// An event, read from the client-server API.
pub const Event = struct {
    /// The whole event as JSON.
    raw: []const u8,
    /// `event_id`, which is empty for an event read without one, such as
    /// the stripped state of an invite.
    id: []const u8 = "",
    type: []const u8 = "",
    sender: []const u8 = "",
    /// `state_key`, present on state events only.
    state_key: ?[]const u8 = null,
    origin_server_ts: i64 = 0,
    /// `content` as JSON.
    content: []const u8 = "{}",
    /// The top-level `redacts` of a redaction in rooms before version 11.
    /// From version 11 it is in the content, which `redactsId` reads.
    redacts: ?[]const u8 = null,
    /// `unsigned.transaction_id`: the id the sender's own client gave the
    /// event, which the server returns to that client only.
    transaction_id: ?[]const u8 = null,
    /// Whether `unsigned.redacted_because` is present.
    is_redacted: bool = false,

    /// Reads the event whose object starts at the reader's position.
    pub fn read(r: *json.Reader) json.Error!Event {
        _ = try r.peek();
        const start = r.scanner.cursor;
        var event: Event = .{ .raw = undefined };
        try r.beginObject();
        while (try r.nextKey()) |key| {
            switch (fieldOf(key)) {
                .event_id => event.id = try r.string(),
                .type => event.type = try r.string(),
                .sender => event.sender = try r.string(),
                .state_key => event.state_key = try r.optionalString(),
                .origin_server_ts => event.origin_server_ts = try r.int(i64),
                .content => event.content = try r.raw(),
                .redacts => event.redacts = try r.optionalString(),
                .unsigned => try readUnsigned(r, &event),
                .other => try r.skip(),
            }
        }
        event.raw = r.document()[start..r.scanner.cursor];
        return event;
    }

    fn readUnsigned(r: *json.Reader, event: *Event) json.Error!void {
        if (try r.peek() != .object_begin) return r.skip();
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "transaction_id")) {
                event.transaction_id = try r.optionalString();
            } else if (std.mem.eql(u8, key, "redacted_because")) {
                event.is_redacted = try r.peek() == .object_begin;
                try r.skip();
            } else {
                try r.skip();
            }
        }
    }

    pub fn isState(event: Event) bool {
        return event.state_key != null;
    }

    pub fn isEncrypted(event: Event) bool {
        return std.mem.eql(u8, event.type, "m.room.encrypted");
    }
};

const Field = enum { event_id, type, sender, state_key, origin_server_ts, content, redacts, unsigned, other };

fn fieldOf(key: []const u8) Field {
    // The keys of an event are few and short, so a switch on the length
    // first rejects most keys with one compare.
    return switch (key.len) {
        4 => if (std.mem.eql(u8, key, "type")) .type else .other,
        6 => if (std.mem.eql(u8, key, "sender")) .sender else .other,
        7 => if (std.mem.eql(u8, key, "content")) .content else if (std.mem.eql(u8, key, "redacts")) .redacts else .other,
        8 => if (std.mem.eql(u8, key, "event_id")) .event_id else if (std.mem.eql(u8, key, "unsigned")) .unsigned else .other,
        9 => if (std.mem.eql(u8, key, "state_key")) .state_key else .other,
        16 => if (std.mem.eql(u8, key, "origin_server_ts")) .origin_server_ts else .other,
        else => .other,
    };
}

/// The relation an event's content declares in `m.relates_to`.
pub const Relation = struct {
    kind: Kind = .none,
    /// The event it relates to.
    event_id: []const u8 = "",
    /// The key of an annotation, such as the emoji of a reaction.
    key: []const u8 = "",

    pub const Kind = enum(u8) {
        none,
        /// `m.annotation`: a reaction.
        annotation,
        /// `m.replace`: an edit.
        replace,
        /// `m.thread`
        thread,
        /// `m.in_reply_to` with no `rel_type`: a reply.
        reply,
        other,
    };

    /// Reads the relation from `content`. Content that is no object, or
    /// has no `m.relates_to`, relates to nothing.
    pub fn read(r: *json.Reader) json.Error!Relation {
        var relation: Relation = .{};
        if (try r.peek() != .object_begin) {
            try r.skip();
            return relation;
        }
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (!std.mem.eql(u8, key, "m.relates_to") or try r.peek() != .object_begin) {
                try r.skip();
                continue;
            }
            try r.beginObject();
            var rel_type: ?[]const u8 = null;
            while (try r.nextKey()) |field| {
                if (std.mem.eql(u8, field, "rel_type")) {
                    rel_type = try r.optionalString();
                } else if (std.mem.eql(u8, field, "event_id")) {
                    relation.event_id = (try r.optionalString()) orelse "";
                } else if (std.mem.eql(u8, field, "key")) {
                    relation.key = (try r.optionalString()) orelse "";
                } else if (std.mem.eql(u8, field, "m.in_reply_to") and try r.peek() == .object_begin) {
                    try r.beginObject();
                    while (try r.nextKey()) |reply_field| {
                        if (std.mem.eql(u8, reply_field, "event_id") and relation.event_id.len == 0) {
                            relation.event_id = (try r.optionalString()) orelse "";
                            if (relation.kind == .none) relation.kind = .reply;
                        } else {
                            try r.skip();
                        }
                    }
                } else {
                    try r.skip();
                }
            }
            if (rel_type) |t| relation.kind = kindOf(t);
        }
        return relation;
    }

    fn kindOf(rel_type: []const u8) Kind {
        if (std.mem.eql(u8, rel_type, "m.annotation")) return .annotation;
        if (std.mem.eql(u8, rel_type, "m.replace")) return .replace;
        if (std.mem.eql(u8, rel_type, "m.thread")) return .thread;
        return .other;
    }
};

/// The keys of a state event's content that survive a redaction, by event
/// type, as the redaction algorithm of room version 11 lists them.
fn keptContentKeys(event_type: []const u8) []const []const u8 {
    const kept = [_]struct { []const u8, []const []const u8 }{
        .{ "m.room.member", &.{ "membership", "join_authorised_via_users_server", "third_party_invite" } },
        .{ "m.room.join_rules", &.{ "join_rule", "allow" } },
        .{ "m.room.history_visibility", &.{"history_visibility"} },
        .{ "m.room.power_levels", &.{ "ban", "events", "events_default", "invite", "kick", "redact", "state_default", "users", "users_default" } },
        .{ "m.room.redaction", &.{"redacts"} },
    };
    for (kept) |entry| {
        if (std.mem.eql(u8, entry[0], event_type)) return entry[1];
    }
    return &.{};
}

/// Writes `event` as a redaction leaves it: its top-level keys that the
/// algorithm keeps, its content cut to the keys it keeps, and
/// `unsigned.redacted_because` naming the redaction. `m.room.create`
/// keeps its whole content, as room version 11 says.
pub fn writeRedacted(w: *std.Io.Writer, event: Event, redaction_id: []const u8, gpa: std.mem.Allocator, stack: *std.BitStackUnmanaged, arena: std.mem.Allocator) (std.Io.Writer.Error || json.Error)!void {
    try w.writeAll("{\"event_id\":");
    try json.writeString(w, event.id);
    try w.writeAll(",\"type\":");
    try json.writeString(w, event.type);
    try w.writeAll(",\"sender\":");
    try json.writeString(w, event.sender);
    try w.print(",\"origin_server_ts\":{d}", .{event.origin_server_ts});
    if (event.state_key) |key| {
        try w.writeAll(",\"state_key\":");
        try json.writeString(w, key);
    }
    try w.writeAll(",\"content\":");
    if (std.mem.eql(u8, event.type, "m.room.create")) {
        try w.writeAll(event.content);
    } else {
        const kept = keptContentKeys(event.type);
        try w.writeByte('{');
        if (kept.len != 0) {
            var r: json.Reader = .init(gpa, event.content, stack.*, arena);
            defer stack.* = r.finish();
            var first = true;
            if (try r.peek() == .object_begin) {
                try r.beginObject();
                while (try r.nextKey()) |key| {
                    const value = try r.raw();
                    for (kept) |k| {
                        if (!std.mem.eql(u8, k, key)) continue;
                        if (!first) try w.writeByte(',');
                        first = false;
                        try json.writeString(w, key);
                        try w.writeByte(':');
                        try w.writeAll(value);
                    }
                }
            }
        }
        try w.writeByte('}');
    }
    try w.writeAll(",\"unsigned\":{\"redacted_because\":{\"event_id\":");
    try json.writeString(w, redaction_id);
    try w.writeAll("}}}");
}

/// The event a redaction removes: `content.redacts` from room version 11,
/// or the top-level `redacts` before it.
pub fn redactsId(event: Event, gpa: std.mem.Allocator, stack: *std.BitStackUnmanaged, arena: std.mem.Allocator) json.Error!?[]const u8 {
    if (try json.findString(gpa, event.content, &.{"redacts"}, stack, arena)) |id| return id;
    return event.redacts;
}

test Event {
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var stack: std.BitStackUnmanaged = .empty;
    defer stack.deinit(gpa);
    const doc =
        \\{"type":"m.room.message","content":{"body":"hi","m.relates_to":{"m.in_reply_to":{"event_id":"$a"}}},
        \\ "event_id":"$e1","sender":"@alice:example.org","origin_server_ts":1700000000000,
        \\ "unsigned":{"age":5,"transaction_id":"m1.1"}}
    ;
    var r: json.Reader = .init(gpa, doc, stack, arena.allocator());
    const event = try Event.read(&r);
    stack = r.finish();
    try std.testing.expectEqualStrings("$e1", event.id);
    try std.testing.expectEqualStrings("m.room.message", event.type);
    try std.testing.expectEqualStrings("@alice:example.org", event.sender);
    try std.testing.expectEqual(@as(i64, 1700000000000), event.origin_server_ts);
    try std.testing.expectEqualStrings("m1.1", event.transaction_id.?);
    try std.testing.expectEqual(null, event.state_key);
    try std.testing.expectEqualStrings(doc, event.raw);

    var cr: json.Reader = .init(gpa, event.content, stack, arena.allocator());
    const relation = try Relation.read(&cr);
    stack = cr.finish();
    try std.testing.expectEqual(Relation.Kind.reply, relation.kind);
    try std.testing.expectEqualStrings("$a", relation.event_id);

    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try writeRedacted(&out.writer, event, "$r", gpa, &stack, arena.allocator());
    try std.testing.expectEqualStrings(
        \\{"event_id":"$e1","type":"m.room.message","sender":"@alice:example.org","origin_server_ts":1700000000000,"content":{},"unsigned":{"redacted_because":{"event_id":"$r"}}}
    , out.written());
}

test writeRedacted {
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var stack: std.BitStackUnmanaged = .empty;
    defer stack.deinit(gpa);
    const member: Event = .{
        .raw = "",
        .id = "$m",
        .type = "m.room.member",
        .sender = "@bob:x",
        .state_key = "@bob:x",
        .origin_server_ts = 5,
        .content = "{\"membership\":\"join\",\"displayname\":\"Bob\"}",
    };
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try writeRedacted(&out.writer, member, "$r", gpa, &stack, arena.allocator());
    try std.testing.expectEqualStrings(
        \\{"event_id":"$m","type":"m.room.member","sender":"@bob:x","origin_server_ts":5,"state_key":"@bob:x","content":{"membership":"join"},"unsigned":{"redacted_because":{"event_id":"$r"}}}
    , out.written());
}
