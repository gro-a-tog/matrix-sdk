//! Matrix events as the client reads them: the few top-level fields it
//! needs to file an event, and the event's bytes as they came, which the
//! store keeps and an app decodes further.
//!
//! Every slice in an `Event` points into the document it was read from, or
//! into the reader's arena for a string with escapes, so an `Event` lives
//! as long as that document.

const std = @import("std");
const json = @import("json.zig");
const push = @import("push/root.zig");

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
    /// What the content of an `m.room.encrypted` event names, and nothing
    /// for any other event.
    encrypted: Encrypted = .{},

    /// Reads the event whose object starts at the reader's position. The
    /// content of an encrypted event is read as the reader passes over it,
    /// when its type came first, as servers write it, and read once more
    /// at the end when it came after.
    pub fn read(r: *json.Reader) json.Error!Event {
        return readNoting(r, null);
    }

    /// Reads an event as `read` does, and notes in `noted`, when it is
    /// given, the fields of a clear event's content that the push rules
    /// read, as the reader passes over them.
    pub fn readNoting(r: *json.Reader, noted: ?*push.Content) json.Error!Event {
        _ = try r.peek();
        const start = r.scanner.cursor;
        var event: Event = .{ .raw = undefined };
        var has_read_encrypted = false;
        try r.beginObject();
        while (try r.nextKey()) |key| {
            switch (fieldOf(key)) {
                .event_id => event.id = try r.string(),
                .type => event.type = try r.string(),
                .sender => event.sender = try r.string(),
                .state_key => event.state_key = try r.optionalString(),
                .origin_server_ts => event.origin_server_ts = try r.int(i64),
                .content => if (event.isEncrypted()) {
                    _ = try r.peek(); // Moves the cursor to the first byte of the content.
                    const content_start = r.scanner.cursor;
                    event.encrypted = try Encrypted.read(r);
                    event.content = r.document()[content_start..r.scanner.cursor];
                    has_read_encrypted = true;
                } else if (noted) |content| {
                    content.* = try push.Content.read(r);
                    event.content = content.raw;
                } else {
                    event.content = try r.raw();
                },
                .redacts => event.redacts = try r.optionalString(),
                .unsigned => try readUnsigned(r, &event),
                .other => try r.skip(),
            }
        }
        event.raw = r.document()[start..r.scanner.cursor];
        if (!has_read_encrypted and event.isEncrypted()) {
            // The reader is inside a bigger document, so this one keeps
            // its own nesting. Content nested too deep names nothing.
            var nesting: json.Nesting = .{};
            var content = nesting.reader(event.content, r.arena);
            event.encrypted = Encrypted.read(&content) catch .{};
        }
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

    /// Whether the event holds a message to decrypt: it is encrypted, and
    /// no redaction emptied its content.
    pub fn hasCiphertext(event: Event) bool {
        return event.isEncrypted() and !event.is_redacted;
    }
};

/// The algorithm of the Megolm sessions that encrypt room events.
pub const megolm_algorithm = "m.megolm.v1.aes-sha2";

/// What the content of an `m.room.encrypted` event names: enough to find
/// the session that decrypts it and to decrypt it, which the reader notes
/// in passing so that decrypting reads the content no second time. The
/// slices point where the event's do. The deprecated `sender_key`, which
/// only a notice that withholds every key of a device needs, is read from
/// the content when a session is new to the machine, so that the events a
/// page holds do not each carry it.
pub const Encrypted = struct {
    /// Whether `algorithm` is `m.megolm.v1.aes-sha2`.
    is_megolm: bool = false,
    /// Whether the content has `m.relates_to`, which a relation keeps in
    /// the clear.
    has_relation: bool = false,
    /// The id of the Megolm session in base64.
    session_id: []const u8 = "",
    /// The Megolm message in base64.
    ciphertext: []const u8 = "",

    /// Reads the content that starts at the reader's position. Content
    /// that is no object names nothing.
    pub fn read(r: *json.Reader) json.Error!Encrypted {
        var encrypted: Encrypted = .{};
        if (try r.peek() != .object_begin) {
            try r.skip();
            return encrypted;
        }
        try r.beginObject();
        while (try r.nextKey()) |key| {
            switch (key.len) {
                9 => if (std.mem.eql(u8, key, "algorithm")) {
                    encrypted.is_megolm = std.mem.eql(u8, (try r.optionalString()) orelse "", megolm_algorithm);
                    continue;
                },
                10 => if (std.mem.eql(u8, key, "session_id")) {
                    encrypted.session_id = (try r.optionalString()) orelse "";
                    continue;
                } else if (std.mem.eql(u8, key, "ciphertext")) {
                    // An Olm message's ciphertext is an object, which
                    // names no Megolm message.
                    encrypted.ciphertext = (try r.optionalString()) orelse "";
                    continue;
                },
                12 => if (std.mem.eql(u8, key, "m.relates_to")) {
                    encrypted.has_relation = true;
                },
                else => {},
            }
            try r.skip();
        }
        return encrypted;
    }
};

/// Why a device sent no room key, as the `code` of an
/// `m.room_key.withheld` notice says.
pub const Withheld = enum(u8) {
    /// No notice came.
    none,
    /// `m.blacklisted`: the sender refuses the device.
    blacklisted,
    /// `m.unverified`: the sender shares only with verified devices.
    unverified,
    /// `m.unauthorised`: the device may not have the key.
    unauthorised,
    /// `m.unavailable`: the sender does not have the key.
    unavailable,
    /// `m.no_olm`: the sender could not start an Olm session with the
    /// device, as when the server held no one-time key for it.
    no_olm,
    /// A code the specification does not name.
    other,

    /// The reason that the notice's `code`, `text`, names.
    pub fn parse(text: []const u8) Withheld {
        inline for (.{ "blacklisted", "unverified", "unauthorised", "unavailable", "no_olm" }) |name| {
            if (std.mem.eql(u8, text, "m." ++ name)) return @field(Withheld, name);
        }
        return .other;
    }

    /// The code as a notice writes it, or "" for `none` and `other`.
    pub fn code(w: Withheld) []const u8 {
        return switch (w) {
            .none, .other => "",
            inline else => |tag| "m." ++ @tagName(tag),
        };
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
pub fn writeRedacted(w: *std.Io.Writer, event: Event, redaction_id: []const u8, arena: std.mem.Allocator) (std.Io.Writer.Error || json.Error)!void {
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
            var nesting: json.Nesting = .{};
            var r = nesting.reader(event.content, arena);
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
pub fn redactsId(event: Event, arena: std.mem.Allocator) json.Error!?[]const u8 {
    if (try json.findString(event.content, &.{"redacts"}, arena)) |id| return id;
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
    try writeRedacted(&out.writer, event, "$r", arena.allocator());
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
    try writeRedacted(&out.writer, member, "$r", arena.allocator());
    try std.testing.expectEqualStrings(
        \\{"event_id":"$m","type":"m.room.member","sender":"@bob:x","origin_server_ts":5,"state_key":"@bob:x","content":{"membership":"join"},"unsigned":{"redacted_because":{"event_id":"$r"}}}
    , out.written());
}

test Encrypted {
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var stack: std.BitStackUnmanaged = .empty;
    defer stack.deinit(gpa);
    const content =
        \\{"algorithm":"m.megolm.v1.aes-sha2","ciphertext":"AwgA","device_id":"D","sender_key":"Sk","session_id":"Id","m.relates_to":{"rel_type":"m.annotation"}}
    ;
    // The type before the content, as servers write events, and after it.
    const docs = [_][]const u8{
        "{\"type\":\"m.room.encrypted\",\"event_id\":\"$e\",\"content\":" ++ content ++ "}",
        "{\"content\":" ++ content ++ ",\"event_id\":\"$e\",\"type\":\"m.room.encrypted\"}",
    };
    for (docs) |doc| {
        var r: json.Reader = .init(gpa, doc, stack, arena.allocator());
        const e = try Event.read(&r);
        stack = r.finish();
        try std.testing.expectEqualStrings(content, e.content);
        try std.testing.expect(e.encrypted.is_megolm and e.encrypted.has_relation);
        try std.testing.expectEqualStrings("Id", e.encrypted.session_id);
        try std.testing.expectEqualStrings("AwgA", e.encrypted.ciphertext);
    }
    // Any other event names nothing.
    var r: json.Reader = .init(gpa, "{\"type\":\"m.room.message\",\"content\":" ++ content ++ "}", stack, arena.allocator());
    const plain = try Event.read(&r);
    stack = r.finish();
    try std.testing.expectEqualStrings("", plain.encrypted.session_id);
}
