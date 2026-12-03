//! The events of one room that the client holds in memory, oldest first:
//! those the syncs brought, those paged back, and the messages this client
//! is sending, until the server echoes them.
//!
//! Each event's bytes go once into one buffer, and an `Item` holds where
//! its fields are in that buffer, so that a timeline of thousands of events
//! makes two allocations and grows them, as `std.MultiArrayList` keeps its
//! columns in one allocation.

const Timeline = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const event = @import("../event.zig");
const Event = event.Event;
const Relation = event.Relation;

items: std.ArrayList(Item),
bytes: std.ArrayList(u8),
/// Where `prepend` builds a page before it moves it to the front.
page: std.ArrayList(Item),

pub const empty: Timeline = .{ .items = .empty, .bytes = .empty, .page = .empty };

/// A range of `bytes`.
pub const Span = struct {
    start: u32 = 0,
    len: u32 = 0,

    pub fn slice(span: Span, bytes: []const u8) []const u8 {
        return bytes[span.start..][0..span.len];
    }
};

/// Where the store keeps an event: its chunk, a run of events with no gap
/// between them, and its index in the chunk, which grows with time. An
/// event the server has not echoed yet has chunk 0.
pub const Position = struct {
    chunk: i64 = 0,
    index: i64 = 0,

    pub fn isStored(position: Position) bool {
        return position.chunk != 0;
    }
};

/// How far this client's own message has come.
pub const SendState = enum(u8) {
    /// The event came from the server.
    remote,
    /// The client is sending it.
    sending,
    /// The server accepted it and gave it an id, and its echo has not come
    /// in a sync yet.
    sent,
    /// The server refused it, or it could not be sent.
    failed,
};

/// An event in the timeline, as spans of `bytes`.
pub const Item = struct {
    raw: Span,
    id: Span,
    type: Span,
    sender: Span,
    state_key: Span,
    content: Span,
    transaction_id: Span,
    relation_event_id: Span,
    relation_key: Span,
    origin_server_ts: i64,
    position: Position,
    relation_kind: Relation.Kind,
    send_state: SendState,
    has_state_key: bool,
    is_redacted: bool,
};

/// An event of the timeline with its fields as slices, which stay valid
/// until the timeline next changes.
pub const Entry = struct {
    raw: []const u8,
    id: []const u8,
    type: []const u8,
    sender: []const u8,
    state_key: ?[]const u8,
    content: []const u8,
    transaction_id: []const u8,
    origin_server_ts: i64,
    position: Position,
    relation: Relation,
    send_state: SendState,
    is_redacted: bool,

    pub fn isEncrypted(e: Entry) bool {
        return std.mem.eql(u8, e.type, "m.room.encrypted");
    }
};

pub fn deinit(timeline: *Timeline, gpa: Allocator) void {
    timeline.items.deinit(gpa);
    timeline.bytes.deinit(gpa);
    timeline.page.deinit(gpa);
    timeline.* = undefined;
}

pub fn len(timeline: *const Timeline) usize {
    return timeline.items.items.len;
}

/// The event at `index`, counting from the oldest.
pub fn get(timeline: *const Timeline, index: usize) Entry {
    return timeline.entry(timeline.items.items[index]);
}

/// The newest event, or null when the timeline is empty.
pub fn last(timeline: *const Timeline) ?Entry {
    const items = timeline.items.items;
    if (items.len == 0) return null;
    return timeline.entry(items[items.len - 1]);
}

pub fn entry(timeline: *const Timeline, item: Item) Entry {
    const b = timeline.bytes.items;
    return .{
        .raw = item.raw.slice(b),
        .id = item.id.slice(b),
        .type = item.type.slice(b),
        .sender = item.sender.slice(b),
        .state_key = if (item.has_state_key) item.state_key.slice(b) else null,
        .content = item.content.slice(b),
        .transaction_id = item.transaction_id.slice(b),
        .origin_server_ts = item.origin_server_ts,
        .position = item.position,
        .relation = .{
            .kind = item.relation_kind,
            .event_id = item.relation_event_id.slice(b),
            .key = item.relation_key.slice(b),
        },
        .send_state = item.send_state,
        .is_redacted = item.is_redacted,
    };
}

/// Removes every event, and keeps the memory.
pub fn clear(timeline: *Timeline) void {
    timeline.items.clearRetainingCapacity();
    timeline.bytes.clearRetainingCapacity();
}

/// Adds `e` as the newest event.
pub fn append(timeline: *Timeline, gpa: Allocator, e: Event, relation: Relation, position: Position) Allocator.Error!void {
    try timeline.items.ensureUnusedCapacity(gpa, 1);
    const item = try timeline.store(gpa, e, relation, position);
    timeline.items.appendAssumeCapacity(item);
}

/// Adds `events`, which are newest first as `/messages` sends them, before
/// the oldest event, with the positions that `positions` gives each.
pub fn prepend(timeline: *Timeline, gpa: Allocator, events: []const Event, relations: []const Relation, positions: []const Position) Allocator.Error!void {
    std.debug.assert(events.len == relations.len and events.len == positions.len);
    timeline.page.clearRetainingCapacity();
    try timeline.page.ensureTotalCapacity(gpa, events.len);
    var i = events.len;
    while (i > 0) {
        i -= 1;
        timeline.page.appendAssumeCapacity(try timeline.store(gpa, events[i], relations[i], positions[i]));
    }
    try timeline.items.insertSlice(gpa, 0, timeline.page.items);
}

/// Adds a message this client is about to send, with no event id yet.
pub fn appendLocal(timeline: *Timeline, gpa: Allocator, transaction_id: []const u8, event_type: []const u8, sender: []const u8, content: []const u8, now_ms: i64) Allocator.Error!void {
    // The local echo carries the event as the client would send it, so an
    // app reads it the way it reads a remote event.
    var w: std.Io.Writer.Allocating = .fromArrayList(gpa, &timeline.bytes);
    defer timeline.bytes = w.toArrayList();
    const start = w.written().len;
    const out = &w.writer;
    out.writeAll("{\"type\":") catch return error.OutOfMemory;
    std.json.Stringify.encodeJsonString(event_type, .{}, out) catch return error.OutOfMemory;
    out.writeAll(",\"sender\":") catch return error.OutOfMemory;
    std.json.Stringify.encodeJsonString(sender, .{}, out) catch return error.OutOfMemory;
    out.print(",\"origin_server_ts\":{d},\"content\":", .{now_ms}) catch return error.OutOfMemory;
    const content_start = w.written().len;
    out.writeAll(content) catch return error.OutOfMemory;
    out.writeAll(",\"unsigned\":{\"transaction_id\":") catch return error.OutOfMemory;
    std.json.Stringify.encodeJsonString(transaction_id, .{}, out) catch return error.OutOfMemory;
    out.writeAll("}}") catch return error.OutOfMemory;
    const end = w.written().len;
    const type_span = try spanOfCopy(&w, event_type);
    const sender_span = try spanOfCopy(&w, sender);
    const txn_span = try spanOfCopy(&w, transaction_id);
    try timeline.items.append(gpa, .{
        .raw = .{ .start = @intCast(start), .len = @intCast(end - start) },
        .id = .{},
        .type = type_span,
        .sender = sender_span,
        .state_key = .{},
        .content = .{ .start = @intCast(content_start), .len = @intCast(content.len) },
        .transaction_id = txn_span,
        .relation_event_id = .{},
        .relation_key = .{},
        .origin_server_ts = now_ms,
        .position = .{},
        .relation_kind = .none,
        .send_state = .sending,
        .has_state_key = false,
        .is_redacted = false,
    });
}

fn spanOfCopy(w: *std.Io.Writer.Allocating, s: []const u8) Allocator.Error!Span {
    const start = w.written().len;
    w.writer.writeAll(s) catch return error.OutOfMemory;
    return .{ .start = @intCast(start), .len = @intCast(s.len) };
}

/// The index of this client's message that has `transaction_id` and has
/// not been echoed by the server yet.
pub fn findLocal(timeline: *const Timeline, transaction_id: []const u8) ?usize {
    const items = timeline.items.items;
    var i = items.len;
    while (i > 0) {
        i -= 1;
        const item = items[i];
        if (item.send_state == .remote) continue;
        if (std.mem.eql(u8, item.transaction_id.slice(timeline.bytes.items), transaction_id)) return i;
    }
    return null;
}

/// Records the id the server gave this client's message.
pub fn markSent(timeline: *Timeline, gpa: Allocator, index: usize, event_id: []const u8) Allocator.Error!void {
    const start = timeline.bytes.items.len;
    try timeline.bytes.appendSlice(gpa, event_id);
    const item = &timeline.items.items[index];
    item.id = .{ .start = @intCast(start), .len = @intCast(event_id.len) };
    item.send_state = .sent;
}

pub fn markFailed(timeline: *Timeline, index: usize) void {
    timeline.items.items[index].send_state = .failed;
}

/// Removes the event at `index`, keeping the order of the others.
pub fn remove(timeline: *Timeline, index: usize) void {
    _ = timeline.items.orderedRemove(index);
}

/// The index of the event with `id`, searching from the newest. `limit`
/// bounds how many events it looks at.
pub fn find(timeline: *const Timeline, id: []const u8, limit: usize) ?usize {
    const items = timeline.items.items;
    var i = items.len;
    const stop = items.len -| limit;
    while (i > stop) {
        i -= 1;
        if (std.mem.eql(u8, items[i].id.slice(timeline.bytes.items), id)) return i;
    }
    return null;
}

/// Replaces the event at `index` by the bytes a redaction leaves of it.
pub fn redact(timeline: *Timeline, gpa: Allocator, index: usize, redacted_raw: []const u8) Allocator.Error!void {
    const start = timeline.bytes.items.len;
    try timeline.bytes.appendSlice(gpa, redacted_raw);
    try timeline.bytes.appendSlice(gpa, "{}");
    const item = &timeline.items.items[index];
    item.raw = .{ .start = @intCast(start), .len = @intCast(redacted_raw.len) };
    item.content = .{ .start = @intCast(start + redacted_raw.len), .len = 2 };
    item.relation_kind = .none;
    item.is_redacted = true;
}

/// Copies `e` into `bytes` and returns its item.
fn store(timeline: *Timeline, gpa: Allocator, e: Event, relation: Relation, position: Position) Allocator.Error!Item {
    const base = timeline.bytes.items.len;
    try timeline.bytes.appendSlice(gpa, e.raw);
    return .{
        .raw = .{ .start = @intCast(base), .len = @intCast(e.raw.len) },
        .id = try timeline.spanOf(gpa, base, e.raw, e.id),
        .type = try timeline.spanOf(gpa, base, e.raw, e.type),
        .sender = try timeline.spanOf(gpa, base, e.raw, e.sender),
        .state_key = if (e.state_key) |k| try timeline.spanOf(gpa, base, e.raw, k) else .{},
        .content = try timeline.spanOf(gpa, base, e.raw, e.content),
        .transaction_id = if (e.transaction_id) |t| try timeline.spanOf(gpa, base, e.raw, t) else .{},
        .relation_event_id = try timeline.spanOf(gpa, base, e.raw, relation.event_id),
        .relation_key = try timeline.spanOf(gpa, base, e.raw, relation.key),
        .origin_server_ts = e.origin_server_ts,
        .position = position,
        .relation_kind = relation.kind,
        .send_state = .remote,
        .has_state_key = e.state_key != null,
        .is_redacted = e.is_redacted,
    };
}

/// The span of `field`, a slice of `raw` when it has no escapes, which is
/// almost always, or else a copy after it.
fn spanOf(timeline: *Timeline, gpa: Allocator, base: usize, raw: []const u8, field: []const u8) Allocator.Error!Span {
    if (field.len == 0) return .{};
    const raw_start = @intFromPtr(raw.ptr);
    const field_start = @intFromPtr(field.ptr);
    if (field_start >= raw_start and field_start + field.len <= raw_start + raw.len) {
        return .{ .start = @intCast(base + (field_start - raw_start)), .len = @intCast(field.len) };
    }
    const start = timeline.bytes.items.len;
    try timeline.bytes.appendSlice(gpa, field);
    return .{ .start = @intCast(start), .len = @intCast(field.len) };
}

test Timeline {
    const gpa = std.testing.allocator;
    var timeline: Timeline = .empty;
    defer timeline.deinit(gpa);

    const raw = "{\"event_id\":\"$1\",\"type\":\"m.room.message\",\"sender\":\"@a:x\",\"content\":{\"body\":\"hi\"}}";
    const e: Event = .{
        .raw = raw,
        .id = raw[13..15],
        .type = raw[25..39],
        .sender = raw[51..55],
        .content = raw[67 .. raw.len - 1],
        .origin_server_ts = 7,
    };
    try timeline.append(gpa, e, .{}, .{ .chunk = 1, .index = 0 });
    try std.testing.expectEqual(@as(usize, 1), timeline.len());
    const first = timeline.get(0);
    try std.testing.expectEqualStrings("$1", first.id);
    try std.testing.expectEqualStrings("m.room.message", first.type);
    try std.testing.expectEqualStrings("@a:x", first.sender);
    try std.testing.expectEqualStrings("{\"body\":\"hi\"}", first.content);
    // The fields of an event without escapes take no bytes of their own.
    try std.testing.expectEqual(raw.len, timeline.bytes.items.len);

    try timeline.appendLocal(gpa, "t1", "m.room.message", "@me:x", "{\"body\":\"yo\"}", 9);
    const local = timeline.findLocal("t1").?;
    try std.testing.expectEqual(@as(usize, 1), local);
    try std.testing.expectEqual(SendState.sending, timeline.get(local).send_state);
    try timeline.markSent(gpa, local, "$2");
    try std.testing.expectEqualStrings("$2", timeline.get(local).id);
    try std.testing.expectEqual(@as(?usize, 1), timeline.find("$2", 10));

    const older_raw = "{\"event_id\":\"$0\"}";
    const older: Event = .{ .raw = older_raw, .id = older_raw[13..15] };
    try timeline.prepend(gpa, &.{older}, &.{.{}}, &.{.{ .chunk = 1, .index = -1 }});
    try std.testing.expectEqualStrings("$0", timeline.get(0).id);
    try std.testing.expectEqualStrings("$1", timeline.get(1).id);
}
