//! The events of one room that the client holds in memory, oldest first:
//! those the syncs brought, those paged back, and the messages this client
//! is sending, until the server echoes them.
//!
//! An encrypted event keeps its bytes as they came, and when it decrypts,
//! what it decrypted to goes beside them, with its `type` and `content`
//! pointing there, so that an app reads it as it reads any event. It also
//! keeps the device it came from, when the client knows it, and why it
//! does not decrypt, when it does not.
//!
//! Each event's bytes go once into one buffer, and an `Item` holds where
//! its fields are in that buffer, so that a timeline of thousands of events
//! makes two allocations and grows them, as `std.MultiArrayList` keeps its
//! columns in one allocation. The few devices a room's events come from go
//! into the buffer once each, and an item names its device by its place in
//! `devices`, as `std.zig.Ast` names a node by its index, so that a device
//! learnt after the event decrypted costs the item no copy. The sounds the
//! push rules name are kept the same way, in `sounds`.

const Timeline = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const event = @import("../event.zig");
const Event = event.Event;
const Relation = event.Relation;
pub const Withheld = event.Withheld;
const push = @import("../push/root.zig");

items: std.ArrayList(Item),
bytes: std.ArrayList(u8),
/// Where `prepend` builds a page before it moves it to the front.
page: std.ArrayList(Item),
/// The ids of the devices that the events came from, each once, as spans
/// of `bytes`, in the order the timeline met them.
devices: std.ArrayList(Span),
/// The sounds the push rules named for the events, each once, as spans of
/// `bytes`. An item names one by its place here plus one.
sounds: std.ArrayList(Span),

pub const empty: Timeline = .{ .items = .empty, .bytes = .empty, .page = .empty, .devices = .empty, .sounds = .empty };

/// A range of `bytes`.
pub const Span = struct {
    start: u32 = 0,
    len: u32 = 0,

    /// No field at all, which an empty one is not: the state key of an
    /// event that is not state. No range of `bytes` starts there, as
    /// `std.zig.Ast` keeps `none` among a node's indices.
    pub const absent: Span = .{ .start = std.math.maxInt(u32) };

    pub fn slice(span: Span, bytes: []const u8) []const u8 {
        return bytes[span.start..][0..span.len];
    }

    pub fn sliceOptional(span: Span, bytes: []const u8) ?[]const u8 {
        return if (span.start == absent.start) null else span.slice(bytes);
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

/// Whether an event came encrypted, and what became of it.
pub const Encryption = enum(u8) {
    /// It came in the clear, or a redaction left nothing of it to
    /// decrypt.
    none,
    /// It came encrypted, and its `type` and `content` are what it
    /// decrypted to.
    decrypted,
    /// It came encrypted, and waits for the Megolm session that decrypts
    /// it, or the client does not decrypt.
    missing_session,
    /// It came encrypted and will never decrypt.
    failed,
};

/// Why an encrypted event will never decrypt.
pub const Failure = enum(u8) {
    none,
    /// Its algorithm is not `m.megolm.v1.aes-sha2`.
    unsupported_algorithm,
    /// Its content lacks a field.
    bad_event,
    /// Its session belongs to another room or sender, or came from a
    /// device that claimed another device's keys.
    mismatched,
    /// The message failed its signature or MAC.
    bad_message,
    /// Another event decrypted the same message of its session before:
    /// the server sent an old message again.
    replayed,
};

/// Why an event waits for its Megolm session, which tells what may yet
/// bring it. A sender who withheld the session says so in `withheld`
/// beside it.
pub const Missing = enum(u2) {
    /// The event does not wait.
    none,
    /// No key of the session came, though the event was sent after this
    /// device was made, or the client does not decrypt. The sender may
    /// send the key late, or another device of the user may forward it.
    unknown_session,
    /// No key of the session came, and the event was sent before this
    /// device was made, as its clock read, so its sender had no reason to
    /// share the key with it. The key backup or another device of the
    /// user can give it.
    sent_before_device,
    /// The device holds the session only from a later message on, and an
    /// older copy of the key, from the backup or another device of the
    /// user, decrypts this one.
    unknown_message_index,
};

/// What an encrypted event came to, as `append` and `prepend` take it.
pub const Clear = struct {
    encryption: Encryption = .none,
    /// The decrypted JSON, `{"type":…,"content":…,"room_id":…}`, and its
    /// `type` and `content`, slices of it.
    plaintext: []const u8 = "",
    type: []const u8 = "",
    content: []const u8 = "",
    /// The device a decrypted event came from, or null when the client
    /// knows no device of the sender with its session's keys.
    sender_device: ?[]const u8 = null,
    /// Why a failed event failed.
    failure: Failure = .none,
    /// Why the sender withheld the session a waiting event waits for.
    withheld: Withheld = .none,
    /// Why a waiting event waits.
    missing: Missing = .none,
};

/// Where a device's id is in `devices`, or `unknown`.
pub const Device = enum(u16) {
    unknown = std.math.maxInt(u16),
    _,

    pub fn unwrap(d: Device) ?usize {
        return if (d == .unknown) null else @backingInt(d);
    }
};

/// What an item knows beside its fields, in one byte.
pub const Flags = bitpack struct(u8) {
    is_redacted: bool = false,
    /// Whether the push rules decided for the event. An event read back
    /// from the store, or paged back, waits until something asks.
    is_evaluated: bool = false,
    notifies: bool = false,
    highlights: bool = false,
    /// The sound's place in `sounds` plus one, or 0 for none.
    sound: u4 = 0,
};

/// Why an event waits for its Megolm session, in the byte an item has for
/// it.
pub const Waiting = bitpack struct(u8) {
    withheld: Withheld = .none,
    missing: Missing = .none,
    _: u3 = 0,
};

/// An event in the timeline, as spans of `bytes`. Every event the client
/// holds takes one, so its fields are packed into 112 bytes.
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
    /// What an encrypted event decrypted to.
    plaintext: Span,
    origin_server_ts: i64,
    position: Position,
    /// The device a decrypted event came from.
    sender_device: Device,
    relation_kind: Relation.Kind,
    send_state: SendState,
    encryption: Encryption,
    failure: Failure,
    waiting: Waiting,
    flags: Flags,

    comptime {
        std.lang.assert(@sizeOf(Item) == 112);
    }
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
    encryption: Encryption,
    /// What an encrypted event decrypted to, or empty.
    plaintext: []const u8,
    /// The device a decrypted event came from, or null when the client
    /// knows no device of the sender with its session's keys, or the event
    /// did not decrypt.
    sender_device: ?[]const u8,
    /// Why a failed event failed.
    failure: Failure,
    /// Why the sender withheld the session a waiting event waits for.
    withheld: Withheld,
    /// Why a waiting event waits.
    missing: Missing,
    /// What the push rules decided for the event, or null before they
    /// were asked: `Client.pushActions` asks for an event read back from
    /// the store or paged back.
    push: ?push.Actions,

    /// Whether the event came encrypted, decrypted or not, and a
    /// redaction left something of it to decrypt.
    pub fn isEncrypted(e: Entry) bool {
        return e.encryption != .none;
    }
};

pub fn deinit(timeline: *Timeline, gpa: Allocator) void {
    timeline.items.deinit(gpa);
    timeline.bytes.deinit(gpa);
    timeline.page.deinit(gpa);
    timeline.devices.deinit(gpa);
    timeline.sounds.deinit(gpa);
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
        .state_key = item.state_key.sliceOptional(b),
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
        .is_redacted = item.flags.is_redacted,
        .encryption = item.encryption,
        .plaintext = item.plaintext.slice(b),
        .sender_device = if (item.sender_device.unwrap()) |i| timeline.devices.items[i].slice(b) else null,
        .failure = item.failure,
        .withheld = item.waiting.withheld,
        .missing = item.waiting.missing,
        .push = if (item.flags.is_evaluated) .{
            .notify = item.flags.notifies,
            .highlight = item.flags.highlights,
            .sound = if (item.flags.sound != 0) timeline.sounds.items[item.flags.sound - 1].slice(b) else null,
        } else null,
    };
}

/// Removes every event, and keeps the memory.
pub fn clear(timeline: *Timeline) void {
    timeline.items.clearRetainingCapacity();
    timeline.bytes.clearRetainingCapacity();
    timeline.devices.clearRetainingCapacity();
    timeline.sounds.clearRetainingCapacity();
}

/// Adds `e` as the newest event, with what it decrypted to when it came
/// encrypted.
pub fn append(timeline: *Timeline, gpa: Allocator, e: Event, relation: Relation, position: Position, decryption: Clear) Allocator.Error!void {
    try timeline.items.ensureUnusedCapacity(gpa, 1);
    const item = try timeline.store(gpa, e, relation, position, decryption);
    timeline.items.appendAssumeCapacity(item);
}

/// Adds `events`, which are newest first as `/messages` sends them, before
/// the oldest event, with the positions that `positions` gives each and
/// what `clears` says each encrypted one decrypted to.
pub fn prepend(timeline: *Timeline, gpa: Allocator, events: []const Event, relations: []const Relation, positions: []const Position, clears: []const Clear) Allocator.Error!void {
    std.lang.assert(events.len == relations.len and events.len == positions.len and events.len == clears.len);
    timeline.page.clearRetainingCapacity();
    try timeline.page.ensureTotalCapacity(gpa, events.len);
    var i = events.len;
    while (i > 0) {
        i -= 1;
        timeline.page.appendAssumeCapacity(try timeline.store(gpa, events[i], relations[i], positions[i], clears[i]));
    }
    try timeline.items.insertSlice(gpa, 0, timeline.page.items);
}

/// Records what the encrypted event at `index` decrypted to, once the
/// session it waited for came, and the relation its decrypted content
/// declares, when it declares one.
pub fn setDecrypted(timeline: *Timeline, gpa: Allocator, index: usize, decryption: Clear, relation: ?Relation) Allocator.Error!void {
    const device = try timeline.internDevice(gpa, decryption.sender_device);
    const base = timeline.bytes.items.len;
    try timeline.bytes.appendSlice(gpa, decryption.plaintext);
    const item = &timeline.items.items[index];
    item.plaintext = .{ .start = @intCast(base), .len = @intCast(decryption.plaintext.len) };
    item.sender_device = device;
    item.failure = .none;
    item.waiting = .{};
    item.type = try timeline.spanOf(gpa, base, decryption.plaintext, decryption.type);
    item.content = try timeline.spanOf(gpa, base, decryption.plaintext, decryption.content);
    if (relation) |rel| {
        item.relation_kind = rel.kind;
        item.relation_event_id = try timeline.spanOf(gpa, base, decryption.plaintext, rel.event_id);
        item.relation_key = try timeline.spanOf(gpa, base, decryption.plaintext, rel.key);
    }
    item.encryption = .decrypted;
}

/// Records what the push rules decided for the event at `index`. A sound
/// past the fifteen a timeline names is kept as "default".
pub fn setPush(timeline: *Timeline, gpa: Allocator, index: usize, actions: push.Actions) Allocator.Error!void {
    const sound: u4 = if (actions.sound) |name| try timeline.internSound(gpa, name) else 0;
    const flags = &timeline.items.items[index].flags;
    flags.is_evaluated = true;
    flags.notifies = actions.notify;
    flags.highlights = actions.highlight;
    flags.sound = sound;
}

/// The place in `sounds` plus one of `name`, which goes into `bytes` the
/// first time, as `internDevice` keeps a device.
fn internSound(timeline: *Timeline, gpa: Allocator, name: []const u8) Allocator.Error!u4 {
    for (timeline.sounds.items, 1..) |span, i| {
        if (std.mem.eql(u8, span.slice(timeline.bytes.items), name)) return @intCast(i);
    }
    if (timeline.sounds.items.len == std.math.maxInt(u4)) return timeline.internSound(gpa, "default");
    try timeline.sounds.ensureUnusedCapacity(gpa, 1);
    const span = try timeline.copy(gpa, name);
    timeline.sounds.appendAssumeCapacity(span);
    return @intCast(timeline.sounds.items.len);
}

/// Records why the sender withheld the session that the waiting event at
/// `index` waits for.
pub fn setWithheld(timeline: *Timeline, index: usize, withheld: Withheld) void {
    timeline.items.items[index].waiting.withheld = withheld;
}

/// Records anew why the waiting event at `index` waits.
pub fn setMissing(timeline: *Timeline, index: usize, missing: Missing) void {
    timeline.items.items[index].waiting.missing = missing;
}

/// Records that the decrypted event at `index` came from the device
/// `device_id`, which the client learnt after it decrypted.
pub fn setDevice(timeline: *Timeline, gpa: Allocator, index: usize, device_id: []const u8) Allocator.Error!void {
    timeline.items.items[index].sender_device = try timeline.internDevice(gpa, device_id);
}

/// Records that the event at `index` will never decrypt, for `failure`,
/// and forgets what it decrypted to: its `type` and `content` are those of
/// `e`, the event as it came, whose fields are slices of the item's `raw`.
pub fn setFailed(timeline: *Timeline, gpa: Allocator, index: usize, failure: Failure, e: Event) Allocator.Error!void {
    const raw_span = timeline.items.items[index].raw;
    const raw = raw_span.slice(timeline.bytes.items);
    // Both are found in the raw bytes before either copy, which may move
    // them; a field with escapes lives in the reader's arena and is copied.
    const type_at = offsetIn(raw, e.type);
    const content_at = offsetIn(raw, e.content);
    const type_span: Span = if (type_at) |at| .{ .start = raw_span.start + at, .len = @intCast(e.type.len) } else try timeline.copy(gpa, e.type);
    const content_span: Span = if (content_at) |at| .{ .start = raw_span.start + at, .len = @intCast(e.content.len) } else try timeline.copy(gpa, e.content);
    const item = &timeline.items.items[index];
    item.type = type_span;
    item.content = content_span;
    item.plaintext = .{};
    item.sender_device = .unknown;
    item.encryption = .failed;
    item.failure = failure;
    item.waiting = .{};
}

/// Where `field` starts in `raw`, when it is a slice of it.
fn offsetIn(raw: []const u8, field: []const u8) ?u32 {
    const r = @intFromPtr(raw.ptr);
    const f = @intFromPtr(field.ptr);
    if (f < r or f + field.len > r + raw.len) return null;
    return @intCast(f - r);
}

/// The span of a copy of `s` at the end of `bytes`.
fn copy(timeline: *Timeline, gpa: Allocator, s: []const u8) Allocator.Error!Span {
    if (s.len == 0) return .{};
    const start = timeline.bytes.items.len;
    try timeline.bytes.appendSlice(gpa, s);
    return .{ .start = @intCast(start), .len = @intCast(s.len) };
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
        .state_key = .absent,
        .content = .{ .start = @intCast(content_start), .len = @intCast(content.len) },
        .transaction_id = txn_span,
        .relation_event_id = .{},
        .relation_key = .{},
        .plaintext = .{},
        .origin_server_ts = now_ms,
        .position = .{},
        .sender_device = .unknown,
        .relation_kind = .none,
        .send_state = .sending,
        .encryption = .none,
        .failure = .none,
        .waiting = .{},
        .flags = .{},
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

/// Replaces the event at `index` by `redacted`, what a redaction leaves of
/// it, whose type and content point into its `raw`. An encrypted event
/// keeps nothing to decrypt, so it reads as none, as it does once the
/// store loads it again, and no longer as what it decrypted to.
pub fn redact(timeline: *Timeline, gpa: Allocator, index: usize, redacted: Event) Allocator.Error!void {
    const base = timeline.bytes.items.len;
    try timeline.bytes.appendSlice(gpa, redacted.raw);
    const item = &timeline.items.items[index];
    item.raw = .{ .start = @intCast(base), .len = @intCast(redacted.raw.len) };
    item.type = try timeline.spanOf(gpa, base, redacted.raw, redacted.type);
    item.content = try timeline.spanOf(gpa, base, redacted.raw, redacted.content);
    item.relation_kind = .none;
    item.plaintext = .{};
    item.sender_device = .unknown;
    item.encryption = .none;
    item.failure = .none;
    item.waiting = .{};
    item.flags.is_redacted = true;
}

/// Copies `e`, and what it decrypted to, into `bytes`, and returns its
/// item. The relation's strings are slices of either.
fn store(timeline: *Timeline, gpa: Allocator, e: Event, relation: Relation, position: Position, decryption: Clear) Allocator.Error!Item {
    const device: Device = if (decryption.encryption == .decrypted) try timeline.internDevice(gpa, decryption.sender_device) else .unknown;
    const base = timeline.bytes.items.len;
    try timeline.bytes.appendSlice(gpa, e.raw);
    var item: Item = .{
        .raw = .{ .start = @intCast(base), .len = @intCast(e.raw.len) },
        .id = try timeline.spanOf(gpa, base, e.raw, e.id),
        .type = undefined,
        .sender = try timeline.spanOf(gpa, base, e.raw, e.sender),
        .state_key = if (e.state_key) |k| try timeline.spanOf(gpa, base, e.raw, k) else .absent,
        .content = undefined,
        .transaction_id = if (e.transaction_id) |t| try timeline.spanOf(gpa, base, e.raw, t) else .{},
        .relation_event_id = undefined,
        .relation_key = undefined,
        .plaintext = .{},
        .origin_server_ts = e.origin_server_ts,
        .position = position,
        .sender_device = device,
        .relation_kind = relation.kind,
        .send_state = .remote,
        .encryption = decryption.encryption,
        .failure = decryption.failure,
        .waiting = .{ .withheld = decryption.withheld, .missing = decryption.missing },
        .flags = .{ .is_redacted = e.is_redacted },
    };
    if (decryption.encryption == .decrypted) {
        const clear_base = timeline.bytes.items.len;
        try timeline.bytes.appendSlice(gpa, decryption.plaintext);
        item.plaintext = .{ .start = @intCast(clear_base), .len = @intCast(decryption.plaintext.len) };
        item.type = try timeline.spanOf(gpa, clear_base, decryption.plaintext, decryption.type);
        item.content = try timeline.spanOf(gpa, clear_base, decryption.plaintext, decryption.content);
    } else {
        item.type = try timeline.spanOf(gpa, base, e.raw, e.type);
        item.content = try timeline.spanOf(gpa, base, e.raw, e.content);
    }
    item.relation_event_id = try timeline.spanOfEither(gpa, base, e.raw, item.plaintext, relation.event_id);
    item.relation_key = try timeline.spanOfEither(gpa, base, e.raw, item.plaintext, relation.key);
    return item;
}

/// The span of `field`, which is a slice of `raw`, copied to `base`, or of
/// the plaintext at `plaintext_span`, or else a copy after both.
fn spanOfEither(timeline: *Timeline, gpa: Allocator, base: usize, raw: []const u8, plaintext_span: Span, field: []const u8) Allocator.Error!Span {
    if (plaintext_span.len != 0) {
        const plaintext = plaintext_span.slice(timeline.bytes.items);
        const p = @intFromPtr(plaintext.ptr);
        const f = @intFromPtr(field.ptr);
        if (field.len != 0 and f >= p and f + field.len <= p + plaintext.len) {
            return .{ .start = @intCast(plaintext_span.start + (f - p)), .len = @intCast(field.len) };
        }
    }
    return timeline.spanOf(gpa, base, raw, field);
}

/// The place of `device_id` in `devices`, which it joins when it is new,
/// or `unknown` for null. A room's events come from few devices, and most
/// often from one the timeline met lately, so the search starts there.
fn internDevice(timeline: *Timeline, gpa: Allocator, device_id: ?[]const u8) Allocator.Error!Device {
    const id = device_id orelse return .unknown;
    if (id.len == 0) return .unknown;
    const b = timeline.bytes.items;
    var i = timeline.devices.items.len;
    while (i > 0) {
        i -= 1;
        if (std.mem.eql(u8, timeline.devices.items[i].slice(b), id)) return @fromBackingInt(@intCast(i));
    }
    // A timeline that met as many devices as an index holds names no more.
    if (timeline.devices.items.len >= @backingInt(Device.unknown)) return .unknown;
    try timeline.devices.ensureUnusedCapacity(gpa, 1);
    const start = timeline.bytes.items.len;
    try timeline.bytes.appendSlice(gpa, id);
    timeline.devices.appendAssumeCapacity(.{ .start = @intCast(start), .len = @intCast(id.len) });
    return @fromBackingInt(@intCast(timeline.devices.items.len - 1));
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
    try timeline.append(gpa, e, .{}, .{ .chunk = 1, .index = 0 }, .{});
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
    try timeline.prepend(gpa, &.{older}, &.{.{}}, &.{.{ .chunk = 1, .index = -1 }}, &.{.{}});
    try std.testing.expectEqualStrings("$0", timeline.get(0).id);
    try std.testing.expectEqualStrings("$1", timeline.get(1).id);
}

test setDecrypted {
    const gpa = std.testing.allocator;
    var timeline: Timeline = .empty;
    defer timeline.deinit(gpa);
    const raw = "{\"event_id\":\"$e\",\"type\":\"m.room.encrypted\",\"content\":{\"ciphertext\":\"x\"}}";
    const content_start = std.mem.find(u8, raw, "{\"ciphertext").?;
    const e: Event = .{ .raw = raw, .id = raw[13..15], .type = raw[25..41], .content = raw[content_start .. raw.len - 1] };
    try timeline.append(gpa, e, .{}, .{ .chunk = 1 }, .{ .encryption = .missing_session });
    try std.testing.expect(timeline.get(0).isEncrypted());
    try std.testing.expectEqualStrings("m.room.encrypted", timeline.get(0).type);

    const plaintext = "{\"type\":\"m.room.message\",\"content\":{\"body\":\"hi\"},\"room_id\":\"!r\"}";
    try timeline.setDecrypted(gpa, 0, .{ .encryption = .decrypted, .plaintext = plaintext, .type = plaintext[9..23], .content = plaintext[35..48], .sender_device = "DEVICE" }, null);
    const got = timeline.get(0);
    try std.testing.expectEqual(Encryption.decrypted, got.encryption);
    try std.testing.expectEqualStrings("DEVICE", got.sender_device.?);
    try std.testing.expectEqualStrings("m.room.message", got.type);
    try std.testing.expectEqualStrings("{\"body\":\"hi\"}", got.content);
    try std.testing.expectEqualStrings(raw, got.raw);
    try std.testing.expectEqualStrings(plaintext, got.plaintext);

    // A second event from the device takes no second copy of its id.
    const bytes_before = timeline.bytes.items.len;
    try timeline.append(gpa, e, .{}, .{ .chunk = 1, .index = 1 }, .{ .encryption = .decrypted, .plaintext = plaintext, .type = plaintext[9..23], .content = plaintext[35..48], .sender_device = "DEVICE" });
    try std.testing.expectEqual(bytes_before + raw.len + plaintext.len, timeline.bytes.items.len);
    try std.testing.expectEqual(@as(usize, 1), timeline.devices.items.len);
}

test setDevice {
    const gpa = std.testing.allocator;
    var timeline: Timeline = .empty;
    defer timeline.deinit(gpa);
    const raw = "{\"event_id\":\"$e\",\"type\":\"m.room.encrypted\",\"content\":{\"ciphertext\":\"x\"}}";
    const content_start = std.mem.find(u8, raw, "{\"ciphertext").?;
    const e: Event = .{ .raw = raw, .id = raw[13..15], .type = raw[25..41], .content = raw[content_start .. raw.len - 1] };
    const plaintext = "{\"type\":\"m.room.message\",\"content\":{\"body\":\"hi\"},\"room_id\":\"!r\"}";
    const decrypted: Clear = .{ .encryption = .decrypted, .plaintext = plaintext, .type = plaintext[9..23], .content = plaintext[35..48] };
    try timeline.append(gpa, e, .{}, .{ .chunk = 1 }, decrypted);
    try timeline.append(gpa, e, .{}, .{ .chunk = 1, .index = 1 }, decrypted);
    try std.testing.expectEqual(null, timeline.get(0).sender_device);

    // The device of the first event is learnt later.
    try timeline.setDevice(gpa, 0, "LATER");
    try std.testing.expectEqualStrings("LATER", timeline.get(0).sender_device.?);
    try std.testing.expectEqualStrings("m.room.message", timeline.get(0).type);

    // The second turns out forged: it shows as it came, and failed.
    try timeline.setFailed(gpa, 1, .mismatched, e);
    const failed = timeline.get(1);
    try std.testing.expectEqual(Encryption.failed, failed.encryption);
    try std.testing.expectEqual(Failure.mismatched, failed.failure);
    try std.testing.expectEqualStrings("m.room.encrypted", failed.type);
    try std.testing.expectEqualStrings("{\"ciphertext\":\"x\"}", failed.content);
    try std.testing.expectEqual(null, failed.sender_device);
    try std.testing.expectEqualStrings("", failed.plaintext);
}
