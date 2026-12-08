//! One verification by emoji between this device and another, as the
//! specification's "Key verification framework" and `m.sas.v1` give it:
//! a request, its ready, a start, its accept, the two keys, the two MACs
//! and the two dones, or a cancel at any step.
//!
//! The flow runs to-device, between two devices, with the transaction id
//! as its id, or in a room, between two users, with the id of the request
//! event. It knows nothing of how its events travel: each step writes the
//! content it sends into an `Outbox`, which `Trust` hands to the client,
//! and the caller hands it each event that arrives. It reads the clock
//! the caller gives, so that the timeouts of the specification, ten
//! minutes for a request and for SAS five minutes in all and one between
//! events as matrix-rust-sdk keeps them, end the flow with `m.timeout`.
//!
//! The strings it MACs and derives its short authentication string from
//! are those of matrix-rust-sdk's `verification/sas/helpers.rs`, which the
//! specification gives too, so that both show the same seven emoji.
//!
//! Modelled on `std.http.Client.Request` for a value that walks through
//! the states of one exchange, with the owner's `olm.sas` doing the
//! cryptography.

const Verification = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const olm = @import("olm");
const json = @import("../json.zig");
const canonical_json = @import("canonical_json.zig");

const log = std.log.scoped(.matrix_crypto);

gpa: Allocator,
/// Where the keys of SAS take their random bytes.
io: std.Io,
/// The transaction id of a to-device flow, or the event id of the
/// request of one in a room.
flow_id: []u8,
/// The room of a flow in a room.
room_id: ?[]u8,
other_user: []u8,
/// The other device, once it is known: from the request or the ready.
other_device: ?[]u8,
/// Whether this device asked, and whether it sent its request to every
/// device of the other user, as one asks one's own devices.
we_requested: bool,
is_broadcast: bool = false,
/// Whether this device sent the start that stands.
we_started: bool = false,
state: State,
/// When the flow began, when SAS started, and when the last event came or
/// went, in milliseconds of the caller's clock.
created_ms: i64,
started_ms: i64 = 0,
last_ms: i64,
key_pair: ?olm.sas.KeyPair = null,
established: ?olm.sas.Established = null,
their_key: ?[32]u8 = null,
/// The commitment the accepting side sent, which the starting side checks
/// against its key.
commitment: ?[32]u8 = null,
/// The canonical JSON of the start's content, which the commitment
/// covers.
start_canonical: std.ArrayList(u8) = .empty,
mac_method: MacMethod = .hkdf_hmac_sha256_v2,
sas_methods: SasMethods = .{},
/// Whether the person confirmed that the emoji match.
is_confirmed: bool = false,
/// The other side's MAC event, while it waits for the confirmation.
their_mac: std.ArrayList(u8) = .empty,
has_received_done: bool = false,
/// Why the flow ended early, and which side ended it.
cancel_code: ?CancelCode = null,
is_cancelled_by_us: bool = false,
/// What the flow proved, once it is done: the other device's key, and the
/// other user's master key when the other side vouched for it.
verified_device: ?[32]u8 = null,
verified_master: ?[32]u8 = null,
/// The bytes the short authentication string comes from, once the keys
/// are exchanged.
sas_bytes: ?[6]u8 = null,
/// Whether the client recorded what the flow proved, once it was done.
is_recorded: bool = false,

pub const State = enum {
    /// A request went or came, and waits for its ready.
    requested,
    /// Both sides are ready, and either may start.
    ready,
    /// This side started, and waits for the accept.
    started,
    /// This side accepted the other's start, and waits for its key.
    accepted,
    /// This side started and sent its key after the accept, and waits for
    /// the other's key.
    keys_sent,
    /// Both keys are known: the emoji show, and wait for the person.
    keys_exchanged,
    /// This side confirmed and sent its MAC, and waits for the other's.
    confirmed,
    /// The other's MAC checked, and this side sent its done; it waits for
    /// the other's.
    mac_verified,
    done,
    cancelled,

    pub fn isFinished(s: State) bool {
        return s == .done or s == .cancelled;
    }
};

/// The codes of `m.key.verification.cancel`.
pub const CancelCode = enum {
    user,
    timeout,
    unknown_transaction,
    unknown_method,
    unexpected_message,
    key_mismatch,
    user_mismatch,
    invalid_message,
    accepted,
    mismatched_commitment,
    mismatched_sas,

    pub fn text(code: CancelCode) []const u8 {
        return switch (code) {
            inline else => |c| "m." ++ @tagName(c),
        };
    }

    pub fn parse(s: []const u8) ?CancelCode {
        if (!std.mem.startsWith(u8, s, "m.")) return null;
        return std.meta.stringToEnum(CancelCode, s[2..]);
    }

    fn reason(code: CancelCode) []const u8 {
        return switch (code) {
            .user => "The user cancelled the verification.",
            .timeout => "The verification timed out.",
            .unknown_transaction => "The device does not know this verification.",
            .unknown_method => "The device cannot verify with any method offered.",
            .unexpected_message => "The device received an unexpected message.",
            .key_mismatch => "The MACs did not match the keys.",
            .user_mismatch => "The user did not match.",
            .invalid_message => "The device received an invalid message.",
            .accepted => "Another device accepted the request.",
            .mismatched_commitment => "The key did not match the commitment.",
            .mismatched_sas => "The short authentication strings did not match.",
        };
    }
};

/// The event types of a flow, after `m.key.verification.`.
pub const Type = enum {
    request,
    ready,
    start,
    accept,
    key,
    mac,
    done,
    cancel,

    pub const prefix = "m.key.verification.";

    pub fn parse(event_type: []const u8) ?Type {
        if (!std.mem.startsWith(u8, event_type, prefix)) return null;
        return std.meta.stringToEnum(Type, event_type[prefix.len..]);
    }

    pub fn name(t: Type) []const u8 {
        return switch (t) {
            inline else => |c| prefix ++ @tagName(c),
        };
    }
};

/// How the MACs go into base64, by the names Matrix gives the methods.
pub const MacMethod = enum {
    hkdf_hmac_sha256_v2,
    msc3783,
    hkdf_hmac_sha256,

    fn text(m: MacMethod) []const u8 {
        return switch (m) {
            .hkdf_hmac_sha256_v2 => "hkdf-hmac-sha256.v2",
            .msc3783 => "org.matrix.msc3783.hkdf-hmac-sha256",
            .hkdf_hmac_sha256 => "hkdf-hmac-sha256",
        };
    }

    fn parse(s: []const u8) ?MacMethod {
        inline for (comptime std.enums.values(MacMethod)) |m| {
            if (std.mem.eql(u8, s, comptime m.text())) return m;
        }
        return null;
    }

    fn olmMethod(m: MacMethod) olm.sas.MacMethod {
        return switch (m) {
            .hkdf_hmac_sha256_v2, .msc3783 => .hkdf_hmac_sha256_v2,
            .hkdf_hmac_sha256 => .hkdf_hmac_sha256,
        };
    }
};

pub const SasMethods = struct {
    emoji: bool = false,
    decimal: bool = false,
};

pub const method = "m.sas.v1";
pub const key_agreement = "curve25519-hkdf-sha256";
pub const hash = "sha256";

/// The milliseconds a request lives, a flow of SAS lives, and SAS waits
/// for an event.
pub const request_timeout_ms = 10 * 60 * 1000;
pub const sas_timeout_ms = 5 * 60 * 1000;
pub const event_timeout_ms = 60 * 1000;

/// One emoji of the short authentication string, from the specification's
/// `sas-emoji.json`.
pub const Emoji = struct { symbol: []const u8, description: []const u8 };

pub const emoji_table = [64]Emoji{
    .{ .symbol = "🐶", .description = "Dog" },          .{ .symbol = "🐱", .description = "Cat" },
    .{ .symbol = "🦁", .description = "Lion" },         .{ .symbol = "🐎", .description = "Horse" },
    .{ .symbol = "🦄", .description = "Unicorn" },      .{ .symbol = "🐷", .description = "Pig" },
    .{ .symbol = "🐘", .description = "Elephant" },     .{ .symbol = "🐰", .description = "Rabbit" },
    .{ .symbol = "🐼", .description = "Panda" },        .{ .symbol = "🐓", .description = "Rooster" },
    .{ .symbol = "🐧", .description = "Penguin" },      .{ .symbol = "🐢", .description = "Turtle" },
    .{ .symbol = "🐟", .description = "Fish" },         .{ .symbol = "🐙", .description = "Octopus" },
    .{ .symbol = "🦋", .description = "Butterfly" },    .{ .symbol = "🌷", .description = "Flower" },
    .{ .symbol = "🌳", .description = "Tree" },         .{ .symbol = "🌵", .description = "Cactus" },
    .{ .symbol = "🍄", .description = "Mushroom" },     .{ .symbol = "🌏", .description = "Globe" },
    .{ .symbol = "🌙", .description = "Moon" },         .{ .symbol = "☁️", .description = "Cloud" },
    .{ .symbol = "🔥", .description = "Fire" },         .{ .symbol = "🍌", .description = "Banana" },
    .{ .symbol = "🍎", .description = "Apple" },        .{ .symbol = "🍓", .description = "Strawberry" },
    .{ .symbol = "🌽", .description = "Corn" },         .{ .symbol = "🍕", .description = "Pizza" },
    .{ .symbol = "🎂", .description = "Cake" },         .{ .symbol = "❤️", .description = "Heart" },
    .{ .symbol = "😀", .description = "Smiley" },       .{ .symbol = "🤖", .description = "Robot" },
    .{ .symbol = "🎩", .description = "Hat" },          .{ .symbol = "👓", .description = "Glasses" },
    .{ .symbol = "🔧", .description = "Spanner" },      .{ .symbol = "🎅", .description = "Santa" },
    .{ .symbol = "👍", .description = "Thumbs Up" },    .{ .symbol = "☂️", .description = "Umbrella" },
    .{ .symbol = "⌛", .description = "Hourglass" },     .{ .symbol = "⏰", .description = "Clock" },
    .{ .symbol = "🎁", .description = "Gift" },         .{ .symbol = "💡", .description = "Light Bulb" },
    .{ .symbol = "📕", .description = "Book" },         .{ .symbol = "✏️", .description = "Pencil" },
    .{ .symbol = "📎", .description = "Paperclip" },    .{ .symbol = "✂️", .description = "Scissors" },
    .{ .symbol = "🔒", .description = "Lock" },         .{ .symbol = "🔑", .description = "Key" },
    .{ .symbol = "🔨", .description = "Hammer" },       .{ .symbol = "☎️", .description = "Telephone" },
    .{ .symbol = "🏁", .description = "Flag" },         .{ .symbol = "🚂", .description = "Train" },
    .{ .symbol = "🚲", .description = "Bicycle" },      .{ .symbol = "✈️", .description = "Aeroplane" },
    .{ .symbol = "🚀", .description = "Rocket" },       .{ .symbol = "🏆", .description = "Trophy" },
    .{ .symbol = "⚽", .description = "Ball" },          .{ .symbol = "🎸", .description = "Guitar" },
    .{ .symbol = "🎺", .description = "Trumpet" },      .{ .symbol = "🔔", .description = "Bell" },
    .{ .symbol = "⚓", .description = "Anchor" },        .{ .symbol = "🎧", .description = "Headphones" },
    .{ .symbol = "📁", .description = "Folder" },       .{ .symbol = "📌", .description = "Pin" },
};

/// The two sides' keys that the MACs cover: this device's and, when this
/// user's identity is verified, its master key; the other device's, and
/// the other user's master key when it is known.
pub const Keys = struct {
    our_user: []const u8,
    our_device: []const u8,
    our_ed25519: [32]u8,
    our_master: ?[32]u8 = null,
    their_ed25519: ?[32]u8 = null,
    their_master: ?[32]u8 = null,
};

/// The events a flow sends, until the client sends them: each the content
/// of one event, and where it goes.
pub const Outbox = struct {
    items: std.ArrayList(Item) = .empty,
    bytes: std.ArrayList(u8) = .empty,

    pub const Item = struct {
        event_type: Type,
        /// The room of an event in a room, or null for a to-device one.
        room_id: ?Span,
        /// The user and device of a to-device event, "*" for every device.
        user_id: Span,
        device_id: Span,
        content: Span,
    };

    pub const Span = struct {
        start: u32,
        len: u32,

        pub fn slice(s: Span, bytes: []const u8) []const u8 {
            return bytes[s.start..][0..s.len];
        }
    };

    pub fn deinit(out: *Outbox, gpa: Allocator) void {
        out.items.deinit(gpa);
        out.bytes.deinit(gpa);
        out.* = undefined;
    }

    pub fn clear(out: *Outbox) void {
        out.items.clearRetainingCapacity();
        out.bytes.clearRetainingCapacity();
    }

    /// Copies `s` into `bytes`, for an item's field.
    pub fn add(out: *Outbox, gpa: Allocator, s: []const u8) Allocator.Error!Span {
        const offset = out.bytes.items.len;
        try out.bytes.appendSlice(gpa, s);
        return .{ .start = @intCast(offset), .len = @intCast(s.len) };
    }
};

pub const InitOptions = struct {
    flow_id: []const u8,
    room_id: ?[]const u8 = null,
    other_user: []const u8,
    other_device: ?[]const u8 = null,
    we_requested: bool,
    is_broadcast: bool = false,
    now_ms: i64,
};

pub fn init(gpa: Allocator, io: std.Io, options: InitOptions) Allocator.Error!*Verification {
    const v = try gpa.create(Verification);
    errdefer gpa.destroy(v);
    const flow_id = try gpa.dupe(u8, options.flow_id);
    errdefer gpa.free(flow_id);
    const other_user = try gpa.dupe(u8, options.other_user);
    errdefer gpa.free(other_user);
    const room_id = if (options.room_id) |r| try gpa.dupe(u8, r) else null;
    errdefer if (room_id) |r| gpa.free(r);
    const other_device = if (options.other_device) |d| try gpa.dupe(u8, d) else null;
    v.* = .{
        .gpa = gpa,
        .io = io,
        .flow_id = flow_id,
        .room_id = room_id,
        .other_user = other_user,
        .other_device = other_device,
        .we_requested = options.we_requested,
        .is_broadcast = options.is_broadcast,
        .state = .requested,
        .created_ms = options.now_ms,
        .last_ms = options.now_ms,
    };
    return v;
}

pub fn deinit(v: *Verification) void {
    const gpa = v.gpa;
    v.dropKeys();
    gpa.free(v.flow_id);
    gpa.free(v.other_user);
    if (v.room_id) |r| gpa.free(r);
    if (v.other_device) |d| gpa.free(d);
    v.start_canonical.deinit(gpa);
    std.crypto.secureZero(u8, v.their_mac.allocatedSlice());
    v.their_mac.deinit(gpa);
    gpa.destroy(v);
}

fn dropKeys(v: *Verification) void {
    if (v.key_pair) |*k| k.deinit();
    if (v.established) |*e| e.deinit();
    v.key_pair = null;
    v.established = null;
}

/// The seven emoji, once the keys are exchanged.
pub fn emoji(v: *const Verification) ?[7]Emoji {
    const bytes = v.sas_bytes orelse return null;
    var out: [7]Emoji = undefined;
    for (olm.sas.emojiIndices(bytes), &out) |i, *e| e.* = emoji_table[i];
    return out;
}

/// The indices of the seven emoji in `emoji_table`, once the keys are
/// exchanged.
pub fn emojiIndices(v: *const Verification) ?[7]u6 {
    const bytes = v.sas_bytes orelse return null;
    return olm.sas.emojiIndices(bytes);
}

/// The three numbers of the decimal form, once the keys are exchanged.
pub fn decimals(v: *const Verification) ?[3]u16 {
    const bytes = v.sas_bytes orelse return null;
    return olm.sas.decimals(bytes[0..5].*);
}

// Writing what the flow sends.

/// Writes the content of an event of the flow into `outbox`: `fields`, the
/// members before the flow's own, and then `transaction_id` or
/// `m.relates_to`.
fn send(v: *Verification, outbox: *Outbox, event_type: Type, fields: []const u8) Allocator.Error!void {
    const gpa = v.gpa;
    var content: Writer.Allocating = .init(gpa);
    defer content.deinit();
    v.writeContent(&content.writer, fields) catch return error.OutOfMemory;
    try outbox.items.ensureUnusedCapacity(gpa, 1);
    const item: Outbox.Item = .{
        .event_type = event_type,
        .room_id = if (v.room_id) |r| try outbox.add(gpa, r) else null,
        .user_id = try outbox.add(gpa, v.other_user),
        .device_id = try outbox.add(gpa, v.other_device orelse "*"),
        .content = try outbox.add(gpa, content.written()),
    };
    outbox.items.appendAssumeCapacity(item);
}

fn writeContent(v: *const Verification, w: *Writer, fields: []const u8) Writer.Error!void {
    try w.writeByte('{');
    try w.writeAll(fields);
    if (fields.len != 0) try w.writeByte(',');
    if (v.room_id != null) {
        try w.writeAll("\"m.relates_to\":{\"event_id\":");
        try json.writeString(w, v.flow_id);
        try w.writeAll(",\"rel_type\":\"m.reference\"}");
    } else {
        try w.writeAll("\"transaction_id\":");
        try json.writeString(w, v.flow_id);
    }
    try w.writeByte('}');
}

/// Writes the content of a to-device request from `our_device`.
pub fn writeRequest(w: *Writer, our_device: []const u8, transaction_id: []const u8, now_ms: i64) Writer.Error!void {
    try w.writeAll("{\"from_device\":");
    try json.writeString(w, our_device);
    try w.print(",\"methods\":[\"" ++ method ++ "\"],\"timestamp\":{d},\"transaction_id\":", .{now_ms});
    try json.writeString(w, transaction_id);
    try w.writeByte('}');
}

/// Writes the content of an in-room request, an `m.room.message`, from
/// `our_user`'s `our_device` to `to`.
pub fn writeRoomRequest(w: *Writer, our_user: []const u8, our_device: []const u8, to: []const u8) Writer.Error!void {
    try w.writeAll("{\"body\":");
    var body: [512]u8 = undefined;
    const text = std.mem.print(&body, "{s} is requesting to verify your key, but your client does not support in-chat key verification. You will need to use legacy key verification to verify keys.", .{our_user}) catch "A verification request";
    try json.writeString(w, text);
    try w.writeAll(",\"from_device\":");
    try json.writeString(w, our_device);
    try w.writeAll(",\"methods\":[\"" ++ method ++ "\"],\"msgtype\":\"m.key.verification.request\",\"to\":");
    try json.writeString(w, to);
    try w.writeByte('}');
}

/// Ends the flow with `code`, and tells the other side.
pub fn cancel(v: *Verification, outbox: *Outbox, code: CancelCode) Allocator.Error!void {
    if (v.state.isFinished()) return;
    var fields: [256]u8 = undefined;
    const text = std.mem.print(&fields, "\"code\":\"{s}\",\"reason\":\"{s}\"", .{ code.text(), code.reason() }) catch unreachable;
    try v.send(outbox, .cancel, text);
    v.finishCancelled(code, true);
}

fn finishCancelled(v: *Verification, code: CancelCode, by_us: bool) void {
    v.state = .cancelled;
    v.cancel_code = code;
    v.is_cancelled_by_us = by_us;
    v.dropKeys();
}

pub const Error = Allocator.Error || error{
    /// The step does not fit the flow's state.
    WrongState,
};

/// Accepts a request that came: sends ready.
pub fn accept(v: *Verification, outbox: *Outbox, our_device: []const u8, now_ms: i64) Error!void {
    if (v.state != .requested or v.we_requested) return error.WrongState;
    var fields: Writer.Allocating = .init(v.gpa);
    defer fields.deinit();
    fields.writer.writeAll("\"from_device\":") catch return error.OutOfMemory;
    json.writeString(&fields.writer, our_device) catch return error.OutOfMemory;
    fields.writer.writeAll(",\"methods\":[\"" ++ method ++ "\"]") catch return error.OutOfMemory;
    try v.send(outbox, .ready, fields.written());
    v.state = .ready;
    v.last_ms = now_ms;
}

/// Starts SAS once both sides are ready: sends start.
pub fn start(v: *Verification, outbox: *Outbox, our_device: []const u8, now_ms: i64) Error!void {
    if (v.state != .ready) return error.WrongState;
    var fields: Writer.Allocating = .init(v.gpa);
    defer fields.deinit();
    const w = &fields.writer;
    w.writeAll("\"from_device\":") catch return error.OutOfMemory;
    json.writeString(w, our_device) catch return error.OutOfMemory;
    w.writeAll(",\"hashes\":[\"" ++ hash ++ "\"],\"key_agreement_protocols\":[\"" ++ key_agreement ++ "\"]," ++
        "\"message_authentication_codes\":[\"hkdf-hmac-sha256.v2\",\"org.matrix.msc3783.hkdf-hmac-sha256\",\"hkdf-hmac-sha256\"]," ++
        "\"method\":\"" ++ method ++ "\",\"short_authentication_string\":[\"decimal\",\"emoji\"]") catch return error.OutOfMemory;
    try v.send(outbox, .start, fields.written());
    // The commitment covers the content as sent.
    const sent = outbox.items.items[outbox.items.items.len - 1].content.slice(outbox.bytes.items);
    try v.setStartCanonical(sent);
    v.we_started = true;
    v.state = .started;
    v.started_ms = now_ms;
    v.last_ms = now_ms;
}

fn setStartCanonical(v: *Verification, content: []const u8) Allocator.Error!void {
    var arena: std.heap.ArenaAllocator = .init(v.gpa);
    defer arena.deinit();
    var out: Writer.Allocating = .init(v.gpa);
    defer out.deinit();
    canonical_json.write(&out.writer, content, arena.allocator(), .{}) catch return error.OutOfMemory;
    v.start_canonical.clearRetainingCapacity();
    try v.start_canonical.appendSlice(v.gpa, out.written());
}

/// The person compared the emoji and found them the same: sends this
/// side's MAC, and checks the other's if it came.
pub fn confirm(v: *Verification, outbox: *Outbox, keys: Keys, now_ms: i64) Error!void {
    if (v.state != .keys_exchanged) return error.WrongState;
    try v.sendMac(outbox, keys);
    v.is_confirmed = true;
    v.state = .confirmed;
    v.last_ms = now_ms;
    if (v.their_mac.items.len != 0) try v.checkMac(outbox, keys);
}

/// The person found the emoji different: cancels with `m.mismatched_sas`.
pub fn reject(v: *Verification, outbox: *Outbox) Error!void {
    if (v.state != .keys_exchanged) return error.WrongState;
    try v.cancel(outbox, .mismatched_sas);
}

/// Cancels the flow with `m.timeout` when it waited too long.
pub fn checkTimeout(v: *Verification, outbox: *Outbox, now_ms: i64) Allocator.Error!void {
    if (v.state.isFinished()) return;
    const is_late = now_ms - v.created_ms > request_timeout_ms or
        (v.started_ms != 0 and (now_ms - v.started_ms > sas_timeout_ms or now_ms - v.last_ms > event_timeout_ms));
    if (is_late) try v.cancel(outbox, .timeout);
}

// Reading what the other side sends.

/// The fields of the flow's events that the flow reads.
const Content = struct {
    from_device: ?[]const u8 = null,
    methods: Strings = .{},
    method: ?[]const u8 = null,
    key_agreement_protocols: Strings = .{},
    hashes: Strings = .{},
    message_authentication_codes: Strings = .{},
    short_authentication_string: Strings = .{},
    key_agreement_protocol: ?[]const u8 = null,
    hash: ?[]const u8 = null,
    message_authentication_code: ?[]const u8 = null,
    commitment: ?[]const u8 = null,
    key: ?[]const u8 = null,
    code: ?[]const u8 = null,

    const Strings = struct {
        items: [8][]const u8 = undefined,
        len: usize = 0,

        fn contains(s: *const Strings, value: []const u8) bool {
            for (s.items[0..s.len]) |item| if (std.mem.eql(u8, item, value)) return true;
            return false;
        }
    };

    fn read(content: []const u8, arena: Allocator) json.Error!Content {
        var c: Content = .{};
        var nesting: json.Nesting = .{};
        var r = nesting.reader(content, arena);
        try r.beginObject();
        while (try r.nextKey()) |key| {
            inline for (.{ "from_device", "method", "key_agreement_protocol", "hash", "message_authentication_code", "commitment", "key", "code" }) |name| {
                if (std.mem.eql(u8, key, name)) {
                    @field(c, name) = try r.optionalString();
                    break;
                }
            } else inline for (.{ "methods", "key_agreement_protocols", "hashes", "message_authentication_codes", "short_authentication_string" }) |name| {
                if (std.mem.eql(u8, key, name)) {
                    try readStrings(&r, &@field(c, name));
                    break;
                }
            } else try r.skip();
        }
        return c;
    }

    fn readStrings(r: *json.Reader, out: *Strings) json.Error!void {
        if (try r.peek() != .array_begin) return r.skip();
        try r.beginArray();
        while (try r.hasNextItem()) {
            const s = (try r.optionalString()) orelse continue;
            if (out.len == out.items.len) continue;
            out.items[out.len] = s;
            out.len += 1;
        }
    }
};

/// Takes an event of the flow from the other side: its type and content,
/// and who sent it. `keys` are the keys known now, `now_ms` the clock.
pub fn receive(v: *Verification, outbox: *Outbox, event_type: Type, content: []const u8, keys: Keys, now_ms: i64) Allocator.Error!void {
    if (v.state.isFinished()) return;
    var arena_state: std.heap.ArenaAllocator = .init(v.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const c = Content.read(content, arena) catch return v.cancel(outbox, .invalid_message);
    v.last_ms = now_ms;
    switch (event_type) {
        .request => return v.cancel(outbox, .unexpected_message),
        .cancel => {
            const code = CancelCode.parse(c.code orelse "") orelse .user;
            v.finishCancelled(code, false);
        },
        .ready => {
            if (v.state != .requested or !v.we_requested) return v.cancel(outbox, .unexpected_message);
            const device = c.from_device orelse return v.cancel(outbox, .invalid_message);
            if (!c.methods.contains(method)) return v.cancel(outbox, .unknown_method);
            if (v.other_device) |d| {
                if (!std.mem.eql(u8, d, device)) return v.cancel(outbox, .invalid_message);
            } else v.other_device = try v.gpa.dupe(u8, device);
            v.state = .ready;
        },
        .start => try v.receiveStart(outbox, content, c, keys, now_ms),
        .accept => {
            if (v.state != .started) return v.cancel(outbox, .unexpected_message);
            const mac = MacMethod.parse(c.message_authentication_code orelse "") orelse return v.cancel(outbox, .unknown_method);
            if (!std.mem.eql(u8, c.key_agreement_protocol orelse "", key_agreement) or !std.mem.eql(u8, c.hash orelse "", hash)) return v.cancel(outbox, .unknown_method);
            const sas: SasMethods = .{ .emoji = c.short_authentication_string.contains("emoji"), .decimal = c.short_authentication_string.contains("decimal") };
            if (!sas.emoji and !sas.decimal) return v.cancel(outbox, .unknown_method);
            const commitment = canonical_json.decodeKey(c.commitment orelse "") catch return v.cancel(outbox, .invalid_message);
            v.mac_method = mac;
            v.sas_methods = sas;
            v.commitment = commitment;
            try v.sendKey(outbox);
            v.state = .keys_sent;
        },
        .key => {
            const their_key = canonical_json.decodeKey(c.key orelse "") catch return v.cancel(outbox, .invalid_message);
            switch (v.state) {
                .keys_sent => {
                    // The key must be the one the accept committed to.
                    var sha: std.crypto.hash.sha2.Sha256 = .init(.{});
                    sha.update(&canonical_json.encodeKey(their_key));
                    sha.update(v.start_canonical.items);
                    if (!std.mem.eql(u8, &sha.finalResult(), &v.commitment.?)) return v.cancel(outbox, .mismatched_commitment);
                    v.establish(their_key, keys) catch return v.cancel(outbox, .invalid_message);
                },
                .accepted => {
                    v.establish(their_key, keys) catch return v.cancel(outbox, .invalid_message);
                    try v.sendKey(outbox);
                },
                else => return v.cancel(outbox, .unexpected_message),
            }
            v.state = .keys_exchanged;
        },
        .mac => switch (v.state) {
            .keys_exchanged => {
                // Kept until the person confirms.
                v.their_mac.clearRetainingCapacity();
                try v.their_mac.appendSlice(v.gpa, content);
            },
            .confirmed => {
                v.their_mac.clearRetainingCapacity();
                try v.their_mac.appendSlice(v.gpa, content);
                try v.checkMac(outbox, keys);
            },
            else => return v.cancel(outbox, .unexpected_message),
        },
        .done => switch (v.state) {
            .mac_verified => v.finishDone(),
            .keys_exchanged, .confirmed => v.has_received_done = true,
            else => return v.cancel(outbox, .unexpected_message),
        },
    }
}

/// Takes the other side's start: as the start that stands, which this side
/// accepts, or, when both started at once, as the one that loses to this
/// side's, which the specification settles by the smaller user id and
/// then device id.
fn receiveStart(v: *Verification, outbox: *Outbox, content: []const u8, c: Content, keys: Keys, now_ms: i64) Allocator.Error!void {
    switch (v.state) {
        .ready => {},
        .started => {
            const theirs_wins = switch (std.mem.order(u8, v.other_user, keys.our_user)) {
                .lt => true,
                .gt => false,
                .eq => std.mem.order(u8, c.from_device orelse "", keys.our_device) == .lt,
            };
            if (!theirs_wins) return;
            v.we_started = false;
        },
        else => return v.cancel(outbox, .unexpected_message),
    }
    if (!std.mem.eql(u8, c.method orelse "", method)) return v.cancel(outbox, .unknown_method);
    if (!c.key_agreement_protocols.contains(key_agreement) or !c.hashes.contains(hash)) return v.cancel(outbox, .unknown_method);
    const mac: MacMethod = for ([_]MacMethod{ .hkdf_hmac_sha256_v2, .msc3783, .hkdf_hmac_sha256 }) |m| {
        if (c.message_authentication_codes.contains(m.text())) break m;
    } else return v.cancel(outbox, .unknown_method);
    const sas: SasMethods = .{ .emoji = c.short_authentication_string.contains("emoji"), .decimal = c.short_authentication_string.contains("decimal") };
    if (!sas.emoji and !sas.decimal) return v.cancel(outbox, .unknown_method);
    if (v.other_device == null) v.other_device = try v.gpa.dupe(u8, c.from_device orelse return v.cancel(outbox, .invalid_message));
    try v.setStartCanonical(content);
    v.mac_method = mac;
    v.sas_methods = sas;
    v.started_ms = now_ms;
    // Accept at once: the person agreed to verify with the request.
    v.dropKeys();
    v.key_pair = .generate(v.io);
    var sha: std.crypto.hash.sha2.Sha256 = .init(.{});
    sha.update(&canonical_json.encodeKey(v.key_pair.?.public_key));
    sha.update(v.start_canonical.items);
    var fields: Writer.Allocating = .init(v.gpa);
    defer fields.deinit();
    const w = &fields.writer;
    w.print("\"commitment\":\"{s}\",\"hash\":\"" ++ hash ++ "\",\"key_agreement_protocol\":\"" ++ key_agreement ++ "\",\"message_authentication_code\":\"{s}\",\"method\":\"" ++ method ++ "\",\"short_authentication_string\":[", .{
        &canonical_json.encodeKey(sha.finalResult()), mac.text(),
    }) catch return error.OutOfMemory;
    if (sas.decimal) w.writeAll("\"decimal\"") catch return error.OutOfMemory;
    if (sas.emoji) w.writeAll(if (sas.decimal) ",\"emoji\"" else "\"emoji\"") catch return error.OutOfMemory;
    w.writeByte(']') catch return error.OutOfMemory;
    try v.send(outbox, .accept, fields.written());
    v.state = .accepted;
}

fn sendKey(v: *Verification, outbox: *Outbox) Allocator.Error!void {
    if (v.key_pair == null) v.key_pair = .generate(v.io);
    var fields: [80]u8 = undefined;
    const text = std.mem.print(&fields, "\"key\":\"{s}\"", .{&canonical_json.encodeKey(v.key_pair.?.public_key)}) catch unreachable;
    try v.send(outbox, .key, text);
}

/// Agrees the secret with the other side's key, and derives the bytes of
/// the short authentication string, with the starting side's ids and key
/// first.
fn establish(v: *Verification, their_key: [32]u8, keys: Keys) !void {
    const pair = &v.key_pair.?;
    v.established = try pair.establish(their_key);
    v.their_key = their_key;
    const ours = canonical_json.encodeKey(pair.public_key);
    const theirs = canonical_json.encodeKey(their_key);
    const other_device = v.other_device orelse "";
    var info: Writer.Allocating = .init(v.gpa);
    defer info.deinit();
    const w = &info.writer;
    if (v.we_started) {
        try w.print("MATRIX_KEY_VERIFICATION_SAS|{s}|{s}|{s}|{s}|{s}|{s}|{s}", .{ keys.our_user, keys.our_device, &ours, v.other_user, other_device, &theirs, v.flow_id });
    } else {
        try w.print("MATRIX_KEY_VERIFICATION_SAS|{s}|{s}|{s}|{s}|{s}|{s}|{s}", .{ v.other_user, other_device, &theirs, keys.our_user, keys.our_device, &ours, v.flow_id });
    }
    var bytes: [6]u8 = undefined;
    v.established.?.generateBytes(info.written(), &bytes);
    v.sas_bytes = bytes;
}

fn sendMac(v: *Verification, outbox: *Outbox, keys: Keys) Allocator.Error!void {
    const e = &v.established.?;
    const mac_method = v.mac_method.olmMethod();
    var info: Writer.Allocating = .init(v.gpa);
    defer info.deinit();
    info.writer.print("MATRIX_KEY_VERIFICATION_MAC{s}{s}{s}{s}{s}", .{ keys.our_user, keys.our_device, v.other_user, v.other_device orelse "", v.flow_id }) catch return error.OutOfMemory;
    const base_len = info.written().len;
    var id_buffers: [2][128]u8 = undefined;
    const device_id = std.mem.print(&id_buffers[0], "ed25519:{s}", .{keys.our_device}) catch return error.OutOfMemory;
    const device_key = canonical_json.encodeKey(keys.our_ed25519);
    const device_mac = e.calculateMacBase64(&device_key, try macInfo(&info, base_len, device_id), mac_method);
    var master_id: ?[]const u8 = null;
    var master_mac: [olm.sas.mac_base64_length]u8 = undefined;
    if (keys.our_master) |master| {
        const master_key = canonical_json.encodeKey(master);
        master_id = std.mem.print(&id_buffers[1], "ed25519:{s}", .{&master_key}) catch unreachable;
        master_mac = e.calculateMacBase64(&master_key, try macInfo(&info, base_len, master_id.?), mac_method);
    }
    // The MAC of the key ids covers them sorted and joined by commas.
    var ids_buffer: [2]([]const u8) = .{ device_id, master_id orelse "" };
    const ids = ids_buffer[0..if (master_id != null) 2 else 1];
    std.mem.sortUnstable([]const u8, ids, {}, lessThanString);
    var key_list: [2 * 128 + 1]u8 = undefined;
    const keys_mac = e.calculateMacBase64(joinIds(&key_list, ids), try macInfo(&info, base_len, "KEY_IDS"), mac_method);
    var fields: Writer.Allocating = .init(v.gpa);
    defer fields.deinit();
    const w = &fields.writer;
    w.print("\"keys\":\"{s}\",\"mac\":{{", .{&keys_mac}) catch return error.OutOfMemory;
    json.writeString(w, device_id) catch return error.OutOfMemory;
    w.print(":\"{s}\"", .{&device_mac}) catch return error.OutOfMemory;
    if (master_id) |id| w.print(",\"{s}\":\"{s}\"", .{ id, &master_mac }) catch return error.OutOfMemory;
    w.writeByte('}') catch return error.OutOfMemory;
    try v.send(outbox, .mac, fields.written());
}

fn macInfo(info: *Writer.Allocating, base_len: usize, suffix: []const u8) Allocator.Error![]const u8 {
    info.shrinkRetainingCapacity(base_len);
    info.writer.writeAll(suffix) catch return error.OutOfMemory;
    return info.written();
}

fn lessThanString(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn joinIds(buffer: []u8, ids: []const []const u8) []const u8 {
    var n: usize = 0;
    for (ids, 0..) |id, i| {
        if (i != 0) {
            buffer[n] = ',';
            n += 1;
        }
        @memcpy(buffer[n..][0..id.len], id);
        n += id.len;
    }
    return buffer[0..n];
}

/// Checks the other side's MAC event against the keys known for it: the
/// MAC of the key ids, then each key's. Every key it names must check,
/// and its device key must be among them; a mismatch cancels with
/// `m.key_mismatch`. Then it sends done.
fn checkMac(v: *Verification, outbox: *Outbox, keys: Keys) Allocator.Error!void {
    var arena_state: std.heap.ArenaAllocator = .init(v.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const e = &v.established.?;
    var info: Writer.Allocating = .init(v.gpa);
    defer info.deinit();
    info.writer.print("MATRIX_KEY_VERIFICATION_MAC{s}{s}{s}{s}{s}", .{ v.other_user, v.other_device orelse "", keys.our_user, keys.our_device, v.flow_id }) catch return error.OutOfMemory;
    const base_len = info.written().len;

    var nesting: json.Nesting = .{};
    var r = nesting.reader(v.their_mac.items, arena);
    var keys_mac: ?[]const u8 = null;
    var ids: std.ArrayList([]const u8) = .empty;
    var macs: std.ArrayList([]const u8) = .empty;
    read: {
        r.beginObject() catch break :read;
        while (r.nextKey() catch break :read) |key| {
            if (std.mem.eql(u8, key, "keys")) {
                keys_mac = r.optionalString() catch break :read;
            } else if (std.mem.eql(u8, key, "mac") and (r.peek() catch break :read) == .object_begin) {
                r.beginObject() catch break :read;
                while (r.nextKey() catch break :read) |id| {
                    const value = (r.optionalString() catch break :read) orelse continue;
                    try ids.append(arena, id);
                    try macs.append(arena, value);
                }
            } else r.skip() catch break :read;
        }
    }
    const expected_keys = keys_mac orelse return v.cancel(outbox, .invalid_message);
    if (ids.items.len == 0) return v.cancel(outbox, .invalid_message);
    const sorted = try arena.dupe([]const u8, ids.items);
    std.mem.sortUnstable([]const u8, sorted, {}, lessThanString);
    var joined: std.ArrayList(u8) = .empty;
    for (sorted, 0..) |id, i| {
        if (i != 0) try joined.append(arena, ',');
        try joined.appendSlice(arena, id);
    }
    e.verifyMacBase64(joined.items, try macInfo(&info, base_len, "KEY_IDS"), v.mac_method.olmMethod(), expected_keys) catch
        return v.cancel(outbox, .key_mismatch);

    var device_checked = false;
    var master_checked: ?[32]u8 = null;
    const device_id_name = try std.mem.concat(arena, u8, &.{ "ed25519:", v.other_device orelse "" });
    for (ids.items, macs.items) |id, mac| {
        if (std.mem.eql(u8, id, device_id_name)) {
            const key = keys.their_ed25519 orelse return v.cancel(outbox, .key_mismatch);
            const encoded = canonical_json.encodeKey(key);
            e.verifyMacBase64(&encoded, try macInfo(&info, base_len, id), v.mac_method.olmMethod(), mac) catch return v.cancel(outbox, .key_mismatch);
            device_checked = true;
            continue;
        }
        if (keys.their_master) |master| {
            const encoded = canonical_json.encodeKey(master);
            if (std.mem.startsWith(u8, id, "ed25519:") and std.mem.eql(u8, std.mem.trimEnd(u8, id[8..], "="), &encoded)) {
                e.verifyMacBase64(&encoded, try macInfo(&info, base_len, id), v.mac_method.olmMethod(), mac) catch return v.cancel(outbox, .key_mismatch);
                master_checked = master;
                continue;
            }
        }
        log.warn("verification {s}: the MAC names key {s}, which belongs to no known device or identity", .{ v.flow_id, id });
    }
    if (!device_checked) return v.cancel(outbox, .key_mismatch);
    v.verified_device = keys.their_ed25519;
    v.verified_master = master_checked;
    try v.send(outbox, .done, "");
    v.state = .mac_verified;
    if (v.has_received_done) v.finishDone();
}

fn finishDone(v: *Verification) void {
    v.state = .done;
    v.dropKeys();
}

const testing = std.testing;

/// Hands every event of `from`'s outbox to `to`, as a server would.
fn deliver(from: *Outbox, to: *Verification, to_outbox: *Outbox, keys: Keys) !void {
    for (from.items.items) |item| {
        try to.receive(to_outbox, item.event_type, item.content.slice(from.bytes.items), keys, 1000);
    }
    from.clear();
}

test "two devices verify each other and show the same emoji" {
    const gpa = testing.allocator;
    const alice_ed: [32]u8 = @splat(1);
    const bob_ed: [32]u8 = @splat(2);
    const alice_view: Keys = .{ .our_user = "@a:x", .our_device = "A", .our_ed25519 = alice_ed, .their_ed25519 = bob_ed };
    const bob_view: Keys = .{ .our_user = "@b:x", .our_device = "B", .our_ed25519 = bob_ed, .their_ed25519 = alice_ed };
    const alice = try Verification.init(gpa, testing.io, .{ .flow_id = "txn1", .other_user = "@b:x", .other_device = "B", .we_requested = true, .now_ms = 0 });
    defer alice.deinit();
    const bob = try Verification.init(gpa, testing.io, .{ .flow_id = "txn1", .other_user = "@a:x", .other_device = "A", .we_requested = false, .now_ms = 0 });
    defer bob.deinit();
    var a_out: Outbox = .{};
    defer a_out.deinit(gpa);
    var b_out: Outbox = .{};
    defer b_out.deinit(gpa);

    try bob.accept(&b_out, "B", 0);
    try deliver(&b_out, alice, &a_out, alice_view);
    try testing.expectEqual(State.ready, alice.state);
    try alice.start(&a_out, "A", 0);
    try deliver(&a_out, bob, &b_out, bob_view);
    try testing.expectEqual(State.accepted, bob.state);
    try deliver(&b_out, alice, &a_out, alice_view);
    try testing.expectEqual(State.keys_sent, alice.state);
    try deliver(&a_out, bob, &b_out, bob_view);
    try deliver(&b_out, alice, &a_out, alice_view);
    try testing.expectEqual(State.keys_exchanged, alice.state);
    try testing.expectEqual(State.keys_exchanged, bob.state);
    try testing.expectEqualSlices(u6, &alice.emojiIndices().?, &bob.emojiIndices().?);
    try testing.expectEqualSlices(u16, &alice.decimals().?, &bob.decimals().?);
    try alice.confirm(&a_out, alice_view, 0);
    try deliver(&a_out, bob, &b_out, bob_view);
    try bob.confirm(&b_out, bob_view, 0);
    try deliver(&b_out, alice, &a_out, alice_view);
    try deliver(&a_out, bob, &b_out, bob_view);
    try testing.expectEqual(State.done, alice.state);
    try testing.expectEqual(State.done, bob.state);
    try testing.expectEqualSlices(u8, &bob_ed, &alice.verified_device.?);
}

test "a MAC over another key ends the flow with m.key_mismatch" {
    const gpa = testing.allocator;
    const alice_view: Keys = .{ .our_user = "@a:x", .our_device = "A", .our_ed25519 = @splat(1), .their_ed25519 = @splat(9) };
    const bob_view: Keys = .{ .our_user = "@b:x", .our_device = "B", .our_ed25519 = @splat(2), .their_ed25519 = @splat(1) };
    const alice = try Verification.init(gpa, testing.io, .{ .flow_id = "t", .other_user = "@b:x", .other_device = "B", .we_requested = true, .now_ms = 0 });
    defer alice.deinit();
    const bob = try Verification.init(gpa, testing.io, .{ .flow_id = "t", .other_user = "@a:x", .other_device = "A", .we_requested = false, .now_ms = 0 });
    defer bob.deinit();
    var a_out: Outbox = .{};
    defer a_out.deinit(gpa);
    var b_out: Outbox = .{};
    defer b_out.deinit(gpa);
    try bob.accept(&b_out, "B", 0);
    try deliver(&b_out, alice, &a_out, alice_view);
    try alice.start(&a_out, "A", 0);
    for (0..3) |_| {
        try deliver(&a_out, bob, &b_out, bob_view);
        try deliver(&b_out, alice, &a_out, alice_view);
    }
    try bob.confirm(&b_out, bob_view, 0);
    try alice.confirm(&a_out, alice_view, 0);
    try deliver(&b_out, alice, &a_out, alice_view);
    try testing.expectEqual(State.cancelled, alice.state);
    try testing.expectEqual(CancelCode.key_mismatch, alice.cancel_code.?);
    try deliver(&a_out, bob, &b_out, bob_view);
    try testing.expectEqual(State.cancelled, bob.state);
    try testing.expectEqual(CancelCode.key_mismatch, bob.cancel_code.?);
}

test "a flow that waits too long ends with m.timeout" {
    const gpa = testing.allocator;
    const v = try Verification.init(gpa, testing.io, .{ .flow_id = "t", .other_user = "@b:x", .other_device = "B", .we_requested = true, .now_ms = 0 });
    defer v.deinit();
    var out: Outbox = .{};
    defer out.deinit(gpa);
    try v.checkTimeout(&out, request_timeout_ms);
    try testing.expectEqual(State.requested, v.state);
    try v.checkTimeout(&out, request_timeout_ms + 1);
    try testing.expectEqual(CancelCode.timeout, v.cancel_code.?);
    try testing.expectEqual(Type.cancel, out.items.items[0].event_type);
    try testing.expect(std.mem.find(u8, out.items.items[0].content.slice(out.bytes.items), "\"m.timeout\"") != null);
}
