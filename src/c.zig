//! The C API of `include/matrix-sdk.h`, over `Client`. Each function here
//! has a Zig name and is exported under the header's name, which carries
//! the library's prefix, as `lib/c.zig` of Zig's own libc exports its
//! functions with `@export` under their C names. Unlike `lib/c.zig`, the
//! symbols are strong and visible, since they are the library's interface.
//!
//! A `matrix_client` is a `Handle`: the client, the `Io` it runs on, and
//! the buffers that hold the strings it lends to C.
//!
//! Each struct the library writes into starts with its size, which the
//! caller sets and `writeSized` reads before it writes, as Linux reads the
//! `size` of `perf_event_attr` and `sched_attr` (`std.os.linux`): a struct
//! grows at its end, and a program built with an older header keeps
//! working with a newer library, and the other way round.

const std = @import("std");
const Io = std.Io;
const matrix = @import("matrix.zig");
const Client = matrix.Client;
const Room = matrix.Room;
const Store = matrix.Store;
const What = matrix.Changes.What;

const gpa = std.heap.c_allocator;

const Handle = struct {
    threaded: Io.Threaded,
    client: Client,
    /// The last failure, as `lastError` returns it.
    error_text: Io.Writer.Allocating,
    /// A display name.
    text: Io.Writer.Allocating,
    /// The bytes of the last download.
    media: Io.Writer.Allocating,
    /// The directory of the media cache, which the client borrows.
    media_cache_path: ?[]u8 = null,
    /// The recovery key `enableSecretStorage` made last, which `clientFree`
    /// overwrites.
    recovery_key: Client.RecoveryKey = .{ .buffer = @splat(0), .len = 0 },

    /// Records `err` for `lastError` and returns its status.
    fn fail(h: *Handle, err: anyerror) Status {
        const status = statusOf(err);
        h.error_text.clearRetainingCapacity();
        const w = &h.error_text.writer;
        const d = &h.client.diagnostics;
        const from_server = switch (status) {
            .unauthorized, .forbidden, .not_found, .rate_limited, .server, .bad_request, .room_in_use, .invalid_room_state, .unsupported_room_version => d.status != 0,
            else => false,
        };
        // A timeout's diagnostics say what waited, and the server said
        // nothing.
        (if (from_server) w.print("{f}", .{d}) else if (status == .timeout) w.writeAll(d.getMessage()) else w.writeAll(@errorName(err))) catch {};
        return status;
    }
};

pub const Status = enum(c_int) {
    ok = 0,
    out_of_memory = 1,
    invalid_argument = 2,
    no_homeserver = 3,
    not_logged_in = 4,
    unauthorized = 5,
    forbidden = 6,
    not_found = 7,
    rate_limited = 8,
    server = 9,
    network = 10,
    store = 11,
    other = 12,
    no_encryption = 13,
    bad_pickle_key = 14,
    hash_mismatch = 15,
    buffer_too_small = 16,
    wrong_key = 17,
    untrusted = 18,
    wrong_state = 19,
    bad_request = 20,
    room_in_use = 21,
    invalid_room_state = 22,
    unsupported_room_version = 23,
    timeout = 24,
};

fn statusOf(err: anyerror) Status {
    return switch (err) {
        error.OutOfMemory, error.WriteFailed => .out_of_memory,
        error.NoHomeserver => .no_homeserver,
        error.NotLoggedIn => .not_logged_in,
        error.Unauthorized => .unauthorized,
        error.Forbidden => .forbidden,
        error.NotFound, error.UnknownRoom => .not_found,
        error.RateLimited => .rate_limited,
        error.BadRequest => .bad_request,
        error.RoomInUse => .room_in_use,
        error.InvalidRoomState => .invalid_room_state,
        error.UnsupportedRoomVersion => .unsupported_room_version,
        error.Timeout => .timeout,
        error.ServerError, error.BadResponse, error.SyntaxError, error.UnexpectedEndOfInput, error.UnexpectedToken => .server,
        error.InvalidUrl => .invalid_argument,
        error.EncryptionUnavailable => .no_encryption,
        error.HashMismatch => .hash_mismatch,
        error.BufferTooSmall => .buffer_too_small,
        error.BadPickleKey, error.AuthenticationFailed => .bad_pickle_key,
        error.WrongRecoveryKey => .wrong_key,
        error.UntrustedBackup, error.NoBackupKey => .untrusted,
        error.WrongState => .wrong_state,
        error.NoSecretStorage, error.UnknownDevice => .not_found,
        error.ConnectionRefused,
        error.ConnectionResetByPeer,
        error.ConnectionTimedOut,
        error.NetworkUnreachable,
        error.HostUnreachable,
        error.UnknownHostName,
        error.TemporaryNameServerFailure,
        error.NameServerFailure,
        error.HostLacksNetworkAddresses,
        error.TlsInitializationFailed,
        error.ReadFailed,
        error.EndOfStream,
        error.HttpConnectionClosing,
        => .network,
        else => if (isIn(Store.Error, err)) .store else .other,
    };
}

fn isIn(comptime E: type, err: anyerror) bool {
    const names = @typeInfo(E).error_set.error_names orelse return false;
    for (names) |name| {
        if (std.mem.eql(u8, name, @errorName(err))) return true;
    }
    return false;
}

pub const String = extern struct {
    ptr: [*]const u8,
    len: usize,

    const empty: String = .of("");

    fn of(s: []const u8) String {
        return .{ .ptr = s.ptr, .len = s.len };
    }

    fn ofOptional(s: ?[]const u8) String {
        return .of(s orelse "");
    }
};

pub const ClientOptions = extern struct {
    store_path: ?[*:0]const u8,
    homeserver: ?[*:0]const u8,
    timeline_limit: u32,
    load_all_members: bool,
    relaxed_durability: bool,
    pickle_key: ?[*]const u8,
    pickle_key_len: usize,
    request_timeout_ms: u32,
};

fn clientNew(options: ?*const ClientOptions, result: ?**Handle) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const o: ClientOptions = if (options) |p| p.* else std.mem.zeroes(ClientOptions);
    const h = gpa.create(Handle) catch return .out_of_memory;
    // The media cache sits beside a store's file, at a path the handle
    // keeps, since the caller's string may not outlive the call.
    const media_cache_path: ?[]u8 = if (o.store_path) |p|
        std.mem.concat(gpa, u8, &.{ std.mem.span(p), ".media" }) catch {
            gpa.destroy(h);
            return .out_of_memory;
        }
    else
        null;
    h.threaded = .init(gpa, .{});
    // The client is started in place, since the `Io` it keeps points at
    // `threaded`, and a client that has made a request must not move.
    h.client = Client.init(gpa, h.threaded.io(), .{
        .store_path = if (o.store_path) |p| std.mem.span(p) else ":memory:",
        .homeserver = if (o.homeserver) |p| std.mem.span(p) else null,
        .timeline_limit = if (o.timeline_limit == 0) 50 else o.timeline_limit,
        .lazy_load_members = !o.load_all_members,
        .durability = if (o.relaxed_durability) .normal else .full,
        .pickle_key = if (o.pickle_key) |p| p[0..o.pickle_key_len] else null,
        .media_cache_path = media_cache_path,
        .request_timeout_ms = if (o.request_timeout_ms == 0) 30_000 else o.request_timeout_ms,
    }) catch |err| {
        if (media_cache_path) |p| gpa.free(p);
        h.threaded.deinit();
        gpa.destroy(h);
        return statusOf(err);
    };
    h.media_cache_path = media_cache_path;
    h.error_text = .init(gpa);
    h.text = .init(gpa);
    h.media = .init(gpa);
    out.* = h;
    return .ok;
}

fn clientFree(handle: ?*Handle) callconv(.c) void {
    const h = handle orelse return;
    h.client.deinit();
    h.error_text.deinit();
    h.text.deinit();
    h.media.deinit();
    if (h.media_cache_path) |p| gpa.free(p);
    std.crypto.secureZero(u8, &h.recovery_key.buffer);
    h.threaded.deinit();
    gpa.destroy(h);
}

fn lastError(h: *const Handle) callconv(.c) String {
    return .of(h.error_text.writer.buffered());
}

fn discover(h: *Handle, server_name: [*:0]const u8) callconv(.c) Status {
    h.client.discover(std.mem.span(server_name)) catch |err| return h.fail(err);
    return .ok;
}

fn login(h: *Handle, user: [*:0]const u8, password: [*:0]const u8) callconv(.c) Status {
    h.client.login(.{ .user = std.mem.span(user), .password = std.mem.span(password) }) catch |err| return h.fail(err);
    return .ok;
}

fn logout(h: *Handle) callconv(.c) Status {
    h.client.logout() catch |err| return h.fail(err);
    return .ok;
}

fn isLoggedIn(h: *const Handle) callconv(.c) bool {
    return h.client.isLoggedIn();
}

fn userId(h: *const Handle) callconv(.c) String {
    return .ofOptional(h.client.user_id);
}

fn identityKeys(h: *Handle, curve25519: ?*String, ed25519: ?*String) callconv(.c) Status {
    const keys = h.client.identityKeys() orelse return h.fail(if (h.client.crypto == null) error.EncryptionUnavailable else error.NotLoggedIn);
    if (curve25519) |p| p.* = .of(keys.curve25519);
    if (ed25519) |p| p.* = .of(keys.ed25519);
    return .ok;
}

/// Copies `value` into the caller's `out`: no more bytes than the
/// caller's `size`, which names the size of the struct it was built with,
/// and `size` set to how many, as Linux copies a `perf_event_attr` back.
/// A caller built with an older header passes a smaller struct, whose end
/// this leaves alone; one built with a newer header learns from `size`
/// which of its fields this library wrote.
fn writeSized(comptime T: type, out: *T, value: T) Status {
    const size = out.size;
    if (size < @sizeOf(usize)) return .invalid_argument;
    const n = @min(size, @sizeOf(T));
    var v = value;
    v.size = n;
    @memcpy(std.mem.asBytes(out)[0..n], std.mem.asBytes(&v)[0..n]);
    return .ok;
}

pub const Change = extern struct {
    size: usize = @sizeOf(Change),
    room: *Room,
    what: u32,
    new_events: u32,
    decrypted_events: u32,
    checked_events: u32,
};

comptime {
    // The header's MATRIX_CHANGE_ flags are the bits of `What`.
    std.lang.assert(@as(u16, @bitCast(What{ .joined = true })) == 1 << 0);
    std.lang.assert(@as(u16, @bitCast(What{ .timeline_reset = true })) == 1 << 4);
    std.lang.assert(@as(u16, @bitCast(What{ .account_data = true })) == 1 << 10);
    std.lang.assert(@as(u16, @bitCast(What{ .decrypted = true })) == 1 << 11);
    std.lang.assert(@as(u16, @bitCast(What{ .withheld = true })) == 1 << 12);
    std.lang.assert(@as(u16, @bitCast(What{ .checked = true })) == 1 << 13);
    std.lang.assert(@as(u16, @bitCast(What{ .power_levels = true })) == 1 << 14);
    std.lang.assert(@as(u16, @bitCast(What{ .missing = true })) == 1 << 15);
}

fn sync(h: *Handle, timeout_ms: u32) callconv(.c) Status {
    _ = h.client.sync(.{ .timeout_ms = timeout_ms }) catch |err| return h.fail(err);
    return .ok;
}

fn changeCount(h: *const Handle) callconv(.c) usize {
    return h.client.changes.rooms.items.len;
}

fn changeAt(h: *const Handle, index: usize, result: ?*Change) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const rooms = h.client.changes.rooms.items;
    if (index >= rooms.len) return .invalid_argument;
    const change = rooms[index];
    return writeSized(Change, out, .{
        .room = change.room,
        .what = @as(u16, @bitCast(change.what)),
        .new_events = change.new_events,
        .decrypted_events = change.decrypted_events,
        .checked_events = change.checked_events,
    });
}

fn roomCount(h: *const Handle) callconv(.c) usize {
    return h.client.rooms.count();
}

fn roomAt(h: *const Handle, index: usize) callconv(.c) ?*Room {
    const rooms = h.client.rooms.values();
    return if (index < rooms.len) rooms[index] else null;
}

fn getRoom(h: *const Handle, room_id: [*:0]const u8) callconv(.c) ?*Room {
    return h.client.getRoom(std.mem.span(room_id));
}

pub const Membership = enum(c_int) { join = 0, invite = 1, leave = 2, knock = 3, ban = 4 };

pub const RoomInfo = extern struct {
    size: usize = @sizeOf(RoomInfo),
    id: String,
    name: String,
    topic: String,
    avatar_url: String,
    canonical_alias: String,
    membership: Membership,
    is_encrypted: bool,
    joined_member_count: u32,
    invited_member_count: u32,
    notification_count: u32,
    highlight_count: u32,
    timeline_len: usize,
    push_notification_count: u32,
    push_highlight_count: u32,
};

fn roomGetInfo(room: *const Room, result: ?*RoomInfo) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    return writeSized(RoomInfo, out, .{
        .id = .of(room.id),
        .name = .ofOptional(room.name),
        .topic = .ofOptional(room.topic),
        .avatar_url = .ofOptional(room.avatar_url),
        .canonical_alias = .ofOptional(room.canonical_alias),
        .membership = membershipOf(room.membership),
        .is_encrypted = room.isEncrypted(),
        .joined_member_count = room.joined_member_count,
        .invited_member_count = room.invited_member_count,
        .notification_count = room.notification_count,
        .highlight_count = room.highlight_count,
        .timeline_len = room.timeline.len(),
        .push_notification_count = room.push_notification_count,
        .push_highlight_count = room.push_highlight_count,
    });
}

fn roomDisplayName(h: *Handle, room: *const Room, result: ?*String) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    h.text.clearRetainingCapacity();
    room.writeDisplayName(&h.text.writer) catch return h.fail(error.OutOfMemory);
    out.* = .of(h.text.written());
    return .ok;
}

fn loadRoom(h: *Handle, room: *Room) callconv(.c) Status {
    h.client.load(room) catch |err| return h.fail(err);
    return .ok;
}

fn membershipOf(m: Room.Membership) Membership {
    return switch (m) {
        .join => .join,
        .invite => .invite,
        .leave => .leave,
        .knock => .knock,
        .ban => .ban,
    };
}

pub const Member = extern struct {
    size: usize = @sizeOf(Member),
    user_id: String,
    display_name: String,
    avatar_url: String,
    membership: Membership,
    sender: String,
};

fn writeMember(out: *Member, user_id: []const u8, member: Room.Member) Status {
    return writeSized(Member, out, .{
        .user_id = .of(user_id),
        .display_name = .ofOptional(member.display_name),
        .avatar_url = .ofOptional(member.avatar_url),
        .membership = membershipOf(member.membership),
        .sender = .ofOptional(member.sender),
    });
}

fn memberCount(room: *const Room) callconv(.c) usize {
    return room.members.count();
}

fn memberAt(room: *const Room, index: usize, result: ?*Member) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    if (index >= room.members.count()) return .invalid_argument;
    return writeMember(out, room.members.keys()[index], room.members.values()[index]);
}

fn getMember(room: *const Room, user_id: [*:0]const u8, result: ?*Member) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const i = room.members.getIndex(std.mem.span(user_id)) orelse return .not_found;
    return writeMember(out, room.members.keys()[i], room.members.values()[i]);
}

fn roomInviter(h: *Handle, room: *const Room, result: ?*String) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const inviter = h.client.getInviter(room) orelse return .not_found;
    out.* = .of(inviter);
    return .ok;
}

pub const Action = enum(c_int) {
    ban = 0,
    unban = 1,
    kick = 2,
    invite = 3,
    redact_own = 4,
    redact_other = 5,
    send_message = 6,
    send_state = 7,
    notify = 8,
    _,
};

/// The action of the header's enum, with its argument: the user it is
/// done to, which may be NULL, or the event type or notification key it
/// needs.
fn actionOf(action: Action, argument: ?[*:0]const u8) ?matrix.room.PowerLevels.Action {
    const arg = optionalSpan(argument);
    return switch (action) {
        .ban => .{ .ban = arg },
        .unban => .{ .unban = arg },
        .kick => .{ .kick = arg },
        .invite => .invite,
        .redact_own => .redact_own,
        .redact_other => .redact_other,
        .send_message => .{ .send_message = arg orelse return null },
        .send_state => .{ .send_state = arg orelse return null },
        .notify => .{ .notify = arg orelse return null },
        _ => null,
    };
}

pub const PowerLevels = extern struct {
    size: usize = @sizeOf(PowerLevels),
    users_default: i64,
    events_default: i64,
    state_default: i64,
    invite: i64,
    kick: i64,
    ban: i64,
    redact: i64,
    has_event: bool,
    has_privileged_creators: bool,
};

fn roomPowerLevels(h: *Handle, room: *Room, result: ?*PowerLevels) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const levels = h.client.getPowerLevels(room) catch |err| return h.fail(err);
    return writeSized(PowerLevels, out, .{
        .users_default = levels.users_default,
        .events_default = levels.events_default,
        .state_default = levels.state_default,
        .invite = levels.invite,
        .kick = levels.kick,
        .ban = levels.ban,
        .redact = levels.redact,
        .has_event = levels.has_event,
        .has_privileged_creators = levels.has_privileged_creators,
    });
}

fn roomPowerLevel(h: *Handle, room: *Room, user_id: [*:0]const u8, result: ?*i64) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const levels = h.client.getPowerLevels(room) catch |err| return h.fail(err);
    out.* = levels.getUserLevel(std.mem.span(user_id));
    return .ok;
}

fn roomAllows(h: *Handle, room: *Room, user_id: [*:0]const u8, action: Action, argument: ?[*:0]const u8, result: ?*bool) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const a = actionOf(action, argument) orelse return .invalid_argument;
    const levels = h.client.getPowerLevels(room) catch |err| return h.fail(err);
    out.* = levels.allows(std.mem.span(user_id), a);
    return .ok;
}

pub const Profile = extern struct {
    size: usize = @sizeOf(Profile),
    display_name: String,
    avatar_url: String,
};

fn fetchProfile(h: *Handle, user_id: [*:0]const u8, result: ?*Profile) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const profile = h.client.fetchProfile(std.mem.span(user_id)) catch |err| return h.fail(err);
    return writeSized(Profile, out, .{
        .display_name = .ofOptional(profile.display_name),
        .avatar_url = .ofOptional(profile.avatar_url),
    });
}

fn getProfile(h: *const Handle, result: ?*Profile) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const profile = h.client.profile.profile;
    return writeSized(Profile, out, .{
        .display_name = .ofOptional(profile.display_name),
        .avatar_url = .ofOptional(profile.avatar_url),
    });
}

fn hasProfileChange(h: *const Handle) callconv(.c) bool {
    return h.client.changes.has_profile;
}

pub const SendState = enum(c_int) { remote = 0, sending = 1, sent = 2, failed = 3 };
pub const Encryption = enum(c_int) { none = 0, decrypted = 1, missing_session = 2, failed = 3 };
pub const Failure = enum(c_int) { none = 0, unsupported_algorithm = 1, bad_event = 2, mismatched = 3, bad_message = 4, replayed = 5 };
pub const Withheld = enum(c_int) { none = 0, blacklisted = 1, unverified = 2, unauthorised = 3, unavailable = 4, no_olm = 5, other = 6 };
pub const Missing = enum(c_int) { none = 0, unknown_session = 1, sent_before_device = 2, unknown_message_index = 3 };
pub const Relation = enum(c_int) { none = 0, annotation = 1, replace = 2, thread = 3, reply = 4, other = 5 };

pub const TimelineItem = extern struct {
    size: usize = @sizeOf(TimelineItem),
    event_id: String,
    type: String,
    sender: String,
    state_key: String,
    has_state_key: bool,
    content: String,
    raw: String,
    transaction_id: String,
    origin_server_ts: i64,
    relation: Relation,
    relates_to: String,
    relation_key: String,
    send_state: SendState,
    is_redacted: bool,
    is_encrypted: bool,
    encryption: Encryption,
    failure: Failure,
    withheld: Withheld,
    sender_device: String,
    has_sender_device: bool,
    missing: Missing,
};

fn timelineLen(room: *const Room) callconv(.c) usize {
    return room.timeline.len();
}

fn timelineItem(room: *const Room, index: usize, result: ?*TimelineItem) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    if (index >= room.timeline.len()) return .invalid_argument;
    const e = room.timeline.get(index);
    return writeSized(TimelineItem, out, .{
        .event_id = .of(e.id),
        .type = .of(e.type),
        .sender = .of(e.sender),
        .state_key = .ofOptional(e.state_key),
        .has_state_key = e.state_key != null,
        .content = .of(e.content),
        .raw = .of(e.raw),
        .transaction_id = .of(e.transaction_id),
        .origin_server_ts = e.origin_server_ts,
        .relation = switch (e.relation.kind) {
            .none => .none,
            .annotation => .annotation,
            .replace => .replace,
            .thread => .thread,
            .reply => .reply,
            .other => .other,
        },
        .relates_to = .of(e.relation.event_id),
        .relation_key = .of(e.relation.key),
        .send_state = switch (e.send_state) {
            .remote => .remote,
            .sending => .sending,
            .sent => .sent,
            .failed => .failed,
        },
        .is_redacted = e.is_redacted,
        .is_encrypted = e.isEncrypted(),
        .encryption = switch (e.encryption) {
            .none => .none,
            .decrypted => .decrypted,
            .missing_session => .missing_session,
            .failed => .failed,
        },
        .failure = switch (e.failure) {
            .none => .none,
            .unsupported_algorithm => .unsupported_algorithm,
            .bad_event => .bad_event,
            .mismatched => .mismatched,
            .bad_message => .bad_message,
            .replayed => .replayed,
        },
        .withheld = switch (e.withheld) {
            .none => .none,
            .blacklisted => .blacklisted,
            .unverified => .unverified,
            .unauthorised => .unauthorised,
            .unavailable => .unavailable,
            .no_olm => .no_olm,
            .other => .other,
        },
        .sender_device = .ofOptional(e.sender_device),
        .has_sender_device = e.sender_device != null,
        .missing = switch (e.missing) {
            inline else => |tag| @field(Missing, @tagName(tag)),
        },
    });
}

fn paginateBack(h: *Handle, room: *Room, limit: u32, count: ?*u32, is_start: ?*bool) callconv(.c) Status {
    const page = h.client.paginateBack(room, limit) catch |err| return h.fail(err);
    if (count) |p| p.* = @intCast(page.count);
    if (is_start) |p| p.* = page.is_start;
    return .ok;
}

fn optionalSpan(s: ?[*:0]const u8) ?[]const u8 {
    return if (s) |p| std.mem.span(p) else null;
}

fn sendText(h: *Handle, room: *Room, body: [*:0]const u8, transaction_id: ?[*:0]const u8, event_id: ?*String) callconv(.c) Status {
    const id = h.client.sendText(room, std.mem.span(body), .{ .transaction_id = optionalSpan(transaction_id) }) catch |err| return h.fail(err);
    if (event_id) |p| p.* = .of(id);
    return .ok;
}

fn react(h: *Handle, room: *Room, event_id: [*:0]const u8, key: [*:0]const u8, reaction_id: ?*String) callconv(.c) Status {
    const id = h.client.react(room, std.mem.span(event_id), std.mem.span(key)) catch |err| return h.fail(err);
    if (reaction_id) |p| p.* = .of(id);
    return .ok;
}

fn redact(h: *Handle, room: *Room, event_id: [*:0]const u8, reason: ?[*:0]const u8, redaction_id: ?*String) callconv(.c) Status {
    const id = h.client.redact(room, std.mem.span(event_id), optionalSpan(reason)) catch |err| return h.fail(err);
    if (redaction_id) |p| p.* = .of(id);
    return .ok;
}

fn sendReadReceipt(h: *Handle, room: *Room, event_id: [*:0]const u8) callconv(.c) Status {
    h.client.sendReadReceipt(room, std.mem.span(event_id)) catch |err| return h.fail(err);
    return .ok;
}

fn setTyping(h: *Handle, room: *Room, is_typing: bool) callconv(.c) Status {
    h.client.setTyping(room, is_typing) catch |err| return h.fail(err);
    return .ok;
}

/// The `len` strings at `ptr` as slices in `arena`, or none for null.
fn spans(arena: std.mem.Allocator, ptr: ?[*]const ?[*:0]const u8, len: usize) error{ OutOfMemory, InvalidArgument }![]const []const u8 {
    const items = (ptr orelse return if (len == 0) &.{} else error.InvalidArgument)[0..len];
    const out = try arena.alloc([]const u8, len);
    for (out, items) |*o, item| o.* = std.mem.span(item orelse return error.InvalidArgument);
    return out;
}

fn join(h: *Handle, id_or_alias: [*:0]const u8, via: ?[*]const ?[*:0]const u8, via_len: usize, reason: ?[*:0]const u8, room: ?**Room) callconv(.c) Status {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const servers = spans(arena.allocator(), via, via_len) catch |err| return h.fail(err);
    const r = h.client.join(std.mem.span(id_or_alias), .{ .via = servers, .reason = optionalSpan(reason) }) catch |err| return h.fail(err);
    if (room) |p| p.* = r;
    return .ok;
}

fn leave(h: *Handle, room: *Room, reason: ?[*:0]const u8) callconv(.c) Status {
    h.client.leave(room, optionalSpan(reason)) catch |err| return h.fail(err);
    return .ok;
}

fn invite(h: *Handle, room: *Room, user_id: [*:0]const u8, reason: ?[*:0]const u8) callconv(.c) Status {
    h.client.invite(room, std.mem.span(user_id), optionalSpan(reason)) catch |err| return h.fail(err);
    return .ok;
}

fn kick(h: *Handle, room: *Room, user_id: [*:0]const u8, reason: ?[*:0]const u8) callconv(.c) Status {
    h.client.kick(room, std.mem.span(user_id), optionalSpan(reason)) catch |err| return h.fail(err);
    return .ok;
}

fn ban(h: *Handle, room: *Room, user_id: [*:0]const u8, reason: ?[*:0]const u8) callconv(.c) Status {
    h.client.ban(room, std.mem.span(user_id), optionalSpan(reason)) catch |err| return h.fail(err);
    return .ok;
}

fn unban(h: *Handle, room: *Room, user_id: [*:0]const u8, reason: ?[*:0]const u8) callconv(.c) Status {
    h.client.unban(room, std.mem.span(user_id), optionalSpan(reason)) catch |err| return h.fail(err);
    return .ok;
}

fn forget(h: *Handle, room: *Room) callconv(.c) Status {
    h.client.forget(room) catch |err| return h.fail(err);
    return .ok;
}

// A caller may pass any integer, which these read as an unknown tag.
pub const Preset = enum(c_int) { private_chat = 0, trusted_private_chat = 1, public_chat = 2, _ };

pub const RoomEncryption = enum(c_int) { default = 0, on = 1, off = 2, _ };

pub const StateEvent = extern struct {
    type: ?[*:0]const u8,
    state_key: ?[*:0]const u8,
    content: ?[*:0]const u8,
};

pub const CreateRoomOptions = extern struct {
    size: usize = @sizeOf(CreateRoomOptions),
    preset: Preset,
    is_listed: bool,
    name: ?[*:0]const u8,
    topic: ?[*:0]const u8,
    alias_name: ?[*:0]const u8,
    invite: ?[*]const ?[*:0]const u8,
    invite_len: usize,
    is_direct: bool,
    encryption: RoomEncryption,
    initial_state: ?[*]const StateEvent,
    initial_state_len: usize,
    room_version: ?[*:0]const u8,
};

fn createRoom(h: *Handle, options: ?*const CreateRoomOptions, room: ?**Room) callconv(.c) Status {
    const o = if (options) |p| readSized(CreateRoomOptions, p) orelse return .invalid_argument else std.mem.zeroes(CreateRoomOptions);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const invited = spans(arena.allocator(), o.invite, o.invite_len) catch |err| return h.fail(err);
    const state = arena.allocator().alloc(Client.StateEvent, o.initial_state_len) catch return h.fail(error.OutOfMemory);
    if (o.initial_state_len != 0) {
        const events = (o.initial_state orelse return .invalid_argument)[0..o.initial_state_len];
        for (state, events) |*out, e| out.* = .{
            .type = std.mem.span(e.type orelse return .invalid_argument),
            .state_key = optionalSpan(e.state_key) orelse "",
            .content = std.mem.span(e.content orelse return .invalid_argument),
        };
    }
    const r = h.client.createRoom(.{
        .preset = switch (o.preset) {
            .private_chat => .private_chat,
            .trusted_private_chat => .trusted_private_chat,
            .public_chat => .public_chat,
            _ => return .invalid_argument,
        },
        .visibility = if (o.is_listed) .public else .private,
        .name = optionalSpan(o.name),
        .topic = optionalSpan(o.topic),
        .alias_name = optionalSpan(o.alias_name),
        .invite = invited,
        .is_direct = o.is_direct,
        .is_encrypted = switch (o.encryption) {
            .default => null,
            .on => true,
            .off => false,
            _ => return .invalid_argument,
        },
        .initial_state = state,
        .room_version = optionalSpan(o.room_version),
    }) catch |err| return h.fail(err);
    if (room) |p| p.* = r;
    return .ok;
}

fn download(h: *Handle, uri: [*:0]const u8, width: u32, height: u32, bytes: ?*String, content_type: ?*String) callconv(.c) Status {
    h.media.clearRetainingCapacity();
    const w = &h.media.writer;
    const media = (if (width != 0 and height != 0)
        h.client.downloadThumbnail(std.mem.span(uri), .{ .width = width, .height = height }, w)
    else
        h.client.download(std.mem.span(uri), w)) catch |err| return h.fail(err);
    if (bytes) |p| p.* = .of(h.media.written());
    if (content_type) |p| p.* = .of(media.content_type);
    return .ok;
}

/// Copies the caller's `value`, a struct that starts with its size, into
/// a struct of this library's size: the fields an older caller does not
/// know of stay zero, which means their defaults, and those a newer caller
/// knows of and this library does not are left out.
fn readSized(comptime T: type, value: *const T) ?T {
    const size = value.size;
    if (size < @sizeOf(usize)) return null;
    var v = std.mem.zeroes(T);
    const n = @min(size, @sizeOf(T));
    @memcpy(std.mem.asBytes(&v)[0..n], std.mem.asBytes(value)[0..n]);
    return v;
}

fn thumbnailOf(width: u32, height: u32) ?Client.ThumbnailOptions {
    return if (width != 0 and height != 0) .{ .width = width, .height = height } else null;
}

fn downloadToBuffer(h: *Handle, uri: [*:0]const u8, width: u32, height: u32, buffer: ?[*]u8, capacity: usize, size: ?*usize, content_type: ?*String) callconv(.c) Status {
    var w: Io.Writer = .fixed(if (buffer) |b| b[0..capacity] else &.{});
    const media = (if (thumbnailOf(width, height)) |t|
        h.client.downloadThumbnail(std.mem.span(uri), t, &w)
    else
        h.client.download(std.mem.span(uri), &w)) catch |err| return h.fail(if (err == error.WriteFailed) error.BufferTooSmall else err);
    if (size) |p| p.* = w.end;
    if (content_type) |p| p.* = .of(media.content_type);
    return .ok;
}

/// Downloads into the file at `path`, which it makes or empties, and
/// removes again when the download fails.
fn downloadToFile(h: *Handle, uri: [*:0]const u8, width: u32, height: u32, path: [*:0]const u8, content_type: ?*String) callconv(.c) Status {
    const Download = struct {
        uri: []const u8,
        thumbnail: ?Client.ThumbnailOptions,
        fn run(d: @This(), client: *Client, w: *Io.Writer) !Client.Media {
            return if (d.thumbnail) |t| client.downloadThumbnail(d.uri, t, w) else client.download(d.uri, w);
        }
    };
    return intoFile(h, std.mem.span(path), content_type, Download{ .uri = std.mem.span(uri), .thumbnail = thumbnailOf(width, height) });
}

fn intoFile(h: *Handle, path: []const u8, content_type: ?*String, job: anytype) Status {
    const io = h.threaded.io();
    const cwd = Io.Dir.cwd();
    const file = cwd.createFile(io, path, .{}) catch |err| return h.fail(err);
    var buffer: [16 * 1024]u8 = undefined;
    var fw = file.writer(io, &buffer);
    const media = job.run(&h.client, &fw.interface) catch |err| {
        file.close(io);
        cwd.deleteFile(io, path) catch {};
        return h.fail(if (err == error.WriteFailed) fw.err orelse err else err);
    };
    fw.interface.flush() catch {
        file.close(io);
        cwd.deleteFile(io, path) catch {};
        return h.fail(fw.err orelse error.WriteFailed);
    };
    file.close(io);
    if (content_type) |p| p.* = .of(media.content_type);
    return .ok;
}

fn downloadItem(h: *Handle, room: *const Room, index: usize, width: u32, height: u32, bytes: ?*String, content_type: ?*String) callconv(.c) Status {
    h.media.clearRetainingCapacity();
    const media = h.client.downloadEventMedia(room, index, thumbnailOf(width, height), &h.media.writer) catch |err| return h.fail(err);
    if (bytes) |p| p.* = .of(h.media.written());
    if (content_type) |p| p.* = .of(media.content_type);
    return .ok;
}

fn downloadItemToFile(h: *Handle, room: *const Room, index: usize, width: u32, height: u32, path: [*:0]const u8, content_type: ?*String) callconv(.c) Status {
    const Download = struct {
        room: *const Room,
        index: usize,
        thumbnail: ?Client.ThumbnailOptions,
        fn run(d: @This(), client: *Client, w: *Io.Writer) !Client.Media {
            return client.downloadEventMedia(d.room, d.index, d.thumbnail, w);
        }
    };
    return intoFile(h, std.mem.span(path), content_type, Download{ .room = room, .index = index, .thumbnail = thumbnailOf(width, height) });
}

fn setMediaCache(h: *Handle, path: ?[*:0]const u8, max_bytes: u64) callconv(.c) Status {
    const copy: ?[]u8 = if (path) |p| gpa.dupe(u8, std.mem.span(p)) catch return h.fail(error.OutOfMemory) else null;
    h.client.media_cache.deinit();
    if (h.media_cache_path) |old| gpa.free(old);
    h.media_cache_path = copy;
    h.client.media_cache = .init(gpa, h.threaded.io(), .{ .path = copy, .max_bytes = max_bytes });
    return .ok;
}

fn mediaConfig(h: *Handle, upload_size: ?*u64) callconv(.c) Status {
    const config = h.client.mediaConfig() catch |err| return h.fail(err);
    if (upload_size) |p| p.* = config.upload_size orelse 0;
    return .ok;
}

fn upload(h: *Handle, data: ?[*]const u8, len: usize, content_type: ?[*:0]const u8, filename: ?[*:0]const u8, content_uri: ?*String) callconv(.c) Status {
    var reader: Io.Reader = .fixed(if (data) |d| d[0..len] else &.{});
    const uri = h.client.upload(&reader, len, uploadOptions(content_type, filename)) catch |err| return h.fail(err);
    if (content_uri) |p| p.* = .of(uri);
    return .ok;
}

fn uploadOptions(content_type: ?[*:0]const u8, filename: ?[*:0]const u8) Client.UploadOptions {
    return .{
        .content_type = optionalSpan(content_type) orelse "application/octet-stream",
        .filename = optionalSpan(filename),
    };
}

/// A file being read for an upload: from the caller's bytes, or from a
/// file it names.
const Source = struct {
    file: ?Io.File = null,
    file_reader: Io.File.Reader = undefined,
    fixed: Io.Reader = undefined,
    size: u64 = 0,

    fn open(source: *Source, io: Io, path: ?[*:0]const u8, data: ?[*]const u8, len: usize, buffer: []u8) !void {
        if (path) |p| {
            const file = try Io.Dir.cwd().openFile(io, std.mem.span(p), .{});
            errdefer file.close(io);
            source.size = (try file.stat(io)).size;
            source.file_reader = file.reader(io, buffer);
            source.file = file;
        } else {
            source.fixed = .fixed(if (data) |d| d[0..len] else &.{});
            source.size = len;
        }
    }

    fn reader(source: *Source) *Io.Reader {
        return if (source.file != null) &source.file_reader.interface else &source.fixed;
    }

    fn close(source: *Source, io: Io) void {
        if (source.file) |f| f.close(io);
    }
};

fn uploadFile(h: *Handle, path: [*:0]const u8, content_type: ?[*:0]const u8, filename: ?[*:0]const u8, content_uri: ?*String) callconv(.c) Status {
    const io = h.threaded.io();
    var buffer: [16 * 1024]u8 = undefined;
    var source: Source = .{};
    source.open(io, path, null, 0, &buffer) catch |err| return h.fail(err);
    defer source.close(io);
    const uri = h.client.upload(source.reader(), source.size, uploadOptions(content_type, filename)) catch |err| return h.fail(err);
    if (content_uri) |p| p.* = .of(uri);
    return .ok;
}

pub const MediaKind = enum(c_int) { image = 0, file = 1, video = 2, audio = 3 };

pub const Attachment = extern struct {
    size: usize = @sizeOf(Attachment),
    kind: MediaKind,
    body: ?[*:0]const u8,
    filename: ?[*:0]const u8,
    content_type: ?[*:0]const u8,
    path: ?[*:0]const u8,
    data: ?[*]const u8,
    data_len: usize,
    width: u32,
    height: u32,
    duration_ms: u64,
    thumbnail_path: ?[*:0]const u8,
    thumbnail_data: ?[*]const u8,
    thumbnail_len: usize,
    thumbnail_content_type: ?[*:0]const u8,
    thumbnail_width: u32,
    thumbnail_height: u32,
    progress: ?ProgressFn,
    progress_context: ?*anyopaque,
};

/// Hears how far an upload went: `sent` of its `total` bytes left for the
/// server.
pub const ProgressFn = *const fn (context: ?*anyopaque, sent: u64, total: u64) callconv(.c) void;

/// The context of `Client.sendMediaContext` that passes how far the uploads
/// went to the caller's function, when it gave one.
const Progress = struct {
    function: ?ProgressFn,
    context: ?*anyopaque,

    pub fn progress(p: Progress, sent: u64, total: u64) void {
        if (p.function) |f| f(p.context, sent, total);
    }
};

fn sendMedia(h: *Handle, room: *Room, attachment: ?*const Attachment, transaction_id: ?[*:0]const u8, event_id: ?*String) callconv(.c) Status {
    const a = readSized(Attachment, attachment orelse return .invalid_argument) orelse return .invalid_argument;
    const io = h.threaded.io();
    var buffer: [16 * 1024]u8 = undefined;
    var source: Source = .{};
    source.open(io, a.path, a.data, a.data_len, &buffer) catch |err| return h.fail(err);
    defer source.close(io);
    var thumbnail_buffer: [16 * 1024]u8 = undefined;
    var thumbnail_source: Source = .{};
    const has_thumbnail = a.thumbnail_path != null or a.thumbnail_data != null;
    if (has_thumbnail) thumbnail_source.open(io, a.thumbnail_path, a.thumbnail_data, a.thumbnail_len, &thumbnail_buffer) catch |err| return h.fail(err);
    defer thumbnail_source.close(io);
    const name = optionalSpan(a.filename);
    const id = h.client.sendMediaContext(room, .{
        .kind = switch (a.kind) {
            .image => .image,
            .file => .file,
            .video => .video,
            .audio => .audio,
        },
        .body = optionalSpan(a.body) orelse name orelse "file",
        .filename = name,
        .content_type = optionalSpan(a.content_type) orelse "application/octet-stream",
        .reader = source.reader(),
        .size = source.size,
        .width = if (a.width != 0) a.width else null,
        .height = if (a.height != 0) a.height else null,
        .duration_ms = if (a.duration_ms != 0) a.duration_ms else null,
        .thumbnail = if (has_thumbnail) .{
            .reader = thumbnail_source.reader(),
            .size = thumbnail_source.size,
            .content_type = optionalSpan(a.thumbnail_content_type) orelse "image/jpeg",
            .width = if (a.thumbnail_width != 0) a.thumbnail_width else null,
            .height = if (a.thumbnail_height != 0) a.thumbnail_height else null,
        } else null,
    }, .{ .transaction_id = optionalSpan(transaction_id) }, Progress{ .function = a.progress, .context = a.progress_context }) catch |err| return h.fail(err);
    if (event_id) |p| p.* = .of(id);
    return .ok;
}

pub const PushActions = extern struct {
    size: usize = @sizeOf(PushActions),
    notify: bool,
    highlight: bool,
    sound: String,
    has_sound: bool,
};

fn pushActions(h: *Handle, room: *Room, index: usize, result: ?*PushActions) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    if (index >= room.timeline.len()) return .invalid_argument;
    const actions = h.client.pushActions(room, index) catch |err| return h.fail(err);
    return writeSized(PushActions, out, .{
        .notify = actions.notify,
        .highlight = actions.highlight,
        .sound = .ofOptional(actions.sound),
        .has_sound = actions.sound != null,
    });
}

pub const PushRuleKind = enum(c_int) { override = 0, content = 1, room = 2, sender = 3, underride = 4 };

fn kindOf(kind: PushRuleKind) matrix.push.Ruleset.Kind {
    return switch (kind) {
        .override => .override,
        .content => .content,
        .room => .room,
        .sender => .sender,
        .underride => .underride,
    };
}

fn setPushRule(h: *Handle, kind: PushRuleKind, rule_id: [*:0]const u8, rule: [*:0]const u8, before: ?[*:0]const u8, after: ?[*:0]const u8) callconv(.c) Status {
    h.client.setPushRule(kindOf(kind), std.mem.span(rule_id), std.mem.span(rule), .{ .before = optionalSpan(before), .after = optionalSpan(after) }) catch |err| return h.fail(err);
    return .ok;
}

fn deletePushRule(h: *Handle, kind: PushRuleKind, rule_id: [*:0]const u8) callconv(.c) Status {
    h.client.deletePushRule(kindOf(kind), std.mem.span(rule_id)) catch |err| return h.fail(err);
    return .ok;
}

fn setPushRuleEnabled(h: *Handle, kind: PushRuleKind, rule_id: [*:0]const u8, is_enabled: bool) callconv(.c) Status {
    h.client.setPushRuleEnabled(kindOf(kind), std.mem.span(rule_id), is_enabled) catch |err| return h.fail(err);
    return .ok;
}

fn setPushRuleActions(h: *Handle, kind: PushRuleKind, rule_id: [*:0]const u8, actions: [*:0]const u8) callconv(.c) Status {
    h.client.setPushRuleActions(kindOf(kind), std.mem.span(rule_id), std.mem.span(actions)) catch |err| return h.fail(err);
    return .ok;
}

// Trust: cross-signing, verification by emoji, secret storage and key
// backup.

const Verification = matrix.crypto.Verification;

pub const Trust = enum(c_int) { unverified = 0, cross_signed = 1, verified = 2, unknown = 3 };
pub const UserTrust = enum(c_int) { unknown = 0, unverified = 1, verified = 2, changed = 3 };
pub const IdentityChangeKind = enum(c_int) { master_key_changed = 0, broken_chain = 1, trust_changed = 2 };
pub const VerificationState = enum(c_int) {
    requested = 0,
    ready = 1,
    started = 2,
    accepted = 3,
    keys_sent = 4,
    keys_exchanged = 5,
    confirmed = 6,
    mac_verified = 7,
    done = 8,
    cancelled = 9,
};

fn trustOf(t: matrix.crypto.Trust.DeviceTrust) Trust {
    return switch (t) {
        inline else => |tag| @field(Trust, @tagName(tag)),
    };
}

fn bootstrapCrossSigning(h: *Handle, password: ?[*:0]const u8) callconv(.c) Status {
    h.client.bootstrapCrossSigning(.{ .password = optionalSpan(password) }) catch |err| return h.fail(err);
    return .ok;
}

fn queryKeys(h: *Handle, user_id: [*:0]const u8) callconv(.c) Status {
    _ = h.client.queryKeys(&.{std.mem.span(user_id)}) catch |err| return h.fail(err);
    return .ok;
}

fn deviceTrust(h: *Handle, user_id: [*:0]const u8, device_id: [*:0]const u8, result: ?*Trust) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    out.* = trustOf(h.client.deviceTrust(std.mem.span(user_id), std.mem.span(device_id)) catch |err| return h.fail(err));
    return .ok;
}

fn userTrust(h: *Handle, user_id: [*:0]const u8, result: ?*UserTrust) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const t = h.client.userTrust(std.mem.span(user_id)) catch |err| return h.fail(err);
    out.* = switch (t) {
        inline else => |tag| @field(UserTrust, @tagName(tag)),
    };
    return .ok;
}

pub const KeyStatus = extern struct {
    has_master: bool,
    has_self_signing: bool,
    has_user_signing: bool,
    has_backup_key: bool,
    is_backing_up: bool,
};

fn keyStatus(h: *Handle, result: ?*KeyStatus) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const s = h.client.getKeyStatus() catch |err| return h.fail(err);
    out.* = .{
        .has_master = s.has_master,
        .has_self_signing = s.has_self_signing,
        .has_user_signing = s.has_user_signing,
        .has_backup_key = s.has_backup_key,
        .is_backing_up = s.is_backing_up,
    };
    return .ok;
}

fn countUnbackedKeys(h: *Handle, result: ?*u64) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    out.* = h.client.countUnbackedKeys() catch |err| return h.fail(err);
    return .ok;
}

fn eventTrust(h: *Handle, room: *const Room, index: usize, result: ?*Trust, has_trust: ?*bool) callconv(.c) Status {
    if (index >= room.timeline.len()) return .invalid_argument;
    const t = h.client.eventTrust(room, index) catch |err| return h.fail(err);
    if (result) |p| p.* = if (t) |v| trustOf(v) else .unverified;
    if (has_trust) |p| p.* = t != null;
    return .ok;
}

fn acceptIdentityChange(h: *Handle, user_id: [*:0]const u8) callconv(.c) Status {
    h.client.acceptIdentityChange(std.mem.span(user_id)) catch |err| return h.fail(err);
    return .ok;
}

pub const IdentityChange = extern struct {
    size: usize = @sizeOf(IdentityChange),
    user_id: String,
    kind: IdentityChangeKind,
};

fn identityChangeCount(h: *const Handle) callconv(.c) usize {
    return h.client.changes.identities.len;
}

fn identityChangeAt(h: *const Handle, index: usize, result: ?*IdentityChange) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    const list = h.client.changes.identities;
    if (index >= list.len) return .invalid_argument;
    return writeSized(IdentityChange, out, .{
        .user_id = .of(list[index].user_id),
        .kind = switch (list[index].kind) {
            inline else => |tag| @field(IdentityChangeKind, @tagName(tag)),
        },
    });
}

fn hasVerificationChanges(h: *const Handle) callconv(.c) bool {
    return h.client.changes.has_verifications;
}

fn requestVerification(h: *Handle, user_id: [*:0]const u8, device_id: ?[*:0]const u8, room: ?*Room, result: ?**Verification) callconv(.c) Status {
    const v = h.client.requestVerification(std.mem.span(user_id), .{ .device_id = optionalSpan(device_id), .room = room }) catch |err| return h.fail(err);
    if (result) |p| p.* = v;
    return .ok;
}

fn verificationCount(h: *Handle) callconv(.c) usize {
    return h.client.verifications().len;
}

fn verificationAt(h: *Handle, index: usize) callconv(.c) ?*Verification {
    const list = h.client.verifications();
    return if (index < list.len) list[index] else null;
}

pub const VerificationInfo = extern struct {
    size: usize = @sizeOf(VerificationInfo),
    flow_id: String,
    other_user: String,
    /// Empty until the other device is known.
    other_device: String,
    /// Empty for a flow over to-device messages.
    room_id: String,
    state: VerificationState,
    we_requested: bool,
    /// Once the keys are exchanged: the seven emoji, their names, their
    /// indices in the specification's table, and the decimal form.
    has_sas: bool,
    emoji: [7]String,
    emoji_description: [7]String,
    emoji_index: [7]u8,
    decimals: [3]u16,
    /// The code a cancelled flow ended with, and whether this side sent it.
    cancel_code: String,
    is_cancelled_by_us: bool,
};

fn verificationGetInfo(v: *const Verification, result: ?*VerificationInfo) callconv(.c) Status {
    const out = result orelse return .invalid_argument;
    var info: VerificationInfo = .{
        .flow_id = .of(v.flow_id),
        .other_user = .of(v.other_user),
        .other_device = .ofOptional(v.other_device),
        .room_id = .ofOptional(v.room_id),
        .state = switch (v.state) {
            inline else => |tag| @field(VerificationState, @tagName(tag)),
        },
        .we_requested = v.we_requested,
        .has_sas = v.sas_bytes != null,
        .emoji = @splat(.empty),
        .emoji_description = @splat(.empty),
        .emoji_index = @splat(0),
        .decimals = v.decimals() orelse @splat(0),
        .cancel_code = if (v.cancel_code) |c| .of(c.text()) else .empty,
        .is_cancelled_by_us = v.is_cancelled_by_us,
    };
    if (v.emojiIndices()) |indices| for (indices, 0..) |i, n| {
        info.emoji[n] = .of(Verification.emoji_table[i].symbol);
        info.emoji_description[n] = .of(Verification.emoji_table[i].description);
        info.emoji_index[n] = i;
    };
    return writeSized(VerificationInfo, out, info);
}

fn acceptVerification(h: *Handle, v: *Verification) callconv(.c) Status {
    h.client.acceptVerification(v) catch |err| return h.fail(err);
    return .ok;
}

fn startSas(h: *Handle, v: *Verification) callconv(.c) Status {
    h.client.startSas(v) catch |err| return h.fail(err);
    return .ok;
}

fn confirmSas(h: *Handle, v: *Verification) callconv(.c) Status {
    h.client.confirmSas(v) catch |err| return h.fail(err);
    return .ok;
}

fn mismatchSas(h: *Handle, v: *Verification) callconv(.c) Status {
    h.client.mismatchSas(v) catch |err| return h.fail(err);
    return .ok;
}

fn cancelVerification(h: *Handle, v: *Verification) callconv(.c) Status {
    h.client.cancelVerification(v) catch |err| return h.fail(err);
    return .ok;
}

fn dismissVerification(h: *Handle, v: *Verification) callconv(.c) void {
    h.client.dismissVerification(v);
}

fn requestSecrets(h: *Handle) callconv(.c) Status {
    h.client.requestSecrets() catch |err| return h.fail(err);
    return .ok;
}

fn enableSecretStorage(h: *Handle, passphrase: ?[*:0]const u8, recovery_key: ?*String) callconv(.c) Status {
    std.crypto.secureZero(u8, &h.recovery_key.buffer);
    h.recovery_key = h.client.enableSecretStorage(.{ .passphrase = optionalSpan(passphrase) }) catch |err| return h.fail(err);
    if (recovery_key) |p| p.* = .of(h.recovery_key.text());
    return .ok;
}

fn openSecretStorage(h: *Handle, recovery_key: ?[*:0]const u8, passphrase: ?[*:0]const u8) callconv(.c) Status {
    const unlock: Client.Unlock = if (recovery_key) |k| .{ .recovery_key = std.mem.span(k) } else if (passphrase) |p| .{ .passphrase = std.mem.span(p) } else return .invalid_argument;
    h.client.openSecretStorage(unlock) catch |err| return h.fail(err);
    return .ok;
}

fn enableBackup(h: *Handle, version: ?*String) callconv(.c) Status {
    const v = h.client.enableBackup() catch |err| return h.fail(err);
    if (version) |p| p.* = .of(v);
    return .ok;
}

fn uploadBackup(h: *Handle) callconv(.c) Status {
    h.client.uploadBackup() catch |err| return h.fail(err);
    return .ok;
}

fn restoreBackup(h: *Handle) callconv(.c) Status {
    _ = h.client.restoreBackup() catch |err| return h.fail(err);
    return .ok;
}

comptime {
    for (.{
        .{ &bootstrapCrossSigning, "matrix_client_bootstrap_cross_signing" },
        .{ &queryKeys, "matrix_client_query_keys" },
        .{ &deviceTrust, "matrix_client_device_trust" },
        .{ &userTrust, "matrix_client_user_trust" },
        .{ &eventTrust, "matrix_client_event_trust" },
        .{ &acceptIdentityChange, "matrix_client_accept_identity_change" },
        .{ &identityChangeCount, "matrix_client_identity_change_count" },
        .{ &identityChangeAt, "matrix_client_identity_change_at" },
        .{ &hasVerificationChanges, "matrix_client_has_verification_changes" },
        .{ &requestVerification, "matrix_client_request_verification" },
        .{ &verificationCount, "matrix_client_verification_count" },
        .{ &verificationAt, "matrix_client_verification_at" },
        .{ &verificationGetInfo, "matrix_verification_get_info" },
        .{ &acceptVerification, "matrix_client_accept_verification" },
        .{ &startSas, "matrix_client_start_sas" },
        .{ &confirmSas, "matrix_client_confirm_sas" },
        .{ &mismatchSas, "matrix_client_mismatch_sas" },
        .{ &cancelVerification, "matrix_client_cancel_verification" },
        .{ &dismissVerification, "matrix_client_dismiss_verification" },
        .{ &requestSecrets, "matrix_client_request_secrets" },
        .{ &enableSecretStorage, "matrix_client_enable_secret_storage" },
        .{ &openSecretStorage, "matrix_client_open_secret_storage" },
        .{ &enableBackup, "matrix_client_enable_backup" },
        .{ &uploadBackup, "matrix_client_upload_backup" },
        .{ &restoreBackup, "matrix_client_restore_backup" },
        .{ &keyStatus, "matrix_client_key_status" },
        .{ &countUnbackedKeys, "matrix_client_count_unbacked_keys" },
    }) |entry| @export(entry[0], .{ .name = entry[1] });
}

comptime {
    for (.{
        .{ &clientNew, "matrix_client_new" },
        .{ &clientFree, "matrix_client_free" },
        .{ &lastError, "matrix_client_last_error" },
        .{ &discover, "matrix_client_discover" },
        .{ &login, "matrix_client_login" },
        .{ &logout, "matrix_client_logout" },
        .{ &isLoggedIn, "matrix_client_is_logged_in" },
        .{ &userId, "matrix_client_user_id" },
        .{ &identityKeys, "matrix_client_identity_keys" },
        .{ &sync, "matrix_client_sync" },
        .{ &changeCount, "matrix_client_change_count" },
        .{ &changeAt, "matrix_client_change_at" },
        .{ &roomCount, "matrix_client_room_count" },
        .{ &roomAt, "matrix_client_room_at" },
        .{ &getRoom, "matrix_client_get_room" },
        .{ &roomGetInfo, "matrix_room_get_info" },
        .{ &roomDisplayName, "matrix_client_room_display_name" },
        .{ &loadRoom, "matrix_client_load_room" },
        .{ &memberCount, "matrix_room_member_count" },
        .{ &memberAt, "matrix_room_member_at" },
        .{ &getMember, "matrix_room_get_member" },
        .{ &roomInviter, "matrix_client_room_inviter" },
        .{ &roomPowerLevels, "matrix_client_room_power_levels" },
        .{ &roomPowerLevel, "matrix_client_room_power_level" },
        .{ &roomAllows, "matrix_client_room_allows" },
        .{ &fetchProfile, "matrix_client_fetch_profile" },
        .{ &getProfile, "matrix_client_get_profile" },
        .{ &hasProfileChange, "matrix_client_has_profile_change" },
        .{ &timelineLen, "matrix_room_timeline_len" },
        .{ &timelineItem, "matrix_room_timeline_item" },
        .{ &paginateBack, "matrix_client_paginate_back" },
        .{ &sendText, "matrix_client_send_text" },
        .{ &react, "matrix_client_react" },
        .{ &redact, "matrix_client_redact" },
        .{ &sendReadReceipt, "matrix_client_send_read_receipt" },
        .{ &setTyping, "matrix_client_set_typing" },
        .{ &join, "matrix_client_join" },
        .{ &leave, "matrix_client_leave" },
        .{ &invite, "matrix_client_invite" },
        .{ &kick, "matrix_client_kick" },
        .{ &ban, "matrix_client_ban" },
        .{ &unban, "matrix_client_unban" },
        .{ &forget, "matrix_client_forget" },
        .{ &createRoom, "matrix_client_create_room" },
        .{ &download, "matrix_client_download" },
        .{ &downloadToBuffer, "matrix_client_download_to_buffer" },
        .{ &downloadToFile, "matrix_client_download_to_file" },
        .{ &downloadItem, "matrix_client_download_item" },
        .{ &downloadItemToFile, "matrix_client_download_item_to_file" },
        .{ &setMediaCache, "matrix_client_set_media_cache" },
        .{ &mediaConfig, "matrix_client_media_config" },
        .{ &upload, "matrix_client_upload" },
        .{ &uploadFile, "matrix_client_upload_file" },
        .{ &sendMedia, "matrix_client_send_media" },
        .{ &pushActions, "matrix_client_push_actions" },
        .{ &setPushRule, "matrix_client_set_push_rule" },
        .{ &deletePushRule, "matrix_client_delete_push_rule" },
        .{ &setPushRuleEnabled, "matrix_client_set_push_rule_enabled" },
        .{ &setPushRuleActions, "matrix_client_set_push_rule_actions" },
    }) |entry| @export(entry[0], .{ .name = entry[1] });
}

test "a client without a homeserver says so through the C API" {
    var h: *Handle = undefined;
    try std.testing.expectEqual(Status.ok, clientNew(null, &h));
    defer clientFree(h);
    try std.testing.expect(!isLoggedIn(h));
    try std.testing.expectEqual(@as(usize, 0), roomCount(h));
    try std.testing.expectEqual(null, roomAt(h, 0));
    try std.testing.expectEqual(Status.no_homeserver, login(h, "alice", "wonderland"));
    const e = lastError(h);
    try std.testing.expectEqualStrings("NoHomeserver", e.ptr[0..e.len]);
    try std.testing.expectEqual(Status.invalid_argument, clientNew(null, null));
    // A client made with no pickle key has no identity keys.
    try std.testing.expectEqual(Status.no_encryption, identityKeys(h, null, null));
}

test "a client with a pickle key has identity keys once it has a session" {
    var options = std.mem.zeroes(ClientOptions);
    const key = "a key\x00with a zero byte";
    options.pickle_key = key;
    options.pickle_key_len = key.len;
    var h: *Handle = undefined;
    try std.testing.expectEqual(Status.ok, clientNew(&options, &h));
    defer clientFree(h);
    try std.testing.expectEqual(Status.not_logged_in, identityKeys(h, null, null));
    try h.client.setSession("@alice:x", "DEVICE", "token");
    var curve25519: String = undefined;
    var ed25519: String = undefined;
    try std.testing.expectEqual(Status.ok, identityKeys(h, &curve25519, &ed25519));
    try std.testing.expectEqual(@as(usize, 43), curve25519.len);
    try std.testing.expectEqual(@as(usize, 43), ed25519.len);
}
