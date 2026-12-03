//! What a device needs for end-to-end encryption, apart from the requests
//! that carry it: its Olm account, its Olm sessions with other devices, the
//! Megolm sessions that decrypt each room's events, the session it sends
//! with in each room and whom that session went to, and the devices of the
//! users it shares keys with. `Client` makes the requests, and hands this
//! what they bring.
//!
//! Each session lives in the store as a libolm pickle, encrypted with the
//! key the caller gives, and in memory once it is first needed: a store
//! opens without reading a session, and a room's events decrypt with the
//! sessions they name. Every device is unverified; cross-signing and
//! verification come later.
//!
//! Modelled on `std.http.Client` for a type that owns state and takes an
//! allocator and an `Io`, with `std.AutoHashMapUnmanaged` and
//! `std.StringHashMapUnmanaged` keeping what it has loaded.

const Machine = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Writer = Io.Writer;
const olm = @import("olm");
const json = @import("../json.zig");
const Event = @import("../event.zig").Event;
const Store = @import("../Store.zig");
const canonical_json = @import("canonical_json.zig");
const EncodedKey = canonical_json.EncodedKey;

const log = std.log.scoped(.matrix_crypto);

gpa: Allocator,
io: Io,
/// The key that encrypts every pickle.
pickle_key: []u8,
/// The device's account, once it has one.
account: ?*olm.Account = null,
user_id: []u8 = &.{},
device_id: []u8 = &.{},
/// The account's identity keys in base64.
curve25519: EncodedKey = undefined,
ed25519: EncodedKey = undefined,
/// Whether the server has the device's keys.
has_uploaded: bool = false,
/// How many one-time keys the server holds for the device, as the latest
/// sync or upload said, or null before either.
server_one_time_keys: ?u32 = null,
/// Whether the server holds an unused fallback key, as the latest sync
/// said, or null when it did not say.
has_unused_fallback: ?bool = null,
/// The Olm sessions, by the other device's identity key.
olm_sessions: std.AutoHashMapUnmanaged([32]u8, OlmSessions) = .empty,
/// The Megolm sessions that decrypt, by session id; null for an id the
/// store does not have either.
group_sessions: std.AutoHashMapUnmanaged([32]u8, ?*GroupSession) = .empty,
/// The Megolm session each room sends with, by room id.
outbound: std.StringHashMapUnmanaged(*Outbound) = .empty,
/// The devices of each user the client has asked about, by user id.
users: std.StringHashMapUnmanaged(*User) = .empty,
/// The latest value of `last_used` given to an Olm session.
last_use: i64 = 0,
/// Bytes of a message, decoded from base64.
message: std.ArrayList(u8) = .empty,
/// What a message decrypted to, or what one will encrypt.
plaintext: std.ArrayList(u8) = .empty,
/// A pickle on its way to or from the store.
pickle_buffer: std.ArrayList(u8) = .empty,
/// Canonical JSON while its signature is checked.
scratch: Writer.Allocating,
/// Strings with escapes, and the keys canonical JSON sorts. Reset after
/// each call that reads a document.
arena: std.heap.ArenaAllocator,

/// The most one-time keys the client keeps on the server: half of what an
/// account holds, as matrix-rust-sdk keeps.
pub const one_time_key_target = olm.Account.max_one_time_keys / 2;

pub const olm_algorithm = "m.olm.v1.curve25519-aes-sha2";
pub const megolm_algorithm = "m.megolm.v1.aes-sha2";

/// An Olm session and when it was last used, which picks the session to
/// encrypt with when a device has several.
pub const OlmSession = struct {
    session: olm.Session,
    /// The session's id in base64, as the store keys it.
    id: EncodedKey,
    last_used: i64,
};

pub const OlmSessions = struct {
    list: std.ArrayList(*OlmSession) = .empty,
    /// Whether the store's sessions with this device are in `list`.
    is_loaded: bool = false,
};

/// A Megolm session that decrypts a room's events, and who shared it.
pub const GroupSession = struct {
    session: olm.megolm.InboundSession,
    room_id: []u8,
    /// The user whose device shared the session, which the homeserver
    /// vouched for as the sender of the to-device event.
    sender_user: []u8,
    /// The identity key of that device, which the Olm session proved.
    sender_key: [32]u8,
    /// The Ed25519 key that device claimed.
    signing_key: [32]u8,
    /// Whether it came forwarded rather than from its sender.
    is_imported: bool,
};

/// The Megolm session a room sends with.
pub const Outbound = struct {
    room_id: []u8,
    session: olm.megolm.OutboundSession,
    created_ms: i64,
    /// The devices the session went to, by `user_id ++ "\x00" ++
    /// device_id`, with the identity key each had then.
    shared: std.StringHashMapUnmanaged([32]u8) = .empty,

    fn deinit(out: *Outbound, gpa: Allocator) void {
        var it = out.shared.keyIterator();
        while (it.next()) |k| gpa.free(k.*);
        out.shared.deinit(gpa);
        out.session.deinit();
        gpa.free(out.room_id);
        gpa.destroy(out);
    }

    /// The session's id in base64.
    pub fn sessionId(out: *const Outbound) EncodedKey {
        return canonical_json.encodeKey(out.session.id());
    }
};

/// A device of a user, as its signed keys said.
pub const Device = struct {
    device_id: []u8,
    curve25519: [32]u8,
    ed25519: [32]u8,
};

pub const User = struct {
    devices: std.ArrayList(Device) = .empty,
    /// Whether the client follows the user's devices, as for a member of
    /// an encrypted room.
    is_tracked: bool = false,
    /// Whether the device list may have changed since it was asked for.
    is_outdated: bool = true,

    fn clearDevices(user: *User, gpa: Allocator) void {
        for (user.devices.items) |d| gpa.free(d.device_id);
        user.devices.clearRetainingCapacity();
    }

    fn findDevice(user: *const User, device_id: []const u8) ?*Device {
        for (user.devices.items) |*d| if (std.mem.eql(u8, d.device_id, device_id)) return d;
        return null;
    }
};

/// A device that a room key goes to.
pub const Recipient = struct {
    user_id: []const u8,
    device: *const Device,
};

/// How often a room's Megolm session changes, from its
/// `m.room.encryption` event.
pub const RoomSettings = struct {
    rotation_period_ms: u64 = 604_800_000,
    rotation_period_msgs: u64 = 100,

    /// Reads the settings from the content of an `m.room.encryption`
    /// event. A missing or unreadable field keeps its default.
    pub fn read(content: []const u8, arena: Allocator) RoomSettings {
        var settings: RoomSettings = .{};
        var nesting: json.Nesting = .{};
        var r = nesting.reader(content, arena);
        readSettings(&r, &settings) catch {};
        return settings;
    }

    fn readSettings(r: *json.Reader, settings: *RoomSettings) json.Error!void {
        if (try r.peek() != .object_begin) return;
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "rotation_period_ms")) {
                if (try r.optionalInt(u64)) |n| settings.rotation_period_ms = n;
            } else if (std.mem.eql(u8, key, "rotation_period_msgs")) {
                if (try r.optionalInt(u64)) |n| settings.rotation_period_msgs = n;
            } else try r.skip();
        }
    }
};

pub fn init(gpa: Allocator, io: Io, pickle_key: []const u8) Allocator.Error!Machine {
    return .{
        .gpa = gpa,
        .io = io,
        .pickle_key = try gpa.dupe(u8, pickle_key),
        .scratch = .init(gpa),
        .arena = .init(gpa),
    };
}

pub fn deinit(m: *Machine) void {
    const gpa = m.gpa;
    m.dropAccount();
    std.crypto.secureZero(u8, m.pickle_key);
    gpa.free(m.pickle_key);
    m.clearSessions();
    m.olm_sessions.deinit(gpa);
    m.outbound.deinit(gpa);
    var groups = m.group_sessions.valueIterator();
    while (groups.next()) |entry| if (entry.*) |g| destroyGroupSession(gpa, g);
    m.group_sessions.deinit(gpa);
    var users = m.users.iterator();
    while (users.next()) |entry| {
        entry.value_ptr.*.clearDevices(gpa);
        entry.value_ptr.*.devices.deinit(gpa);
        gpa.destroy(entry.value_ptr.*);
        gpa.free(entry.key_ptr.*);
    }
    m.users.deinit(gpa);
    std.crypto.secureZero(u8, m.plaintext.allocatedSlice());
    std.crypto.secureZero(u8, m.pickle_buffer.allocatedSlice());
    m.message.deinit(gpa);
    m.plaintext.deinit(gpa);
    m.pickle_buffer.deinit(gpa);
    m.scratch.deinit();
    m.arena.deinit();
    m.* = undefined;
}

fn dropAccount(m: *Machine) void {
    const gpa = m.gpa;
    if (m.account) |a| {
        a.deinit();
        gpa.destroy(a);
    }
    m.account = null;
    gpa.free(m.user_id);
    gpa.free(m.device_id);
    m.user_id = &.{};
    m.device_id = &.{};
    m.has_uploaded = false;
}

/// Frees the Olm sessions and the sessions for sending, which belong to
/// the account.
fn clearSessions(m: *Machine) void {
    const gpa = m.gpa;
    var sessions = m.olm_sessions.valueIterator();
    while (sessions.next()) |s| {
        for (s.list.items) |o| {
            o.session.deinit();
            gpa.destroy(o);
        }
        s.list.deinit(gpa);
    }
    m.olm_sessions.clearRetainingCapacity();
    var outbound = m.outbound.valueIterator();
    while (outbound.next()) |o| o.*.deinit(gpa);
    m.outbound.clearRetainingCapacity();
}

fn destroyGroupSession(gpa: Allocator, g: *GroupSession) void {
    g.session.deinit();
    gpa.free(g.room_id);
    gpa.free(g.sender_user);
    gpa.destroy(g);
}

pub fn hasAccount(m: *const Machine) bool {
    return m.account != null;
}

fn now(m: *const Machine) i64 {
    return Io.Clock.real.now(m.io).toMilliseconds();
}

/// A `last_used` later than every one before it.
fn nextUse(m: *Machine) i64 {
    m.last_use = @max(m.now(), m.last_use + 1);
    return m.last_use;
}

// The account.

/// Reads the account of `device_id` from the store, when it has one.
pub fn load(m: *Machine, store: *Store, user_id: []const u8, device_id: []const u8) !void {
    const gpa = m.gpa;
    const stored_device = (try store.getValue(gpa, "olm_device")) orelse return;
    defer gpa.free(stored_device);
    if (!std.mem.eql(u8, stored_device, device_id)) return;
    const pickled = (try store.getValue(gpa, "olm_account")) orelse return;
    defer {
        std.crypto.secureZero(u8, pickled);
        gpa.free(pickled);
    }
    const account = try gpa.create(olm.Account);
    errdefer gpa.destroy(account);
    account.* = olm.Account.unpickle(m.pickle_key, pickled) catch |err| switch (err) {
        error.AuthenticationFailed => return error.BadPickleKey,
        else => return error.BadStore,
    };
    try m.setAccount(account, user_id, device_id);
    if (try store.getValue(gpa, "olm_uploaded")) |v| {
        gpa.free(v);
        m.has_uploaded = true;
    }
}

fn setAccount(m: *Machine, account: *olm.Account, user_id: []const u8, device_id: []const u8) Allocator.Error!void {
    const gpa = m.gpa;
    const user_copy = try gpa.dupe(u8, user_id);
    errdefer gpa.free(user_copy);
    const device_copy = try gpa.dupe(u8, device_id);
    m.dropAccount();
    m.account = account;
    m.user_id = user_copy;
    m.device_id = device_copy;
    const keys = account.identityKeys();
    m.curve25519 = canonical_json.encodeKey(keys.curve25519);
    m.ed25519 = canonical_json.encodeKey(keys.ed25519);
}

/// Makes an account for `device_id` when the store has none for it, and
/// keeps it in the store. A new account forgets the Olm sessions and the
/// sessions for sending of the one before, which belonged to another
/// device; the Megolm sessions that decrypt stay.
pub fn ensureAccount(m: *Machine, store: *Store, user_id: []const u8, device_id: []const u8) !void {
    if (m.account != null and std.mem.eql(u8, m.device_id, device_id) and std.mem.eql(u8, m.user_id, user_id)) return;
    try m.load(store, user_id, device_id);
    if (m.account != null) return;
    const account = try m.gpa.create(olm.Account);
    errdefer m.gpa.destroy(account);
    account.* = .generate(m.io);
    errdefer account.deinit();
    try m.setAccount(account, user_id, device_id);
    m.clearSessions();
    try store.begin();
    errdefer store.rollback();
    try store.deleteCryptoSessions();
    try store.deleteValue("olm_uploaded");
    try store.putValue("olm_device", device_id);
    try m.saveAccount(store);
    try store.commit();
}

fn saveAccount(m: *Machine, store: *Store) !void {
    const account = m.account.?;
    try m.pickle_buffer.resize(m.gpa, account.pickledLength());
    const pickled = try account.pickle(m.pickle_key, m.pickle_buffer.items);
    try store.putValue("olm_account", pickled);
}

/// Records what a sync said of the device's keys on the server.
pub fn noteKeyCounts(m: *Machine, one_time_keys: ?u32, has_unused_fallback: ?bool) void {
    if (one_time_keys) |n| m.server_one_time_keys = n;
    if (has_unused_fallback) |b| m.has_unused_fallback = b;
}

/// Whether the server needs keys from the device: its identity, one-time
/// keys, or a fallback key.
pub fn needsUpload(m: *const Machine) bool {
    if (m.account == null) return false;
    if (!m.has_uploaded) return true;
    if (m.server_one_time_keys) |n| if (n < one_time_key_target) return true;
    if (m.has_unused_fallback) |b| if (!b) return true;
    return false;
}

/// Makes the keys the server lacks, keeps the account in the store, and
/// writes the body of `/keys/upload`.
pub fn writeKeysUpload(m: *Machine, store: *Store, w: *Writer) !void {
    const account = m.account orelse return error.NoAccount;
    var pending: usize = 0;
    var it = account.unpublishedOneTimeKeys();
    while (it.next()) |_| pending += 1;
    const held = m.server_one_time_keys orelse 0;
    const wanted = one_time_key_target -| (held + pending);
    if (wanted != 0) account.generateOneTimeKeys(m.io, wanted);
    const needs_fallback = account.fallbackKey() == null or (m.has_unused_fallback != null and !m.has_unused_fallback.?);
    if (needs_fallback and account.unpublishedFallbackKey() == null) account.generateFallbackKey(m.io);
    // The keys must be in the store before the server hands them out, or
    // a restart would leave messages to them undecryptable.
    try store.begin();
    errdefer store.rollback();
    try m.saveAccount(store);
    try store.commit();

    try w.writeByte('{');
    var separator = false;
    if (!m.has_uploaded) {
        try w.writeAll("\"device_keys\":");
        try m.writeDeviceKeys(w);
        separator = true;
    }
    if (separator) try w.writeByte(',');
    try w.writeAll("\"one_time_keys\":{");
    var keys = account.unpublishedOneTimeKeys();
    var is_first = true;
    while (keys.next()) |key| {
        if (!is_first) try w.writeByte(',');
        is_first = false;
        try m.writeSignedKey(w, key, false);
    }
    try w.writeAll("},\"fallback_keys\":{");
    if (account.unpublishedFallbackKey()) |key| try m.writeSignedKey(w, key, true);
    try w.writeAll("}}");
}

/// Writes the device's keys, signed. The fields are written in canonical
/// order, so the signature covers the object as it is written.
fn writeDeviceKeys(m: *Machine, w: *Writer) !void {
    const start = w.end;
    try w.writeAll("{\"algorithms\":[\"" ++ olm_algorithm ++ "\",\"" ++ megolm_algorithm ++ "\"],\"device_id\":");
    try json.writeString(w, m.device_id);
    try w.writeAll(",\"keys\":{");
    try writeKeyName(w, "curve25519:", m.device_id);
    try w.print(":\"{s}\",", .{&m.curve25519});
    try writeKeyName(w, "ed25519:", m.device_id);
    try w.print(":\"{s}\"}},\"user_id\":", .{&m.ed25519});
    try json.writeString(w, m.user_id);
    try m.writeSignatures(w, w.buffered()[start..]);
    try w.writeByte('}');
}

fn writeKeyName(w: *Writer, prefix: []const u8, device_id: []const u8) Writer.Error!void {
    try w.writeByte('"');
    try w.writeAll(prefix);
    try std.json.Stringify.encodeJsonStringChars(device_id, .{}, w);
    try w.writeByte('"');
}

/// Writes `,"signatures":{…}` with the device's signature of `canonical`,
/// an object that ends before its closing brace.
fn writeSignatures(m: *Machine, w: *Writer, canonical: []const u8) !void {
    m.scratch.clearRetainingCapacity();
    try m.scratch.writer.writeAll(canonical);
    try m.scratch.writer.writeByte('}');
    const signature = m.account.?.sign(m.scratch.written());
    try w.writeAll(",\"signatures\":{");
    try json.writeString(w, m.user_id);
    try w.writeAll(":{");
    try writeKeyName(w, "ed25519:", m.device_id);
    try w.writeAll(":\"");
    try writeBase64(w, &signature);
    try w.writeAll("\"}}");
}

fn writeSignedKey(m: *Machine, w: *Writer, key: olm.Account.PublicOneTimeKey, is_fallback: bool) !void {
    const encoded = canonical_json.encodeKey(key.public_key);
    const key_id = key.keyId();
    try w.print("\"signed_curve25519:{s}\":", .{&key_id});
    const start = w.end;
    if (is_fallback) try w.writeAll("{\"fallback\":true,\"key\":\"") else try w.writeAll("{\"key\":\"");
    try w.writeAll(&encoded);
    try w.writeByte('"');
    try m.writeSignatures(w, w.buffered()[start..]);
    try w.writeByte('}');
}

/// Records that the server took the keys `writeKeysUpload` wrote, and how
/// many one-time keys it now holds, from the body of its answer.
pub fn receiveKeysUpload(m: *Machine, store: *Store, body: []const u8) !void {
    const account = m.account orelse return error.NoAccount;
    defer _ = m.arena.reset(.retain_capacity);
    m.server_one_time_keys = (try json.findInt(u32, body, &.{ "one_time_key_counts", "signed_curve25519" }, m.arena.allocator())) orelse 0;
    if (account.fallbackKey() != null) m.has_unused_fallback = true;
    _ = account.markKeysAsPublished();
    m.has_uploaded = true;
    try store.begin();
    errdefer store.rollback();
    try m.saveAccount(store);
    try store.putValue("olm_uploaded", "1");
    try store.commit();
}

// Olm sessions.

/// The Olm sessions with the device whose identity key is `key`, read from
/// the store the first time.
fn sessionsWith(m: *Machine, store: *Store, key: [32]u8) !*OlmSessions {
    const gpa = m.gpa;
    const gop = try m.olm_sessions.getOrPut(gpa, key);
    if (!gop.found_existing) gop.value_ptr.* = .{};
    const sessions = gop.value_ptr;
    if (sessions.is_loaded) return sessions;
    const encoded = canonical_json.encodeKey(key);
    try store.loadOlmSessions(&encoded, struct {
        m: *Machine,
        sessions: *OlmSessions,
        pub fn session(v: @This(), id: []const u8, pickled: []const u8, last_used: i64) !void {
            const mm = v.m;
            try mm.pickle_buffer.resize(mm.gpa, pickled.len);
            @memcpy(mm.pickle_buffer.items, pickled);
            const o = try mm.gpa.create(OlmSession);
            errdefer mm.gpa.destroy(o);
            o.* = .{ .session = try olm.Session.unpickle(mm.pickle_key, mm.pickle_buffer.items), .id = undefined, .last_used = last_used };
            if (id.len != o.id.len) return error.BadStore;
            @memcpy(&o.id, id);
            try v.sessions.list.append(mm.gpa, o);
            mm.last_use = @max(mm.last_use, last_used);
        }
    }{ .m = m, .sessions = sessions });
    sessions.is_loaded = true;
    return sessions;
}

fn saveOlmSession(m: *Machine, store: *Store, their_key: [32]u8, o: *OlmSession) !void {
    try m.pickle_buffer.resize(m.gpa, o.session.pickledLength());
    const pickled = try o.session.pickle(m.pickle_key, m.pickle_buffer.items);
    const encoded = canonical_json.encodeKey(their_key);
    try store.putOlmSession(&encoded, &o.id, pickled, o.last_used);
}

fn addOlmSession(m: *Machine, sessions: *OlmSessions, session: olm.Session) !*OlmSession {
    const o = try m.gpa.create(OlmSession);
    errdefer m.gpa.destroy(o);
    o.* = .{ .session = session, .id = canonical_json.encodeKey(session.id()), .last_used = m.nextUse() };
    try sessions.list.append(m.gpa, o);
    return o;
}

/// The session to encrypt with: the one used last.
fn newestSession(sessions: *const OlmSessions) ?*OlmSession {
    var best: ?*OlmSession = null;
    for (sessions.list.items) |o| {
        if (best == null or o.last_used > best.?.last_used) best = o;
    }
    return best;
}

/// What an Olm-encrypted to-device event carried: a room key, which may
/// let waiting events decrypt.
pub const RoomKey = struct {
    room_id: []const u8,
    /// The session's id in base64, valid until the next call.
    session_id: EncodedKey,
};

/// Decrypts a to-device event and takes the room key it carries, if any.
/// An event the device cannot decrypt is logged and dropped, as the
/// specification asks. The room id of the result lives as long as the
/// Megolm session.
pub fn receiveToDevice(m: *Machine, store: *Store, e: Event) !?RoomKey {
    if (m.account == null) return null;
    if (!std.mem.eql(u8, e.type, "m.room.encrypted")) return null;
    defer _ = m.arena.reset(.retain_capacity);
    return m.receiveOlm(store, e) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (isStoreError(err)) return err;
            log.warn("dropped a to-device event from {s}: {t}", .{ e.sender, err });
            return null;
        },
    };
}

/// Whether `err` is one the store fails with, which the caller must see,
/// as `src/c.zig` sorts errors by their set.
fn isStoreError(err: anyerror) bool {
    const names = @typeInfo(Store.Error).error_set.error_names orelse return false;
    for (names) |name| {
        if (std.mem.eql(u8, name, @errorName(err))) return true;
    }
    return false;
}

const OlmContent = struct {
    sender_key: ?[]const u8 = null,
    is_olm: bool = false,
    message_type: ?u8 = null,
    body: ?[]const u8 = null,
};

fn receiveOlm(m: *Machine, store: *Store, e: Event) !?RoomKey {
    const arena = m.arena.allocator();
    var content: OlmContent = .{};
    {
        var nesting: json.Nesting = .{};
        var r = nesting.reader(e.content, arena);
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "algorithm")) {
                content.is_olm = std.mem.eql(u8, (try r.optionalString()) orelse "", olm_algorithm);
            } else if (std.mem.eql(u8, key, "sender_key")) {
                content.sender_key = try r.optionalString();
            } else if (std.mem.eql(u8, key, "ciphertext") and try r.peek() == .object_begin) {
                try r.beginObject();
                while (try r.nextKey()) |recipient| {
                    if (!std.mem.eql(u8, recipient, &m.curve25519) or try r.peek() != .object_begin) {
                        try r.skip();
                        continue;
                    }
                    try r.beginObject();
                    while (try r.nextKey()) |field| {
                        if (std.mem.eql(u8, field, "type")) {
                            content.message_type = try r.optionalInt(u8);
                        } else if (std.mem.eql(u8, field, "body")) {
                            content.body = try r.optionalString();
                        } else try r.skip();
                    }
                }
            } else try r.skip();
        }
    }
    if (!content.is_olm) return error.UnsupportedAlgorithm;
    const sender_key = canonical_json.decodeKey(content.sender_key orelse return error.BadEvent) catch return error.BadEvent;
    const body = content.body orelse return error.NotForThisDevice;
    const message_type: olm.Session.MessageType = switch (content.message_type orelse return error.BadEvent) {
        0 => .pre_key,
        1 => .message,
        else => return error.BadEvent,
    };
    try m.message.resize(m.gpa, try olm.base64.decodedLength(std.mem.trimEnd(u8, body, "=").len));
    const bytes = canonical_json.decodeBase64(m.message.items, body) catch return error.BadEvent;

    const plaintext = try m.decryptOlm(store, sender_key, message_type, bytes);
    defer std.crypto.secureZero(u8, plaintext);
    return m.receivePayload(store, e.sender, sender_key, plaintext);
}

/// Decrypts an Olm message from the device whose identity key is
/// `sender_key` into `plaintext`, with the session it belongs to, or with a
/// new one for a pre-key message that none matches.
fn decryptOlm(m: *Machine, store: *Store, sender_key: [32]u8, message_type: olm.Session.MessageType, bytes: []const u8) ![]u8 {
    const gpa = m.gpa;
    const sessions = try m.sessionsWith(store, sender_key);
    try m.plaintext.resize(gpa, try olm.Session.maxPlaintextLength(message_type, bytes));
    for (sessions.list.items) |o| {
        if (message_type == .pre_key and !o.session.matchesInbound(sender_key, bytes)) continue;
        const plaintext = o.session.decrypt(message_type, bytes, m.plaintext.items) catch |err| {
            // A pre-key message that matches its session must decrypt with
            // it; a normal one may belong to another session.
            if (message_type == .pre_key) return err;
            continue;
        };
        o.last_used = m.nextUse();
        try m.saveOlmSession(store, sender_key, o);
        return plaintext;
    }
    if (message_type != .pre_key) return error.NoMatchingSession;
    const account = m.account.?;
    var session = try olm.Session.createInbound(account, sender_key, bytes);
    errdefer session.deinit();
    const plaintext = try session.decrypt(.pre_key, bytes, m.plaintext.items);
    _ = account.removeOneTimeKey(session.bob_one_time_key);
    const o = try m.addOlmSession(sessions, session);
    try m.saveOlmSession(store, sender_key, o);
    try m.saveAccount(store);
    return plaintext;
}

/// The fields of a decrypted Olm payload that the device checks.
const Payload = struct {
    type: ?[]const u8 = null,
    content: ?[]const u8 = null,
    sender: ?[]const u8 = null,
    recipient: ?[]const u8 = null,
    recipient_ed25519: ?[]const u8 = null,
    sender_ed25519: ?[]const u8 = null,
};

fn readPayload(r: *json.Reader) json.Error!Payload {
    var p: Payload = .{};
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "type")) {
            p.type = try r.optionalString();
        } else if (std.mem.eql(u8, key, "content")) {
            p.content = try r.raw();
        } else if (std.mem.eql(u8, key, "sender")) {
            p.sender = try r.optionalString();
        } else if (std.mem.eql(u8, key, "recipient")) {
            p.recipient = try r.optionalString();
        } else if (std.mem.eql(u8, key, "recipient_keys") or std.mem.eql(u8, key, "keys")) {
            const is_recipient = key.len == "recipient_keys".len;
            if (try r.peek() != .object_begin) {
                try r.skip();
                continue;
            }
            try r.beginObject();
            while (try r.nextKey()) |field| {
                if (std.mem.eql(u8, field, "ed25519")) {
                    const value = try r.optionalString();
                    if (is_recipient) p.recipient_ed25519 = value else p.sender_ed25519 = value;
                } else try r.skip();
            }
        } else try r.skip();
    }
    return p;
}

fn receivePayload(m: *Machine, store: *Store, sender: []const u8, sender_key: [32]u8, plaintext: []const u8) !?RoomKey {
    const arena = m.arena.allocator();
    var nesting: json.Nesting = .{};
    var r = nesting.reader(plaintext, arena);
    const p = try readPayload(&r);
    // The payload must name who sent it and to whom, as the homeserver
    // and the Olm session say, or it was sent to someone else and passed on.
    if (!std.mem.eql(u8, p.sender orelse "", sender)) return error.SenderMismatch;
    if (!std.mem.eql(u8, p.recipient orelse "", m.user_id)) return error.RecipientMismatch;
    if (!std.mem.eql(u8, p.recipient_ed25519 orelse "", &m.ed25519)) return error.RecipientMismatch;
    const signing_key = canonical_json.decodeKey(p.sender_ed25519 orelse return error.BadEvent) catch return error.BadEvent;
    const event_type = p.type orelse return error.BadEvent;
    const content = p.content orelse return error.BadEvent;
    if (std.mem.eql(u8, event_type, "m.room_key")) return m.receiveRoomKey(store, sender, sender_key, signing_key, content, false);
    if (std.mem.eql(u8, event_type, "m.forwarded_room_key")) {
        // A forwarded key is unsigned, so the device takes one only from
        // its own user's devices.
        if (!std.mem.eql(u8, sender, m.user_id)) return error.UntrustedForward;
        return m.receiveRoomKey(store, sender, sender_key, signing_key, content, true);
    }
    return null;
}

const RoomKeyContent = struct {
    is_megolm: bool = false,
    room_id: ?[]const u8 = null,
    session_id: ?[]const u8 = null,
    session_key: ?[]const u8 = null,
    sender_key: ?[]const u8 = null,
    sender_claimed_ed25519_key: ?[]const u8 = null,
};

fn receiveRoomKey(m: *Machine, store: *Store, sender: []const u8, olm_sender_key: [32]u8, olm_signing_key: [32]u8, content: []const u8, is_forwarded: bool) !?RoomKey {
    const arena = m.arena.allocator();
    var c: RoomKeyContent = .{};
    {
        var nesting: json.Nesting = .{};
        var r = nesting.reader(content, arena);
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "algorithm")) {
                c.is_megolm = std.mem.eql(u8, (try r.optionalString()) orelse "", megolm_algorithm);
            } else inline for (.{ "room_id", "session_id", "session_key", "sender_key", "sender_claimed_ed25519_key" }) |name| {
                if (std.mem.eql(u8, key, name)) {
                    @field(c, name) = try r.optionalString();
                    break;
                }
            } else try r.skip();
        }
    }
    if (!c.is_megolm) return error.UnsupportedAlgorithm;
    const room_id = c.room_id orelse return error.BadEvent;
    const session_id = canonical_json.decodeKey(c.session_id orelse return error.BadEvent) catch return error.BadEvent;
    const session_key = c.session_key orelse return error.BadEvent;
    var raw: [olm.megolm.InboundSession.session_key_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw);
    const decoded = canonical_json.decodeBase64(&raw, session_key) catch return error.BadEvent;
    var session = if (is_forwarded) blk: {
        if (decoded.len != olm.megolm.InboundSession.export_length) return error.BadEvent;
        break :blk try olm.megolm.InboundSession.import(raw[0..olm.megolm.InboundSession.export_length]);
    } else blk: {
        if (decoded.len != raw.len) return error.BadEvent;
        break :blk try olm.megolm.InboundSession.init(&raw);
    };
    errdefer session.deinit();
    if (!std.mem.eql(u8, &session.id(), &session_id)) return error.SessionIdMismatch;
    const sender_key = if (is_forwarded) canonical_json.decodeKey(c.sender_key orelse return error.BadEvent) catch return error.BadEvent else olm_sender_key;
    const signing_key = if (is_forwarded) canonical_json.decodeKey(c.sender_claimed_ed25519_key orelse return error.BadEvent) catch return error.BadEvent else olm_signing_key;
    const g = try m.addGroupSession(store, session, .{
        .room_id = room_id,
        .sender_user = sender,
        .sender_key = sender_key,
        .signing_key = signing_key,
        .is_imported = is_forwarded,
    }) orelse return null;
    return .{ .room_id = g.room_id, .session_id = canonical_json.encodeKey(session_id) };
}

const GroupSessionInfo = struct {
    room_id: []const u8,
    sender_user: []const u8,
    sender_key: [32]u8,
    signing_key: [32]u8,
    is_imported: bool,
};

/// Keeps a Megolm session that decrypts, unless the device has one with
/// the same id that reaches as far back. Returns it, or null when the one
/// it had stays.
fn addGroupSession(m: *Machine, store: *Store, session: olm.megolm.InboundSession, info: GroupSessionInfo) !?*GroupSession {
    const gpa = m.gpa;
    const id = session.id();
    if (try m.getGroupSession(store, id)) |old| {
        // A session that decrypts from an earlier index, or a signed one
        // in place of a forwarded one, is better; any other is not.
        const is_better = session.firstKnownIndex() < old.session.firstKnownIndex() or (old.is_imported and !info.is_imported);
        if (!is_better or !std.mem.eql(u8, old.room_id, info.room_id)) return null;
    }
    const g = try gpa.create(GroupSession);
    errdefer gpa.destroy(g);
    const room_id = try gpa.dupe(u8, info.room_id);
    errdefer gpa.free(room_id);
    const sender_user = try gpa.dupe(u8, info.sender_user);
    errdefer gpa.free(sender_user);
    g.* = .{
        .session = session,
        .room_id = room_id,
        .sender_user = sender_user,
        .sender_key = info.sender_key,
        .signing_key = info.signing_key,
        .is_imported = info.is_imported,
    };
    try m.pickle_buffer.resize(gpa, olm.megolm.InboundSession.pickled_length);
    const pickled = try g.session.pickle(m.pickle_key, m.pickle_buffer.items);
    const id_text = canonical_json.encodeKey(id);
    const sender_key_text = canonical_json.encodeKey(info.sender_key);
    const signing_key_text = canonical_json.encodeKey(info.signing_key);
    try store.putInboundGroupSession(&id_text, .{
        .room_id = info.room_id,
        .sender_user = info.sender_user,
        .sender_key = &sender_key_text,
        .signing_key = &signing_key_text,
        .is_imported = info.is_imported,
        .pickle = pickled,
    });
    const gop = try m.group_sessions.getOrPut(gpa, id);
    if (gop.found_existing) if (gop.value_ptr.*) |old| destroyGroupSession(gpa, old);
    gop.value_ptr.* = g;
    return g;
}

/// The Megolm session `id`, from memory or the store, or null when the
/// device has none.
fn getGroupSession(m: *Machine, store: *Store, id: [32]u8) !?*GroupSession {
    const gpa = m.gpa;
    if (m.group_sessions.get(id)) |entry| return entry;
    try m.group_sessions.ensureUnusedCapacity(gpa, 1);
    const id_text = canonical_json.encodeKey(id);
    var loaded: ?*GroupSession = null;
    errdefer if (loaded) |g| destroyGroupSession(gpa, g);
    _ = try store.getInboundGroupSession(&id_text, struct {
        m: *Machine,
        out: *?*GroupSession,
        pub fn groupSession(v: @This(), row: Store.InboundGroupSessionRow) !void {
            const mm = v.m;
            try mm.pickle_buffer.resize(mm.gpa, row.pickle.len);
            @memcpy(mm.pickle_buffer.items, row.pickle);
            var session = try olm.megolm.InboundSession.unpickle(mm.pickle_key, mm.pickle_buffer.items);
            errdefer session.deinit();
            const g = try mm.gpa.create(GroupSession);
            errdefer mm.gpa.destroy(g);
            const sender_key = canonical_json.decodeKey(row.sender_key) catch return error.BadStore;
            const signing_key = canonical_json.decodeKey(row.signing_key) catch return error.BadStore;
            const room_id = try mm.gpa.dupe(u8, row.room_id);
            errdefer mm.gpa.free(room_id);
            g.* = .{
                .session = session,
                .room_id = room_id,
                .sender_user = try mm.gpa.dupe(u8, row.sender_user),
                .sender_key = sender_key,
                .signing_key = signing_key,
                .is_imported = row.is_imported,
            };
            v.out.* = g;
        }
    }{ .m = m, .out = &loaded });
    m.group_sessions.putAssumeCapacity(id, loaded);
    return loaded;
}

// Decrypting room events.

/// What an event decrypted to: `plaintext` is `{"type":…,"content":…,
/// "room_id":…}`, and `type` and `content` are its fields. They stay valid
/// until the next call that decrypts.
pub const Decrypted = struct {
    plaintext: []const u8,
    type: []const u8,
    content: []const u8,
};

/// Why an event does not decrypt and never will.
pub const Failure = enum {
    /// Not `m.megolm.v1.aes-sha2`.
    unsupported_algorithm,
    /// Its content lacks a field.
    bad_event,
    /// The session was shared for another room, or by another user than
    /// the event's sender, or the plaintext names another room.
    mismatched,
    /// The message failed its signature or MAC.
    bad_message,
};

pub const Decryption = union(enum) {
    decrypted: Decrypted,
    /// The device lacks the Megolm session whose id this is in base64, or
    /// has it only from a later index. The event decrypts once the session
    /// comes.
    missing_session: EncodedKey,
    failed: Failure,
};

const MegolmContent = struct {
    is_megolm: bool = false,
    ciphertext: ?[]const u8 = null,
    session_id: ?[]const u8 = null,
};

/// Decrypts the content of an `m.room.encrypted` event that `sender` sent
/// in `room_id`.
pub fn decryptRoomEvent(m: *Machine, store: *Store, room_id: []const u8, sender: []const u8, content: []const u8) !Decryption {
    defer _ = m.arena.reset(.retain_capacity);
    const arena = m.arena.allocator();
    var c: MegolmContent = .{};
    {
        var nesting: json.Nesting = .{};
        var r = nesting.reader(content, arena);
        readMegolmContent(&r, &c) catch return .{ .failed = .bad_event };
    }
    if (!c.is_megolm) return .{ .failed = .unsupported_algorithm };
    const session_id_text = c.session_id orelse return .{ .failed = .bad_event };
    const ciphertext = c.ciphertext orelse return .{ .failed = .bad_event };
    const session_id = canonical_json.decodeKey(session_id_text) catch return .{ .failed = .bad_event };
    const g = (try m.getGroupSession(store, session_id)) orelse return .{ .missing_session = canonical_json.encodeKey(session_id) };
    if (!std.mem.eql(u8, g.room_id, room_id)) return .{ .failed = .mismatched };
    if (!g.is_imported and !std.mem.eql(u8, g.sender_user, sender)) return .{ .failed = .mismatched };

    const length = olm.base64.decodedLength(std.mem.trimEnd(u8, ciphertext, "=").len) catch return .{ .failed = .bad_event };
    try m.message.resize(m.gpa, length);
    const bytes = canonical_json.decodeBase64(m.message.items, ciphertext) catch return .{ .failed = .bad_event };
    const max = olm.megolm.InboundSession.maxPlaintextLength(bytes) catch return .{ .failed = .bad_message };
    try m.plaintext.resize(m.gpa, max);
    const result = g.session.decrypt(bytes, m.plaintext.items) catch |err| switch (err) {
        error.UnknownMessageIndex => return .{ .missing_session = canonical_json.encodeKey(session_id) },
        else => return .{ .failed = .bad_message },
    };
    var decrypted: Decrypted = .{ .plaintext = result.plaintext, .type = "", .content = "{}" };
    var plain_room: ?[]const u8 = null;
    {
        var nesting: json.Nesting = .{};
        var r = nesting.reader(result.plaintext, arena);
        readPlaintext(&r, &decrypted, &plain_room) catch return .{ .failed = .bad_message };
    }
    if (!std.mem.eql(u8, plain_room orelse "", room_id)) return .{ .failed = .mismatched };
    // A type with escapes was decoded into the arena, which the next call
    // resets; such a type is not one any client sends.
    if (!isWithin(decrypted.type, result.plaintext)) return .{ .failed = .bad_message };
    return .{ .decrypted = decrypted };
}

fn isWithin(field: []const u8, buffer: []const u8) bool {
    const start = @intFromPtr(buffer.ptr);
    const f = @intFromPtr(field.ptr);
    return field.len == 0 or (f >= start and f + field.len <= start + buffer.len);
}

fn readMegolmContent(r: *json.Reader, c: *MegolmContent) json.Error!void {
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "algorithm")) {
            c.is_megolm = std.mem.eql(u8, (try r.optionalString()) orelse "", megolm_algorithm);
        } else if (std.mem.eql(u8, key, "ciphertext")) {
            c.ciphertext = try r.optionalString();
        } else if (std.mem.eql(u8, key, "session_id")) {
            c.session_id = try r.optionalString();
        } else try r.skip();
    }
}

fn readPlaintext(r: *json.Reader, d: *Decrypted, room_id: *?[]const u8) json.Error!void {
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "type")) {
            d.type = (try r.optionalString()) orelse "";
        } else if (std.mem.eql(u8, key, "content")) {
            d.content = try r.raw();
        } else if (std.mem.eql(u8, key, "room_id")) {
            room_id.* = try r.optionalString();
        } else try r.skip();
    }
}

/// The base64 id of the Megolm session that the content of an
/// `m.room.encrypted` event names, or null.
pub fn sessionIdOf(content: []const u8, arena: Allocator) ?[]const u8 {
    return json.findString(content, &.{"session_id"}, arena) catch null;
}

// Devices.

/// The user `user_id` as the device knows them, read from the store the
/// first time.
pub fn getUser(m: *Machine, store: *Store, user_id: []const u8) !*User {
    const gpa = m.gpa;
    if (m.users.get(user_id)) |u| return u;
    try m.users.ensureUnusedCapacity(gpa, 1);
    const user = try gpa.create(User);
    errdefer gpa.destroy(user);
    user.* = .{};
    errdefer {
        user.clearDevices(gpa);
        user.devices.deinit(gpa);
    }
    if (try store.getTrackedUser(user_id)) |is_outdated| {
        user.is_tracked = true;
        user.is_outdated = is_outdated;
        try store.loadDevices(user_id, struct {
            gpa: Allocator,
            user: *User,
            pub fn device(v: @This(), device_id: []const u8, curve25519: []const u8, ed25519: []const u8) !void {
                try v.user.devices.ensureUnusedCapacity(v.gpa, 1);
                v.user.devices.appendAssumeCapacity(.{
                    .device_id = try v.gpa.dupe(u8, device_id),
                    .curve25519 = canonical_json.decodeKey(curve25519) catch return error.BadStore,
                    .ed25519 = canonical_json.decodeKey(ed25519) catch return error.BadStore,
                });
            }
        }{ .gpa = gpa, .user = user });
    }
    m.users.putAssumeCapacity(try gpa.dupe(u8, user_id), user);
    return user;
}

/// Follows the devices of each of `user_ids`, as members of an encrypted
/// room. A user new to the device has an out-of-date list.
pub fn trackUsers(m: *Machine, store: *Store, user_ids: []const []const u8) !void {
    for (user_ids) |user_id| {
        const user = try m.getUser(store, user_id);
        if (user.is_tracked) continue;
        user.is_tracked = true;
        user.is_outdated = true;
        try store.putTrackedUser(user_id, true);
    }
}

/// Marks the device lists of the users a sync names in
/// `device_lists.changed` or `left` as out of date, when the client
/// follows them.
pub fn markChanged(m: *Machine, store: *Store, user_ids: []const []const u8) !void {
    for (user_ids) |user_id| {
        const user = if (m.users.get(user_id)) |u| u else blk: {
            if (try store.getTrackedUser(user_id) == null) continue;
            break :blk try m.getUser(store, user_id);
        };
        if (!user.is_tracked or user.is_outdated) continue;
        user.is_outdated = true;
        try store.putTrackedUser(user_id, true);
    }
}

/// Writes the body of `/keys/query` for those of `user_ids` whose device
/// lists are out of date, and returns how many it names.
pub fn writeKeysQuery(m: *Machine, store: *Store, w: *Writer, user_ids: []const []const u8) !usize {
    var count: usize = 0;
    try w.writeAll("{\"device_keys\":{");
    for (user_ids) |user_id| {
        const user = try m.getUser(store, user_id);
        if (!user.is_outdated) continue;
        if (count != 0) try w.writeByte(',');
        try json.writeString(w, user_id);
        try w.writeAll(":[]");
        count += 1;
    }
    try w.writeAll("},\"timeout\":10000}");
    return count;
}

/// Files the devices of a `/keys/query` answer, keeping those whose keys
/// carry their own valid signature.
pub fn receiveKeysQuery(m: *Machine, store: *Store, body: []const u8) !void {
    defer _ = m.arena.reset(.retain_capacity);
    const arena = m.arena.allocator();
    var nesting: json.Nesting = .{};
    var r = nesting.reader(body, arena);
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (!std.mem.eql(u8, key, "device_keys") or try r.peek() != .object_begin) {
            try r.skip();
            continue;
        }
        try r.beginObject();
        while (try r.nextKey()) |user_id| {
            if (try r.peek() != .object_begin) {
                try r.skip();
                continue;
            }
            try m.receiveUserDevices(store, user_id, &r);
        }
    }
}

const DeviceKeys = struct {
    user_id: ?[]const u8 = null,
    device_id: ?[]const u8 = null,
    curve25519: ?[]const u8 = null,
    ed25519: ?[]const u8 = null,
};

fn receiveUserDevices(m: *Machine, store: *Store, user_id: []const u8, r: *json.Reader) !void {
    const gpa = m.gpa;
    const arena = m.arena.allocator();
    const user = try m.getUser(store, user_id);
    var fresh: std.ArrayList(Device) = .empty;
    defer {
        for (fresh.items) |d| gpa.free(d.device_id);
        fresh.deinit(gpa);
    }
    try r.beginObject();
    while (try r.nextKey()) |device_id| {
        const object = try r.raw();
        const keys = readDeviceKeys(object, device_id, arena) catch continue;
        if (!std.mem.eql(u8, keys.user_id orelse "", user_id) or !std.mem.eql(u8, keys.device_id orelse "", device_id)) continue;
        const ed25519 = canonical_json.decodeKey(keys.ed25519 orelse continue) catch continue;
        const curve25519 = canonical_json.decodeKey(keys.curve25519 orelse continue) catch continue;
        var key_id: std.ArrayList(u8) = .empty;
        try key_id.appendSlice(arena, "ed25519:");
        try key_id.appendSlice(arena, device_id);
        canonical_json.verify(object, user_id, key_id.items, ed25519, arena, &m.scratch) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
            else => {
                log.warn("device {s} of {s} has a bad signature: {t}", .{ device_id, user_id, err });
                continue;
            },
        };
        // A device whose keys change is someone else's: the specification
        // has the client keep the keys it had.
        if (user.findDevice(device_id)) |old| {
            if (!std.mem.eql(u8, &old.ed25519, &ed25519)) continue;
        }
        if (std.mem.eql(u8, user_id, m.user_id) and std.mem.eql(u8, device_id, m.device_id)) continue;
        try fresh.ensureUnusedCapacity(gpa, 1);
        fresh.appendAssumeCapacity(.{ .device_id = try gpa.dupe(u8, device_id), .curve25519 = curve25519, .ed25519 = ed25519 });
    }
    try store.deleteDevices(user_id);
    for (fresh.items) |d| {
        const c = canonical_json.encodeKey(d.curve25519);
        const e = canonical_json.encodeKey(d.ed25519);
        try store.putDevice(user_id, d.device_id, &c, &e);
    }
    std.mem.swap(std.ArrayList(Device), &user.devices, &fresh);
    user.is_outdated = false;
    if (user.is_tracked) try store.putTrackedUser(user_id, false);
}

fn readDeviceKeys(object: []const u8, device_id: []const u8, arena: Allocator) json.Error!DeviceKeys {
    var keys: DeviceKeys = .{};
    var nesting: json.Nesting = .{};
    var r = nesting.reader(object, arena);
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "user_id")) {
            keys.user_id = try r.optionalString();
        } else if (std.mem.eql(u8, key, "device_id")) {
            keys.device_id = try r.optionalString();
        } else if (std.mem.eql(u8, key, "keys") and try r.peek() == .object_begin) {
            try r.beginObject();
            while (try r.nextKey()) |name| {
                const colon = std.mem.findScalar(u8, name, ':') orelse {
                    try r.skip();
                    continue;
                };
                if (!std.mem.eql(u8, name[colon + 1 ..], device_id)) {
                    try r.skip();
                    continue;
                }
                const algorithm = name[0..colon];
                if (std.mem.eql(u8, algorithm, "curve25519")) {
                    keys.curve25519 = try r.optionalString();
                } else if (std.mem.eql(u8, algorithm, "ed25519")) {
                    keys.ed25519 = try r.optionalString();
                } else try r.skip();
            }
        } else try r.skip();
    }
    return keys;
}

// Sharing a room's key.

/// The room's Megolm session for sending: the one it has, or a new one
/// when there is none, when the old one has sent `rotation_period_msgs`
/// messages or lived `rotation_period_ms`, or when a device it went to is
/// no longer among `recipients`, as when its user left.
pub fn outboundSession(m: *Machine, store: *Store, room_id: []const u8, settings: RoomSettings, recipients: []const Recipient) !*Outbound {
    const gpa = m.gpa;
    const current = m.outbound.get(room_id) orelse try m.loadOutbound(store, room_id);
    if (current) |out| {
        if (!m.mustRotate(out, settings, recipients)) return out;
        log.debug("rotating the session of {s}", .{room_id});
        _ = m.outbound.remove(room_id);
        out.deinit(gpa);
        try store.deleteOutboundGroupSession(room_id);
    }
    try m.outbound.ensureUnusedCapacity(gpa, 1);
    const out = try gpa.create(Outbound);
    errdefer gpa.destroy(out);
    const room_copy = try gpa.dupe(u8, room_id);
    errdefer gpa.free(room_copy);
    out.* = .{ .room_id = room_copy, .session = .generate(m.io), .created_ms = m.now() };
    errdefer out.session.deinit();
    // The device decrypts its own messages with the inbound half.
    const key = out.session.sessionKey();
    var inbound = try olm.megolm.InboundSession.init(&key);
    errdefer inbound.deinit();
    try m.saveOutbound(store, out);
    _ = try m.addGroupSession(store, inbound, .{
        .room_id = room_id,
        .sender_user = m.user_id,
        .sender_key = m.account.?.identityKeys().curve25519,
        .signing_key = m.account.?.identityKeys().ed25519,
        .is_imported = false,
    });
    m.outbound.putAssumeCapacity(out.room_id, out);
    return out;
}

fn mustRotate(m: *Machine, out: *const Outbound, settings: RoomSettings, recipients: []const Recipient) bool {
    if (out.session.messageIndex() >= settings.rotation_period_msgs) return true;
    if (m.now() - out.created_ms >= @as(i64, @intCast(@min(settings.rotation_period_ms, std.math.maxInt(i63))))) return true;
    var it = out.shared.iterator();
    next: while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        const split = std.mem.findScalar(u8, name, 0).?;
        for (recipients) |rc| {
            if (std.mem.eql(u8, rc.user_id, name[0..split]) and std.mem.eql(u8, rc.device.device_id, name[split + 1 ..])) {
                if (std.mem.eql(u8, &rc.device.curve25519, entry.value_ptr)) continue :next;
            }
        }
        return true;
    }
    return false;
}

fn loadOutbound(m: *Machine, store: *Store, room_id: []const u8) !?*Outbound {
    const gpa = m.gpa;
    var loaded: ?*Outbound = null;
    errdefer if (loaded) |out| out.deinit(gpa);
    _ = try store.getOutboundGroupSession(room_id, struct {
        m: *Machine,
        room_id: []const u8,
        out: *?*Outbound,
        pub fn outbound(v: @This(), pickled: []const u8, created_ms: i64) !void {
            const mm = v.m;
            try mm.pickle_buffer.resize(mm.gpa, pickled.len);
            @memcpy(mm.pickle_buffer.items, pickled);
            var session = try olm.megolm.OutboundSession.unpickle(mm.pickle_key, mm.pickle_buffer.items);
            errdefer session.deinit();
            const o = try mm.gpa.create(Outbound);
            errdefer mm.gpa.destroy(o);
            o.* = .{ .room_id = try mm.gpa.dupe(u8, v.room_id), .session = session, .created_ms = created_ms };
            v.out.* = o;
        }
    }{ .m = m, .room_id = room_id, .out = &loaded });
    const out = loaded orelse return null;
    try store.loadOutboundShares(room_id, struct {
        gpa: Allocator,
        out: *Outbound,
        pub fn share(v: @This(), user_id: []const u8, device_id: []const u8, curve25519: []const u8) !void {
            try v.out.shared.ensureUnusedCapacity(v.gpa, 1);
            const name = try std.mem.concat(v.gpa, u8, &.{ user_id, "\x00", device_id });
            errdefer v.gpa.free(name);
            v.out.shared.putAssumeCapacity(name, canonical_json.decodeKey(curve25519) catch return error.BadStore);
        }
    }{ .gpa = gpa, .out = out });
    try m.outbound.put(gpa, out.room_id, out);
    loaded = null;
    return out;
}

fn saveOutbound(m: *Machine, store: *Store, out: *const Outbound) !void {
    try m.pickle_buffer.resize(m.gpa, olm.megolm.OutboundSession.pickled_length);
    const pickled = try out.session.pickle(m.pickle_key, m.pickle_buffer.items);
    try store.putOutboundGroupSession(out.room_id, pickled, out.created_ms);
}

/// Whether the room's session went to `rc` with the identity key it has.
pub fn isShared(out: *const Outbound, rc: Recipient, scratch: *std.ArrayList(u8), gpa: Allocator) Allocator.Error!bool {
    scratch.clearRetainingCapacity();
    try scratch.appendSlice(gpa, rc.user_id);
    try scratch.append(gpa, 0);
    try scratch.appendSlice(gpa, rc.device.device_id);
    const key = out.shared.get(scratch.items) orelse return false;
    return std.mem.eql(u8, &key, &rc.device.curve25519);
}

/// Writes the body of `/keys/claim` for those of `recipients` with whom
/// the device has no Olm session, and returns how many it names.
pub fn writeKeysClaim(m: *Machine, store: *Store, w: *Writer, recipients: []const Recipient) !usize {
    var count: usize = 0;
    var user: ?[]const u8 = null;
    try w.writeAll("{\"one_time_keys\":{");
    for (recipients) |rc| {
        const sessions = try m.sessionsWith(store, rc.device.curve25519);
        if (sessions.list.items.len != 0) continue;
        if (user == null or !std.mem.eql(u8, user.?, rc.user_id)) {
            if (user != null) try w.writeAll("},");
            try json.writeString(w, rc.user_id);
            try w.writeAll(":{");
            user = rc.user_id;
        } else try w.writeByte(',');
        try json.writeString(w, rc.device.device_id);
        try w.writeAll(":\"signed_curve25519\"");
        count += 1;
    }
    if (user != null) try w.writeByte('}');
    try w.writeAll("},\"timeout\":10000}");
    return count;
}

/// Starts an Olm session with each device whose one-time key a
/// `/keys/claim` answer holds, signed by the device.
pub fn receiveKeysClaim(m: *Machine, store: *Store, body: []const u8) !void {
    defer _ = m.arena.reset(.retain_capacity);
    const arena = m.arena.allocator();
    var nesting: json.Nesting = .{};
    var r = nesting.reader(body, arena);
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (!std.mem.eql(u8, key, "one_time_keys") or try r.peek() != .object_begin) {
            try r.skip();
            continue;
        }
        try r.beginObject();
        while (try r.nextKey()) |user_id| {
            if (try r.peek() != .object_begin) {
                try r.skip();
                continue;
            }
            const user = try m.getUser(store, user_id);
            try r.beginObject();
            while (try r.nextKey()) |device_id| {
                if (try r.peek() != .object_begin) {
                    try r.skip();
                    continue;
                }
                const device = user.findDevice(device_id);
                try r.beginObject();
                while (try r.nextKey()) |key_name| {
                    const object = try r.raw();
                    const d = device orelse continue;
                    if (!std.mem.startsWith(u8, key_name, "signed_curve25519:")) continue;
                    m.startSession(store, user_id, d, object) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => if (isStoreError(err)) return err else log.warn("no session with {s} of {s}: {t}", .{ device_id, user_id, err }),
                    };
                }
            }
        }
    }
}

fn startSession(m: *Machine, store: *Store, user_id: []const u8, device: *const Device, object: []const u8) !void {
    const arena = m.arena.allocator();
    var key_id: std.ArrayList(u8) = .empty;
    try key_id.appendSlice(arena, "ed25519:");
    try key_id.appendSlice(arena, device.device_id);
    try canonical_json.verify(object, user_id, key_id.items, device.ed25519, arena, &m.scratch);
    const one_time_key = canonical_json.decodeKey((try json.findString(object, &.{"key"}, arena)) orelse return error.BadKey) catch return error.BadKey;
    const sessions = try m.sessionsWith(store, device.curve25519);
    var session = try olm.Session.createOutbound(m.io, m.account.?, device.curve25519, one_time_key);
    errdefer session.deinit();
    const o = try m.addOlmSession(sessions, session);
    try m.saveOlmSession(store, device.curve25519, o);
}

/// Writes the body of `/sendToDevice` that carries the room's session key
/// to each of `recipients` with an Olm session, encrypted for each, and
/// puts those it wrote for in `sent`. Keeps the Olm sessions, whose
/// ratchets moved, in the store.
pub fn writeRoomKeyMessages(m: *Machine, store: *Store, w: *Writer, out: *const Outbound, recipients: []const Recipient, sent: *std.ArrayList(Recipient)) !void {
    const gpa = m.gpa;
    sent.clearRetainingCapacity();
    var session_key = out.session.sessionKey();
    defer std.crypto.secureZero(u8, &session_key);
    var session_key_text: [olm.base64.encodedLength(olm.megolm.OutboundSession.session_key_length)]u8 = undefined;
    defer std.crypto.secureZero(u8, &session_key_text);
    _ = olm.base64.encode(&session_key_text, &session_key);
    const session_id = out.sessionId();
    var user: ?[]const u8 = null;
    try w.writeAll("{\"messages\":{");
    for (recipients) |rc| {
        const sessions = try m.sessionsWith(store, rc.device.curve25519);
        const o = newestSession(sessions) orelse continue;
        if (user == null or !std.mem.eql(u8, user.?, rc.user_id)) {
            if (user != null) try w.writeAll("},");
            try json.writeString(w, rc.user_id);
            try w.writeAll(":{");
            user = rc.user_id;
        } else try w.writeByte(',');
        try json.writeString(w, rc.device.device_id);
        try w.writeByte(':');

        // The payload names the room key, the sender and the recipient,
        // so that it cannot be passed on to someone else.
        m.plaintext.clearRetainingCapacity();
        var plain: Writer.Allocating = .fromArrayList(gpa, &m.plaintext);
        defer m.plaintext = plain.toArrayList();
        const p = &plain.writer;
        try p.writeAll("{\"type\":\"m.room_key\",\"content\":{\"algorithm\":\"" ++ megolm_algorithm ++ "\",\"room_id\":");
        try json.writeString(p, out.room_id);
        try p.print(",\"session_id\":\"{s}\",\"session_key\":\"{s}\"}},\"sender\":", .{ &session_id, &session_key_text });
        try json.writeString(p, m.user_id);
        try p.writeAll(",\"sender_device\":");
        try json.writeString(p, m.device_id);
        try p.print(",\"keys\":{{\"ed25519\":\"{s}\"}},\"recipient\":", .{&m.ed25519});
        try json.writeString(p, rc.user_id);
        const recipient_ed25519 = canonical_json.encodeKey(rc.device.ed25519);
        try p.print(",\"recipient_keys\":{{\"ed25519\":\"{s}\"}}}}", .{&recipient_ed25519});
        defer std.crypto.secureZero(u8, plain.written());

        try m.message.resize(gpa, o.session.encryptedLength(plain.written().len));
        const encrypted = try o.session.encrypt(m.io, plain.written(), m.message.items);
        o.last_used = m.nextUse();
        try m.saveOlmSession(store, rc.device.curve25519, o);
        const their_key = canonical_json.encodeKey(rc.device.curve25519);
        try w.print("{{\"algorithm\":\"" ++ olm_algorithm ++ "\",\"sender_key\":\"{s}\",\"ciphertext\":{{\"{s}\":{{\"type\":{d},\"body\":\"", .{
            &m.curve25519, &their_key, @backingInt(encrypted.message_type),
        });
        try writeBase64(w, encrypted.bytes);
        try w.writeAll("\"}}}");
        try sent.append(gpa, rc);
    }
    if (user != null) try w.writeByte('}');
    try w.writeAll("}}");
}

/// Records that the room's session went to each of `sent`.
pub fn markShared(m: *Machine, store: *Store, out: *Outbound, sent: []const Recipient) !void {
    const gpa = m.gpa;
    for (sent) |rc| {
        try out.shared.ensureUnusedCapacity(gpa, 1);
        const name = try std.mem.concat(gpa, u8, &.{ rc.user_id, "\x00", rc.device.device_id });
        const gop = out.shared.getOrPutAssumeCapacity(name);
        if (gop.found_existing) gpa.free(name);
        gop.value_ptr.* = rc.device.curve25519;
        const curve = canonical_json.encodeKey(rc.device.curve25519);
        try store.putOutboundShare(out.room_id, rc.user_id, rc.device.device_id, &curve);
    }
}

/// Encrypts an event of `event_type` with `content` for the room, and
/// writes the content of the `m.room.encrypted` event that carries it.
/// Keeps the session, whose ratchet moved, in the store first, so that no
/// index is ever used twice.
pub fn encryptRoomEvent(m: *Machine, store: *Store, w: *Writer, out: *Outbound, event_type: []const u8, content: []const u8) !void {
    const gpa = m.gpa;
    m.plaintext.clearRetainingCapacity();
    var plain: Writer.Allocating = .fromArrayList(gpa, &m.plaintext);
    defer m.plaintext = plain.toArrayList();
    const p = &plain.writer;
    try p.writeAll("{\"type\":");
    try json.writeString(p, event_type);
    try p.writeAll(",\"content\":");
    try p.writeAll(content);
    try p.writeAll(",\"room_id\":");
    try json.writeString(p, out.room_id);
    try p.writeByte('}');
    try m.message.resize(gpa, out.session.encryptedLength(plain.written().len));
    const encrypted = try out.session.encrypt(plain.written(), m.message.items);
    try store.begin();
    errdefer store.rollback();
    try m.saveOutbound(store, out);
    try store.commit();
    const session_id = out.sessionId();
    try w.writeAll("{\"algorithm\":\"" ++ megolm_algorithm ++ "\",\"ciphertext\":\"");
    try writeBase64(w, encrypted);
    try w.print("\",\"device_id\":", .{});
    try json.writeString(w, m.device_id);
    try w.print(",\"sender_key\":\"{s}\",\"session_id\":\"{s}\"}}", .{ &m.curve25519, &session_id });
}

fn writeBase64(w: *Writer, bytes: []const u8) Writer.Error!void {
    const out = try w.writableSlice(olm.base64.encodedLength(bytes.len));
    _ = olm.base64.encode(out, bytes);
}

const testing = std.testing;

test "the device's keys are signed as canonical JSON" {
    var store: Store = try .open(":memory:", .{});
    defer store.close();
    var m: Machine = try .init(testing.allocator, testing.io, "pickle key");
    defer m.deinit();
    try m.ensureAccount(&store, "@alice:x", "DEV\"ICE");
    try testing.expect(m.needsUpload());
    var body: Writer.Allocating = .init(testing.allocator);
    defer body.deinit();
    try m.writeKeysUpload(&store, &body.writer);

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, body.written(), .{});
    const device_keys = parsed.object.get("device_keys").?;
    const device_json = try std.json.Stringify.valueAlloc(a, device_keys, .{});
    const ed25519 = try canonical_json.decodeKey(&m.ed25519);
    var scratch: Writer.Allocating = .init(testing.allocator);
    defer scratch.deinit();
    try canonical_json.verify(device_json, "@alice:x", "ed25519:DEV\"ICE", ed25519, a, &scratch);
    const otks = parsed.object.get("one_time_keys").?.object;
    try testing.expectEqual(one_time_key_target, otks.count());
    var it = otks.iterator();
    while (it.next()) |entry| {
        const key_json = try std.json.Stringify.valueAlloc(a, entry.value_ptr.*, .{});
        try canonical_json.verify(key_json, "@alice:x", "ed25519:DEV\"ICE", ed25519, a, &scratch);
    }
    try testing.expectEqual(1, parsed.object.get("fallback_keys").?.object.count());

    try m.receiveKeysUpload(&store, "{\"one_time_key_counts\":{\"signed_curve25519\":50}}");
    try testing.expect(!m.needsUpload());
    m.noteKeyCounts(10, true);
    try testing.expect(m.needsUpload());

    // A restart reads the same account back.
    var again: Machine = try .init(testing.allocator, testing.io, "pickle key");
    defer again.deinit();
    try again.load(&store, "@alice:x", "DEV\"ICE");
    try testing.expectEqualStrings(&m.curve25519, &again.curve25519);
    try testing.expect(again.has_uploaded);
}

test RoomSettings {
    const settings = RoomSettings.read("{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_msgs\":3}", testing.allocator);
    try testing.expectEqual(3, settings.rotation_period_msgs);
    try testing.expectEqual(604_800_000, settings.rotation_period_ms);
}
