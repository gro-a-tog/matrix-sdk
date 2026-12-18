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
//! sessions they name. What the device trusts, from cross-signing and
//! verification, is `trust`, which `Trust` keeps and decides.
//!
//! A Megolm session remembers, for each message index it decrypted, a
//! fingerprint of the event that carried it, so that a server that sends
//! an old message again under another id is refused. A room key counts
//! only when the Olm session it came over and the Ed25519 key it claims
//! are those of the sending device, once its keys are known. An Olm
//! message that does not decrypt marks its sender's session as wedged,
//! which the client mends with a new session and an `m.dummy`.
//!
//! A room's encrypted events decrypt in batches (`Batch`): their messages
//! are read, each session's signatures are checked together in one
//! multi-scalar check (`olm.megolm.decryptBatch`), and each event is then
//! checked as it would be alone, in order, so that replays and failures
//! come out as one decryption after another gives them. A message whose
//! signature fails fails alone.
//!
//! A room key from a device whose keys the machine does not know yet
//! decrypts, and its events say that the device is unknown. The client
//! asks for the keys of such a sender's devices after the sync
//! (`queries`), and once they come it checks each such key again
//! (`checkSession`): a match names the device, and a mismatch refuses the
//! key.
//!
//! What a transaction changes in memory must not outlive it, so `rollback`
//! undoes the transaction and forgets every session, which the next use
//! reads from the store again; `commit` writes the fingerprints the
//! transaction gathered and commits.
//!
//! Modelled on `std.http.Client` for a type that owns state and takes an
//! allocator and an `Io`, with `std.hash_map.Auto` and
//! `std.hash_map.String` keeping what it has loaded.

const Machine = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Writer = Io.Writer;
const olm = @import("olm");
const json = @import("../json.zig");
const event = @import("../event.zig");
const Event = event.Event;
const Store = @import("../Store.zig");
const canonical_json = @import("canonical_json.zig");
const EncodedKey = canonical_json.EncodedKey;
const Trust = @import("Trust.zig");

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
/// When the account was made, in milliseconds since the epoch as this
/// machine's clock read, or null for an account a store kept from before
/// stores noted it. An event sent before then found no device to share
/// its room key with.
account_since_ms: ?i64 = null,
/// How many one-time keys the server holds for the device, as the latest
/// sync or upload said, or null before either.
server_one_time_keys: ?u32 = null,
/// Whether the server holds an unused fallback key, as the latest sync
/// said, or null when it did not say.
has_unused_fallback: ?bool = null,
/// The Olm sessions, by the other device's identity key.
olm_sessions: std.hash_map.Auto([32]u8, OlmSessions) = .empty,
/// The Megolm sessions that decrypt, by session id in base64, as events
/// and the store name them, so that finding one decodes nothing, and for
/// an id the store does not have either, why the sender withheld it.
group_sessions: std.hash_map.Auto(EncodedKey, GroupEntry) = .empty,
/// The Megolm sessions whose fingerprints memory holds, which the commit
/// writes where the store lacks them and then lets go.
dirty: std.ArrayList(*GroupSession) = .empty,
/// Grows whenever the devices the machine knows change, so that a
/// session's cached sender device is checked again.
device_generation: u64 = 1,
/// The key of the fingerprints of decrypted events, derived from the
/// pickle key.
replay_key: [replay_key_length]u8,
/// The devices whose Olm messages did not decrypt since the client last
/// mended sessions.
wedged: std.ArrayList(Wedged) = .empty,
/// When the client last mended its session with a device, by the
/// device's identity key, or null when it never did, as far as it has
/// looked.
unwedged: std.hash_map.Auto([32]u8, ?i64) = .empty,
/// Whether a device was told that it gets no keys for want of an Olm
/// session, by the device's identity key, as far as it has looked.
told_no_olm: std.hash_map.Auto([32]u8, bool) = .empty,
/// The Megolm session each room sends with, by room id.
outbound: std.hash_map.String(*Outbound) = .empty,
/// The devices of each user the client has asked about, by user id.
users: std.hash_map.String(*User) = .empty,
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
/// The signatures of devices and cross-signing keys found valid, which an
/// answer that brings them again unchanged need not check.
valid_signatures: canonical_json.ValidSignatures = .empty,
/// Strings with escapes, and the keys canonical JSON sorts. Reset after
/// each call that reads a document.
arena: std.heap.ArenaAllocator,
/// The encrypted events being decrypted together, with the buffers that
/// hold their messages and plaintexts.
batch: Batch = .{},
/// The users whose devices the client asks for after the sync: senders of
/// messages from a device the machine did not know, and users whose
/// device list changed while a room key from them waits for its check.
queries: std.ArrayList([]u8) = .empty,
/// The identities, verifications, private keys and backup of trust.
trust: Trust = .{},

/// The most one-time keys the client keeps on the server: half of what an
/// account holds, as matrix-rust-sdk keeps.
pub const one_time_key_target = olm.Account.max_one_time_keys / 2;

pub const olm_algorithm = "m.olm.v1.curve25519-aes-sha2";
pub const megolm_algorithm = event.megolm_algorithm;

pub const Withheld = event.Withheld;

/// How long a device waits before it mends its session with a device
/// again, as other clients wait.
pub const unwedge_interval_ms = 60 * 60 * 1000;

const Fingerprint = std.crypto.auth.siphash.SipHash64(2, 4);
const replay_key_length = Fingerprint.key_length;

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
    /// The message indices the session decrypted, in order, each with a
    /// fingerprint of the event that carried it. Read from the store when
    /// the session first decrypts in a transaction, and let go when the
    /// transaction commits, so that memory holds no fingerprints between
    /// syncs. The entries the store lacks, which the commit writes as one
    /// batch, say so.
    seen: std.ArrayList(Seen) = .empty,
    /// Whether `seen` holds what the store keeps, as for a session new to
    /// the store, which has decrypted nothing.
    is_seen_loaded: bool = false,
    /// How many batches of fingerprints the store keeps for the session,
    /// and the number of the next.
    batches: u32 = 0,
    next_batch: u32 = 0,
    /// Whether the session is in `Machine.dirty`.
    is_dirty: bool = false,
    /// The device that shared the session, as the devices the machine
    /// knew at `checked_generation` said.
    sender_device: SenderDevice = .unknown,
    checked_generation: u64 = 0,
};

/// A message index that a Megolm session decrypted, and a keyed hash of
/// the id and timestamp of the event that carried it. A session keeps one
/// for each message it decrypted, so an entry takes the twelve bytes the
/// store gives it, with no padding.
pub const Seen = struct {
    index: u32,
    print: Print align(4),

    pub const Print = bitpack struct(u64) {
        /// The keyed hash, cut to the bits beside `is_saved`.
        fingerprint: u63,
        /// Whether the store has the entry.
        is_saved: bool,
    };

    comptime {
        std.lang.assert(@sizeOf(Seen) == entry_length);
    }

    fn order(index: u32, s: Seen) std.math.Order {
        return std.math.order(index, s.index);
    }
};

/// The device a Megolm session came from, as far as the machine knows its
/// user's devices.
pub const SenderDevice = union(enum) {
    /// No known device of the sender has the session's keys.
    unknown,
    /// A known device of the sender has the claimed Ed25519 key but not the
    /// identity key the Olm session proved, or the other way round: the
    /// key was handed out in another device's name.
    forged,
    /// The id of the device, which has both keys.
    known: []u8,
};

/// What `group_sessions` holds for a session id.
pub const GroupEntry = union(enum) {
    session: *GroupSession,
    /// The device has no such session, for the reason a notice gave.
    missing: Withheld,
};

/// A device whose Olm message did not decrypt.
pub const Wedged = struct {
    user_id: []u8,
    curve25519: [32]u8,
};

/// The Megolm session a room sends with.
pub const Outbound = struct {
    room_id: []u8,
    session: olm.megolm.OutboundSession,
    created_ms: i64,
    /// The devices the session went to, by `user_id ++ "\x00" ++
    /// device_id`, with the identity key each had then.
    shared: std.hash_map.String([32]u8) = .empty,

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

/// What a user's known devices say of a key that the device with one
/// identity key shared, claiming one signing key.
pub const Claim = union(enum) {
    /// No known device has either key.
    unknown,
    /// A known device has one of the keys, or the device id the payload
    /// named, but not both keys.
    forged,
    known: *const Device,
};

/// What `user`'s known devices say of a key that the device whose
/// identity key is `curve25519` shared, claiming the signing key `ed25519`
/// and, when the payload named one, the device id `device_id`.
fn findSender(user: *const User, curve25519: [32]u8, ed25519: [32]u8, device_id: ?[]const u8) Claim {
    for (user.devices.items) |*d| {
        if (!std.mem.eql(u8, &d.curve25519, &curve25519) or !std.mem.eql(u8, &d.ed25519, &ed25519)) continue;
        if (device_id) |id| if (!std.mem.eql(u8, id, d.device_id)) return .forged;
        return .{ .known = d };
    }
    for (user.devices.items) |*d| {
        if (std.mem.eql(u8, &d.curve25519, &curve25519) or std.mem.eql(u8, &d.ed25519, &ed25519)) return .forged;
        if (device_id) |id| if (std.mem.eql(u8, id, d.device_id)) return .forged;
    }
    return .unknown;
}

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
    // The fingerprints are keyed so that a store that leaks tells no one
    // which events a session decrypted, and no server can make an event
    // whose fingerprint matches another's. HKDF keeps the key apart from
    // the pickles' own keys, as `std.crypto.kdf.hkdf` intends.
    const prk = std.crypto.kdf.hkdf.HkdfSha256.extract("matrix-sdk megolm replay", pickle_key);
    var replay_key: [replay_key_length]u8 = undefined;
    std.crypto.kdf.hkdf.HkdfSha256.expand(&replay_key, "message index fingerprint", prk);
    return .{
        .gpa = gpa,
        .io = io,
        .pickle_key = try gpa.dupe(u8, pickle_key),
        .replay_key = replay_key,
        .scratch = .init(gpa),
        .arena = .init(gpa),
    };
}

pub fn deinit(m: *Machine) void {
    const gpa = m.gpa;
    m.dropAccount();
    std.crypto.secureZero(u8, m.pickle_key);
    gpa.free(m.pickle_key);
    std.crypto.secureZero(u8, &m.replay_key);
    m.clearSessions();
    m.olm_sessions.deinit(gpa);
    m.outbound.deinit(gpa);
    m.clearGroupSessions();
    m.group_sessions.deinit(gpa);
    m.dirty.deinit(gpa);
    m.clearUsers();
    m.users.deinit(gpa);
    m.clearWedged();
    m.wedged.deinit(gpa);
    m.unwedged.deinit(gpa);
    m.told_no_olm.deinit(gpa);
    std.crypto.secureZero(u8, m.plaintext.allocatedSlice());
    std.crypto.secureZero(u8, m.pickle_buffer.allocatedSlice());
    m.batch.deinit(gpa);
    m.clearQueries();
    m.queries.deinit(gpa);
    m.message.deinit(gpa);
    m.plaintext.deinit(gpa);
    m.pickle_buffer.deinit(gpa);
    m.trust.deinit(gpa);
    m.scratch.deinit();
    m.valid_signatures.deinit(gpa);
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
    m.account_since_ms = null;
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
    g.seen.deinit(gpa);
    if (g.sender_device == .known) gpa.free(g.sender_device.known);
    gpa.destroy(g);
}

fn clearGroupSessions(m: *Machine) void {
    var groups = m.group_sessions.valueIterator();
    while (groups.next()) |entry| switch (entry.*) {
        .session => |g| destroyGroupSession(m.gpa, g),
        .missing => {},
    };
    m.group_sessions.clearRetainingCapacity();
    m.dirty.clearRetainingCapacity();
    // The batch's items point at the sessions.
    m.batch.reset();
}

/// Forgets the users `queries` names, once the client has asked for their
/// devices.
pub fn clearQueries(m: *Machine) void {
    for (m.queries.items) |user_id| m.gpa.free(user_id);
    m.queries.clearRetainingCapacity();
}

fn clearUsers(m: *Machine) void {
    const gpa = m.gpa;
    var users = m.users.iterator();
    while (users.next()) |entry| {
        entry.value_ptr.*.clearDevices(gpa);
        entry.value_ptr.*.devices.deinit(gpa);
        gpa.destroy(entry.value_ptr.*);
        gpa.free(entry.key_ptr.*);
    }
    m.users.clearRetainingCapacity();
    m.device_generation += 1;
}

fn clearWedged(m: *Machine) void {
    for (m.wedged.items) |w| m.gpa.free(w.user_id);
    m.wedged.clearRetainingCapacity();
}

// Transactions.

/// Commits the store's transaction, with the fingerprints of the events
/// it decrypted.
pub fn commit(m: *Machine, store: *Store) !void {
    try m.saveSeen(store);
    try store.commit();
}

/// Undoes the store's transaction, and forgets what the machine read or
/// changed since the store last committed: every Olm session, Megolm
/// session and device, and the account, which it reads again. Each comes
/// back from the store when it is next needed, so memory holds no ratchet
/// that the store has not.
pub fn rollback(m: *Machine, store: *Store) void {
    store.rollback();
    m.forget(store) catch |err| log.err("could not read the account again after a rollback: {t}", .{err});
}

fn forget(m: *Machine, store: *Store) !void {
    m.clearSessions();
    m.clearGroupSessions();
    m.clearUsers();
    m.clearWedged();
    m.clearQueries();
    m.unwedged.clearRetainingCapacity();
    m.told_no_olm.clearRetainingCapacity();
    m.trust.forget(m.gpa);
    if (m.account == null) return;
    const gpa = m.gpa;
    const user_id = try gpa.dupe(u8, m.user_id);
    defer gpa.free(user_id);
    const device_id = try gpa.dupe(u8, m.device_id);
    defer gpa.free(device_id);
    m.dropAccount();
    try m.load(store, user_id, device_id);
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
    const pickled = (try store.getOlmAccount(gpa)) orelse return;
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
    if (try store.getValue(gpa, "olm_since")) |v| {
        defer gpa.free(v);
        m.account_since_ms = std.fmt.parseInt(i64, v, 10) catch null;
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
    account.* = .generate(m.io);
    m.setAccount(account, user_id, device_id) catch |err| {
        account.deinit();
        m.gpa.destroy(account);
        return err;
    };
    m.clearSessions();
    const now_ms = Io.Clock.real.now(m.io).toMilliseconds();
    m.account_since_ms = now_ms;
    // The account belongs to the machine now, and a rollback drops it.
    try store.begin();
    errdefer m.rollback(store);
    try store.deleteCryptoSessions();
    try store.deleteValue("olm_uploaded");
    try store.putValue("olm_device", device_id);
    var since: [20]u8 = undefined;
    try store.putValue("olm_since", std.fmt.bufPrint(&since, "{d}", .{now_ms}) catch unreachable);
    try m.saveAccount(store);
    try m.commit(store);
}

fn saveAccount(m: *Machine, store: *Store) !void {
    const account = m.account.?;
    try m.pickle_buffer.resize(m.gpa, account.pickledLength());
    const pickled = try account.pickle(m.pickle_key, m.pickle_buffer.items);
    try store.putOlmAccount(pickled);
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
    errdefer m.rollback(store);
    try m.saveAccount(store);
    try m.commit(store);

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
    errdefer m.rollback(store);
    try m.saveAccount(store);
    try store.putValue("olm_uploaded", "1");
    try m.commit(store);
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

/// How many Olm sessions the device has with the device whose identity
/// key is `curve25519`.
pub fn countOlmSessions(m: *Machine, store: *Store, curve25519: [32]u8) !usize {
    return (try m.sessionsWith(store, curve25519)).list.items.len;
}

pub fn hasOlmSession(m: *Machine, store: *Store, curve25519: [32]u8) !bool {
    return try m.countOlmSessions(store, curve25519) != 0;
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

    const plaintext = m.decryptOlm(store, sender_key, message_type, bytes) catch |err| {
        // A message from the device that no session decrypts means the
        // two devices' sessions no longer match.
        if (err != error.OutOfMemory and !isStoreError(err)) try m.noteWedged(e.sender, sender_key);
        return err;
    };
    defer std.crypto.secureZero(u8, plaintext);
    return m.receivePayload(store, e.sender, sender_key, plaintext);
}

/// Records that an Olm message from the device of `user_id` whose
/// identity key is `curve25519` did not decrypt, once for each device.
fn noteWedged(m: *Machine, user_id: []const u8, curve25519: [32]u8) Allocator.Error!void {
    for (m.wedged.items) |w| if (std.mem.eql(u8, &w.curve25519, &curve25519)) return;
    try m.wedged.ensureUnusedCapacity(m.gpa, 1);
    m.wedged.appendAssumeCapacity(.{ .user_id = try m.gpa.dupe(u8, user_id), .curve25519 = curve25519 });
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
    sender_device: ?[]const u8 = null,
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
        } else if (std.mem.eql(u8, key, "sender_device")) {
            p.sender_device = try r.optionalString();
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
    if (std.mem.eql(u8, event_type, "m.room_key")) {
        // A device the machine knows must have sent its own keys: a key
        // whose Olm session or claimed signing key is another device's was
        // handed out in that device's name.
        const user = try m.getUser(store, sender);
        if (findSender(user, sender_key, signing_key, p.sender_device) == .forged) return error.ForgedRoomKey;
        return m.receiveRoomKey(store, sender, sender_key, signing_key, content, false);
    }
    if (std.mem.eql(u8, event_type, "m.forwarded_room_key")) {
        // A forwarded key is unsigned, so the device takes one only from
        // its own user's devices that it verified, and only for a session
        // it asked for, as matrix-rust-sdk does: a device that an attacker
        // added to the account passes on no key of its own making.
        if (!std.mem.eql(u8, sender, m.user_id)) return error.UntrustedForward;
        const device = (try m.findDevice(store, sender, sender_key)) orelse return error.UntrustedForward;
        if (try Trust.deviceTrust(m, store, sender, device.device_id) != .verified) return error.UntrustedForward;
        return m.receiveRoomKey(store, sender, sender_key, signing_key, content, true);
    }
    try Trust.noteOlmEvent(m, sender, sender_key, event_type, content);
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
    if (is_forwarded and try store.getValue(arena, &keyRequestKey(&canonical_json.encodeKey(session_id))) == null) return error.UnrequestedForward;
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

/// A room key from a backup or an export: the session exported at its
/// first known index in base64, and the keys its sender had.
pub const ImportedKey = struct {
    room_id: []const u8,
    session_id: []const u8,
    sender_key: [32]u8,
    signing_key: [32]u8,
    session_key: []const u8,
};

/// Keeps a room key restored from a backup, as a session that came
/// forwarded and unsigned, and returns its room and id, or null when the
/// device had one as good or the key does not read.
pub fn importRoomKey(m: *Machine, store: *Store, key: ImportedKey) !?RoomKey {
    const session_id = canonical_json.decodeKey(key.session_id) catch return null;
    var raw: [olm.megolm.InboundSession.session_key_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw);
    const decoded = canonical_json.decodeBase64(&raw, key.session_key) catch return null;
    if (decoded.len != olm.megolm.InboundSession.export_length) return null;
    var session = olm.megolm.InboundSession.import(raw[0..olm.megolm.InboundSession.export_length]) catch return null;
    errdefer session.deinit();
    if (!std.mem.eql(u8, &session.id(), &session_id)) return null;
    const g = try m.addGroupSession(store, session, .{
        .room_id = key.room_id,
        .sender_user = "",
        .sender_key = key.sender_key,
        .signing_key = key.signing_key,
        .is_imported = true,
    }) orelse {
        session.deinit();
        return null;
    };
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
/// it had stays. A session that replaces one keeps the fingerprints of
/// what the old one decrypted.
fn addGroupSession(m: *Machine, store: *Store, session: olm.megolm.InboundSession, info: GroupSessionInfo) !?*GroupSession {
    const gpa = m.gpa;
    const id = canonical_json.encodeKey(session.id());
    const old = try m.getGroupSession(store, &id);
    if (old) |o| {
        // A session that decrypts from an earlier index, or a signed one
        // in place of a forwarded one, is better; any other is not.
        const is_better = session.firstKnownIndex() < o.session.firstKnownIndex() or (o.is_imported and !info.is_imported);
        if (!is_better or !std.mem.eql(u8, o.room_id, info.room_id)) return null;
        try m.loadSeen(store, o);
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
        // A session new to the store has decrypted nothing.
        .is_seen_loaded = old == null,
    };
    errdefer g.seen.deinit(gpa);
    if (old) |o| {
        try g.seen.appendSlice(gpa, o.seen.items);
        g.is_seen_loaded = true;
        g.batches = o.batches;
        g.next_batch = o.next_batch;
    }
    try m.pickle_buffer.resize(gpa, olm.megolm.InboundSession.pickled_length);
    const pickled = try g.session.pickle(m.pickle_key, m.pickle_buffer.items);
    const sender_key_text = canonical_json.encodeKey(info.sender_key);
    const signing_key_text = canonical_json.encodeKey(info.signing_key);
    try store.putInboundGroupSession(&id, .{
        .room_id = info.room_id,
        .sender_user = info.sender_user,
        .sender_key = &sender_key_text,
        .signing_key = &signing_key_text,
        .is_imported = info.is_imported,
        .pickle = pickled,
    });
    try m.dirty.ensureUnusedCapacity(gpa, 1);
    const gop = try m.group_sessions.getOrPut(gpa, id);
    if (gop.found_existing) switch (gop.value_ptr.*) {
        .session => |o| {
            if (o.is_dirty) _ = m.dirty.swapRemove(std.mem.findScalar(*GroupSession, m.dirty.items, o).?);
            destroyGroupSession(gpa, o);
        },
        .missing => {},
    };
    gop.value_ptr.* = .{ .session = g };
    if (old != null) {
        g.is_dirty = true;
        m.dirty.appendAssumeCapacity(g);
    }
    try Trust.noteNewSession(m, store, &id, old != null);
    return g;
}

/// The Megolm session `id`, from memory or the store, or null when the
/// device has none.
fn getGroupSession(m: *Machine, store: *Store, id: *const EncodedKey) !?*GroupSession {
    return switch (try m.findGroupSession(store, id, "")) {
        .session => |g| g,
        .missing => null,
    };
}

/// What the device has of the Megolm session `id`: the session from
/// memory or the store, or why its sender withheld it. `claimed_key` is
/// the identity key in base64 that an event names for its sender, which a
/// notice for every session of a device matches, or "".
fn findGroupSession(m: *Machine, store: *Store, id: *const EncodedKey, claimed_key: []const u8) !GroupEntry {
    const gpa = m.gpa;
    if (m.group_sessions.get(id.*)) |entry| return entry;
    try m.group_sessions.ensureUnusedCapacity(gpa, 1);
    var loaded: ?*GroupSession = null;
    errdefer if (loaded) |g| destroyGroupSession(gpa, g);
    _ = try store.getInboundGroupSession(id, struct {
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
    const entry: GroupEntry = if (loaded) |g| .{ .session = g } else .{
        .missing = if (try store.getWithheld(id, claimed_key)) |code| Withheld.parse(code) else .none,
    };
    m.group_sessions.putAssumeCapacity(id.*, entry);
    loaded = null;
    return entry;
}

// Replays.

/// Reads the fingerprints the store keeps for `g`, once in a transaction.
fn loadSeen(m: *Machine, store: *Store, g: *GroupSession) !void {
    if (g.is_seen_loaded) return;
    try m.dirty.ensureUnusedCapacity(m.gpa, 1);
    const id_text = canonical_json.encodeKey(g.session.id());
    g.seen.clearRetainingCapacity();
    g.batches = 0;
    g.next_batch = 0;
    try store.loadSeen(&id_text, struct {
        gpa: Allocator,
        g: *GroupSession,
        pub fn batch(v: @This(), number: i64, entries: []const u8) !void {
            if (entries.len % entry_length != 0 or number < 0 or number >= std.math.maxInt(u32)) return error.BadStore;
            v.g.batches += 1;
            v.g.next_batch = @max(v.g.next_batch, @as(u32, @intCast(number)) + 1);
            var i: usize = 0;
            while (i < entries.len) : (i += entry_length) {
                const entry = decodeSeen(entries[i..][0..entry_length]);
                const at = std.sort.lowerBound(Seen, v.g.seen.items, entry.index, Seen.order);
                if (at < v.g.seen.items.len and v.g.seen.items[at].index == entry.index) continue;
                try v.g.seen.insert(v.gpa, at, entry);
            }
        }
    }{ .gpa = m.gpa, .g = g });
    g.is_seen_loaded = true;
    if (!g.is_dirty) {
        g.is_dirty = true;
        m.dirty.appendAssumeCapacity(g);
    }
}

/// The bytes of one fingerprint in the store: the index and the
/// fingerprint, little-endian.
const entry_length = 12;

fn encodeSeen(s: Seen) [entry_length]u8 {
    var bytes: [entry_length]u8 = undefined;
    std.mem.writeInt(u32, bytes[0..4], s.index, .little);
    std.mem.writeInt(u64, bytes[4..12], s.print.fingerprint, .little);
    return bytes;
}

/// An entry the store kept, and so has.
fn decodeSeen(bytes: *const [entry_length]u8) Seen {
    return .{
        .index = std.mem.readInt(u32, bytes[0..4], .little),
        .print = .{ .fingerprint = @truncate(std.mem.readInt(u64, bytes[4..12], .little)), .is_saved = true },
    };
}

/// The fingerprint of the event `event_id` sent at `origin_server_ts`.
fn fingerprint(m: *const Machine, event_id: []const u8, origin_server_ts: i64) u63 {
    var h: Fingerprint = .init(&m.replay_key);
    var ts: [8]u8 = undefined;
    std.mem.writeInt(i64, &ts, origin_server_ts, .little);
    h.update(&ts);
    h.update(event_id);
    return @truncate(h.finalInt());
}

/// Records that `g` decrypted message `index` from the event whose
/// fingerprint is `print`, and returns false when another event decrypted
/// that index before: a replay.
fn noteSeen(m: *Machine, store: *Store, g: *GroupSession, index: u32, print: u63) !bool {
    const gpa = m.gpa;
    try m.loadSeen(store, g);
    const at = std.sort.lowerBound(Seen, g.seen.items, index, Seen.order);
    if (at < g.seen.items.len and g.seen.items[at].index == index) return g.seen.items[at].print.fingerprint == print;
    try g.seen.ensureUnusedCapacity(gpa, 1);
    if (!g.is_dirty) try m.dirty.ensureUnusedCapacity(gpa, 1);
    g.seen.insertAssumeCapacity(at, .{ .index = index, .print = .{ .fingerprint = print, .is_saved = false } });
    if (!g.is_dirty) {
        g.is_dirty = true;
        m.dirty.appendAssumeCapacity(g);
    }
    return true;
}

/// Writes the fingerprints the store lacks, one batch for each session,
/// and lets go of every session's fingerprints. A session with many
/// batches is written again as one.
fn saveSeen(m: *Machine, store: *Store) !void {
    const gpa = m.gpa;
    for (m.dirty.items) |g| {
        defer {
            g.seen.clearAndFree(gpa);
            g.is_seen_loaded = false;
            g.is_dirty = false;
        }
        var unsaved: usize = 0;
        for (g.seen.items) |entry| unsaved += @intFromBool(!entry.print.is_saved);
        if (unsaved == 0) continue;
        const id_text = canonical_json.encodeKey(g.session.id());
        const is_compacting = g.batches >= max_batches;
        const entries = if (is_compacting) g.seen.items.len else unsaved;
        m.message.clearRetainingCapacity();
        try m.message.ensureUnusedCapacity(gpa, entries * entry_length);
        for (g.seen.items) |entry| {
            if (is_compacting or !entry.print.is_saved) m.message.appendSliceAssumeCapacity(&encodeSeen(entry));
        }
        if (is_compacting) {
            try store.deleteSeen(&id_text);
            g.batches = 0;
            g.next_batch = 0;
        }
        try store.putSeen(&id_text, g.next_batch, m.message.items);
        g.batches += 1;
        g.next_batch += 1;
    }
    m.dirty.clearRetainingCapacity();
}

/// How many batches of fingerprints a session keeps in the store before
/// they are written again as one.
const max_batches = 16;

// Decrypting room events.

/// What an event decrypted to: `plaintext` is `{"type":…,"content":…,
/// "room_id":…}`, and `type` and `content` are its fields. They stay valid
/// until the next call that decrypts.
pub const Decrypted = struct {
    plaintext: []const u8,
    type: []const u8,
    content: []const u8,
    /// The id of the device that sent it, or null when the machine knows
    /// no device of the sender with the session's keys.
    sender_device: ?[]const u8,
    /// Whether the device that shared the session was unknown and may
    /// become known: the session came from its sender, not forwarded, so
    /// `checkSession` checks it once the sender's devices come.
    is_unchecked: bool = false,
};

/// Why an event does not decrypt and never will.
pub const Failure = enum {
    /// Not `m.megolm.v1.aes-sha2`.
    unsupported_algorithm,
    /// Its content lacks a field.
    bad_event,
    /// The session was shared for another room, or by another user than
    /// the event's sender, or the plaintext names another room, or the
    /// device that shared it claimed another device's keys.
    mismatched,
    /// The message failed its signature or MAC.
    bad_message,
    /// Another event decrypted the same message index of the session
    /// before: the server sent an old message again under a new id or
    /// time.
    replayed,
};

/// The Megolm session an event waits for.
pub const Missing = struct {
    /// The session's id in base64.
    session_id: EncodedKey,
    /// Why the sender withheld it, when a notice said.
    withheld: Withheld = .none,
    /// Whether the device holds the session, from a later message index
    /// than the event's.
    has_session: bool = false,
};

pub const Decryption = union(enum) {
    decrypted: Decrypted,
    /// The device lacks the Megolm session, or has it only from a later
    /// index. The event decrypts once the session comes.
    missing_session: Missing,
    failed: Failure,
};

/// The id of the Megolm session that an event names in `text`, as
/// `group_sessions` and the store key it: the text itself, which costs no
/// decoding, or the canonical base64 when the event pads it. Null when it
/// names no key.
pub fn sessionKey(text: []const u8) ?EncodedKey {
    if (text.len == @sizeOf(EncodedKey)) return text[0..@sizeOf(EncodedKey)].*;
    const id = canonical_json.decodeKey(text) catch return null;
    return canonical_json.encodeKey(id);
}

/// The encrypted events of a timeline, a page, or the events that waited
/// for a room key, as `beginBatch` and `decryptAt` decrypt them together:
/// up to `max_items` messages at a time are read, their signatures are
/// checked one session at a time in one batch each, and their plaintexts
/// go into buffers that keep their capacity, so that a batch allocates
/// nothing for each message, and nothing at all once warm.
pub const Batch = struct {
    room_id: []const u8 = "",
    events: []const Event = &.{},
    /// The events from `start` to `end` have been read and decrypted.
    start: usize = 0,
    end: usize = 0,
    /// What reading each event from `start` to `end` found.
    slots: std.ArrayList(Slot) = .empty,
    items: std.ArrayList(olm.megolm.BatchItem) = .empty,
    /// The session of each item, with who shared it.
    groups: std.ArrayList(*GroupSession) = .empty,
    /// The messages, decoded from base64, back to back.
    messages: std.ArrayList(u8) = .empty,
    /// Room for each message's plaintext, which is no longer than the
    /// message, back to back.
    plaintexts: std.ArrayList(u8) = .empty,

    /// How many encrypted events decrypt at once: enough that each
    /// session's batch check pays for the table it builds many times
    /// over, and few enough that the buffers stay small.
    pub const max_items = 128;

    /// What reading an event found before anything was decrypted.
    pub const Slot = union(enum) {
        /// It came in the clear.
        none,
        /// It decrypts with this item.
        item: u16,
        /// It waits for its session, which its sender may have withheld.
        missing: Withheld,
        failed: Failure,
    };

    fn deinit(b: *Batch, gpa: Allocator) void {
        std.crypto.secureZero(u8, b.plaintexts.allocatedSlice());
        b.slots.deinit(gpa);
        b.items.deinit(gpa);
        b.groups.deinit(gpa);
        b.messages.deinit(gpa);
        b.plaintexts.deinit(gpa);
        b.* = undefined;
    }

    /// Forgets the events, whose items may point at sessions that are
    /// gone.
    fn reset(b: *Batch) void {
        b.events = &.{};
        b.start = 0;
        b.end = 0;
        b.items.clearRetainingCapacity();
        b.groups.clearRetainingCapacity();
    }
};

/// Starts a batch of `events`, all of `room_id`, which `decryptAt` then
/// decrypts. Both stay valid while the batch is read.
pub fn beginBatch(m: *Machine, room_id: []const u8, events: []const Event) void {
    m.batch.reset();
    m.batch.room_id = room_id;
    m.batch.events = events;
}

/// What the event at `index` of the batch decrypted to, or null when it
/// came in the clear or a redaction left nothing of it to decrypt. Events
/// are asked for in order; those passed over are never decrypted, unless
/// they shared a read with one asked for, and change nothing. A plaintext
/// stays valid until the next batch.
pub fn decryptAt(m: *Machine, store: *Store, index: usize) !?Decryption {
    const b = &m.batch;
    std.lang.assert(index >= b.start and index < b.events.len);
    if (index >= b.end) try m.readBatch(store, index);
    const e = &b.events[index];
    return switch (b.slots.items[index - b.start]) {
        .none => null,
        .missing => |withheld| .{ .missing_session = .{ .session_id = sessionKey(e.encrypted.session_id).?, .withheld = withheld } },
        .failed => |failure| .{ .failed = failure },
        .item => |i| try m.finishItem(store, e, b.groups.items[i], b.items.items[i].result),
    };
}

/// Reads the events of the batch from `from` on, up to `Batch.max_items`
/// encrypted ones, and decrypts their messages together.
fn readBatch(m: *Machine, store: *Store, from: usize) !void {
    const gpa = m.gpa;
    const b = &m.batch;
    b.start = from;
    b.end = from;
    b.slots.clearRetainingCapacity();
    b.items.clearRetainingCapacity();
    b.groups.clearRetainingCapacity();
    b.messages.clearRetainingCapacity();
    b.plaintexts.clearRetainingCapacity();
    // The buffers take their size first, so that none moves once an item
    // points into it.
    var end = from;
    var count: usize = 0;
    var bytes: usize = 0;
    while (end < b.events.len and count < Batch.max_items) : (end += 1) {
        const e = &b.events[end];
        if (!e.hasCiphertext()) continue;
        count += 1;
        // Base64 holds three bytes in four characters, so this is at
        // least what the ciphertext decodes to, padded or not.
        bytes += e.encrypted.ciphertext.len / 4 * 3 + 2;
    }
    try b.slots.ensureTotalCapacity(gpa, end - from);
    try b.items.ensureTotalCapacity(gpa, count);
    try b.groups.ensureTotalCapacity(gpa, count);
    try b.messages.ensureTotalCapacity(gpa, bytes);
    try b.plaintexts.ensureTotalCapacity(gpa, bytes);
    var recent: ?Recent = null;
    for (b.events[from..end]) |*e| b.slots.appendAssumeCapacity(try m.readEvent(store, e, &recent));
    b.end = end;
    olm.megolm.decryptBatch(b.items.items);
}

/// The session the previous event of a read named, which the next most
/// often names too, so that a run of a room's events looks it up once.
/// No room key comes while a batch reads, so the entry holds.
const Recent = struct { id: EncodedKey, entry: GroupEntry };

/// Finds the session of `e`, checks that it may decrypt the event, and
/// adds the event's message to the batch.
fn readEvent(m: *Machine, store: *Store, e: *const Event, recent: *?Recent) !Batch.Slot {
    if (!e.hasCiphertext()) return .none;
    const b = &m.batch;
    const c = e.encrypted;
    if (!c.is_megolm) return .{ .failed = .unsupported_algorithm };
    if (c.ciphertext.len == 0) return .{ .failed = .bad_event };
    const session_id = sessionKey(c.session_id) orelse return .{ .failed = .bad_event };
    const entry = if (recent.*) |r| if (std.mem.eql(u8, &r.id, &session_id)) r.entry else null else null;
    const found = entry orelse m.group_sessions.get(session_id) orelse found: {
        // An id new to the machine is checked once, before it is kept,
        // and the identity key the event names, which a notice that
        // withholds every key of a device matches, is read only then.
        _ = canonical_json.decodeKey(&session_id) catch return .{ .failed = .bad_event };
        defer _ = m.arena.reset(.retain_capacity);
        const claimed_key = (json.findString(e.content, &.{"sender_key"}, m.arena.allocator()) catch null) orelse "";
        break :found try m.findGroupSession(store, &session_id, claimed_key);
    };
    recent.* = .{ .id = session_id, .entry = found };
    const g = switch (found) {
        .session => |g| g,
        .missing => |withheld| return .{ .missing = withheld },
    };
    if (!std.mem.eql(u8, g.room_id, b.room_id)) return .{ .failed = .mismatched };
    if (!g.is_imported and !std.mem.eql(u8, g.sender_user, e.sender)) return .{ .failed = .mismatched };

    const bytes = canonical_json.decodeBase64(b.messages.unusedCapacitySlice(), c.ciphertext) catch return .{ .failed = .bad_event };
    b.messages.items.len += bytes.len;
    const out = b.plaintexts.unusedCapacitySlice()[0..bytes.len];
    b.plaintexts.items.len += bytes.len;
    b.items.appendAssumeCapacity(.{ .session = &g.session, .message = bytes, .out = out });
    b.groups.appendAssumeCapacity(g);
    return .{ .item = @intCast(b.items.items.len - 1) };
}

/// Checks what the session `g` decrypted `e` to as one decryption alone
/// would: the plaintext names the room, the device that shared the session
/// holds its keys as far as the machine knows them, and no other event
/// decrypted the same message before.
fn finishItem(m: *Machine, store: *Store, e: *const Event, g: *GroupSession, decrypted_item: olm.megolm.InboundSession.DecryptError!olm.megolm.InboundSession.Decrypted) !Decryption {
    const room_id = m.batch.room_id;
    const result = decrypted_item catch |err| switch (err) {
        error.UnknownMessageIndex => return .{ .missing_session = .{ .session_id = sessionKey(e.encrypted.session_id).?, .has_session = true } },
        else => return .{ .failed = .bad_message },
    };
    var decrypted: Decrypted = .{ .plaintext = result.plaintext, .type = "", .content = "{}", .sender_device = null };
    var plain_room: ?[]const u8 = null;
    {
        // What the arena held for the previous plaintext goes now.
        _ = m.arena.reset(.retain_capacity);
        var nesting: json.Nesting = .{};
        var r = nesting.reader(result.plaintext, m.arena.allocator());
        readPlaintext(&r, &decrypted, &plain_room) catch return .{ .failed = .bad_message };
    }
    if (!std.mem.eql(u8, plain_room orelse "", room_id)) return .{ .failed = .mismatched };
    // A type with escapes was decoded into the arena, which the next call
    // resets; such a type is not one any client sends.
    if (!isWithin(decrypted.type, result.plaintext)) return .{ .failed = .bad_message };
    switch (try m.senderDevice(store, g)) {
        .unknown => decrypted.is_unchecked = !g.is_imported,
        .forged => return .{ .failed = .mismatched },
        .known => |device_id| decrypted.sender_device = device_id,
    }
    // Each index decrypts for one event only, as matrix-rust-sdk and the
    // specification's advice have it: the same message under another id
    // or time is a replay.
    if (!try m.noteSeen(store, g, result.message_index, m.fingerprint(e.id, e.origin_server_ts))) return .{ .failed = .replayed };
    return .{ .decrypted = decrypted };
}

/// The device that shared `g`, as the devices the machine knows say,
/// checked again when they have changed. A device the machine does not
/// know puts its user among `queries`, unless the machine holds a list of
/// the user's devices that is up to date, which a change of it will mark.
fn senderDevice(m: *Machine, store: *Store, g: *GroupSession) !SenderDevice {
    if (g.checked_generation == m.device_generation) return g.sender_device;
    const device: SenderDevice = if (!g.is_imported and m.isOwnSession(g)) own: {
        // This device is not among its user's devices, so a session of
        // its own names it by the keys of its own account.
        break :own .{ .known = try m.gpa.dupe(u8, m.device_id) };
    } else other: {
        const user = try m.getUser(store, g.sender_user);
        // A forwarded session names the keys its sender claimed, which no
        // Olm session proved, so it is never from a known device.
        const found: Claim = if (g.is_imported) .unknown else findSender(user, g.sender_key, g.signing_key, null);
        if (found == .unknown and !g.is_imported and !(user.is_tracked and !user.is_outdated)) try m.addQuery(g.sender_user);
        break :other switch (found) {
            .unknown => .unknown,
            .forged => .forged,
            .known => |d| .{ .known = try m.gpa.dupe(u8, d.device_id) },
        };
    };
    if (g.sender_device == .known) m.gpa.free(g.sender_device.known);
    g.sender_device = device;
    g.checked_generation = m.device_generation;
    return device;
}

/// Whether this device made `g`: its user and both of its keys are this
/// device's own.
fn isOwnSession(m: *const Machine, g: *const GroupSession) bool {
    const keys = m.account.?.identityKeys();
    return std.mem.eql(u8, g.sender_user, m.user_id) and
        std.mem.eql(u8, &g.sender_key, &keys.curve25519) and
        std.mem.eql(u8, &g.signing_key, &keys.ed25519);
}

/// The device that shared the Megolm session `session_id`, as the devices
/// the machine knows now say: `known` when a device of its sender holds
/// both keys, `forged` when a device holds one of them, which refuses the
/// session from now on, and `unknown` while none does.
pub fn checkSession(m: *Machine, store: *Store, session_id: []const u8) !SenderDevice {
    const id = sessionKey(session_id) orelse return .unknown;
    const g = (try m.getGroupSession(store, &id)) orelse return .unknown;
    if (g.is_imported) return .unknown;
    return m.senderDevice(store, g);
}

/// Puts `user_id` among `queries`, once.
fn addQuery(m: *Machine, user_id: []const u8) Allocator.Error!void {
    for (m.queries.items) |q| if (std.mem.eql(u8, q, user_id)) return;
    try m.queries.ensureUnusedCapacity(m.gpa, 1);
    m.queries.appendAssumeCapacity(try m.gpa.dupe(u8, user_id));
}

fn isWithin(field: []const u8, buffer: []const u8) bool {
    const start = @intFromPtr(buffer.ptr);
    const f = @intFromPtr(field.ptr);
    return field.len == 0 or (f >= start and f + field.len <= start + buffer.len);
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

// Room key requests.

const key_request_prefix = "key_request:";

/// The store's key of this device's request for the room key of a
/// session, whose value is the request's id.
pub const KeyRequestKey = [key_request_prefix.len + @sizeOf(EncodedKey)]u8;

/// The store's key of the request for the session `session_id`, as
/// `trust.zig` keys its requests for secrets.
pub fn keyRequestKey(session_id: *const EncodedKey) KeyRequestKey {
    var key: KeyRequestKey = undefined;
    @memcpy(key[0..key_request_prefix.len], key_request_prefix);
    @memcpy(key[key_request_prefix.len..], session_id);
    return key;
}

/// Writes the content of an `m.forwarded_room_key` that passes on the
/// session `session_id` of `room_id`, exported at the first index the
/// device knows, and returns whether the device had one to pass on. It
/// passes on only a session it trusts: one it made, or one that came over
/// Olm from a device it knows by the keys the session names. A session
/// that came forwarded or from a backup, whose sender no Olm session
/// proved, it keeps to itself.
pub fn writeForwardedKey(m: *Machine, store: *Store, w: *Writer, room_id: []const u8, session_id: *const EncodedKey) !bool {
    const g = (try m.getGroupSession(store, session_id)) orelse return false;
    if (!std.mem.eql(u8, g.room_id, room_id) or g.is_imported) return false;
    if (try m.senderDevice(store, g) != .known) return false;
    var exported = g.session.exportAt(g.session.firstKnownIndex()) catch unreachable;
    defer std.crypto.secureZero(u8, &exported);
    var encoded: [olm.base64.encodedLength(olm.megolm.InboundSession.export_length)]u8 = undefined;
    defer std.crypto.secureZero(u8, &encoded);
    try w.writeAll("{\"algorithm\":\"" ++ megolm_algorithm ++ "\",\"forwarding_curve25519_key_chain\":[],\"room_id\":");
    try json.writeString(w, room_id);
    try w.print(",\"sender_claimed_ed25519_key\":\"{s}\",\"sender_key\":\"{s}\",\"session_id\":\"{s}\",\"session_key\":\"{s}\"}}", .{
        &canonical_json.encodeKey(g.signing_key),
        &canonical_json.encodeKey(g.sender_key),
        session_id,
        olm.base64.encode(&encoded, &exported),
    });
    return true;
}

// Withheld keys.

/// What an `m.room_key.withheld` notice said: that the sender withheld the
/// session `session_id` of `room_id`, or every session of its device when
/// the notice names none.
pub const WithheldNotice = struct {
    room_id: []const u8,
    session_id: ?EncodedKey,
    code: Withheld,
};

/// Files an `m.room_key.withheld` notice, so that the events of the
/// sessions it names say why they do not decrypt. The notice comes in the
/// clear, and only explains; it changes no session. The room id of the
/// result lives as long as `e`.
pub fn receiveWithheld(m: *Machine, store: *Store, e: Event) !?WithheldNotice {
    defer _ = m.arena.reset(.retain_capacity);
    const arena = m.arena.allocator();
    var c: struct {
        algorithm: ?[]const u8 = null,
        code: ?[]const u8 = null,
        room_id: ?[]const u8 = null,
        session_id: ?[]const u8 = null,
        sender_key: ?[]const u8 = null,
    } = .{};
    {
        var nesting: json.Nesting = .{};
        var r = nesting.reader(e.content, arena);
        if (try r.peek() != .object_begin) return null;
        try r.beginObject();
        while (try r.nextKey()) |key| {
            inline for (.{ "algorithm", "code", "room_id", "session_id", "sender_key" }) |name| {
                if (std.mem.eql(u8, key, name)) {
                    @field(c, name) = try r.optionalString();
                    break;
                }
            } else try r.skip();
        }
    }
    if (!std.mem.eql(u8, c.algorithm orelse "", megolm_algorithm)) return null;
    const code = Withheld.parse(c.code orelse return null);
    const sender_key = c.sender_key orelse return null;
    _ = canonical_json.decodeKey(sender_key) catch return null;
    const session_id: ?[32]u8 = if (c.session_id) |id| canonical_json.decodeKey(id) catch return null else null;
    const id_text: ?EncodedKey = if (session_id) |id| canonical_json.encodeKey(id) else null;
    try store.putWithheld(if (id_text) |*t| t else "", sender_key, c.room_id orelse "", e.sender, c.code.?);
    // What the machine noted of the sessions it names is out of date.
    if (id_text) |id| {
        if (m.group_sessions.getPtr(id)) |entry| if (entry.* == .missing) {
            entry.* = .{ .missing = code };
        };
    } else {
        // Removing marks the entry's slot and moves no other, as
        // `std.HashMapUnmanaged.removeByIndex` does, so the walk goes on.
        var it = m.group_sessions.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.* == .missing) m.group_sessions.removeByPtr(entry.key_ptr);
        }
    }
    return .{ .room_id = c.room_id orelse "", .session_id = id_text, .code = code };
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
/// Whether memory tells that the client follows the device list of every
/// user of `user_ids`, so that `trackUsers` would write nothing.
pub fn isTracking(m: *const Machine, user_ids: []const []const u8) bool {
    for (user_ids) |user_id| {
        const user = m.users.get(user_id) orelse return false;
        if (!user.is_tracked) return false;
    }
    return true;
}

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
/// `device_lists.changed` or `left` as out of date, and puts among
/// `queries` those the client follows, whose trust it notes first so that
/// the answer can tell whether it changed, and those from whom a room key
/// waits for its check, since the change may be the device it came from.
/// A list already out of date, as a new member's is, holds no trust that
/// an answer could change: it waits, as before, for the query the client
/// makes when it needs the devices. So does a user named twice, whose list
/// the first name put out of date.
pub fn markChanged(m: *Machine, store: *Store, user_ids: []const []const u8) !void {
    for (user_ids) |user_id| {
        const has_unchecked = try store.hasUnchecked(user_id);
        const user = if (m.users.get(user_id)) |u| u else blk: {
            if (!has_unchecked and try store.getTrackedUser(user_id) == null) continue;
            break :blk try m.getUser(store, user_id);
        };
        if (user.is_tracked and !user.is_outdated) {
            try Trust.watchTrust(m, store, user_id);
            try store.putTrackedUser(user_id, true);
        } else if (!has_unchecked) continue;
        user.is_outdated = true;
        try m.addQuery(user_id);
    }
}

/// Marks the device list of `user_id` out of date, so that
/// `writeKeysQuery` names the user.
pub fn markOutdated(m: *Machine, store: *Store, user_id: []const u8) !void {
    const user = try m.getUser(store, user_id);
    user.is_outdated = true;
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
/// carry their own valid signature. A device whose keys come as they came
/// before, byte for byte, keeps the check they passed then.
pub fn receiveKeysQuery(m: *Machine, store: *Store, body: []const u8) !void {
    defer _ = m.arena.reset(.retain_capacity);
    const arena = m.arena.allocator();
    m.trust.beginQuery();
    var nesting: json.Nesting = .{};
    var r = nesting.reader(body, arena);
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (Trust.querySection(key)) |usage| {
            try Trust.readQuerySection(m, usage, &r);
            continue;
        }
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
    try Trust.finishQuery(m, store, arena);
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
        m.valid_signatures.verify(gpa, object, user_id, key_id.items, ed25519, arena, &m.scratch) catch |err| switch (err) {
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
        // This device stays out of its user's devices, but whether the
        // self-signing key signed it counts as for any other, when the
        // server names its own key.
        if (std.mem.eql(u8, user_id, m.user_id) and std.mem.eql(u8, device_id, m.device_id)) {
            if (std.mem.eql(u8, &ed25519, &m.account.?.identityKeys().ed25519)) try Trust.noteDevice(m, user_id, device_id, ed25519, object);
            continue;
        }
        try Trust.noteDevice(m, user_id, device_id, ed25519, object);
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
    m.device_generation += 1;
    if (std.mem.eql(u8, user_id, m.user_id)) m.trust.own_generation +%= 1;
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
/// The outbound Megolm session of `room_id` in memory when it encrypts for
/// `recipients` without a rotation, so that `outboundSession` would write
/// nothing, or null.
pub fn currentOutbound(m: *Machine, room_id: []const u8, settings: RoomSettings, recipients: []const Recipient) ?*Outbound {
    const out = m.outbound.get(room_id) orelse return null;
    return if (m.mustRotate(out, settings, recipients)) null else out;
}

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

/// Drops the room's Megolm session for sending, in memory and in the
/// store, so that the next message there starts a new session, as when the
/// user left the room: whoever joins it after must not read what the old
/// session would send. The inbound half stays, so that the device still
/// reads what it sent.
pub fn discardOutbound(m: *Machine, store: *Store, room_id: []const u8) Store.Error!void {
    if (m.outbound.fetchRemove(room_id)) |kv| kv.value.deinit(m.gpa);
    try store.deleteOutboundGroupSession(room_id);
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

/// Which devices `writeKeysClaim` claims a key of.
pub const ClaimFor = enum {
    /// Those the device has no Olm session with.
    lacking_session,
    /// Every one, as for a new session in place of a wedged one.
    every,
};

/// Writes the body of `/keys/claim` for those of `recipients` that `which`
/// names, and returns how many it names.
pub fn writeKeysClaim(m: *Machine, store: *Store, w: *Writer, recipients: []const Recipient, which: ClaimFor) !usize {
    var count: usize = 0;
    var user: ?[]const u8 = null;
    try w.writeAll("{\"one_time_keys\":{");
    for (recipients) |rc| {
        const sessions = try m.sessionsWith(store, rc.device.curve25519);
        if (which == .lacking_session and sessions.list.items.len != 0) continue;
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
        try writeRecipient(w, &user, rc);

        // The payload names the room key, the sender and the recipient,
        // so that it cannot be passed on to someone else.
        m.plaintext.clearRetainingCapacity();
        var plain: Writer.Allocating = .fromArrayList(gpa, &m.plaintext);
        defer m.plaintext = plain.toArrayList();
        const p = &plain.writer;
        try p.writeAll("{\"type\":\"m.room_key\",\"content\":{\"algorithm\":\"" ++ megolm_algorithm ++ "\",\"room_id\":");
        try json.writeString(p, out.room_id);
        try p.print(",\"session_id\":\"{s}\",\"session_key\":\"{s}\"}}", .{ &session_id, &session_key_text });
        try m.writePayloadParties(p, rc);
        defer std.crypto.secureZero(u8, plain.written());
        try m.writeOlmContent(store, w, rc, o, plain.written());
        try sent.append(gpa, rc);
    }
    if (user != null) try w.writeByte('}');
    try w.writeAll("}}");
}

/// Writes the body of `/sendToDevice` that carries an `m.dummy` to `rc`
/// over the newest Olm session with it, as a device does to start using a
/// new session, and returns whether it had a session to send it over.
pub fn writeDummyMessage(m: *Machine, store: *Store, w: *Writer, rc: Recipient) !bool {
    const gpa = m.gpa;
    const sessions = try m.sessionsWith(store, rc.device.curve25519);
    const o = newestSession(sessions) orelse return false;
    var user: ?[]const u8 = null;
    try w.writeAll("{\"messages\":{");
    try writeRecipient(w, &user, rc);
    m.plaintext.clearRetainingCapacity();
    var plain: Writer.Allocating = .fromArrayList(gpa, &m.plaintext);
    defer m.plaintext = plain.toArrayList();
    try plain.writer.writeAll("{\"type\":\"m.dummy\",\"content\":{}");
    try m.writePayloadParties(&plain.writer, rc);
    try m.writeOlmContent(store, w, rc, o, plain.written());
    try w.writeAll("}}}");
    return true;
}

/// Writes the body of `/sendToDevice` that carries an event of
/// `event_type` with `content` to `rc`, encrypted over the newest Olm
/// session with it, as `writeDummyMessage` carries its `m.dummy`, and
/// returns whether it had a session to send it over.
pub fn writeEncryptedMessage(m: *Machine, store: *Store, w: *Writer, rc: Recipient, event_type: []const u8, content: []const u8) !bool {
    const gpa = m.gpa;
    const sessions = try m.sessionsWith(store, rc.device.curve25519);
    const o = newestSession(sessions) orelse return false;
    var user: ?[]const u8 = null;
    try w.writeAll("{\"messages\":{");
    try writeRecipient(w, &user, rc);
    m.plaintext.clearRetainingCapacity();
    var plain: Writer.Allocating = .fromArrayList(gpa, &m.plaintext);
    defer m.plaintext = plain.toArrayList();
    try plain.writer.writeAll("{\"type\":");
    try json.writeString(&plain.writer, event_type);
    try plain.writer.writeAll(",\"content\":");
    try plain.writer.writeAll(content);
    try m.writePayloadParties(&plain.writer, rc);
    defer std.crypto.secureZero(u8, plain.written());
    try m.writeOlmContent(store, w, rc, o, plain.written());
    try w.writeAll("}}}");
    return true;
}

/// Writes the key of `rc`'s user in a `messages` object, closing the
/// previous user's object when it changes, and the key of its device.
fn writeRecipient(w: *Writer, user: *?[]const u8, rc: Recipient) !void {
    if (user.* == null or !std.mem.eql(u8, user.*.?, rc.user_id)) {
        if (user.* != null) try w.writeAll("},");
        try json.writeString(w, rc.user_id);
        try w.writeAll(":{");
        user.* = rc.user_id;
    } else try w.writeByte(',');
    try json.writeString(w, rc.device.device_id);
    try w.writeByte(':');
}

/// Writes the end of an Olm payload for `rc`: who sends it, with which
/// keys, and to whom, which the recipient checks.
fn writePayloadParties(m: *Machine, p: *Writer, rc: Recipient) !void {
    try p.writeAll(",\"sender\":");
    try json.writeString(p, m.user_id);
    try p.writeAll(",\"sender_device\":");
    try json.writeString(p, m.device_id);
    try p.print(",\"keys\":{{\"ed25519\":\"{s}\"}},\"recipient\":", .{&m.ed25519});
    try json.writeString(p, rc.user_id);
    const recipient_ed25519 = canonical_json.encodeKey(rc.device.ed25519);
    try p.print(",\"recipient_keys\":{{\"ed25519\":\"{s}\"}}}}", .{&recipient_ed25519});
}

/// Encrypts `payload` for `rc` with `o`, keeps the session, whose ratchet
/// moved, in the store, and writes the content of the
/// `m.room.encrypted` to-device event that carries it.
fn writeOlmContent(m: *Machine, store: *Store, w: *Writer, rc: Recipient, o: *OlmSession, payload: []const u8) !void {
    try m.message.resize(m.gpa, o.session.encryptedLength(payload.len));
    const encrypted = try o.session.encrypt(m.io, payload, m.message.items);
    o.last_used = m.nextUse();
    try m.saveOlmSession(store, rc.device.curve25519, o);
    const their_key = canonical_json.encodeKey(rc.device.curve25519);
    try w.print("{{\"algorithm\":\"" ++ olm_algorithm ++ "\",\"sender_key\":\"{s}\",\"ciphertext\":{{\"{s}\":{{\"type\":{d},\"body\":\"", .{
        &m.curve25519, &their_key, @backingInt(encrypted.message_type),
    });
    try writeBase64(w, encrypted.bytes);
    try w.writeAll("\"}}}");
}

/// Whether the device with identity key `curve25519` was told that it
/// gets no keys for want of an Olm session.
pub fn hasToldNoOlm(m: *Machine, store: *Store, curve25519: [32]u8) !bool {
    if (m.told_no_olm.get(curve25519)) |told| return told;
    try m.told_no_olm.ensureUnusedCapacity(m.gpa, 1);
    const encoded = canonical_json.encodeKey(curve25519);
    const told = try store.hasToldNoOlm(&encoded);
    m.told_no_olm.putAssumeCapacity(curve25519, told);
    return told;
}

/// Writes the body of `/sendToDevice` that tells each of `recipients`
/// that the room's session did not go to it because the device could not
/// start an Olm session with it: `m.room_key.withheld` with `m.no_olm`.
pub fn writeNoOlmMessages(m: *Machine, w: *Writer, out: *const Outbound, recipients: []const Recipient) !void {
    const session_id = out.sessionId();
    var user: ?[]const u8 = null;
    try w.writeAll("{\"messages\":{");
    for (recipients) |rc| {
        try writeRecipient(w, &user, rc);
        try w.writeAll("{\"algorithm\":\"" ++ megolm_algorithm ++ "\",\"code\":\"m.no_olm\",\"reason\":\"Unable to establish a secure channel.\",\"room_id\":");
        try json.writeString(w, out.room_id);
        try w.print(",\"session_id\":\"{s}\",\"sender_key\":\"{s}\",\"from_device\":", .{ &session_id, &m.curve25519 });
        try json.writeString(w, m.device_id);
        try w.writeByte('}');
    }
    if (user != null) try w.writeByte('}');
    try w.writeAll("}}");
}

/// Records that each of `recipients` was told it gets no keys for want of
/// an Olm session, which a device tells once.
pub fn markToldNoOlm(m: *Machine, store: *Store, recipients: []const Recipient) !void {
    for (recipients) |rc| {
        try m.told_no_olm.put(m.gpa, rc.device.curve25519, true);
        const encoded = canonical_json.encodeKey(rc.device.curve25519);
        try store.putToldNoOlm(&encoded);
    }
}

// Wedged sessions.

/// Takes the devices whose Olm messages did not decrypt and that the
/// client may mend its session with now, at most once an hour each, into
/// `out`, and forgets the rest. The caller frees each user id.
pub fn takeWedged(m: *Machine, store: *Store, out: *std.ArrayList(Wedged)) !void {
    const now_ms = m.now();
    var i: usize = 0;
    defer {
        for (m.wedged.items[i..]) |rest| m.gpa.free(rest.user_id);
        m.wedged.clearRetainingCapacity();
    }
    while (i < m.wedged.items.len) : (i += 1) {
        const w = m.wedged.items[i];
        const last = if (m.unwedged.get(w.curve25519)) |at| at else blk: {
            const encoded = canonical_json.encodeKey(w.curve25519);
            break :blk try store.getUnwedged(&encoded);
        };
        if (last) |at| if (now_ms - at < unwedge_interval_ms) {
            m.gpa.free(w.user_id);
            continue;
        };
        try out.append(m.gpa, w);
    }
}

/// Records that the client mends its session with the device whose
/// identity key is `curve25519` now.
pub fn noteUnwedged(m: *Machine, store: *Store, curve25519: [32]u8) !void {
    const now_ms = m.now();
    try m.unwedged.put(m.gpa, curve25519, now_ms);
    const encoded = canonical_json.encodeKey(curve25519);
    try store.putUnwedged(&encoded, now_ms);
}

/// The known device of `user_id` whose identity key is `curve25519`.
pub fn findDevice(m: *Machine, store: *Store, user_id: []const u8, curve25519: [32]u8) !?*const Device {
    const user = try m.getUser(store, user_id);
    for (user.devices.items) |*d| if (std.mem.eql(u8, &d.curve25519, &curve25519)) return d;
    return null;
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
    errdefer m.rollback(store);
    try m.saveOutbound(store, out);
    try m.commit(store);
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
