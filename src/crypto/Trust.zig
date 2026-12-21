//! What the device knows and decides of trust: each user's cross-signing
//! identity and the devices it signed, which devices and users this device
//! verified, the user's own private cross-signing keys and backup key when
//! it holds them, and the verifications by emoji under way.
//!
//! A device is `verified` when this device verified it by emoji, or when
//! its user's self-signing key signed it and that user is verified;
//! `cross_signed` when its user's self-signing key signed it and the user
//! is not verified; and `unverified` otherwise. A user is verified when
//! this device verified their master key by emoji, or, for another user,
//! when this user's own verified identity signed their master key with
//! its user-signing key; this user's own identity is verified when this
//! device holds its private master key or verified it by emoji. A master
//! key unlike the one the device first saw is a change: it is reported,
//! and trusts nothing until the app accepts it, as matrix-rust-sdk pins a
//! master key.
//!
//! `Machine` hands this the cross-signing keys of every `/keys/query` and
//! the trust events a sync carries, which wait in `inbox` until the sync
//! commits, so that a sync that rolls back and comes again moves no flow
//! twice. The client then hands the inbox to the flows, and sends what
//! they wrote in `outbox`. Everything the store keeps is a row of `value`:
//! an identity under `identity:`, a verification under `trust:`, a private
//! key sealed with the pickle key as libolm seals a pickle.
//!
//! Modelled on `std.http.Client` for a type that owns state and takes an
//! allocator and an `Io`, with `std.hash_map.String` keeping what it
//! read of the store.

const Trust = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Writer = Io.Writer;
const olm = @import("olm");
const json = @import("../json.zig");
const event = @import("../event.zig");
const Event = event.Event;
const Store = @import("../Store.zig");
const Changes = @import("../sync.zig").Changes;
const Machine = @import("Machine.zig");
const canonical_json = @import("canonical_json.zig");
const cross_signing = @import("cross_signing.zig");
const Identity = cross_signing.Identity;
const Usage = cross_signing.Usage;
const Verification = @import("Verification.zig");
const backup = @import("backup.zig");

const log = std.log.scoped(.matrix_crypto);

/// The user's own private cross-signing keys, once read from the store.
private: cross_signing.PrivateKeys = .{},
is_private_loaded: bool = false,
/// The identities read so far, by user id; null for a user the store has
/// none for.
identities: std.hash_map.String(?*Identity) = .empty,
/// Bumped whenever something that trust follows from changes, so that a
/// user's verified state, which takes a signature check, is checked once
/// for each.
generation: u64 = 1,
/// Each user's verified state, and the generation it was found at.
verified_cache: std.hash_map.String(Cached) = .empty,
verifications: std.ArrayList(*Verification) = .empty,
outbox: Verification.Outbox = .{},
/// The trust events of the sync being filed, for after it commits.
inbox: std.ArrayList(Incoming) = .empty,
inbox_bytes: std.ArrayList(u8) = .empty,
/// The cross-signing keys of the `/keys/query` answer being read.
pending: std.ArrayList(Pending) = .empty,
/// The devices of the `/keys/query` answer being read, which its user's
/// self-signing key may have signed.
query_devices: std.ArrayList(QueryDevice) = .empty,
/// The changes of identities since the latest sync reported them, and
/// those it reported, with their user ids.
notices: std.ArrayList(Changes.IdentityChange) = .empty,
notice_bytes: std.ArrayList(u8) = .empty,
reported: std.ArrayList(Changes.IdentityChange) = .empty,
reported_bytes: std.ArrayList(u8) = .empty,
/// The users whose keys a sync named as changed, with a digest of their
/// trust before, which `noteTrustChanges` compares once their keys come.
watched: std.ArrayList(Watched) = .empty,
key_backup: KeyBackup = .{},
/// Whether a room key came since the backup last took the new ones.
has_new_sessions: bool = false,
/// Counts the changes to what decides the trust of the user's own
/// devices: their list, the user's identity, the private keys, and the
/// verifications of the user's devices. The client asks the user's
/// verified devices for the keys it lacks again when it moved.
own_generation: u32 = 0,
/// Added to the clock that the flows' timeouts read, so that a test can
/// let a flow run out.
now_offset_ms: i64 = 0,
/// The clock as the sync being filed began, which tells the age of the
/// events of its rooms; the client sets it at each sync.
sync_now_ms: i64 = 0,

const Cached = struct { generation: u64, is_verified: bool };
const Watched = struct { user_id: []u8, digest: u64 };

/// The backup the device uploads room keys to.
pub const KeyBackup = struct {
    is_loaded: bool = false,
    version: ?[]u8 = null,
    public_key: ?[32]u8 = null,
    /// The private key, when this device holds it.
    decryption: ?olm.pk.Decryption = null,
    /// Whether the client checked, in this run, that the server's current
    /// backup is this one and that this user's keys vouch for it, and
    /// what it found.
    is_checked: bool = false,
    is_trusted: bool = false,

    fn clear(b: *KeyBackup, gpa: Allocator) void {
        if (b.version) |v| gpa.free(v);
        if (b.decryption) |*d| d.deinit();
        b.* = .{};
    }
};

/// A trust event of a sync, as the inbox keeps it until the sync commits.
pub const Incoming = struct {
    origin: Origin,
    event_type: Span,
    sender: Span,
    content: Span,
    /// The room and event of an event in a room.
    room_id: Span = .empty,
    event_id: Span = .empty,
    origin_server_ts: i64 = 0,
    /// The identity key of the device that sent an Olm-encrypted event.
    sender_key: [32]u8 = undefined,

    pub const Origin = enum { to_device, room, olm };
};

pub const Span = struct {
    start: u32,
    len: u32,

    pub const empty: Span = .{ .start = 0, .len = 0 };

    pub fn slice(s: Span, bytes: []const u8) []const u8 {
        return bytes[s.start..][0..s.len];
    }
};

/// The cross-signing keys of one user in a `/keys/query` answer, checked,
/// and the devices their self-signing key signed.
const Pending = struct {
    user_id: []const u8,
    master_object: ?[]const u8 = null,
    self_signing_object: ?[]const u8 = null,
    user_signing_object: ?[]const u8 = null,
    master: ?[32]u8 = null,
    self_signing: ?[32]u8 = null,
    user_signing: ?[32]u8 = null,
    devices: std.ArrayList(cross_signing.SignedDevice) = .empty,
    has_broken_chain: bool = false,
};

/// A device of a `/keys/query` answer, kept until the answer's
/// cross-signing keys are read too, as `std.crypto.sign.Ed25519`'s
/// `BatchElement` keeps a signed message until `verifyBatch` checks it.
const QueryDevice = struct {
    user_id: []const u8,
    device_id: []const u8,
    ed25519: [32]u8,
    /// The device's keys as the answer carries them, with their
    /// signatures.
    object: []const u8,
};

/// What reading what trust keeps in the store can fail with.
pub const ReadError = Store.Error || Identity.ParseError || error{BadStore};

pub const DeviceTrust = enum {
    unverified,
    /// Its user's self-signing key signed it, and the user is not
    /// verified.
    cross_signed,
    verified,
    /// The device is not among its user's devices that the client knows:
    /// one that signed out since, or one it never saw.
    unknown,
};

pub const UserTrust = enum {
    /// The user has no cross-signing identity that the device knows.
    unknown,
    unverified,
    verified,
    /// The user's master key is not the one the device pinned: a change
    /// to report, which trusts nothing until accepted.
    changed,
};

pub fn deinit(t: *Trust, gpa: Allocator) void {
    t.private.deinit();
    t.clearIdentities(gpa);
    t.identities.deinit(gpa);
    t.verified_cache.deinit(gpa);
    for (t.verifications.items) |v| v.deinit();
    t.verifications.deinit(gpa);
    t.outbox.deinit(gpa);
    std.crypto.secureZero(u8, t.inbox_bytes.allocatedSlice());
    t.inbox.deinit(gpa);
    t.inbox_bytes.deinit(gpa);
    t.pending.deinit(gpa);
    t.query_devices.deinit(gpa);
    t.notices.deinit(gpa);
    t.notice_bytes.deinit(gpa);
    t.reported.deinit(gpa);
    t.reported_bytes.deinit(gpa);
    t.clearWatched(gpa);
    t.watched.deinit(gpa);
    t.key_backup.clear(gpa);
    t.* = undefined;
}

fn clearIdentities(t: *Trust, gpa: Allocator) void {
    var it = t.identities.iterator();
    while (it.next()) |entry| {
        if (entry.value_ptr.*) |identity| {
            identity.deinit(gpa);
            gpa.destroy(identity);
        }
        gpa.free(entry.key_ptr.*);
    }
    t.identities.clearRetainingCapacity();
    var cache = t.verified_cache.keyIterator();
    while (cache.next()) |k| gpa.free(k.*);
    t.verified_cache.clearRetainingCapacity();
    t.generation += 1;
    t.own_generation +%= 1;
}

/// Forgets what the store may no longer have after a rollback: the
/// identities and keys read, which come back from the store, and the
/// trust events of the sync that rolled back, which come again. The flows
/// stay, since the store keeps none of them.
pub fn forget(t: *Trust, gpa: Allocator) void {
    t.private.deinit();
    t.is_private_loaded = false;
    t.clearIdentities(gpa);
    std.crypto.secureZero(u8, t.inbox_bytes.allocatedSlice());
    t.inbox.clearRetainingCapacity();
    t.inbox_bytes.clearRetainingCapacity();
    t.pending.clearRetainingCapacity();
    t.query_devices.clearRetainingCapacity();
    t.notices.clearRetainingCapacity();
    t.notice_bytes.clearRetainingCapacity();
    t.clearWatched(gpa);
    t.key_backup.clear(gpa);
}

/// Whether anything waits for the client after a sync: trust events, what
/// the flows wrote, flows that may time out, or room keys for the backup.
pub fn hasWork(t: *const Trust) bool {
    return t.inbox.items.len != 0 or t.outbox.items.items.len != 0 or t.verifications.items.len != 0 or t.has_new_sessions;
}

pub fn nowMs(m: *const Machine) i64 {
    return Io.Clock.real.now(m.io).toMilliseconds() + m.trust.now_offset_ms;
}

// The store.

fn identityKey(buffer: *std.ArrayList(u8), gpa: Allocator, prefix: []const u8, user_id: []const u8) Allocator.Error![]const u8 {
    buffer.clearRetainingCapacity();
    try buffer.appendSlice(gpa, prefix);
    try buffer.appendSlice(gpa, user_id);
    return buffer.items;
}

/// Seals `bytes` with the pickle key, as libolm seals a pickle, into base64.
fn seal(comptime n: usize, pickle_key: []const u8, bytes: *const [n]u8) [olm.pickle.encodedLength(n)]u8 {
    var buffer: [olm.pickle.encodedLength(n)]u8 = undefined;
    @memcpy(buffer[olm.pickle.rawOffset(n)..][0..n], bytes);
    _ = olm.pickle.seal(pickle_key, &buffer, n);
    return buffer;
}

fn open(comptime n: usize, pickle_key: []const u8, sealed: []u8) error{BadStore}![n]u8 {
    const raw = olm.pickle.open(pickle_key, sealed, .strict) catch return error.BadStore;
    defer std.crypto.secureZero(u8, raw);
    if (raw.len != n) return error.BadStore;
    return raw[0..n].*;
}

fn privateKeyName(usage: Usage) []const u8 {
    return switch (usage) {
        inline else => |u| "cross_signing:" ++ @tagName(u),
    };
}

/// The user's private cross-signing keys that the store holds.
pub fn privateKeys(m: *Machine, store: *Store) !*const cross_signing.PrivateKeys {
    const t = &m.trust;
    if (t.is_private_loaded) return &t.private;
    for (std.enums.values(Usage)) |u| {
        const sealed = (try store.getValue(m.gpa, privateKeyName(u))) orelse continue;
        defer m.gpa.free(sealed);
        var seed = try open(cross_signing.seed_length, m.pickle_key, sealed);
        defer std.crypto.secureZero(u8, &seed);
        t.private.set(u, .fromSeed(seed));
    }
    t.is_private_loaded = true;
    return &t.private;
}

/// Keeps `signing` as the private key for `usage`, in the store and in
/// memory.
pub fn savePrivateKey(m: *Machine, store: *Store, usage: Usage, signing: olm.pk.Signing) !void {
    _ = try privateKeys(m, store);
    const sealed = seal(cross_signing.seed_length, m.pickle_key, &signing.key_pair.seed.?);
    try store.putValue(privateKeyName(usage), &sealed);
    m.trust.private.set(usage, signing);
    m.trust.generation += 1;
    m.trust.own_generation +%= 1;
}

fn deletePrivateKeys(m: *Machine, store: *Store) !void {
    for (std.enums.values(Usage)) |u| try store.deleteValue(privateKeyName(u));
    m.trust.private.deinit();
    m.trust.is_private_loaded = true;
    m.trust.generation += 1;
    m.trust.own_generation +%= 1;
}

/// The identity of `user_id`, from memory or the store, or null when the
/// device knows none.
pub fn getIdentity(m: *Machine, store: *Store, user_id: []const u8) !?*Identity {
    const gpa = m.gpa;
    const t = &m.trust;
    if (t.identities.get(user_id)) |entry| return entry;
    try t.identities.ensureUnusedCapacity(gpa, 1);
    var key: std.ArrayList(u8) = .empty;
    defer key.deinit(gpa);
    const text = (try store.getValue(gpa, try identityKey(&key, gpa, "identity:", user_id))) orelse {
        t.identities.putAssumeCapacity(try gpa.dupe(u8, user_id), null);
        return null;
    };
    defer gpa.free(text);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const identity = try gpa.create(Identity);
    errdefer gpa.destroy(identity);
    identity.* = try Identity.parse(gpa, text, arena.allocator());
    errdefer identity.deinit(gpa);
    t.identities.putAssumeCapacity(try gpa.dupe(u8, user_id), identity);
    return identity;
}

/// Keeps `identity` as `user_id`'s, in the store and in memory.
fn putIdentity(m: *Machine, store: *Store, user_id: []const u8, identity: *Identity) !void {
    const gpa = m.gpa;
    const t = &m.trust;
    var text: Writer.Allocating = .init(gpa);
    defer text.deinit();
    identity.write(&text.writer) catch return error.OutOfMemory;
    var key: std.ArrayList(u8) = .empty;
    defer key.deinit(gpa);
    try store.putValue(try identityKey(&key, gpa, "identity:", user_id), text.written());
    try t.identities.ensureUnusedCapacity(gpa, 1);
    const gop = t.identities.getOrPutAssumeCapacity(user_id);
    if (gop.found_existing) {
        if (gop.value_ptr.*) |old| {
            old.deinit(gpa);
            gpa.destroy(old);
        }
    } else gop.key_ptr.* = gpa.dupe(u8, user_id) catch |err| {
        t.identities.removeByPtr(gop.key_ptr);
        return err;
    };
    gop.value_ptr.* = identity;
    t.generation += 1;
    if (std.mem.eql(u8, user_id, m.user_id)) t.own_generation +%= 1;
}

fn addNotice(t: *Trust, gpa: Allocator, user_id: []const u8, kind: Changes.IdentityChange.Kind) Allocator.Error!void {
    const start = t.notice_bytes.items.len;
    try t.notice_bytes.appendSlice(gpa, user_id);
    try t.notices.append(gpa, .{ .user_id = t.notice_bytes.items[start..], .kind = kind });
}

fn hasNotice(t: *const Trust, user_id: []const u8) bool {
    // A user id is read from its offset, as in `reportNotices`.
    var offset: usize = 0;
    for (t.notices.items) |n| {
        if (std.mem.eql(u8, t.notice_bytes.items[offset..][0..n.user_id.len], user_id)) return true;
        offset += n.user_id.len;
    }
    return false;
}

/// Notes how the trust of `user_id` and of each of the user's devices
/// reads now, before the client asks for the user's keys again, so that
/// `noteTrustChanges` can tell whether the answer changed it. The caller
/// notes a user once: `Machine.markChanged` notes only a user whose list
/// was current, and puts it out of date.
pub fn watchTrust(m: *Machine, store: *Store, user_id: []const u8) !void {
    const gpa = m.gpa;
    const t = &m.trust;
    const digest = try trustDigest(m, store, user_id);
    try t.watched.ensureUnusedCapacity(gpa, 1);
    t.watched.appendAssumeCapacity(.{ .user_id = try gpa.dupe(u8, user_id), .digest = digest });
}

/// Notes a change for each watched user whose trust, or a device's, reads
/// otherwise than when `watchTrust` saw it, unless a change of identity
/// names the user already, and stops watching them all.
pub fn noteTrustChanges(m: *Machine, store: *Store) !void {
    const gpa = m.gpa;
    const t = &m.trust;
    defer t.clearWatched(gpa);
    for (t.watched.items) |w| {
        if (try trustDigest(m, store, w.user_id) == w.digest) continue;
        if (t.hasNotice(w.user_id)) continue;
        try t.addNotice(gpa, w.user_id, .trust_changed);
    }
}

fn clearWatched(t: *Trust, gpa: Allocator) void {
    for (t.watched.items) |w| gpa.free(w.user_id);
    t.watched.clearRetainingCapacity();
}

/// A number that changes when the trust of `user_id`, or of one of the
/// user's devices, reads otherwise, or a device comes or goes. Each device
/// adds its own hash, so that their order does not count.
fn trustDigest(m: *Machine, store: *Store, user_id: []const u8) !u64 {
    const Hash = std.hash.Wyhash;
    const user_trust = try userTrust(m, store, user_id);
    var digest = Hash.hash(@backingInt(user_trust), user_id);
    const user = try m.getUser(store, user_id);
    for (user.devices.items) |d| {
        digest +%= Hash.hash(@backingInt(try deviceTrust(m, store, user_id, d.device_id)), d.device_id);
    }
    if (std.mem.eql(u8, user_id, m.user_id)) {
        digest +%= Hash.hash(@backingInt(try deviceTrust(m, store, user_id, m.device_id)), m.device_id);
    }
    return digest;
}

/// Moves the changes of identities noted since the latest sync into the
/// list that `changes` shows until the next one.
pub fn reportNotices(t: *Trust, changes: *Changes) void {
    std.mem.swap(std.ArrayList(Changes.IdentityChange), &t.notices, &t.reported);
    std.mem.swap(std.ArrayList(u8), &t.notice_bytes, &t.reported_bytes);
    // The user ids moved with their bytes; each slice is rebuilt from its
    // offset, since a list may have grown and moved after it was noted.
    var offset: usize = 0;
    for (t.reported.items) |*n| {
        n.user_id = t.reported_bytes.items[offset..][0..n.user_id.len];
        offset += n.user_id.len;
    }
    t.notices.clearRetainingCapacity();
    t.notice_bytes.clearRetainingCapacity();
    changes.identities = t.reported.items;
}

// `/keys/query`.

/// Starts reading a `/keys/query` answer in the machine's one pass over
/// it: `readQuerySection` takes its cross-signing keys and `noteDevice`
/// its devices, in whichever order the server wrote them, and
/// `finishQuery` then checks every chain. What they keep points into the
/// answer and the machine's arena, which outlive `finishQuery`.
pub fn beginQuery(t: *Trust) void {
    t.pending.clearRetainingCapacity();
    t.query_devices.clearRetainingCapacity();
}

/// The usage of the cross-signing keys that the section `key` of a
/// `/keys/query` answer holds, or null for another section.
pub fn querySection(key: []const u8) ?Usage {
    inline for (comptime std.enums.values(Usage)) |u| {
        if (std.mem.eql(u8, key, comptime u.section(.query))) return u;
    }
    return null;
}

/// Reads the section of a `/keys/query` answer, at `r`, that holds the
/// cross-signing keys of `usage`, each user's object as it came.
pub fn readQuerySection(m: *Machine, usage: Usage, r: *json.Reader) !void {
    const t = &m.trust;
    if (try r.peek() != .object_begin) return r.skip();
    try r.beginObject();
    while (try r.nextKey()) |user_id| {
        const object = try r.raw();
        const p = try t.pendingFor(m.gpa, user_id);
        switch (usage) {
            .master => p.master_object = object,
            .self_signing => p.self_signing_object = object,
            .user_signing => p.user_signing_object = object,
        }
    }
}

/// The pending keys of `user_id`. The list keeps its capacity between
/// answers; what each entry points at lives in the answer's arena.
fn pendingFor(t: *Trust, gpa: Allocator, user_id: []const u8) Allocator.Error!*Pending {
    for (t.pending.items) |*p| if (std.mem.eql(u8, p.user_id, user_id)) return p;
    try t.pending.append(gpa, .{ .user_id = user_id });
    return &t.pending.items[t.pending.items.len - 1];
}

/// The key of `object` for `usage` when the master key signed it; a key
/// whose signature fails breaks the chain.
fn checkSubkey(m: *Machine, p: *Pending, object: ?[]const u8, usage: Usage, arena: Allocator) !?[32]u8 {
    const o = object orelse return null;
    const key = cross_signing.readKey(o, p.user_id, usage, arena) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            p.has_broken_chain = true;
            return null;
        },
    };
    if (!try cross_signing.isSignedBy(&m.valid_signatures, m.gpa, o, p.user_id, p.master.?, arena, &m.scratch)) {
        log.warn("the {t} key of {s} carries no valid signature of the master key", .{ usage, p.user_id });
        p.has_broken_chain = true;
        return null;
    }
    return key;
}

/// Keeps the device `device_id` of `user_id`, whose keys `object`
/// carries and checked with their own signature, for `finishQuery` to
/// check against its user's self-signing key.
pub fn noteDevice(m: *Machine, user_id: []const u8, device_id: []const u8, ed25519: [32]u8, object: []const u8) Allocator.Error!void {
    try m.trust.query_devices.append(m.gpa, .{ .user_id = user_id, .device_id = device_id, .ed25519 = ed25519, .object = object });
}

/// Checks the chain from each master key that the answer carried to its
/// self-signing and user-signing keys.
fn checkKeys(m: *Machine, arena: Allocator) !void {
    for (m.trust.pending.items) |*p| {
        const master_object = p.master_object orelse continue;
        p.master = cross_signing.readKey(master_object, p.user_id, .master, arena) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                log.warn("the master key of {s} does not read: {t}", .{ p.user_id, err });
                continue;
            },
        };
        p.self_signing = try checkSubkey(m, p, p.self_signing_object, .self_signing, arena);
        p.user_signing = try checkSubkey(m, p, p.user_signing_object, .user_signing, arena);
    }
}

/// Checks whether the self-signing key of `d`'s user signed it. A
/// signature of that key that fails breaks the chain.
fn checkDevice(m: *Machine, d: QueryDevice, arena: Allocator) !void {
    const p = for (m.trust.pending.items) |*p| {
        if (std.mem.eql(u8, p.user_id, d.user_id)) break p;
    } else return;
    const ssk = p.self_signing orelse return;
    var name_buffer: [8 + 43]u8 = undefined;
    const key_name = cross_signing.keyName(&name_buffer, ssk);
    if ((try json.findString(d.object, &.{ "signatures", d.user_id, key_name }, arena)) == null) return;
    if (!try cross_signing.isSignedBy(&m.valid_signatures, m.gpa, d.object, d.user_id, ssk, arena, &m.scratch)) {
        log.warn("device {s} of {s} carries a bad signature of the self-signing key", .{ d.device_id, d.user_id });
        p.has_broken_chain = true;
        return;
    }
    try p.devices.append(arena, .{ .device_id = try arena.dupe(u8, d.device_id), .ed25519 = d.ed25519 });
}

/// Checks the chains of the keys and devices that `readQuerySection` and
/// `noteDevice` kept, keeps the identities, and notes each change of a
/// master key and each broken chain. Of an answer without cross-signing
/// keys, only the list of its devices is cleared here.
pub fn finishQuery(m: *Machine, store: *Store, arena: Allocator) !void {
    const gpa = m.gpa;
    const t = &m.trust;
    defer {
        t.pending.clearRetainingCapacity();
        t.query_devices.clearRetainingCapacity();
    }
    if (t.pending.items.len == 0) return;
    try checkKeys(m, arena);
    for (t.query_devices.items) |d| try checkDevice(m, d, arena);
    for (t.pending.items) |*p| {
        const master = p.master orelse continue;
        const old = try getIdentity(m, store, p.user_id);
        const is_own = std.mem.eql(u8, p.user_id, m.user_id);
        var pinned = if (old) |o| o.pinned else master;
        if (is_own) {
            // A master key this device holds the private half of is its
            // own; one it does not hold means another device reset
            // cross-signing, and the private keys it holds are stale.
            const private = try privateKeys(m, store);
            if (private.publicKey(.master)) |own| {
                if (std.mem.eql(u8, &own, &master)) {
                    pinned = master;
                } else {
                    log.warn("the user's master key changed on another device; the private keys here no longer fit", .{});
                    try deletePrivateKeys(m, store);
                }
            }
        }
        const identity = try gpa.create(Identity);
        errdefer gpa.destroy(identity);
        identity.* = .{
            .master = master,
            .self_signing = p.self_signing,
            .user_signing = p.user_signing,
            .master_object = try gpa.dupe(u8, p.master_object.?),
            .pinned = pinned,
            .has_broken_chain = p.has_broken_chain,
        };
        errdefer identity.deinit(gpa);
        for (p.devices.items) |d| {
            try identity.devices.ensureUnusedCapacity(gpa, 1);
            identity.devices.appendAssumeCapacity(.{ .device_id = try gpa.dupe(u8, d.device_id), .ed25519 = d.ed25519 });
        }
        const was_changed = if (old) |o| !std.mem.eql(u8, &o.master, &master) else false;
        const was_broken = if (old) |o| o.has_broken_chain else false;
        try putIdentity(m, store, p.user_id, identity);
        if (was_changed and identity.isChanged()) try t.addNotice(gpa, p.user_id, .master_key_changed);
        if (identity.has_broken_chain and (!was_broken or was_changed)) try t.addNotice(gpa, p.user_id, .broken_chain);
    }
}

// Trust.

/// The trust of the device `device_id` of `user_id`, as the devices and
/// identities the device knows now say. This device counts as any other:
/// it is verified once its user's self-signing key signed it and the
/// user's identity is verified.
pub fn deviceTrust(m: *Machine, store: *Store, user_id: []const u8, device_id: []const u8) !DeviceTrust {
    const is_this = std.mem.eql(u8, user_id, m.user_id) and std.mem.eql(u8, device_id, m.device_id);
    const ed25519 = if (is_this) m.account.?.identityKeys().ed25519 else key: {
        const user = try m.getUser(store, user_id);
        for (user.devices.items) |d| if (std.mem.eql(u8, d.device_id, device_id)) break :key d.ed25519;
        return .unknown;
    };
    if (!is_this and try isDeviceVerifiedHere(m, store, user_id, device_id, ed25519)) return .verified;
    const identity = (try getIdentity(m, store, user_id)) orelse return .unverified;
    if (identity.isChanged()) return .unverified;
    const signed = identity.signedDevice(device_id) orelse return .unverified;
    if (!std.mem.eql(u8, &signed, &ed25519)) return .unverified;
    return if (try isUserVerified(m, store, user_id, identity)) .verified else .cross_signed;
}

pub fn userTrust(m: *Machine, store: *Store, user_id: []const u8) !UserTrust {
    const identity = (try getIdentity(m, store, user_id)) orelse return .unknown;
    if (identity.isChanged()) return .changed;
    return if (try isUserVerified(m, store, user_id, identity)) .verified else .unverified;
}

fn deviceTrustKey(buffer: *std.ArrayList(u8), gpa: Allocator, user_id: []const u8, device_id: []const u8) Allocator.Error![]const u8 {
    buffer.clearRetainingCapacity();
    try buffer.appendSlice(gpa, "trust:device:");
    try buffer.appendSlice(gpa, user_id);
    try buffer.append(gpa, 0x1f);
    try buffer.appendSlice(gpa, device_id);
    return buffer.items;
}

fn isDeviceVerifiedHere(m: *Machine, store: *Store, user_id: []const u8, device_id: []const u8, ed25519: [32]u8) !bool {
    const gpa = m.gpa;
    var key: std.ArrayList(u8) = .empty;
    defer key.deinit(gpa);
    const value = (try store.getValue(gpa, try deviceTrustKey(&key, gpa, user_id, device_id))) orelse return false;
    defer gpa.free(value);
    return std.mem.eql(u8, value, &canonical_json.encodeKey(ed25519));
}

/// Records that this device verified the device `device_id` of `user_id`
/// with the key `ed25519`.
pub fn markDeviceVerified(m: *Machine, store: *Store, user_id: []const u8, device_id: []const u8, ed25519: [32]u8) !void {
    const gpa = m.gpa;
    var key: std.ArrayList(u8) = .empty;
    defer key.deinit(gpa);
    try store.putValue(try deviceTrustKey(&key, gpa, user_id, device_id), &canonical_json.encodeKey(ed25519));
    m.trust.generation += 1;
    if (std.mem.eql(u8, user_id, m.user_id)) m.trust.own_generation +%= 1;
}

/// Records that this device verified `user_id`'s master key `master`.
pub fn markMasterVerified(m: *Machine, store: *Store, user_id: []const u8, master: [32]u8) !void {
    const gpa = m.gpa;
    var key: std.ArrayList(u8) = .empty;
    defer key.deinit(gpa);
    try store.putValue(try identityKey(&key, gpa, "trust:master:", user_id), &canonical_json.encodeKey(master));
    m.trust.generation += 1;
    if (std.mem.eql(u8, user_id, m.user_id)) m.trust.own_generation +%= 1;
}

/// Pins the master key `user_id` has now, accepting its change.
pub fn acceptIdentity(m: *Machine, store: *Store, user_id: []const u8) !void {
    const identity = (try getIdentity(m, store, user_id)) orelse return;
    identity.pinned = identity.master;
    var text: Writer.Allocating = .init(m.gpa);
    defer text.deinit();
    identity.write(&text.writer) catch return error.OutOfMemory;
    var key: std.ArrayList(u8) = .empty;
    defer key.deinit(m.gpa);
    try store.putValue(try identityKey(&key, m.gpa, "identity:", user_id), text.written());
    m.trust.generation += 1;
}

/// Whether `user_id`, whose identity is `identity`, is verified, checked
/// once for each change of what it follows from.
pub fn isUserVerified(m: *Machine, store: *Store, user_id: []const u8, identity: *const Identity) ReadError!bool {
    const gpa = m.gpa;
    const t = &m.trust;
    if (identity.isChanged()) return false;
    if (t.verified_cache.get(user_id)) |c| if (c.generation == t.generation) return c.is_verified;
    const is_verified = try checkUserVerified(m, store, user_id, identity);
    try t.verified_cache.ensureUnusedCapacity(gpa, 1);
    const gop = t.verified_cache.getOrPutAssumeCapacity(user_id);
    if (!gop.found_existing) gop.key_ptr.* = gpa.dupe(u8, user_id) catch |err| {
        t.verified_cache.removeByPtr(gop.key_ptr);
        return err;
    };
    gop.value_ptr.* = .{ .generation = t.generation, .is_verified = is_verified };
    return is_verified;
}

fn checkUserVerified(m: *Machine, store: *Store, user_id: []const u8, identity: *const Identity) ReadError!bool {
    const gpa = m.gpa;
    var key: std.ArrayList(u8) = .empty;
    defer key.deinit(gpa);
    if (try store.getValue(gpa, try identityKey(&key, gpa, "trust:master:", user_id))) |value| {
        defer gpa.free(value);
        if (std.mem.eql(u8, value, &canonical_json.encodeKey(identity.master))) return true;
    }
    if (std.mem.eql(u8, user_id, m.user_id)) {
        const private = try privateKeys(m, store);
        const own = private.publicKey(.master) orelse return false;
        return std.mem.eql(u8, &own, &identity.master);
    }
    const own = (try getIdentity(m, store, m.user_id)) orelse return false;
    if (!try isUserVerified(m, store, m.user_id, own)) return false;
    const usk = own.user_signing orelse return false;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    return cross_signing.isSignedBy(&m.valid_signatures, gpa, identity.master_object, m.user_id, usk, arena.allocator(), &m.scratch);
}

/// The master key of this user's identity when it is verified, which a
/// verification then vouches for.
pub fn verifiedOwnMaster(m: *Machine, store: *Store) !?[32]u8 {
    const own = (try getIdentity(m, store, m.user_id)) orelse return null;
    if (!try isUserVerified(m, store, m.user_id, own)) return null;
    return own.master;
}

// The inbox.

fn addBytes(t: *Trust, gpa: Allocator, s: []const u8) Allocator.Error!Span {
    const start = t.inbox_bytes.items.len;
    try t.inbox_bytes.appendSlice(gpa, s);
    return .{ .start = @intCast(start), .len = @intCast(s.len) };
}

/// Whether a to-device event in the clear is one the inbox takes: a step
/// of a verification, or a request for a secret or a room key.
pub fn isTrustToDevice(event_type: []const u8) bool {
    return Verification.Type.parse(event_type) != null or std.mem.eql(u8, event_type, "m.secret.request") or
        std.mem.eql(u8, event_type, "m.room_key_request");
}

/// Keeps a to-device event in the clear for after the sync.
pub fn noteToDevice(m: *Machine, e: Event) !void {
    const gpa = m.gpa;
    const t = &m.trust;
    try t.inbox.ensureUnusedCapacity(gpa, 1);
    t.inbox.appendAssumeCapacity(.{
        .origin = .to_device,
        .event_type = try t.addBytes(gpa, e.type),
        .sender = try t.addBytes(gpa, e.sender),
        .content = try t.addBytes(gpa, e.content),
    });
}

/// Keeps the content of an Olm-encrypted to-device event for after the
/// sync, when it is a step of a verification or a secret.
pub fn noteOlmEvent(m: *Machine, sender: []const u8, sender_key: [32]u8, event_type: []const u8, content: []const u8) !void {
    if (Verification.Type.parse(event_type) == null and !std.mem.eql(u8, event_type, "m.secret.send")) return;
    const gpa = m.gpa;
    const t = &m.trust;
    try t.inbox.ensureUnusedCapacity(gpa, 1);
    t.inbox.appendAssumeCapacity(.{
        .origin = .olm,
        .event_type = try t.addBytes(gpa, event_type),
        .sender = try t.addBytes(gpa, sender),
        .content = try t.addBytes(gpa, content),
        .sender_key = sender_key,
    });
}

/// Whether an event of a room dated `ts` is young enough to move a
/// verification. A flow lives ten minutes at most from its request
/// (`Verification.checkTimeout`), so an older event moves none. Most
/// events of a first sync are older, and the client tests each with this
/// before it calls `noteTimelineEvent`, so that they cost a comparison
/// each.
pub fn isRecent(t: *const Trust, ts: i64) bool {
    return t.sync_now_ms - ts <= Verification.request_timeout_ms;
}

/// Keeps a recent event of a room's timeline for after the sync when it
/// may be a step of a verification: one of its types, as it decrypted, or
/// a message that names a request and is fresh enough to be taken.
pub fn noteTimelineEvent(m: *Machine, room_id: []const u8, e: Event, clear: @import("../room/Timeline.zig").Clear) !void {
    const is_decrypted = clear.encryption == .decrypted;
    const event_type = if (is_decrypted) clear.type else e.type;
    if (!std.mem.startsWith(u8, event_type, "m.")) return;
    const content = if (is_decrypted) clear.content else e.content;
    if (!std.mem.startsWith(u8, event_type, Verification.Type.prefix)) {
        if (!std.mem.eql(u8, event_type, "m.room.message")) return;
        if (!isFreshRequest(e.origin_server_ts, m.trust.sync_now_ms)) return;
        if (std.mem.find(u8, content, "m.key.verification.request") == null) return;
    }
    try noteRoomEvent(m, room_id, e, event_type, content);
}

/// Keeps a step of a verification in a room for after the sync.
pub fn noteRoomEvent(m: *Machine, room_id: []const u8, e: Event, event_type: []const u8, content: []const u8) !void {
    // A flow in a room runs between two users, so this user's own steps
    // come back from the server and are not news.
    if (std.mem.eql(u8, e.sender, m.user_id)) return;
    const gpa = m.gpa;
    const t = &m.trust;
    try t.inbox.ensureUnusedCapacity(gpa, 1);
    t.inbox.appendAssumeCapacity(.{
        .origin = .room,
        .event_type = try t.addBytes(gpa, event_type),
        .sender = try t.addBytes(gpa, e.sender),
        .content = try t.addBytes(gpa, content),
        .room_id = try t.addBytes(gpa, room_id),
        .event_id = try t.addBytes(gpa, e.id),
        .origin_server_ts = e.origin_server_ts,
    });
}

pub fn clearInbox(t: *Trust) void {
    std.crypto.secureZero(u8, t.inbox_bytes.items);
    t.inbox.clearRetainingCapacity();
    t.inbox_bytes.clearRetainingCapacity();
}

// Verifications.

/// The flow with `flow_id` with `other_user`, if any.
pub fn findVerification(t: *const Trust, flow_id: []const u8, other_user: ?[]const u8) ?*Verification {
    var i = t.verifications.items.len;
    while (i > 0) {
        i -= 1;
        const v = t.verifications.items[i];
        if (!std.mem.eql(u8, v.flow_id, flow_id)) continue;
        if (other_user) |u| if (!std.mem.eql(u8, v.other_user, u)) continue;
        return v;
    }
    return null;
}

/// The keys a flow's MACs cover, as the device knows them now.
pub fn keysFor(m: *Machine, store: *Store, v: *const Verification) !Verification.Keys {
    var keys: Verification.Keys = .{
        .our_user = m.user_id,
        .our_device = m.device_id,
        .our_ed25519 = canonical_json.decodeKey(&m.ed25519) catch unreachable,
        .our_master = try verifiedOwnMaster(m, store),
    };
    if (v.other_device) |device_id| {
        const user = try m.getUser(store, v.other_user);
        for (user.devices.items) |d| if (std.mem.eql(u8, d.device_id, device_id)) {
            keys.their_ed25519 = d.ed25519;
        };
    }
    if (try getIdentity(m, store, v.other_user)) |identity| keys.their_master = identity.master;
    return keys;
}

pub const RequestFields = struct {
    from_device: ?[]const u8 = null,
    has_sas: bool = false,
    timestamp: ?i64 = null,
    transaction_id: ?[]const u8 = null,
    to: ?[]const u8 = null,
    msgtype: ?[]const u8 = null,
};

pub fn readRequest(content: []const u8, arena: Allocator) json.Error!RequestFields {
    var f: RequestFields = .{};
    var nesting: json.Nesting = .{};
    var r = nesting.reader(content, arena);
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "from_device")) {
            f.from_device = try r.optionalString();
        } else if (std.mem.eql(u8, key, "transaction_id")) {
            f.transaction_id = try r.optionalString();
        } else if (std.mem.eql(u8, key, "to")) {
            f.to = try r.optionalString();
        } else if (std.mem.eql(u8, key, "msgtype")) {
            f.msgtype = try r.optionalString();
        } else if (std.mem.eql(u8, key, "timestamp")) {
            f.timestamp = try r.optionalInt(i64);
        } else if (std.mem.eql(u8, key, "methods") and try r.peek() == .array_begin) {
            try r.beginArray();
            while (try r.hasNextItem()) {
                const s = (try r.optionalString()) orelse continue;
                if (std.mem.eql(u8, s, Verification.method)) f.has_sas = true;
            }
        } else try r.skip();
    }
    return f;
}

/// Whether a request sent at `ts` may still be taken at `now`: no more
/// than ten minutes old and five ahead, as matrix-rust-sdk takes one.
pub fn isFreshRequest(ts: i64, now: i64) bool {
    return now - ts <= Verification.request_timeout_ms and ts - now <= 5 * 60 * 1000;
}

/// Takes a request that came, from `sender`'s device: a new flow in state
/// `requested`, unless it is stale, from this device, for another user, or
/// already known.
pub fn receiveRequest(m: *Machine, flow_id: []const u8, room_id: ?[]const u8, sender: []const u8, fields: RequestFields, ts: i64) !?*Verification {
    const t = &m.trust;
    const now = nowMs(m);
    const from_device = fields.from_device orelse return null;
    if (!isFreshRequest(ts, now)) {
        log.info("ignored a verification request from {s} sent at {d}", .{ sender, ts });
        return null;
    }
    if (std.mem.eql(u8, sender, m.user_id) and std.mem.eql(u8, from_device, m.device_id)) return null;
    if (room_id != null and !std.mem.eql(u8, fields.to orelse "", m.user_id)) return null;
    if (t.findVerification(flow_id, sender) != null) return null;
    try t.verifications.ensureUnusedCapacity(m.gpa, 1);
    const v = try Verification.init(m.gpa, m.io, .{
        .flow_id = flow_id,
        .room_id = room_id,
        .other_user = sender,
        .other_device = from_device,
        .we_requested = false,
        .now_ms = now,
    });
    // A request that offers no SAS cannot go on.
    if (!fields.has_sas) try v.cancel(&t.outbox, .unknown_method);
    t.verifications.appendAssumeCapacity(v);
    return v;
}

/// Starts a flow that this device asks for.
pub fn addRequest(m: *Machine, flow_id: []const u8, room_id: ?[]const u8, other_user: []const u8, other_device: ?[]const u8) !*Verification {
    const t = &m.trust;
    try t.verifications.ensureUnusedCapacity(m.gpa, 1);
    const v = try Verification.init(m.gpa, m.io, .{
        .flow_id = flow_id,
        .room_id = room_id,
        .other_user = other_user,
        .other_device = other_device,
        .we_requested = true,
        .is_broadcast = other_device == null and room_id == null,
        .now_ms = nowMs(m),
    });
    t.verifications.appendAssumeCapacity(v);
    return v;
}

/// The flow id a step of a flow names: its `transaction_id`, or for one in
/// a room the event its `m.relates_to` references.
pub fn flowIdOf(content: []const u8, is_room: bool, arena: Allocator) json.Error!?[]const u8 {
    if (is_room) return json.findString(content, &.{ "m.relates_to", "event_id" }, arena);
    return json.findString(content, &.{"transaction_id"}, arena);
}

/// Tells the user's other devices that one of them took a request this
/// device sent to them all, with `m.accepted`.
pub fn cancelOthers(m: *Machine, store: *Store, v: *const Verification) !void {
    const gpa = m.gpa;
    const t = &m.trust;
    const user = try m.getUser(store, m.user_id);
    for (user.devices.items) |d| {
        if (std.mem.eql(u8, d.device_id, v.other_device orelse "")) continue;
        var content: Writer.Allocating = .init(gpa);
        defer content.deinit();
        content.writer.print("{{\"code\":\"m.accepted\",\"reason\":\"Another device accepted the request.\",\"transaction_id\":", .{}) catch return error.OutOfMemory;
        json.writeString(&content.writer, v.flow_id) catch return error.OutOfMemory;
        content.writer.writeByte('}') catch return error.OutOfMemory;
        try t.outbox.items.ensureUnusedCapacity(gpa, 1);
        t.outbox.items.appendAssumeCapacity(.{
            .event_type = .cancel,
            .room_id = null,
            .user_id = try t.outbox.add(gpa, m.user_id),
            .device_id = try t.outbox.add(gpa, d.device_id),
            .content = try t.outbox.add(gpa, content.written()),
        });
    }
}

// Secrets.

/// The secrets a verified device of this user may ask this one for, and
/// this device for them: the private cross-signing keys and the backup's
/// private key, each in unpadded base64.
pub fn secretFor(m: *Machine, store: *Store, name: []const u8, out: *[64]u8) !?[]const u8 {
    if (Usage.fromSecretName(name)) |usage| {
        const private = try privateKeys(m, store);
        var seed = private.seed(usage) orelse return null;
        defer std.crypto.secureZero(u8, &seed);
        return olm.base64.encode(out, &seed);
    }
    if (std.mem.eql(u8, name, backup.secret_name)) {
        const b = try loadBackup(m, store);
        const d = b.decryption orelse return null;
        return olm.base64.encode(out, &d.key_pair.secret_key);
    }
    return null;
}

pub const ImportError = error{
    /// The secret is not base64 of a key.
    BadSecret,
    /// The key is not the one the user's identity or backup names.
    WrongSecret,
};

/// Takes the secret called `name`, from secret storage or another device:
/// a private key whose public half must be the one this user's identity
/// or backup names. Returns whether it took it.
pub fn importSecret(m: *Machine, store: *Store, name: []const u8, secret: []const u8) !bool {
    var raw: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw);
    const decoded = canonical_json.decodeBase64(&raw, secret) catch return error.BadSecret;
    if (decoded.len != raw.len) return error.BadSecret;
    if (Usage.fromSecretName(name)) |usage| {
        var signing: olm.pk.Signing = .fromSeed(raw);
        defer signing.deinit();
        const own = (try getIdentity(m, store, m.user_id)) orelse return error.WrongSecret;
        const expected = switch (usage) {
            .master => own.master,
            .self_signing => own.self_signing orelse return error.WrongSecret,
            .user_signing => own.user_signing orelse return error.WrongSecret,
        };
        if (!std.mem.eql(u8, &signing.publicKey(), &expected)) return error.WrongSecret;
        try savePrivateKey(m, store, usage, signing);
        return true;
    }
    if (std.mem.eql(u8, name, backup.secret_name)) {
        var decryption: olm.pk.Decryption = .fromSecretKey(raw);
        errdefer decryption.deinit();
        const b = try loadBackup(m, store);
        if (b.public_key) |public| {
            if (!std.mem.eql(u8, &public, &decryption.key_pair.public_key)) return error.WrongSecret;
        }
        try saveBackupKey(m, store, decryption);
        return true;
    }
    return false;
}

// The backup.

/// The backup this device uses, from memory or the store.
pub fn loadBackup(m: *Machine, store: *Store) !*KeyBackup {
    const gpa = m.gpa;
    const b = &m.trust.key_backup;
    if (b.is_loaded) return b;
    b.* = .{ .is_loaded = true };
    if (try store.getValue(gpa, "key_backup")) |text| {
        defer gpa.free(text);
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const version = (try json.findString(text, &.{"version"}, arena.allocator())) orelse return error.BadStore;
        const public = (try json.findString(text, &.{"public_key"}, arena.allocator())) orelse return error.BadStore;
        b.public_key = canonical_json.decodeKey(public) catch return error.BadStore;
        b.version = try gpa.dupe(u8, version);
    }
    if (try store.getValue(gpa, "key_backup_secret")) |sealed| {
        defer gpa.free(sealed);
        var secret = try open(32, m.pickle_key, sealed);
        defer std.crypto.secureZero(u8, &secret);
        b.decryption = .fromSecretKey(secret);
    }
    return b;
}

/// Uses the backup `version` to `public_key` from now on, forgetting
/// which room keys went to the one before.
pub fn setBackup(m: *Machine, store: *Store, version: []const u8, public_key: [32]u8) !void {
    const gpa = m.gpa;
    const b = try loadBackup(m, store);
    var text: Writer.Allocating = .init(gpa);
    defer text.deinit();
    text.writer.writeAll("{\"public_key\":\"") catch return error.OutOfMemory;
    text.writer.writeAll(&canonical_json.encodeKey(public_key)) catch return error.OutOfMemory;
    text.writer.writeAll("\",\"version\":") catch return error.OutOfMemory;
    json.writeString(&text.writer, version) catch return error.OutOfMemory;
    text.writer.writeByte('}') catch return error.OutOfMemory;
    const same = if (b.version) |v| std.mem.eql(u8, v, version) else false;
    if (!same) try store.deleteEveryBackedUp();
    try store.putValue("key_backup", text.written());
    const copy = try gpa.dupe(u8, version);
    if (b.version) |v| gpa.free(v);
    b.version = copy;
    b.public_key = public_key;
    if (b.decryption) |*d| if (!std.mem.eql(u8, &d.key_pair.public_key, &public_key)) {
        d.deinit();
        b.decryption = null;
        try store.deleteValue("key_backup_secret");
    };
    m.trust.has_new_sessions = true;
}

pub fn saveBackupKey(m: *Machine, store: *Store, decryption: olm.pk.Decryption) !void {
    const b = try loadBackup(m, store);
    const sealed = seal(32, m.pickle_key, &decryption.key_pair.secret_key);
    try store.putValue("key_backup_secret", &sealed);
    if (b.decryption) |*d| d.deinit();
    b.decryption = decryption;
}

/// Notes that the room key `session_id` came, which the backup takes
/// after the sync; one that replaces a copy the backup has goes again.
pub fn noteNewSession(m: *Machine, store: *Store, session_id: *const canonical_json.EncodedKey, is_replacing: bool) !void {
    m.trust.has_new_sessions = true;
    if (is_replacing) try store.deleteBackedUp(session_id);
}

/// Whether the backup's `auth_data` carries a signature that this user's
/// keys vouch for: of its verified master key, or of a verified device of
/// its own, this one among them.
pub fn isBackupTrusted(m: *Machine, store: *Store, auth_data: []const u8) !bool {
    const gpa = m.gpa;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    if (try verifiedOwnMaster(m, store)) |master| {
        if (try cross_signing.isSignedBy(&m.valid_signatures, gpa, auth_data, m.user_id, master, arena, &m.scratch)) return true;
    }
    // The device names of the signatures, each tried against the device.
    var nesting: json.Nesting = .{};
    var r = nesting.reader(auth_data, arena);
    var names: std.ArrayList([]const u8) = .empty;
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (!std.mem.eql(u8, key, "signatures") or try r.peek() != .object_begin) {
            try r.skip();
            continue;
        }
        try r.beginObject();
        while (try r.nextKey()) |user_id| {
            if (!std.mem.eql(u8, user_id, m.user_id) or try r.peek() != .object_begin) {
                try r.skip();
                continue;
            }
            try r.beginObject();
            while (try r.nextKey()) |name| {
                try r.skip();
                try names.append(arena, name);
            }
        }
    }
    const own_key = canonical_json.decodeKey(&m.ed25519) catch unreachable;
    for (names.items) |name| {
        if (!std.mem.startsWith(u8, name, "ed25519:")) continue;
        const device_id = name[8..];
        const key: [32]u8 = if (std.mem.eql(u8, device_id, m.device_id)) own_key else blk: {
            if (try deviceTrust(m, store, m.user_id, device_id) != .verified) continue;
            const user = try m.getUser(store, m.user_id);
            for (user.devices.items) |d| if (std.mem.eql(u8, d.device_id, device_id)) break :blk d.ed25519;
            continue;
        };
        canonical_json.verify(auth_data, m.user_id, name, key, arena, &m.scratch) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
            else => continue,
        };
        return true;
    }
    return false;
}
