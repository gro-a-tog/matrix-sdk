//! The other users' devices in the encrypted benchmark world, with real
//! Olm accounts. Each device uploads signed device keys, one-time keys and
//! a fallback key into the world, as a client would, and the members who
//! write in a room encrypt its events with a Megolm session each. Once the
//! benchmark's own device has uploaded its keys, `shareRoomKeys` sends it
//! every room key over Olm, as the writers' clients would have when they
//! first wrote in the room.
//!
//! Of each Megolm session it keeps only the key at index 0, which decrypts
//! every event of the session.
//!
//! The ids of users, devices and rooms here are made by `fillWorld` and
//! need no escaping in JSON, so they are written as they are.

const Bots = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Writer = std.Io.Writer;
const olm = @import("olm");
const World = @import("World.zig");

gpa: Allocator,
devices: std.ArrayList(*Device) = .empty,
room_keys: std.ArrayList(RoomKey) = .empty,

const EncodedKey = [olm.base64.encodedLength(32)]u8;
const EncodedSignature = [olm.base64.encodedLength(olm.ed25519.signature_length)]u8;
const EncodedSessionKey = [olm.base64.encodedLength(olm.megolm.OutboundSession.session_key_length)]u8;

pub const olm_algorithm = "m.olm.v1.curve25519-aes-sha2";
pub const megolm_algorithm = "m.megolm.v1.aes-sha2";

pub const Device = struct {
    /// In the world's arena.
    user_id: []const u8,
    device_id: []const u8,
    account: olm.Account,
    curve25519: EncodedKey,
    ed25519: EncodedKey,
};

/// A Megolm session that `device` writes in `room_id` with.
pub const RoomKey = struct {
    room_id: []const u8,
    device: *Device,
    session_id: EncodedKey,
    /// The session's key at index 0, in base64.
    session_key: EncodedSessionKey,
};

pub fn init(gpa: Allocator) Bots {
    return .{ .gpa = gpa };
}

pub fn deinit(bots: *Bots) void {
    const gpa = bots.gpa;
    for (bots.devices.items) |d| {
        d.account.deinit();
        gpa.destroy(d);
    }
    bots.devices.deinit(gpa);
    for (bots.room_keys.items) |*k| std.crypto.secureZero(u8, &k.session_key);
    bots.room_keys.deinit(gpa);
    bots.* = undefined;
}

/// Makes a device with a new Olm account, and uploads its signed keys and
/// `one_time_keys` one-time keys and a fallback key into `world`.
pub fn addDevice(bots: *Bots, world: *World, io: Io, user_id: []const u8, device_id: []const u8, one_time_keys: u32) !*Device {
    const gpa = bots.gpa;
    try bots.devices.ensureUnusedCapacity(gpa, 1);
    const d = try gpa.create(Device);
    errdefer gpa.destroy(d);
    d.* = .{ .user_id = user_id, .device_id = device_id, .account = .generate(io), .curve25519 = undefined, .ed25519 = undefined };
    errdefer d.account.deinit();
    const identity = d.account.identityKeys();
    d.curve25519 = encodeKey(identity.curve25519);
    d.ed25519 = encodeKey(identity.ed25519);
    d.account.generateOneTimeKeys(io, one_time_keys);
    d.account.generateFallbackKey(io);

    const server_device = try world.getDevice(user_id, device_id);
    var unsigned: Writer.Allocating = .init(gpa);
    defer unsigned.deinit();
    var signed: Writer.Allocating = .init(gpa);
    defer signed.deinit();
    // Each object is written in canonical form, so that what is signed
    // is the object without its signatures.
    try writeDeviceObject(&unsigned.writer, d);
    try writeSigned(&signed.writer, d, unsigned.written());
    try world.setDeviceKeys(server_device, signed.written());

    var it = d.account.unpublishedOneTimeKeys();
    while (it.next()) |key| {
        unsigned.clearRetainingCapacity();
        signed.clearRetainingCapacity();
        try unsigned.writer.print("{{\"key\":\"{s}\"}}", .{&encodeKey(key.public_key)});
        try writeSigned(&signed.writer, d, unsigned.written());
        var name: [64]u8 = undefined;
        try world.addOneTimeKey(server_device, try std.mem.print(&name, "signed_curve25519:{s}", .{&key.keyId()}), signed.written());
    }
    if (d.account.unpublishedFallbackKey()) |key| {
        unsigned.clearRetainingCapacity();
        signed.clearRetainingCapacity();
        try unsigned.writer.print("{{\"fallback\":true,\"key\":\"{s}\"}}", .{&encodeKey(key.public_key)});
        try writeSigned(&signed.writer, d, unsigned.written());
        var name: [64]u8 = undefined;
        try world.setFallbackKey(server_device, try std.mem.print(&name, "signed_curve25519:{s}", .{&key.keyId()}), signed.written());
    }
    _ = d.account.markKeysAsPublished();
    bots.devices.appendAssumeCapacity(d);
    return d;
}

/// Writes the canonical object `unsigned` with the device's signature of
/// it added as its last member.
fn writeSigned(w: *Writer, d: *const Device, unsigned: []const u8) Writer.Error!void {
    var signature: EncodedSignature = undefined;
    _ = olm.base64.encode(&signature, &d.account.sign(unsigned));
    try w.writeAll(unsigned[0 .. unsigned.len - 1]);
    try w.print(",\"signatures\":{{\"{s}\":{{\"ed25519:{s}\":\"{s}\"}}}}}}", .{ d.user_id, d.device_id, &signature });
}

/// A Megolm session that `device` encrypts a room's events with, from
/// index 0, and the key that shares it.
pub const Writing = struct {
    device: *Device,
    session: olm.megolm.OutboundSession,
    session_id: EncodedKey,
    plaintext: Writer.Allocating,
    message: std.ArrayList(u8) = .empty,

    pub fn deinit(writing: *Writing, gpa: Allocator) void {
        writing.session.deinit();
        writing.plaintext.deinit();
        writing.message.deinit(gpa);
        writing.* = undefined;
    }

    /// Adds an event of `event_type` with `content`, encrypted, to `room`.
    pub fn say(writing: *Writing, world: *World, room: *World.Room, content_buffer: *Writer.Allocating, event_type: []const u8, content: []const u8) !void {
        return writing.write(world, room, content_buffer, event_type, content, false);
    }

    /// Adds an event as `say` does, with its signature spoiled, as a member
    /// who holds the session's key but not its signing key would write it:
    /// its MAC holds, and only the check of its signature refuses it.
    pub fn sayForged(writing: *Writing, world: *World, room: *World.Room, content_buffer: *Writer.Allocating, event_type: []const u8, content: []const u8) !void {
        return writing.write(world, room, content_buffer, event_type, content, true);
    }

    fn write(writing: *Writing, world: *World, room: *World.Room, content_buffer: *Writer.Allocating, event_type: []const u8, content: []const u8, is_forged: bool) !void {
        const gpa = world.gpa;
        writing.plaintext.clearRetainingCapacity();
        const p = &writing.plaintext.writer;
        try p.print("{{\"type\":\"{s}\",\"content\":{s},\"room_id\":\"{s}\"}}", .{ event_type, content, room.id });
        try writing.message.resize(gpa, writing.session.encryptedLength(writing.plaintext.written().len));
        const encrypted = try writing.session.encrypt(writing.plaintext.written(), writing.message.items);
        // The signature is the message's last 64 bytes.
        if (is_forged) encrypted[encrypted.len - 1] ^= 0x01;
        content_buffer.clearRetainingCapacity();
        const w = &content_buffer.writer;
        try w.writeAll("{\"algorithm\":\"" ++ megolm_algorithm ++ "\",\"ciphertext\":\"");
        try writeBase64(w, encrypted);
        try w.print("\",\"device_id\":\"{s}\",\"sender_key\":\"{s}\",\"session_id\":\"{s}\"}}", .{ writing.device.device_id, &writing.device.curve25519, &writing.session_id });
        _ = try world.addEvent(room, .{ .type = "m.room.encrypted", .sender = writing.device.user_id, .content = content_buffer.written() });
    }
};

/// Starts a Megolm session that `device` writes in `room_id` with, and
/// keeps its key to share later.
pub fn startWriting(bots: *Bots, io: Io, room_id: []const u8, device: *Device) !Writing {
    const gpa = bots.gpa;
    var session: olm.megolm.OutboundSession = .generate(io);
    errdefer session.deinit();
    var key = session.sessionKey();
    defer std.crypto.secureZero(u8, &key);
    const session_id = encodeKey(session.id());
    var room_key: RoomKey = .{ .room_id = room_id, .device = device, .session_id = session_id, .session_key = undefined };
    _ = olm.base64.encode(&room_key.session_key, &key);
    try bots.room_keys.append(gpa, room_key);
    return .{ .device = device, .session = session, .session_id = session_id, .plaintext = .init(gpa) };
}

pub const ShareError = Allocator.Error || Writer.Error || olm.Session.EncryptError || error{
    /// The device's uploaded keys are not the JSON a device uploads.
    BadDeviceKeys,
    /// The device has no one-time key and no fallback key left.
    NoOneTimeKey,
};

/// Sends every room key to each device of `user_id` that has uploaded its
/// keys: one Olm session from each writing device, which claims one of
/// the device's one-time keys, and one to-device message for each key.
/// Returns how many messages it sent.
pub fn shareRoomKeys(bots: *Bots, world: *World, io: Io, user_id: []const u8) ShareError!u32 {
    const gpa = bots.gpa;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var plaintext: Writer.Allocating = .init(gpa);
    defer plaintext.deinit();
    var message: std.ArrayList(u8) = .empty;
    defer message.deinit(gpa);
    var content: Writer.Allocating = .init(gpa);
    defer content.deinit();
    var count: u32 = 0;
    for (world.devices.items) |target| {
        if (!std.mem.eql(u8, target.user_id, user_id)) continue;
        const keys = target.keys orelse continue;
        const theirs = try readDeviceKeys(arena, keys, target.device_id);
        for (bots.devices.items) |bot| {
            if (!bots.isWriter(bot)) continue;
            const claimed = world.claimKey(target) orelse return error.NoOneTimeKey;
            const one_time_key = try readKey(arena, claimed.json);
            var session = try olm.Session.createOutbound(io, &bot.account, theirs.curve25519, one_time_key);
            defer session.deinit();
            for (bots.room_keys.items) |k| {
                if (k.device != bot) continue;
                try sendKey(world, io, &session, k, &bot.ed25519, target, theirs, &plaintext, &message, &content);
                count += 1;
            }
        }
    }
    return count;
}

/// Sends the room key of `writing` to the device `device_id` of `user_id`
/// over a new Olm session, with `claimed_ed25519` as the signing key it
/// claims for its sender, where an honest device claims its own, for the
/// test that a forged claim is refused.
pub fn sendRoomKey(bots: *Bots, world: *World, io: Io, writing: *const Writing, user_id: []const u8, device_id: []const u8, claimed_ed25519: []const u8) ShareError!void {
    const gpa = bots.gpa;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var plaintext: Writer.Allocating = .init(gpa);
    defer plaintext.deinit();
    var message: std.ArrayList(u8) = .empty;
    defer message.deinit(gpa);
    var content: Writer.Allocating = .init(gpa);
    defer content.deinit();
    const target = world.findDevice(user_id, device_id) orelse return error.BadDeviceKeys;
    const theirs = try readDeviceKeys(arena, target.keys orelse return error.BadDeviceKeys, device_id);
    const claimed = world.claimKey(target) orelse return error.NoOneTimeKey;
    var session = try olm.Session.createOutbound(io, &writing.device.account, theirs.curve25519, try readKey(arena, claimed.json));
    defer session.deinit();
    for (bots.room_keys.items) |k| {
        if (!std.mem.eql(u8, &k.session_id, &writing.session_id)) continue;
        return sendKey(world, io, &session, k, claimed_ed25519, target, theirs, &plaintext, &message, &content);
    }
}

/// Sends the room key `k` from its device to `target` over `session`.
fn sendKey(
    world: *World,
    io: Io,
    session: *olm.Session,
    k: RoomKey,
    claimed_ed25519: []const u8,
    target: *const World.Device,
    theirs: DeviceKeys,
    plaintext: *Writer.Allocating,
    message: *std.ArrayList(u8),
    content: *Writer.Allocating,
) ShareError!void {
    const bot = k.device;
    plaintext.clearRetainingCapacity();
    try plaintext.writer.print("{{\"type\":\"m.room_key\",\"content\":{{\"algorithm\":\"" ++ megolm_algorithm ++ "\",\"room_id\":\"{s}\",\"session_id\":\"{s}\",\"session_key\":\"{s}\"}},\"sender\":\"{s}\",\"sender_device\":\"{s}\",\"keys\":{{\"ed25519\":\"{s}\"}},\"recipient\":\"{s}\",\"recipient_keys\":{{\"ed25519\":\"{s}\"}}}}", .{
        k.room_id, &k.session_id, &k.session_key, bot.user_id, bot.device_id, claimed_ed25519, target.user_id, theirs.ed25519,
    });
    try message.resize(world.gpa, session.encryptedLength(plaintext.written().len));
    const encrypted = try session.encrypt(io, plaintext.written(), message.items);
    content.clearRetainingCapacity();
    const w = &content.writer;
    try w.print("{{\"algorithm\":\"" ++ olm_algorithm ++ "\",\"sender_key\":\"{s}\",\"ciphertext\":{{\"{s}\":{{\"type\":{d},\"body\":\"", .{
        &bot.curve25519, &encodeKey(theirs.curve25519), @backingInt(encrypted.message_type),
    });
    try writeBase64(w, encrypted.bytes);
    try w.writeAll("\"}}}");
    try world.sendToDevice(bot.user_id, "m.room.encrypted", target.user_id, target.device_id, content.written());
}

fn isWriter(bots: *const Bots, device: *const Device) bool {
    for (bots.room_keys.items) |k| if (k.device == device) return true;
    return false;
}

const DeviceKeys = struct { curve25519: [32]u8, ed25519: []const u8 };

fn readDeviceKeys(arena: Allocator, keys: []const u8, device_id: []const u8) error{ OutOfMemory, BadDeviceKeys }!DeviceKeys {
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, keys, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.BadDeviceKeys,
    };
    if (parsed != .object) return error.BadDeviceKeys;
    const key_map = parsed.object.get("keys") orelse return error.BadDeviceKeys;
    if (key_map != .object) return error.BadDeviceKeys;
    const curve = key_map.object.get(try std.mem.concat(arena, u8, &.{ "curve25519:", device_id })) orelse return error.BadDeviceKeys;
    const ed = key_map.object.get(try std.mem.concat(arena, u8, &.{ "ed25519:", device_id })) orelse return error.BadDeviceKeys;
    if (curve != .string or ed != .string) return error.BadDeviceKeys;
    return .{ .curve25519 = decodeKey(curve.string) orelse return error.BadDeviceKeys, .ed25519 = ed.string };
}

/// The public key of a signed one-time key.
fn readKey(arena: Allocator, object: []const u8) error{ OutOfMemory, BadDeviceKeys }![32]u8 {
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, object, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.BadDeviceKeys,
    };
    if (parsed != .object) return error.BadDeviceKeys;
    const key = parsed.object.get("key") orelse return error.BadDeviceKeys;
    if (key != .string) return error.BadDeviceKeys;
    return decodeKey(key.string) orelse error.BadDeviceKeys;
}

fn encodeKey(key: [32]u8) EncodedKey {
    var out: EncodedKey = undefined;
    _ = olm.base64.encode(&out, &key);
    return out;
}

fn decodeKey(text: []const u8) ?[32]u8 {
    var key: [32]u8 = undefined;
    const decoded = olm.base64.decode(&key, std.mem.trimEnd(u8, text, "=")) catch return null;
    if (decoded.len != 32) return null;
    return key;
}

fn writeBase64(w: *Writer, bytes: []const u8) Writer.Error!void {
    const out = try w.writableSlice(olm.base64.encodedLength(bytes.len));
    _ = olm.base64.encode(out, bytes);
}

// Cross-signing.

/// Gives each user who has a device here a cross-signing identity, as
/// their clients would have made: a master key, a self-signing key and a
/// user-signing key, each of the last two signed by the master key, and
/// each of the user's devices signed by the self-signing key. The keys go
/// into the world's `trust` state, which `/keys/query` reads.
pub fn crossSign(bots: *Bots, world: *World, io: Io) !void {
    const gpa = bots.gpa;
    const keep = world.arena.allocator();
    var object: Writer.Allocating = .init(gpa);
    defer object.deinit();
    var signed: Writer.Allocating = .init(gpa);
    defer signed.deinit();
    for (bots.devices.items, 0..) |d, i| {
        // Each user once, at their first device.
        const is_first = for (bots.devices.items[0..i]) |e| {
            if (std.mem.eql(u8, e.user_id, d.user_id)) break false;
        } else true;
        if (!is_first) continue;
        const master: Ed25519.KeyPair = .generate(io);
        const self_signing: Ed25519.KeyPair = .generate(io);
        const user_signing: Ed25519.KeyPair = .generate(io);
        const master_name = encodeKey(master.public_key.toBytes());

        object.clearRetainingCapacity();
        try writeCrossSigningKey(&object.writer, d.user_id, "master", master);
        const master_json = try keep.dupe(u8, object.written());
        object.clearRetainingCapacity();
        try writeCrossSigningKey(&object.writer, d.user_id, "self_signing", self_signing);
        signed.clearRetainingCapacity();
        try writeSignedBy(&signed.writer, object.written(), d.user_id, master, &master_name);
        const self_signing_json = try keep.dupe(u8, signed.written());
        object.clearRetainingCapacity();
        try writeCrossSigningKey(&object.writer, d.user_id, "user_signing", user_signing);
        signed.clearRetainingCapacity();
        try writeSignedBy(&signed.writer, object.written(), d.user_id, master, &master_name);
        const user_signing_json = try keep.dupe(u8, signed.written());
        try world.trust.identities.append(world.gpa, .{
            .user_id = d.user_id,
            .master = master_json,
            .self_signing = self_signing_json,
            .user_signing = user_signing_json,
        });

        const self_signing_name = encodeKey(self_signing.public_key.toBytes());
        for (bots.devices.items[i..]) |e| {
            if (!std.mem.eql(u8, e.user_id, d.user_id)) continue;
            object.clearRetainingCapacity();
            try writeDeviceObject(&object.writer, e);
            signed.clearRetainingCapacity();
            try writeSigned(&signed.writer, e, object.written());
            // The device's own signature, and then the self-signing key's
            // beside it in the user's object of signatures.
            const text = signed.written();
            const at = text.len - 3;
            var with_both: Writer.Allocating = .init(gpa);
            defer with_both.deinit();
            try with_both.writer.writeAll(text[0..at]);
            try with_both.writer.print(",\"ed25519:{s}\":\"", .{&self_signing_name});
            try writeBase64(&with_both.writer, &(try self_signing.sign(object.written(), null)).toBytes());
            try with_both.writer.writeAll("\"}}}");
            try world.setDeviceKeys(try world.getDevice(e.user_id, e.device_id), with_both.written());
        }
    }
}

const Ed25519 = std.crypto.sign.Ed25519;

/// Writes the canonical object of the cross-signing key `key` of
/// `user_id` for `usage`, without signatures.
fn writeCrossSigningKey(w: *Writer, user_id: []const u8, usage: []const u8, key: Ed25519.KeyPair) Writer.Error!void {
    const name = encodeKey(key.public_key.toBytes());
    try w.print("{{\"keys\":{{\"ed25519:{s}\":\"{s}\"}},\"usage\":[\"{s}\"],\"user_id\":\"{s}\"}}", .{ &name, &name, usage, user_id });
}

/// Writes the canonical object `unsigned` with the signature of `signer`,
/// whose public key in base64 is `signer_name`, as its last member.
fn writeSignedBy(w: *Writer, unsigned: []const u8, user_id: []const u8, signer: Ed25519.KeyPair, signer_name: []const u8) !void {
    try w.writeAll(unsigned[0 .. unsigned.len - 1]);
    try w.print(",\"signatures\":{{\"{s}\":{{\"ed25519:{s}\":\"", .{ user_id, signer_name });
    try writeBase64(w, &(try signer.sign(unsigned, null)).toBytes());
    try w.writeAll("\"}}}");
}

/// Writes the canonical object of `d`'s device keys, without signatures,
/// as `addDevice` uploads it.
fn writeDeviceObject(w: *Writer, d: *const Device) Writer.Error!void {
    try w.print("{{\"algorithms\":[\"" ++ olm_algorithm ++ "\",\"" ++ megolm_algorithm ++ "\"],\"device_id\":\"{s}\",\"keys\":{{\"curve25519:{s}\":\"{s}\",\"ed25519:{s}\":\"{s}\"}},\"user_id\":\"{s}\"}}", .{
        d.device_id, d.device_id, &d.curve25519, d.device_id, &d.ed25519, d.user_id,
    });
}

/// The sizes of the encrypted benchmark world.
pub const Options = struct {
    rooms: u32 = 50,
    /// Messages in every room after its state.
    messages: u32 = 150,
    /// Messages in the first room, which is paged back.
    deep_messages: u32 = 1200,
    /// The users besides alice. All of them are in the second room, the
    /// crowd, which the benchmark sends to.
    users: u32 = 25,
    devices_per_user: u32 = 2,
    /// The members of every other room besides alice.
    members: u32 = 6,
    /// The members who write in each room, from their first device, each
    /// with a Megolm session of their own.
    writers: u32 = 2,
    /// The one-time keys each device uploads, besides its fallback key.
    one_time_keys: u32 = 4,
    seed: u64 = 0x6d65676f6c6d0a,
};

const words = [_][]const u8{
    "the",  "garden", "is",    "quiet", "tonight", "and",     "we",     "should", "meet",  "at",
    "noon", "maybe",  "bring", "keys",  "rotate",  "session", "shared", "with",   "every", "device",
    "zig",  "matrix", "rooms", "sync",  "faster",  "than",    "before", "really", "nice",  "work",
};

fn writeSentence(random: std.Random, w: *Writer) Writer.Error!void {
    const n = 4 + random.uintLessThan(u32, 24);
    for (0..n) |i| {
        if (i != 0) try w.writeByte(' ');
        try w.writeAll(words[random.uintLessThan(usize, words.len)]);
    }
}

/// Fills `world` with the encrypted benchmark: alice, whose password is
/// "wonderland", in `rooms` encrypted rooms whose every message is
/// encrypted by its writers' devices, and the devices of `users` other
/// users with their keys uploaded. Most messages are text, and the rest
/// formatted text, replies, edits, images and reactions, as in the plain
/// benchmark's world.
pub fn fillWorld(bots: *Bots, world: *World, io: Io, options: Options) !void {
    const gpa = bots.gpa;
    var prng: std.Random.DefaultPrng = .init(options.seed);
    const random = prng.random();
    const alice = try world.addUser("alice", "wonderland");

    // Each user's devices, first devices first.
    var first_devices: std.ArrayList(*Device) = .empty;
    defer first_devices.deinit(gpa);
    var users: std.ArrayList([]const u8) = .empty;
    defer users.deinit(gpa);
    for (0..options.users) |u| {
        var name: [32]u8 = undefined;
        const user_id = try world.addUser(try std.mem.print(&name, "user{d}", .{u}), "password");
        try users.append(gpa, user_id);
        for (0..options.devices_per_user) |k| {
            var device_name: [32]u8 = undefined;
            const device_id = try world.arena.allocator().dupe(u8, try std.mem.print(&device_name, "U{d}D{d}", .{ u, k }));
            const d = try bots.addDevice(world, io, user_id, device_id, options.one_time_keys);
            if (k == 0) try first_devices.append(gpa, d);
        }
    }

    var content: Writer.Allocating = .init(gpa);
    defer content.deinit();
    var encrypted: Writer.Allocating = .init(gpa);
    defer encrypted.deinit();
    var writings: std.ArrayList(Writing) = .empty;
    defer writings.deinit(gpa);
    for (0..options.rooms) |room_index| {
        var local: [16]u8 = undefined;
        const room = try world.createRoom(try std.mem.print(&local, "room{d}", .{room_index}), alice);
        if (room_index % 5 != 4) _ = try world.addEvent(room, .{ .type = "m.room.name", .sender = alice, .state_key = "", .content = try world.arena.allocator().print("{{\"name\":\"Secret {d}\"}}", .{room_index}) });
        _ = try world.addEvent(room, .{ .type = "m.room.encryption", .sender = alice, .state_key = "", .content = "{\"algorithm\":\"" ++ megolm_algorithm ++ "\",\"rotation_period_ms\":604800000,\"rotation_period_msgs\":100}" });
        const is_crowd = room_index == 1;
        const offset = if (is_crowd) 0 else random.uintLessThan(usize, options.users - options.members + 1);
        const member_count = if (is_crowd) options.users else options.members;
        for (users.items[offset..][0..member_count]) |m| try world.join(room, m);

        for (writings.items) |*w| w.deinit(gpa);
        writings.clearRetainingCapacity();
        for (first_devices.items[offset..][0..@min(options.writers, member_count)]) |d| {
            var writing = try bots.startWriting(io, room.id, d);
            errdefer writing.deinit(gpa);
            try writings.append(gpa, writing);
        }

        const count = if (room_index == 0) options.deep_messages else options.messages;
        for (0..count) |i| {
            const writing = &writings.items[random.uintLessThan(usize, writings.items.len)];
            content.clearRetainingCapacity();
            const w = &content.writer;
            const roll = random.uintLessThan(u32, 100);
            const events = room.events.items;
            const recent = events[events.len - 1 - random.uintLessThan(usize, @min(i + 1, 10))].id;
            var event_type: []const u8 = "m.room.message";
            if (roll < 8) {
                const keys = [_][]const u8{ "👍", "❤️", "😂", "🎉" };
                try w.print("{{\"m.relates_to\":{{\"rel_type\":\"m.annotation\",\"event_id\":\"{s}\",\"key\":\"{s}\"}}}}", .{ recent, keys[random.uintLessThan(usize, keys.len)] });
                event_type = "m.reaction";
            } else if (roll < 13) {
                try w.writeAll("{\"msgtype\":\"m.text\",\"body\":\"");
                try writeSentence(random, w);
                try w.print("\",\"m.relates_to\":{{\"m.in_reply_to\":{{\"event_id\":\"{s}\"}}}}}}", .{recent});
            } else if (roll < 15) {
                try w.writeAll("{\"msgtype\":\"m.text\",\"body\":\" * ");
                try writeSentence(random, w);
                try w.writeAll("\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"");
                try writeSentence(random, w);
                try w.print("\"}},\"m.relates_to\":{{\"rel_type\":\"m.replace\",\"event_id\":\"{s}\"}}}}", .{recent});
            } else if (roll < 20) {
                try w.print("{{\"msgtype\":\"m.image\",\"body\":\"photo{d}.jpg\",\"url\":\"mxc://fake.local/photo{d}\",\"info\":{{\"mimetype\":\"image/jpeg\",\"size\":{d},\"w\":1024,\"h\":768}}}}", .{ i, i, 100000 + random.uintLessThan(u32, 900000) });
            } else if (roll < 30) {
                try w.writeAll("{\"msgtype\":\"m.text\",\"body\":\"");
                try writeSentence(random, w);
                try w.writeAll("\",\"format\":\"org.matrix.custom.html\",\"formatted_body\":\"<b>");
                try writeSentence(random, w);
                try w.writeAll("</b>\"}");
            } else {
                try w.writeAll("{\"msgtype\":\"m.text\",\"body\":\"");
                try writeSentence(random, w);
                try w.writeAll("\"}");
            }
            try writing.say(world, room, &encrypted, event_type, content.written());
        }
        const events = room.events.items;
        world.setUnread(room, random.uintLessThan(u32, 20), random.uintLessThan(u32, 3));
        try world.setAccountData(room, alice, "m.fully_read", try world.arena.allocator().print("{{\"event_id\":\"{s}\"}}", .{events[events.len - 1].id}));
    }
    for (writings.items) |*w| w.deinit(gpa);
    writings.clearRetainingCapacity();
    try world.setAccountData(null, alice, "m.push_rules", "{\"global\":{}}");
}

/// The sizes of the rooms benchmark's world.
pub const RoomsOptions = struct {
    /// The users whom alice invites to the room she makes, each with
    /// `devices_per_user` devices whose keys are on the server.
    invitees: u32 = 10,
    devices_per_user: u32 = 2,
    one_time_keys: u32 = 4,
    /// The members of the public room that alice joins.
    crowd: u32 = 1000,
    /// The messages of that room, in the clear, from its members.
    messages: u32 = 150,
    seed: u64 = 0x726f6f6d730a,
};

/// Fills `world` with the rooms benchmark: alice, whose password is
/// "wonderland"; `invitees` users named invitee0 and on, with the devices
/// that the key of a room she makes goes to; and the public room
/// `#crowd:fake.local`, of `crowd` members and `messages` messages, which
/// she joins.
pub fn fillRoomsWorld(bots: *Bots, world: *World, io: Io, options: RoomsOptions) !void {
    var prng: std.Random.DefaultPrng = .init(options.seed);
    const random = prng.random();
    _ = try world.addUser("alice", "wonderland");
    for (0..options.invitees) |u| {
        var name: [32]u8 = undefined;
        const user_id = try world.addUser(try std.mem.print(&name, "invitee{d}", .{u}), "password");
        for (0..options.devices_per_user) |k| {
            var device_name: [32]u8 = undefined;
            const device_id = try world.arena.allocator().dupe(u8, try std.mem.print(&device_name, "I{d}D{d}", .{ u, k }));
            _ = try bots.addDevice(world, io, user_id, device_id, options.one_time_keys);
        }
    }

    const arena = world.arena.allocator();
    const members = try arena.alloc([]const u8, options.crowd);
    for (members, 0..) |*m, i| {
        var name: [32]u8 = undefined;
        m.* = try world.userId(try std.mem.print(&name, "member{d}", .{i}));
    }
    const crowd = try world.createRoomAs(members[0], .{ .preset = .public_chat, .name = "The Crowd", .topic = "Everyone is here", .alias = "#crowd:fake.local" });
    for (members[1..]) |m| try world.join(crowd, m);
    var content: Writer.Allocating = .init(bots.gpa);
    defer content.deinit();
    for (0..options.messages) |_| {
        content.clearRetainingCapacity();
        const w = &content.writer;
        try w.writeAll("{\"msgtype\":\"m.text\",\"body\":\"");
        try writeSentence(random, w);
        try w.writeAll("\"}");
        _ = try world.addEvent(crowd, .{ .type = "m.room.message", .sender = members[random.uintLessThan(usize, members.len)], .content = content.written() });
    }
}

const testing = std.testing;

test fillRoomsWorld {
    var world: World = .init(testing.allocator);
    defer world.deinit();
    var bots: Bots = .init(testing.allocator);
    defer bots.deinit();
    try bots.fillRoomsWorld(&world, testing.io, .{ .invitees = 2, .crowd = 30, .messages = 10 });
    try testing.expectEqual(4, bots.devices.items.len);
    const crowd = world.findAlias("#crowd:fake.local").?;
    try testing.expect(crowd.isPublic());
    var joined: usize = 0;
    for (crowd.state.items) |i| {
        const e = &crowd.events.items[i];
        if (std.mem.eql(u8, e.type, "m.room.member") and std.mem.find(u8, e.head, "\"membership\":\"join\"") != null) joined += 1;
    }
    try testing.expectEqual(30, joined);
}

test fillWorld {
    var world: World = .init(testing.allocator);
    defer world.deinit();
    var bots: Bots = .init(testing.allocator);
    defer bots.deinit();
    try bots.fillWorld(&world, testing.io, .{ .rooms = 3, .messages = 5, .deep_messages = 8, .users = 4, .members = 2 });
    try testing.expectEqual(3, world.rooms.items.len);
    // Two writers in each room, each with a session to share.
    try testing.expectEqual(6, bots.room_keys.items.len);
    try testing.expectEqual(8, bots.devices.items.len);

    // A device of alice's that has uploaded keys gets each room key.
    const alice = world.users.items[0].id;
    var account: olm.Account = .generate(testing.io);
    defer account.deinit();
    account.generateOneTimeKeys(testing.io, 10);
    const identity = account.identityKeys();
    const device = try world.getDevice(alice, "ALICE");
    try world.setDeviceKeys(device, try world.arena.allocator().print("{{\"device_id\":\"ALICE\",\"keys\":{{\"curve25519:ALICE\":\"{s}\",\"ed25519:ALICE\":\"{s}\"}},\"user_id\":\"{s}\"}}", .{
        &encodeKey(identity.curve25519), &encodeKey(identity.ed25519), alice,
    }));
    var it = account.unpublishedOneTimeKeys();
    while (it.next()) |key| try world.addOneTimeKey(device, &key.keyId(), try world.arena.allocator().print("{{\"key\":\"{s}\"}}", .{&encodeKey(key.public_key)}));
    try testing.expectEqual(6, try bots.shareRoomKeys(&world, testing.io, alice));
    try testing.expectEqual(6, world.to_device.items.len);
}
