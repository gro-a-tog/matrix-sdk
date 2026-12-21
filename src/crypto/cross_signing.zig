//! Cross-signing's keys and the chains of signatures they make: a user's
//! master key signs their self-signing and user-signing keys, the
//! self-signing key signs each of their devices, and the user-signing key
//! signs the master keys of the users they verified.
//!
//! `Identity` is what the device knows of one user's public keys, as
//! `/keys/query` gave them and as the store keeps them; `PrivateKeys` holds
//! the user's own private keys, when this device has them. Both write and
//! read the key objects of the specification ("Cross-signing" in the
//! client-server API): `{"keys": {"ed25519:<key>": "<key>"}, "usage":
//! [...], "user_id": ..., "signatures": ...}`, whose canonical form a
//! signature covers.
//!
//! Modelled on `std.crypto.sign.Ed25519` for keys made from seeds, with the
//! owner's `olm.pk.Signing` doing the signing as libolm's PK signing does.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const olm = @import("olm");
const json = @import("../json.zig");
const canonical_json = @import("canonical_json.zig");
const EncodedKey = canonical_json.EncodedKey;

pub const seed_length = olm.pk.Signing.seed_length;
pub const signature_length = olm.pk.Signing.signature_length;

/// What a cross-signing key is for.
pub const Usage = enum {
    master,
    self_signing,
    user_signing,

    /// The name of the secret that keeps the private key in secret storage.
    pub fn secretName(usage: Usage) []const u8 {
        return switch (usage) {
            .master => "m.cross_signing.master",
            .self_signing => "m.cross_signing.self_signing",
            .user_signing => "m.cross_signing.user_signing",
        };
    }

    /// The section of `/keys/query` and `/keys/device_signing/upload` that
    /// holds the key.
    pub fn section(usage: Usage, comptime of: enum { query, upload }) []const u8 {
        return switch (of) {
            .query => switch (usage) {
                .master => "master_keys",
                .self_signing => "self_signing_keys",
                .user_signing => "user_signing_keys",
            },
            .upload => switch (usage) {
                .master => "master_key",
                .self_signing => "self_signing_key",
                .user_signing => "user_signing_key",
            },
        };
    }

    pub fn fromSecretName(name: []const u8) ?Usage {
        inline for (std.enums.values(Usage)) |u| {
            if (std.mem.eql(u8, name, comptime u.secretName())) return u;
        }
        return null;
    }
};

/// The name a signature goes under: `ed25519:` and the key in base64 for
/// a cross-signing key, or the device id for a device.
pub fn keyName(buffer: *[8 + 43]u8, key: [32]u8) []const u8 {
    buffer[0..8].* = "ed25519:".*;
    buffer[8..].* = canonical_json.encodeKey(key);
    return buffer;
}

pub const ReadError = json.Error || error{
    /// The object is not a key of this user for this use, or holds no
    /// single Ed25519 key.
    BadKeyObject,
};

/// Reads the cross-signing key object `object` of `user_id` for `usage`,
/// and returns its one Ed25519 key.
pub fn readKey(object: []const u8, user_id: []const u8, usage: Usage, arena: Allocator) ReadError![32]u8 {
    var nesting: json.Nesting = .{};
    var r = nesting.reader(object, arena);
    var key: ?[32]u8 = null;
    var is_user = false;
    var is_usage = false;
    if (try r.peek() != .object_begin) return error.BadKeyObject;
    try r.beginObject();
    while (try r.nextKey()) |name| {
        if (std.mem.eql(u8, name, "user_id")) {
            is_user = std.mem.eql(u8, (try r.optionalString()) orelse "", user_id);
        } else if (std.mem.eql(u8, name, "usage") and try r.peek() == .array_begin) {
            try r.beginArray();
            while (try r.hasNextItem()) {
                const u = (try r.optionalString()) orelse continue;
                if (std.mem.eql(u8, u, @tagName(usage))) is_usage = true;
            }
        } else if (std.mem.eql(u8, name, "keys") and try r.peek() == .object_begin) {
            try r.beginObject();
            while (try r.nextKey()) |key_id| {
                const value = (try r.optionalString()) orelse return error.BadKeyObject;
                if (!std.mem.startsWith(u8, key_id, "ed25519:")) continue;
                // A key object holds one key, named after itself.
                if (key != null) return error.BadKeyObject;
                const decoded = canonical_json.decodeKey(value) catch return error.BadKeyObject;
                if (!std.mem.eql(u8, std.mem.trimEnd(u8, key_id[8..], "="), &canonical_json.encodeKey(decoded))) return error.BadKeyObject;
                key = decoded;
            }
        } else try r.skip();
    }
    if (!is_user or !is_usage) return error.BadKeyObject;
    return key orelse error.BadKeyObject;
}

/// Writes the canonical form of the key object of `user_id`'s `key` for
/// `usage`, which its signatures cover.
pub fn writeCanonicalKey(w: *Writer, user_id: []const u8, usage: Usage, key: [32]u8) Writer.Error!void {
    const encoded = canonical_json.encodeKey(key);
    try w.print("{{\"keys\":{{\"ed25519:{s}\":\"{s}\"}},\"usage\":[\"{s}\"],\"user_id\":", .{ &encoded, &encoded, @tagName(usage) });
    try json.writeString(w, user_id);
    try w.writeByte('}');
}

/// A signature, and the user and key name it goes under.
pub const Signature = struct {
    user_id: []const u8,
    key_name: []const u8,
    signature: [signature_length]u8,
};

/// Writes the key object of `user_id`'s `key` for `usage` with
/// `signatures`, which all belong to one user.
pub fn writeKey(w: *Writer, user_id: []const u8, usage: Usage, key: [32]u8, signatures: []const Signature) Writer.Error!void {
    const encoded = canonical_json.encodeKey(key);
    try w.print("{{\"keys\":{{\"ed25519:{s}\":\"{s}\"}},\"usage\":[\"{s}\"],\"user_id\":", .{ &encoded, &encoded, @tagName(usage) });
    try json.writeString(w, user_id);
    try writeSignatures(w, signatures);
    try w.writeByte('}');
}

/// Writes `,"signatures":{...}`, with the signatures grouped by user in the
/// order given.
pub fn writeSignatures(w: *Writer, signatures: []const Signature) Writer.Error!void {
    try w.writeAll(",\"signatures\":{");
    for (signatures, 0..) |s, i| {
        const is_new_user = i == 0 or !std.mem.eql(u8, signatures[i - 1].user_id, s.user_id);
        if (is_new_user) {
            if (i != 0) try w.writeAll("},");
            try json.writeString(w, s.user_id);
            try w.writeAll(":{");
        } else try w.writeByte(',');
        try json.writeString(w, s.key_name);
        try w.writeAll(":\"");
        var encoded: [olm.base64.encodedLength(signature_length)]u8 = undefined;
        try w.writeAll(olm.base64.encode(&encoded, &s.signature));
        try w.writeByte('"');
    }
    if (signatures.len != 0) try w.writeByte('}');
    try w.writeByte('}');
}

/// Whether `object` carries a valid signature by `signer`'s cross-signing
/// key `key`. A signature that `valid` holds is not checked again, and a
/// valid one joins it.
pub fn isSignedBy(valid: *canonical_json.ValidSignatures, gpa: Allocator, object: []const u8, signer: []const u8, key: [32]u8, arena: Allocator, scratch: *Writer.Allocating) Allocator.Error!bool {
    var name_buffer: [8 + 43]u8 = undefined;
    valid.verify(gpa, object, signer, keyName(&name_buffer, key), key, arena, scratch) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        else => return false,
    };
    return true;
}

/// The user's own private cross-signing keys, as far as this device has
/// them: made here, or taken from secret storage or another device.
///
/// Each key is expanded from its seed once, when it comes, and keeps its
/// public half beside the secret, as `std.crypto.sign.Ed25519.KeyPair`
/// does: a signature, or a look at the public key, derives nothing again.
/// The public half is only ever the one `olm.pk.Signing.fromSeed` made,
/// since a signature under a public key that is not the secret's own
/// gives the secret away.
pub const PrivateKeys = struct {
    signing: std.enums.EnumArray(Usage, ?olm.pk.Signing) = .initFill(null),

    pub fn generate(io: std.Io) PrivateKeys {
        var keys: PrivateKeys = .{};
        var random: [seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &random);
        for (std.enums.values(Usage)) |u| {
            io.random(&random);
            keys.set(u, .fromSeed(random));
        }
        return keys;
    }

    /// Keeps `signing` as the key for `usage`, and overwrites the key it
    /// replaces.
    pub fn set(keys: *PrivateKeys, usage: Usage, signing: olm.pk.Signing) void {
        if (keys.signing.getPtr(usage).*) |*old| old.deinit();
        keys.signing.set(usage, signing);
    }

    pub fn has(keys: *const PrivateKeys, usage: Usage) bool {
        return keys.signing.getPtrConst(usage).* != null;
    }

    fn get(keys: *const PrivateKeys, usage: Usage) ?*const olm.pk.Signing {
        return if (keys.signing.getPtrConst(usage).*) |*signing| signing else null;
    }

    /// The seed of the key for `usage`, which the store, secret storage
    /// and the user's other devices keep.
    pub fn seed(keys: *const PrivateKeys, usage: Usage) ?[seed_length]u8 {
        return (keys.get(usage) orelse return null).key_pair.seed.?;
    }

    /// The public half of the key for `usage`.
    pub fn publicKey(keys: *const PrivateKeys, usage: Usage) ?[32]u8 {
        return (keys.get(usage) orelse return null).publicKey();
    }

    /// Signs `message` with the key for `usage`.
    pub fn sign(keys: *const PrivateKeys, usage: Usage, message: []const u8) ?[signature_length]u8 {
        return (keys.get(usage) orelse return null).sign(message);
    }

    /// The signature of the key for `usage` on the canonical `message`,
    /// named for `user_id`.
    pub fn signature(keys: *const PrivateKeys, usage: Usage, user_id: []const u8, message: []const u8, name_buffer: *[8 + 43]u8) ?Signature {
        const signing = keys.get(usage) orelse return null;
        return .{ .user_id = user_id, .key_name = keyName(name_buffer, signing.publicKey()), .signature = signing.sign(message) };
    }

    /// Overwrites the keys.
    pub fn deinit(keys: *PrivateKeys) void {
        for (&keys.signing.values) |*value| {
            if (value.*) |*signing| signing.deinit();
        }
        keys.* = .{};
    }
};

/// A device that the self-signing key of its user signed, with the
/// Ed25519 key the signature covered.
pub const SignedDevice = struct {
    device_id: []u8,
    ed25519: [32]u8,
};

/// What the device knows of one user's cross-signing keys.
pub const Identity = struct {
    master: [32]u8,
    /// The self-signing key, when the master key signs it.
    self_signing: ?[32]u8 = null,
    /// The user-signing key, which only the user's own identity shows,
    /// when the master key signs it.
    user_signing: ?[32]u8 = null,
    /// The master key object as `/keys/query` gave it, whose signatures
    /// say whether this user's own user-signing key signed it.
    master_object: []u8,
    /// The devices the self-signing key signed.
    devices: std.ArrayList(SignedDevice) = .empty,
    /// The master key the device first saw, or that the user accepted
    /// after a change: a master key unlike it is a change to report, and
    /// trusts nothing until accepted.
    pinned: [32]u8,
    /// Whether a link of the chain failed its check: the master key's
    /// signature of the self-signing key, or the self-signing key's of a
    /// device.
    has_broken_chain: bool = false,

    pub fn deinit(identity: *Identity, gpa: Allocator) void {
        for (identity.devices.items) |d| gpa.free(d.device_id);
        identity.devices.deinit(gpa);
        gpa.free(identity.master_object);
        identity.* = undefined;
    }

    /// Whether the master key is not the one pinned.
    pub fn isChanged(identity: *const Identity) bool {
        return !std.mem.eql(u8, &identity.master, &identity.pinned);
    }

    /// The Ed25519 key of `device_id` that the self-signing key signed, if
    /// it signed one.
    pub fn signedDevice(identity: *const Identity, device_id: []const u8) ?[32]u8 {
        for (identity.devices.items) |d| if (std.mem.eql(u8, d.device_id, device_id)) return d.ed25519;
        return null;
    }

    /// Writes the identity as the store keeps it: a JSON object of the
    /// keys in base64, the master key object, and the signed devices.
    pub fn write(identity: *const Identity, w: *Writer) Writer.Error!void {
        try w.print("{{\"master\":\"{s}\",\"pinned\":\"{s}\"", .{ &canonical_json.encodeKey(identity.master), &canonical_json.encodeKey(identity.pinned) });
        if (identity.self_signing) |k| try w.print(",\"self_signing\":\"{s}\"", .{&canonical_json.encodeKey(k)});
        if (identity.user_signing) |k| try w.print(",\"user_signing\":\"{s}\"", .{&canonical_json.encodeKey(k)});
        if (identity.has_broken_chain) try w.writeAll(",\"broken\":true");
        try w.writeAll(",\"devices\":{");
        for (identity.devices.items, 0..) |d, i| {
            if (i != 0) try w.writeByte(',');
            try json.writeString(w, d.device_id);
            try w.print(":\"{s}\"", .{&canonical_json.encodeKey(d.ed25519)});
        }
        try w.writeAll("},\"master_object\":");
        try w.writeAll(identity.master_object);
        try w.writeByte('}');
    }

    pub const ParseError = json.Error || error{BadStore};

    /// Reads an identity that `write` wrote.
    pub fn parse(gpa: Allocator, text: []const u8, arena: Allocator) ParseError!Identity {
        var nesting: json.Nesting = .{};
        var r = nesting.reader(text, arena);
        var master: ?[32]u8 = null;
        var pinned: ?[32]u8 = null;
        var identity: Identity = .{ .master = undefined, .pinned = undefined, .master_object = &.{} };
        errdefer identity.deinit(gpa);
        try r.beginObject();
        while (try r.nextKey()) |key| {
            if (std.mem.eql(u8, key, "master")) {
                master = try readStoredKey(&r);
            } else if (std.mem.eql(u8, key, "pinned")) {
                pinned = try readStoredKey(&r);
            } else if (std.mem.eql(u8, key, "self_signing")) {
                identity.self_signing = try readStoredKey(&r);
            } else if (std.mem.eql(u8, key, "user_signing")) {
                identity.user_signing = try readStoredKey(&r);
            } else if (std.mem.eql(u8, key, "broken")) {
                identity.has_broken_chain = try r.boolean();
            } else if (std.mem.eql(u8, key, "master_object")) {
                const raw = try r.raw();
                gpa.free(identity.master_object);
                identity.master_object = try gpa.dupe(u8, raw);
            } else if (std.mem.eql(u8, key, "devices")) {
                try r.beginObject();
                while (try r.nextKey()) |device_id| {
                    const ed25519 = try readStoredKey(&r);
                    try identity.devices.ensureUnusedCapacity(gpa, 1);
                    identity.devices.appendAssumeCapacity(.{ .device_id = try gpa.dupe(u8, device_id), .ed25519 = ed25519 });
                }
            } else try r.skip();
        }
        identity.master = master orelse return error.BadStore;
        identity.pinned = pinned orelse identity.master;
        return identity;
    }

    fn readStoredKey(r: *json.Reader) ParseError![32]u8 {
        const text = (try r.optionalString()) orelse return error.BadStore;
        return canonical_json.decodeKey(text) catch error.BadStore;
    }
};

const testing = std.testing;

test "a key object reads back as written, and signs and checks" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var keys: PrivateKeys = .generate(testing.io);
    defer keys.deinit();
    const master = keys.publicKey(.master).?;
    const ssk = keys.publicKey(.self_signing).?;
    var canonical: Writer.Allocating = .init(testing.allocator);
    defer canonical.deinit();
    try writeCanonicalKey(&canonical.writer, "@a:x", .self_signing, ssk);
    var name: [8 + 43]u8 = undefined;
    const s = keys.signature(.master, "@a:x", canonical.written(), &name).?;
    var object: Writer.Allocating = .init(testing.allocator);
    defer object.deinit();
    try writeKey(&object.writer, "@a:x", .self_signing, ssk, &.{s});
    try testing.expectEqualSlices(u8, &ssk, &try readKey(object.written(), "@a:x", .self_signing, arena));
    try testing.expectError(error.BadKeyObject, readKey(object.written(), "@b:x", .self_signing, arena));
    try testing.expectError(error.BadKeyObject, readKey(object.written(), "@a:x", .master, arena));
    var scratch: Writer.Allocating = .init(testing.allocator);
    defer scratch.deinit();
    var valid: canonical_json.ValidSignatures = .empty;
    defer valid.deinit(testing.allocator);
    try testing.expect(try isSignedBy(&valid, testing.allocator, object.written(), "@a:x", master, arena, &scratch));
    try testing.expect(!try isSignedBy(&valid, testing.allocator, object.written(), "@a:x", ssk, arena, &scratch));
    // A changed field breaks the signature, though the object signed
    // before is known.
    const forged = try std.mem.replaceOwned(u8, arena, object.written(), "self_signing", "user_signing");
    try testing.expect(!try isSignedBy(&valid, testing.allocator, forged, "@a:x", master, arena, &scratch));
    try testing.expect(try isSignedBy(&valid, testing.allocator, object.written(), "@a:x", master, arena, &scratch));
}

test "a private key keeps the public half and the seed it came from" {
    var keys: PrivateKeys = .generate(testing.io);
    defer keys.deinit();
    for (std.enums.values(Usage)) |u| {
        var fresh: olm.pk.Signing = .fromSeed(keys.seed(u).?);
        defer fresh.deinit();
        try testing.expectEqual(fresh.publicKey(), keys.publicKey(u).?);
        try testing.expectEqual(fresh.sign("message"), keys.sign(u, "message").?);
    }
    try testing.expect(!std.meta.eql(keys.publicKey(.master).?, keys.publicKey(.self_signing).?));
    // A key set in place of another answers for itself, and names itself
    // in its signatures.
    const seed: [seed_length]u8 = @splat(7);
    var signing: olm.pk.Signing = .fromSeed(seed);
    defer signing.deinit();
    keys.set(.master, signing);
    try testing.expectEqual(seed, keys.seed(.master).?);
    try testing.expectEqual(signing.publicKey(), keys.publicKey(.master).?);
    var name: [8 + 43]u8 = undefined;
    const s = keys.signature(.master, "@a:x", "message", &name).?;
    var expected_name: [8 + 43]u8 = undefined;
    try testing.expectEqualStrings(keyName(&expected_name, signing.publicKey()), s.key_name);
    try olm.verifyEd25519(signing.publicKey(), "message", s.signature);
    keys.deinit();
    for (std.enums.values(Usage)) |u| {
        try testing.expect(!keys.has(u));
        try testing.expectEqual(null, keys.publicKey(u));
        try testing.expectEqual(null, keys.seed(u));
    }
}

test "an identity reads back as the store keeps it" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = testing.allocator;
    var identity: Identity = .{ .master = @splat(1), .pinned = @splat(2), .self_signing = @splat(3), .master_object = try gpa.dupe(u8, "{\"user_id\":\"@a:x\"}") };
    defer identity.deinit(gpa);
    try identity.devices.append(gpa, .{ .device_id = try gpa.dupe(u8, "DEV"), .ed25519 = @splat(4) });
    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    try identity.write(&out.writer);
    var back = try Identity.parse(gpa, out.written(), arena_state.allocator());
    defer back.deinit(gpa);
    try testing.expect(back.isChanged());
    try testing.expectEqualSlices(u8, &identity.self_signing.?, &back.self_signing.?);
    try testing.expectEqual(null, back.user_signing);
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(4)), &back.signedDevice("DEV").?);
    try testing.expectEqualStrings(identity.master_object, back.master_object);
}
