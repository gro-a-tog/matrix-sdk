//! Server-side key backup, `m.megolm_backup.v1.curve25519-aes-sha2`: each
//! room key goes to the server encrypted to the backup's public key with
//! libolm's PK encryption, and only the holder of its private key, kept in
//! secret storage, reads it back.
//!
//! A backup version's `auth_data` names the public key and carries
//! signatures; a device trusts the version only when one of them is its
//! user's verified master key or a verified device of its user, as
//! matrix-rust-sdk's `BackupMachine::verify_backup` decides, since a server
//! could otherwise make a backup to a key of its own and read every room
//! key a device uploads.
//!
//! Nothing here makes a request or keeps state: `Client` does both. The
//! plaintext of a backed-up key is the JSON of the specification's
//! `BackedUpSessionData`, with the session exported at its first known
//! index, as libolm's `olm_export_inbound_group_session` writes it.
//! Modelled on `std.crypto.aead` for encrypting into a buffer the caller
//! gives, with the owner's `olm.pk` doing the encryption.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const olm = @import("olm");
const json = @import("../json.zig");
const canonical_json = @import("canonical_json.zig");
const cross_signing = @import("cross_signing.zig");

pub const algorithm = "m.megolm_backup.v1.curve25519-aes-sha2";
/// The secret in secret storage that holds the private key, in base64.
pub const secret_name = "m.megolm_backup.v1";
/// How many room keys one upload carries, as matrix-rust-sdk sends them.
pub const batch_size = 100;

/// Writes the canonical `auth_data` of a backup to `public_key`, which its
/// signatures cover.
pub fn writeCanonicalAuthData(w: *Writer, public_key: [32]u8) Writer.Error!void {
    try w.print("{{\"public_key\":\"{s}\"}}", .{&canonical_json.encodeKey(public_key)});
}

/// Writes the `auth_data` of a backup to `public_key` with `signatures`.
pub fn writeAuthData(w: *Writer, public_key: [32]u8, signatures: []const cross_signing.Signature) Writer.Error!void {
    try w.print("{{\"public_key\":\"{s}\"", .{&canonical_json.encodeKey(public_key)});
    try cross_signing.writeSignatures(w, signatures);
    try w.writeByte('}');
}

/// The public key that `auth_data` names.
pub fn readPublicKey(auth_data: []const u8, arena: Allocator) (json.Error || error{BadBackup})![32]u8 {
    const text = (try json.findString(auth_data, &.{"public_key"}, arena)) orelse return error.BadBackup;
    return canonical_json.decodeKey(text) catch error.BadBackup;
}

/// A backup version as `GET /room_keys/version` answers: slices of the
/// answer.
pub const Version = struct {
    version: []const u8,
    algorithm: []const u8,
    /// The raw `auth_data` object.
    auth_data: []const u8,
};

pub fn readVersion(body: []const u8, arena: Allocator) (json.Error || error{BadBackup})!Version {
    var nesting: json.Nesting = .{};
    var r = nesting.reader(body, arena);
    var v: Version = .{ .version = "", .algorithm = "", .auth_data = "" };
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "version")) {
            v.version = (try r.optionalString()) orelse "";
        } else if (std.mem.eql(u8, key, "algorithm")) {
            v.algorithm = (try r.optionalString()) orelse "";
        } else if (std.mem.eql(u8, key, "auth_data")) {
            v.auth_data = try r.raw();
        } else try r.skip();
    }
    if (v.version.len == 0 or v.auth_data.len == 0) return error.BadBackup;
    return v;
}

/// What a room key carries beside its session, as the store keeps it.
pub const KeyInfo = struct {
    sender_key: [32]u8,
    signing_key: [32]u8,
    is_imported: bool,
};

/// Writes the plaintext of a backed-up room key: the session exported at
/// its first known index, and its sender's keys.
pub fn writePlaintext(w: *Writer, session: *const olm.megolm.InboundSession, info: KeyInfo) Writer.Error!void {
    const exported = session.exportAt(session.firstKnownIndex()) catch unreachable;
    var encoded: [olm.base64.encodedLength(olm.megolm.InboundSession.export_length)]u8 = undefined;
    try w.writeAll("{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"forwarding_curve25519_key_chain\":[],\"sender_claimed_keys\":{\"ed25519\":\"");
    try w.writeAll(&canonical_json.encodeKey(info.signing_key));
    try w.writeAll("\"},\"sender_key\":\"");
    try w.writeAll(&canonical_json.encodeKey(info.sender_key));
    try w.writeAll("\",\"session_key\":\"");
    try w.writeAll(olm.base64.encode(&encoded, &exported));
    try w.writeAll("\"}");
}

/// Writes the `KeyBackupData` of one room key: `plaintext` encrypted to
/// `public_key`. `ciphertext` is a buffer that grows to fit.
pub fn writeSessionData(w: *Writer, io: std.Io, gpa: Allocator, public_key: [32]u8, session: *const olm.megolm.InboundSession, info: KeyInfo, plaintext: *Writer.Allocating, ciphertext: *std.ArrayList(u8)) !void {
    plaintext.clearRetainingCapacity();
    try writePlaintext(&plaintext.writer, session, info);
    defer std.crypto.secureZero(u8, plaintext.writer.buffer);
    try ciphertext.resize(gpa, olm.pk.ciphertextLength(plaintext.written().len));
    const encryption: olm.pk.Encryption = .init(public_key);
    const msg = try encryption.encrypt(io, plaintext.written(), ciphertext.items);
    try w.print("{{\"first_message_index\":{d},\"forwarded_count\":{d},\"is_verified\":false,\"session_data\":{{\"ciphertext\":\"", .{
        session.firstKnownIndex(), @intFromBool(info.is_imported),
    });
    try writeBase64(w, msg.ciphertext);
    try w.print("\",\"ephemeral\":\"{s}\",\"mac\":\"", .{&canonical_json.encodeKey(msg.ephemeral_key)});
    try writeBase64(w, &msg.mac);
    try w.writeAll("\"}}");
}

fn writeBase64(w: *Writer, bytes: []const u8) Writer.Error!void {
    const out = try w.writableSlice(olm.base64.encodedLength(bytes.len));
    _ = olm.base64.encode(out, bytes);
}

pub const DecryptError = json.Error || olm.pk.Decryption.DecryptError || error{BadBackup};

/// Decrypts the `session_data` object of a backed-up room key into
/// `plaintext`, which grows to fit, and returns the plaintext.
pub fn decryptSessionData(decryption: *const olm.pk.Decryption, session_data: []const u8, arena: Allocator, gpa: Allocator, ciphertext: *std.ArrayList(u8), plaintext: *std.ArrayList(u8)) DecryptError![]u8 {
    var nesting: json.Nesting = .{};
    var r = nesting.reader(session_data, arena);
    var ephemeral: ?[32]u8 = null;
    var mac: ?[olm.pk.mac_length]u8 = null;
    var text: ?[]const u8 = null;
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "ephemeral")) {
            ephemeral = canonical_json.decodeKey((try r.optionalString()) orelse return error.BadBackup) catch return error.BadBackup;
        } else if (std.mem.eql(u8, key, "mac")) {
            var out: [olm.pk.mac_length]u8 = undefined;
            const decoded = canonical_json.decodeBase64(&out, (try r.optionalString()) orelse return error.BadBackup) catch return error.BadBackup;
            if (decoded.len != out.len) return error.BadBackup;
            mac = out;
        } else if (std.mem.eql(u8, key, "ciphertext")) {
            text = try r.optionalString();
        } else try r.skip();
    }
    const encoded = std.mem.trimEnd(u8, text orelse return error.BadBackup, "=");
    try ciphertext.resize(gpa, olm.base64.decodedLength(encoded.len) catch return error.BadBackup);
    const bytes = olm.base64.decode(ciphertext.items, encoded) catch return error.BadBackup;
    try plaintext.resize(gpa, olm.pk.maxPlaintextLength(bytes.len));
    return decryption.decrypt(.{
        .ciphertext = bytes,
        .mac = mac orelse return error.BadBackup,
        .ephemeral_key = ephemeral orelse return error.BadBackup,
    }, plaintext.items);
}

/// A backed-up room key, read from its plaintext: slices of it.
pub const RoomKey = struct {
    sender_key: [32]u8,
    signing_key: [32]u8,
    session_key: []const u8,
};

pub fn readPlaintext(plaintext: []const u8, arena: Allocator) (json.Error || error{BadBackup})!RoomKey {
    var nesting: json.Nesting = .{};
    var r = nesting.reader(plaintext, arena);
    var sender_key: ?[32]u8 = null;
    var signing_key: ?[32]u8 = null;
    var session_key: ?[]const u8 = null;
    var is_megolm = false;
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "algorithm")) {
            is_megolm = std.mem.eql(u8, (try r.optionalString()) orelse "", "m.megolm.v1.aes-sha2");
        } else if (std.mem.eql(u8, key, "sender_key")) {
            sender_key = canonical_json.decodeKey((try r.optionalString()) orelse return error.BadBackup) catch return error.BadBackup;
        } else if (std.mem.eql(u8, key, "session_key")) {
            session_key = try r.optionalString();
        } else if (std.mem.eql(u8, key, "sender_claimed_keys") and try r.peek() == .object_begin) {
            try r.beginObject();
            while (try r.nextKey()) |name| {
                if (std.mem.eql(u8, name, "ed25519")) {
                    signing_key = canonical_json.decodeKey((try r.optionalString()) orelse return error.BadBackup) catch return error.BadBackup;
                } else try r.skip();
            }
        } else try r.skip();
    }
    if (!is_megolm) return error.BadBackup;
    return .{
        .sender_key = sender_key orelse return error.BadBackup,
        .signing_key = signing_key orelse return error.BadBackup,
        .session_key = session_key orelse return error.BadBackup,
    };
}

const testing = std.testing;

test "a room key encrypts to a backup and decrypts with its private key only" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var outbound: olm.megolm.OutboundSession = .generate(testing.io);
    defer outbound.deinit();
    var inbound = try olm.megolm.InboundSession.init(&outbound.sessionKey());
    defer inbound.deinit();
    var decryption: olm.pk.Decryption = .generate(testing.io);
    defer decryption.deinit();
    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    var plaintext: Writer.Allocating = .init(gpa);
    defer plaintext.deinit();
    var ciphertext: std.ArrayList(u8) = .empty;
    defer ciphertext.deinit(gpa);
    const info: KeyInfo = .{ .sender_key = @splat(5), .signing_key = @splat(6), .is_imported = false };
    try writeSessionData(&out.writer, testing.io, gpa, decryption.key_pair.public_key, &inbound, info, &plaintext, &ciphertext);
    var nesting: json.Nesting = .{};
    var r = nesting.reader(out.written(), arena);
    var raw_session_data: []const u8 = "";
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "session_data")) raw_session_data = try r.raw() else try r.skip();
    }
    var cipher_buffer: std.ArrayList(u8) = .empty;
    defer cipher_buffer.deinit(gpa);
    var plain_buffer: std.ArrayList(u8) = .empty;
    defer plain_buffer.deinit(gpa);
    const clear = try decryptSessionData(&decryption, raw_session_data, arena, gpa, &cipher_buffer, &plain_buffer);
    const key = try readPlaintext(clear, arena);
    try testing.expectEqualSlices(u8, &info.sender_key, &key.sender_key);
    try testing.expectEqualSlices(u8, &info.signing_key, &key.signing_key);
    var exported: [olm.megolm.InboundSession.export_length]u8 = undefined;
    _ = try canonical_json.decodeBase64(&exported, key.session_key);
    var restored = try olm.megolm.InboundSession.import(&exported);
    defer restored.deinit();
    try testing.expectEqualSlices(u8, &inbound.id(), &restored.id());
    var other: olm.pk.Decryption = .generate(testing.io);
    defer other.deinit();
    try testing.expectError(error.AuthenticationFailed, decryptSessionData(&other, raw_session_data, arena, gpa, &cipher_buffer, &plain_buffer));
}
