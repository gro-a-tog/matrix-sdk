//! Matrix's canonical JSON, the form that a signature covers: object keys
//! sorted by their code points, no whitespace, and strings with only the
//! escapes JSON demands, written as the specification's appendix "Signing
//! JSON" says. Signing and checking a signature both start from it.
//!
//! The strings are written by `std.json.Stringify.encodeJsonString` with
//! its default options, which escape exactly what canonical JSON escapes:
//! `"`, `\` and the control characters, with the short escapes where they
//! exist and `\u00xx` in lower case otherwise. The document is read as
//! `src/json.zig` reads one, with `std.json.Scanner` and no tree.

const canonical_json = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const json = @import("../json.zig");
const olm = @import("olm");

pub const Error = json.Error || Writer.Error;

pub const Options = struct {
    /// Keys of the top-level object to leave out, such as `signatures` and
    /// `unsigned`, which a signature does not cover.
    omit: []const []const u8 = &.{},
};

/// The keys that a signature never covers.
pub const unsigned_keys: []const []const u8 = &.{ "signatures", "unsigned" };

/// Writes `document`, one JSON value, in canonical form. The arena holds
/// each object's keys while they are sorted, and strings with escapes.
pub fn write(w: *Writer, document: []const u8, arena: Allocator, options: Options) Error!void {
    var nesting: json.Nesting = .{};
    var r = nesting.reader(document, arena);
    try writeValue(w, &r, arena, options.omit);
}

const Member = struct {
    key: []const u8,
    value: []const u8,

    fn lessThan(_: void, a: Member, b: Member) bool {
        return std.mem.order(u8, a.key, b.key) == .lt;
    }
};

fn writeValue(w: *Writer, r: *json.Reader, arena: Allocator, omit: []const []const u8) Error!void {
    switch (try r.peek()) {
        .object_begin => {
            var members: std.ArrayList(Member) = .empty;
            try r.beginObject();
            while (try r.nextKey()) |key| {
                for (omit) |o| {
                    if (std.mem.eql(u8, o, key)) {
                        try r.skip();
                        break;
                    }
                } else try members.append(arena, .{ .key = key, .value = try r.raw() });
            }
            std.mem.sortUnstable(Member, members.items, {}, Member.lessThan);
            try w.writeByte('{');
            for (members.items, 0..) |m, i| {
                if (i != 0) try w.writeByte(',');
                try json.writeString(w, m.key);
                try w.writeByte(':');
                // Each value is read again on its own, with room for its
                // own nesting, as `json.Nesting` keeps documents apart.
                var nesting: json.Nesting = .{};
                var inner = nesting.reader(m.value, arena);
                try writeValue(w, &inner, arena, &.{});
            }
            try w.writeByte('}');
        },
        .array_begin => {
            try r.beginArray();
            try w.writeByte('[');
            var is_first = true;
            while (try r.hasNextItem()) {
                if (!is_first) try w.writeByte(',');
                is_first = false;
                try writeValue(w, r, arena, &.{});
            }
            try w.writeByte(']');
        },
        .string => try json.writeString(w, try r.string()),
        // Numbers, booleans and null are written as they came; signed
        // JSON holds only integers, which have one form.
        else => try w.writeAll(std.mem.trim(u8, try r.raw(), " \t\r\n")),
    }
}

pub const VerifyError = Error || error{
    /// The object carries no signature of the key asked for.
    MissingSignature,
    /// The signature is not base64 of 64 bytes.
    BadSignature,
    SignatureVerificationFailed,
};

/// Checks the signature that `signer`'s key `key_id`, such as
/// `ed25519:DEVICE`, made on `object`, whose public half is `public_key`.
/// `scratch` holds the canonical form while it is checked.
pub fn verify(object: []const u8, signer: []const u8, key_id: []const u8, public_key: [32]u8, arena: Allocator, scratch: *Writer.Allocating) VerifyError!void {
    const encoded = (try json.findString(object, &.{ "signatures", signer, key_id }, arena)) orelse return error.MissingSignature;
    var signature: [olm.ed25519.signature_length]u8 = undefined;
    const decoded = decodeBase64(&signature, encoded) catch return error.BadSignature;
    if (decoded.len != signature.len) return error.BadSignature;
    scratch.clearRetainingCapacity();
    try write(&scratch.writer, object, arena, .{ .omit = unsigned_keys });
    try olm.verifyEd25519(public_key, scratch.written(), signature);
}

/// The signatures that `verify` found valid, so that an object that comes
/// again byte for byte is not checked again: a `/keys/query` answer brings
/// the same devices and cross-signing keys each time the client asks for
/// a user anew, as it does whenever a sync names the user as changed.
///
/// Each is kept as a SHA-256 of all that `verify` reads, each part after
/// its length as `std.Build.Cache.HashHelper.addBytes` adds bytes, so that
/// any other byte, signer, key name or key is checked in full. Only a
/// valid signature is kept, so one that failed fails again each time.
/// Modelled on `std.Build.Cache`, which keys what it knows by a digest of
/// its inputs, with SHA-256 where it uses SipHash: a server chooses the
/// objects, and a collision would pass one that no key signed.
pub const ValidSignatures = struct {
    digests: std.hash_map.Auto(Digest, void) = .empty,

    const Sha256 = std.crypto.hash.sha2.Sha256;
    pub const Digest = [Sha256.digest_length]u8;

    /// How many it keeps. A full set forgets them all and starts again,
    /// which costs only the checks; 4,096 digests take under 0.3 MiB.
    pub const max_count = 4096;

    pub const empty: ValidSignatures = .{};

    pub fn deinit(vs: *ValidSignatures, gpa: Allocator) void {
        vs.digests.deinit(gpa);
        vs.* = undefined;
    }

    /// Checks the signature as `verify` does, unless one that `vs` holds
    /// covers the same `object`, `signer`, `key_id` and `public_key`.
    pub fn verify(vs: *ValidSignatures, gpa: Allocator, object: []const u8, signer: []const u8, key_id: []const u8, public_key: [32]u8, arena: Allocator, scratch: *Writer.Allocating) VerifyError!void {
        var sha: Sha256 = .init(.{});
        for ([_][]const u8{ signer, key_id, &public_key, object }) |part| {
            sha.update(std.mem.asBytes(&part.len));
            sha.update(part);
        }
        const digest = sha.finalResult();
        if (vs.digests.contains(digest)) return;
        try canonical_json.verify(object, signer, key_id, public_key, arena, scratch);
        if (vs.digests.count() >= max_count) vs.digests.clearRetainingCapacity();
        try vs.digests.put(gpa, digest, {});
    }
};

/// Decodes unpadded base64, as Matrix writes keys and signatures, and also
/// a padded encoding, which some servers and clients send.
pub fn decodeBase64(out: []u8, text: []const u8) olm.base64.DecodeError![]u8 {
    const unpadded = std.mem.trimEnd(u8, text, "=");
    if (out.len < try olm.base64.decodedLength(unpadded.len)) return error.InvalidLength;
    return olm.base64.decode(out, unpadded);
}

/// Decodes a base64 public key of 32 bytes.
pub fn decodeKey(text: []const u8) error{BadKey}![32]u8 {
    var key: [32]u8 = undefined;
    const decoded = decodeBase64(&key, text) catch return error.BadKey;
    if (decoded.len != 32) return error.BadKey;
    return key;
}

/// The base64 of a 32-byte key, which Matrix writes in 43 characters.
pub const EncodedKey = [olm.base64.encodedLength(32)]u8;

pub fn encodeKey(key: [32]u8) EncodedKey {
    var out: EncodedKey = undefined;
    _ = olm.base64.encode(&out, &key);
    return out;
}

const testing = std.testing;

fn expectCanonical(expected: []const u8, document: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try write(&out.writer, document, arena.allocator(), .{});
    try testing.expectEqualStrings(expected, out.written());
}

test write {
    // The examples of the specification's appendix "Canonical JSON".
    try expectCanonical("{}", "{}");
    try expectCanonical(
        \\{"one":1,"two":"Two"}
    ,
        \\{
        \\    "one": 1,
        \\    "two": "Two"
        \\}
    );
    try expectCanonical(
        \\{"a":"1","b":"2"}
    ,
        \\{
        \\    "b": "2",
        \\    "a": "1"
        \\}
    );
    try expectCanonical(
        \\{"auth":{"mxid":"@john.doe:example.com","profile":{"display_name":"John Doe","three_pids":[{"address":"john.doe@example.org","medium":"email"},{"address":"123456789","medium":"msisdn"}]},"success":true}}
    ,
        \\{
        \\    "auth": {
        \\        "success": true,
        \\        "mxid": "@john.doe:example.com",
        \\        "profile": {
        \\            "display_name": "John Doe",
        \\            "three_pids": [
        \\                {
        \\                    "medium": "email",
        \\                    "address": "john.doe@example.org"
        \\                },
        \\                {
        \\                    "medium": "msisdn",
        \\                    "address": "123456789"
        \\                }
        \\            ]
        \\        }
        \\    }
        \\}
    );
    try expectCanonical(
        \\{"a":"日本語"}
    ,
        \\{
        \\    "a": "日本語"
        \\}
    );
    try expectCanonical(
        \\{"日":1,"本":2}
    ,
        \\{
        \\    "本": 2,
        \\    "日": 1
        \\}
    );
    try expectCanonical(
        \\{"a":"日"}
    ,
        \\{
        \\    "a": "\u65E5"
        \\}
    );
    try expectCanonical(
        \\{"a":null}
    ,
        \\{
        \\    "a": null
        \\}
    );
    try expectCanonical(
        \\{"a":"\n\u0001"}
    , "{\"a\": \"\\n\\u0001\"}");
}

test verify {
    // The specification's test vectors sign with the key whose seed is
    // SIGNING_KEY_SEED, as the Olm library's own test of them does.
    var seed: [olm.Account.seed_length]u8 = @splat(0);
    _ = try olm.base64.decodeLax(seed[0..32], "YJDBA9Xnr2sVqXD9Vj7XVUnmFZcZrlw8Md7kMW+3XA1");
    var account = olm.Account.generateDeterministic(seed);
    defer account.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var scratch: Writer.Allocating = .init(testing.allocator);
    defer scratch.deinit();
    const object =
        \\{"two": "Two", "one": 1, "unsigned": {"age_ts": 1}, "signatures": {"domain": {"ed25519:1": "KqmLSbO39/Bzb0QIYE82zqLwsA+PDzYIpIRA2sRQ4sL53+sN6/fpNSoqE7BP7vBZhG6kYdD13EIMJpvhJI+6Bw"}}}
    ;
    const public_key = account.identityKeys().ed25519;
    try verify(object, "domain", "ed25519:1", public_key, arena.allocator(), &scratch);
    try testing.expectError(error.MissingSignature, verify(object, "domain", "ed25519:2", public_key, arena.allocator(), &scratch));
    const forged =
        \\{"two": "Three", "one": 1, "signatures": {"domain": {"ed25519:1": "KqmLSbO39/Bzb0QIYE82zqLwsA+PDzYIpIRA2sRQ4sL53+sN6/fpNSoqE7BP7vBZhG6kYdD13EIMJpvhJI+6Bw"}}}
    ;
    try testing.expectError(error.SignatureVerificationFailed, verify(forged, "domain", "ed25519:1", public_key, arena.allocator(), &scratch));
}

test ValidSignatures {
    const gpa = testing.allocator;
    // The vector of `test verify`.
    var seed: [olm.Account.seed_length]u8 = @splat(0);
    _ = try olm.base64.decodeLax(seed[0..32], "YJDBA9Xnr2sVqXD9Vj7XVUnmFZcZrlw8Md7kMW+3XA1");
    var account = olm.Account.generateDeterministic(seed);
    defer account.deinit();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var scratch: Writer.Allocating = .init(gpa);
    defer scratch.deinit();
    const object =
        \\{"two": "Two", "one": 1, "unsigned": {"age_ts": 1}, "signatures": {"domain": {"ed25519:1": "KqmLSbO39/Bzb0QIYE82zqLwsA+PDzYIpIRA2sRQ4sL53+sN6/fpNSoqE7BP7vBZhG6kYdD13EIMJpvhJI+6Bw"}}}
    ;
    const public_key = account.identityKeys().ed25519;
    var valid: ValidSignatures = .empty;
    defer valid.deinit(gpa);
    try valid.verify(gpa, object, "domain", "ed25519:1", public_key, arena, &scratch);
    try testing.expectEqual(1, valid.digests.count());

    // The same bytes again pass without a check, which would write their
    // canonical form.
    scratch.clearRetainingCapacity();
    try scratch.writer.writeAll("untouched");
    try valid.verify(gpa, object, "domain", "ed25519:1", public_key, arena, &scratch);
    try testing.expectEqualStrings("untouched", scratch.written());

    // Another key name, signer, key or byte is checked in full, and what
    // fails is not kept.
    try testing.expectError(error.MissingSignature, valid.verify(gpa, object, "domain", "ed25519:2", public_key, arena, &scratch));
    try testing.expectError(error.MissingSignature, valid.verify(gpa, object, "other", "ed25519:1", public_key, arena, &scratch));
    // The same characters split otherwise between signer and key name.
    try testing.expectError(error.MissingSignature, valid.verify(gpa, object, "domaine", "d25519:1", public_key, arena, &scratch));
    var other_key = public_key;
    other_key[0] ^= 1;
    try testing.expectError(error.SignatureVerificationFailed, valid.verify(gpa, object, "domain", "ed25519:1", other_key, arena, &scratch));
    const forged =
        \\{"two": "Three", "one": 1, "unsigned": {"age_ts": 1}, "signatures": {"domain": {"ed25519:1": "KqmLSbO39/Bzb0QIYE82zqLwsA+PDzYIpIRA2sRQ4sL53+sN6/fpNSoqE7BP7vBZhG6kYdD13EIMJpvhJI+6Bw"}}}
    ;
    try testing.expectError(error.SignatureVerificationFailed, valid.verify(gpa, forged, "domain", "ed25519:1", public_key, arena, &scratch));
    try testing.expectError(error.SignatureVerificationFailed, valid.verify(gpa, forged, "domain", "ed25519:1", public_key, arena, &scratch));
    try testing.expectEqual(1, valid.digests.count());

    // A full set forgets what it held before it keeps another.
    var digest: ValidSignatures.Digest = @splat(0);
    while (valid.digests.count() < ValidSignatures.max_count) {
        std.mem.writeInt(u32, digest[0..4], valid.digests.count(), .little);
        try valid.digests.put(gpa, digest, {});
    }
    const unsigned_only =
        \\{"two": "Two", "one": 1, "unsigned": {"age_ts": 2}, "signatures": {"domain": {"ed25519:1": "KqmLSbO39/Bzb0QIYE82zqLwsA+PDzYIpIRA2sRQ4sL53+sN6/fpNSoqE7BP7vBZhG6kYdD13EIMJpvhJI+6Bw"}}}
    ;
    try valid.verify(gpa, unsigned_only, "domain", "ed25519:1", public_key, arena, &scratch);
    try testing.expectEqual(1, valid.digests.count());
}

test decodeKey {
    const key: [32]u8 = @splat(0xab);
    const encoded = encodeKey(key);
    try testing.expectEqual(key, try decodeKey(&encoded));
    try testing.expectEqual(key, try decodeKey(&encoded ++ "="));
    try testing.expectError(error.BadKey, decodeKey("abc"));
}
