//! Secret storage's cipher, `m.secret_storage.v1.aes-hmac-sha2`, and the
//! two ways a person holds its key: a recovery key in base58, or a
//! passphrase that PBKDF2 stretches.
//!
//! A secret, such as a cross-signing private key, lives in the user's
//! account data encrypted under a key that the server never sees. HKDF
//! derives an AES key and an HMAC key from that key and the secret's name,
//! AES-256 in counter mode encrypts, and HMAC-SHA-256 authenticates the
//! ciphertext. The key's own description in account data carries the MAC
//! of 32 zero bytes encrypted under the name "", which tells a key that
//! fits from one that does not, as the specification has it and as
//! matrix-rust-sdk's `SecretStorageKey` checks it.
//!
//! Nothing here allocates or makes a request: `Client` reads and writes the
//! account data. Modelled on `std.crypto.aead.aes_gcm` for `encrypt` and
//! `decrypt` into buffers the caller gives, with std's HKDF, HMAC, AES,
//! counter mode and PBKDF2.

const std = @import("std");
const crypto = std.crypto;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const HmacSha512 = crypto.auth.hmac.sha2.HmacSha512;
const Aes256 = crypto.core.aes.Aes256;
const base58 = @import("base58.zig");

pub const algorithm = "m.secret_storage.v1.aes-hmac-sha2";
pub const passphrase_algorithm = "m.pbkdf2";

pub const key_length = 32;
pub const iv_length = 16;
pub const mac_length = HmacSha256.mac_length;

/// The bytes a recovery key starts with, and the parity byte that ends it.
const recovery_prefix = [2]u8{ 0x8b, 0x01 };
const recovery_raw_length = recovery_prefix.len + key_length + 1;
/// The characters of a recovery key in base58, at most, and the spaces
/// that cut it into groups of four.
const recovery_chars = base58.calcSize(recovery_raw_length);
pub const max_recovery_key_length = recovery_chars + recovery_chars / 4;

/// The iterations of PBKDF2 that a new passphrase gets, as
/// matrix-rust-sdk's release builds give one.
pub const default_iterations = 500_000;

pub const RecoveryKeyError = error{
    /// Not base58 of 35 bytes.
    InvalidRecoveryKey,
    /// The first two bytes are not the specification's.
    BadPrefix,
    /// The parity byte does not match the key.
    BadParity,
};

pub const DecryptError = error{
    /// The MAC does not match: a wrong key, a wrong name, or a ciphertext
    /// that changed.
    AuthenticationFailed,
};

/// The key of secret storage.
pub const Key = struct {
    bytes: [key_length]u8,

    pub fn generate(io: std.Io) Key {
        var key: Key = undefined;
        io.random(&key.bytes);
        return key;
    }

    /// The key that `passphrase` stretches to with `salt`, as `m.pbkdf2`
    /// names it: PBKDF2 with HMAC-SHA-512.
    pub fn fromPassphrase(passphrase: []const u8, salt: []const u8, iterations: u32) error{WeakParameters}!Key {
        var key: Key = undefined;
        crypto.pwhash.pbkdf2(&key.bytes, passphrase, salt, iterations, HmacSha512) catch |err| switch (err) {
            error.WeakParameters => return error.WeakParameters,
            error.OutputTooLong => unreachable,
        };
        return key;
    }

    /// Reads a recovery key, in which whitespace counts for nothing.
    pub fn fromRecoveryKey(text: []const u8) RecoveryKeyError!Key {
        var compact: [max_recovery_key_length * 2]u8 = undefined;
        var n: usize = 0;
        for (text) |c| {
            if (std.ascii.isWhitespace(c)) continue;
            if (n == compact.len) return error.InvalidRecoveryKey;
            compact[n] = c;
            n += 1;
        }
        var raw: [recovery_raw_length + 8]u8 = undefined;
        defer crypto.secureZero(u8, &raw);
        const decoded = base58.decode(&raw, compact[0..n]) catch return error.InvalidRecoveryKey;
        if (decoded.len != recovery_raw_length) return error.InvalidRecoveryKey;
        if (!std.mem.eql(u8, decoded[0..2], &recovery_prefix)) return error.BadPrefix;
        var key: Key = .{ .bytes = decoded[2..][0..key_length].* };
        if (parity(&key.bytes) != decoded[recovery_raw_length - 1]) {
            key.deinit();
            return error.BadParity;
        }
        return key;
    }

    /// Writes the key as a recovery key into `out`: base58 of the prefix,
    /// the key and a parity byte, in groups of four characters.
    pub fn encodeRecoveryKey(key: *const Key, out: *[max_recovery_key_length]u8) []const u8 {
        var raw: [recovery_raw_length]u8 = undefined;
        defer crypto.secureZero(u8, &raw);
        raw[0..2].* = recovery_prefix;
        raw[2..][0..key_length].* = key.bytes;
        raw[recovery_raw_length - 1] = parity(&key.bytes);
        var chars: [recovery_chars]u8 = undefined;
        defer crypto.secureZero(u8, &chars);
        const encoded = base58.encode(&chars, &raw) catch unreachable;
        var n: usize = 0;
        for (encoded, 0..) |c, i| {
            if (i != 0 and i % 4 == 0) {
                out[n] = ' ';
                n += 1;
            }
            out[n] = c;
            n += 1;
        }
        return out[0..n];
    }

    /// Encrypts `plaintext`, the secret called `name`, into `ciphertext`,
    /// which holds as many bytes, under a fresh IV, and returns the IV and
    /// the MAC.
    pub fn encrypt(key: *const Key, io: std.Io, name: []const u8, plaintext: []const u8, ciphertext: []u8) Sealed {
        var iv: [iv_length]u8 = undefined;
        io.random(&iv);
        return key.encryptWithIv(name, plaintext, ciphertext, iv);
    }

    /// `encrypt` with the IV given, of which bit 63 is cleared, as the
    /// specification asks so that counter modes that count in 64 bits
    /// agree with those that count in 128.
    pub fn encryptWithIv(key: *const Key, name: []const u8, plaintext: []const u8, ciphertext: []u8, iv: [iv_length]u8) Sealed {
        var keys = derive(key, name);
        defer keys.deinit();
        var sealed: Sealed = .{ .iv = iv, .mac = undefined };
        sealed.iv[8] &= 0x7f;
        const aes = Aes256.initEnc(keys.aes);
        crypto.core.modes.ctr(@TypeOf(aes), aes, ciphertext[0..plaintext.len], plaintext, sealed.iv, .big);
        HmacSha256.create(&sealed.mac, ciphertext[0..plaintext.len], &keys.hmac);
        return sealed;
    }

    /// Checks the MAC of `ciphertext`, the secret called `name`, and
    /// decrypts it into `plaintext`, which holds as many bytes.
    pub fn decrypt(key: *const Key, name: []const u8, ciphertext: []const u8, sealed: Sealed, plaintext: []u8) DecryptError!void {
        var keys = derive(key, name);
        defer keys.deinit();
        var expected: [mac_length]u8 = undefined;
        HmacSha256.create(&expected, ciphertext, &keys.hmac);
        var is_equal = crypto.timing_safe.eql([mac_length]u8, expected, sealed.mac);
        // The caller learns whether the key fits, so it is no secret.
        crypto.timing_safe.declassify(&is_equal);
        if (!is_equal) return error.AuthenticationFailed;
        const aes = Aes256.initEnc(keys.aes);
        crypto.core.modes.ctr(@TypeOf(aes), aes, plaintext[0..ciphertext.len], ciphertext, sealed.iv, .big);
    }

    /// The IV and MAC that a key's description carries: 32 zero bytes
    /// encrypted under the name "".
    pub fn describe(key: *const Key, io: std.Io) Sealed {
        var ciphertext: [32]u8 = undefined;
        return key.encrypt(io, "", &@as([32]u8, @splat(0)), &ciphertext);
    }

    /// Checks the key against the IV and MAC of its description.
    pub fn check(key: *const Key, sealed: Sealed) DecryptError!void {
        var ciphertext: [32]u8 = undefined;
        const again = key.encryptWithIv("", &@as([32]u8, @splat(0)), &ciphertext, sealed.iv);
        var is_equal = crypto.timing_safe.eql([mac_length]u8, again.mac, sealed.mac);
        crypto.timing_safe.declassify(&is_equal);
        if (!is_equal) return error.AuthenticationFailed;
    }

    /// Overwrites the key.
    pub fn deinit(key: *Key) void {
        crypto.secureZero(u8, &key.bytes);
    }
};

/// The IV of a secret's ciphertext and the MAC that covers it.
pub const Sealed = struct {
    iv: [iv_length]u8,
    mac: [mac_length]u8,
};

const Keys = struct {
    aes: [Aes256.key_bits / 8]u8,
    hmac: [32]u8,

    fn deinit(keys: *Keys) void {
        crypto.secureZero(u8, &keys.aes);
        crypto.secureZero(u8, &keys.hmac);
    }
};

/// The AES and HMAC keys of the secret called `name`: HKDF-SHA-256 of the
/// key with 32 zero bytes of salt and the name as its info.
fn derive(key: *const Key, name: []const u8) Keys {
    var prk = HkdfSha256.extract(&@as([32]u8, @splat(0)), &key.bytes);
    defer crypto.secureZero(u8, &prk);
    var out: [64]u8 = undefined;
    defer crypto.secureZero(u8, &out);
    HkdfSha256.expand(&out, name, prk);
    return .{ .aes = out[0..32].*, .hmac = out[32..64].* };
}

fn parity(key: *const [key_length]u8) u8 {
    var p: u8 = recovery_prefix[0] ^ recovery_prefix[1];
    for (key) |b| p ^= b;
    return p;
}

const testing = std.testing;
const olm = @import("olm");

fn decodeBase64(comptime text: []const u8) [olm.base64.decodedLength(std.mem.trimEnd(u8, text, "=").len) catch unreachable]u8 {
    var out: [olm.base64.decodedLength(std.mem.trimEnd(u8, text, "=").len) catch unreachable]u8 = undefined;
    _ = olm.base64.decode(&out, std.mem.trimEnd(u8, text, "=")) catch unreachable;
    return out;
}

test "a recovery key reads as matrix-rust-sdk's test reads it, with any whitespace" {
    const expected = [32]u8{
        159, 189, 70,  187, 52,  81,  113, 198, 246, 2,  44,  154, 37,  213, 104, 27,
        165, 78,  236, 106, 108, 73,  83,  243, 173, 192, 185, 110, 157, 145, 173, 163,
    };
    const key = try Key.fromRecoveryKey("EsT           pRvZTnjck8    YrhRAtw XLS84Nr2r9S9LGAWDaExVAPBvLRK   ");
    try testing.expectEqualSlices(u8, &expected, &key.bytes);
    try testing.expectError(error.BadParity, Key.fromRecoveryKey("EsTpRvZTnjck8YrhRAtwXLS84Nr2r9S9LGAWDaExVAPBvLRk"));
    try testing.expectError(error.BadPrefix, Key.fromRecoveryKey("AATpRvZTnjck8YrhRAtwXLS84Nr2r9S9LGAWDaExVAPBvLRk"));
    try testing.expectError(error.InvalidRecoveryKey, Key.fromRecoveryKey("AATpRvZTnjck8YrhRAtwXLS84Nr2r9S9"));
    try testing.expectError(error.InvalidRecoveryKey, Key.fromRecoveryKey("AATpRvZTnjck8YrhRAtwXLS84Nr0OIl"));
    var out: [max_recovery_key_length]u8 = undefined;
    try testing.expectEqualStrings("EsTp RvZT njck 8Yrh RAtw XLS8 4Nr2 r9S9 LGAW DaEx VAPB vLRK", key.encodeRecoveryKey(&out));
}

test "a recovery key and a passphrase pass the check of descriptions that Element wrote" {
    const key = try Key.fromRecoveryKey("EsTj 3yST y93F SLpB jJsz eAXc 2XzA ygD3 w69H fGaN TKBj jXEd");
    try key.check(.{
        .iv = decodeBase64("xv5b6/p3ExEw++wTyfSHEg=="),
        .mac = decodeBase64("ujBBbXahnTAMkmPUX2/0+VTfUh63pGyVRuBcDMgmJC8="),
    });
    const stretched = try Key.fromPassphrase("It's a secret to everybody", "IuLnH7S85YtZmkkBJKwNUKxWF42g9O1H", 10);
    const description: Sealed = .{
        .iv = decodeBase64("gH2iNpiETFhApvW6/FFEJQ"),
        .mac = decodeBase64("9Lw12m5SKDipNghdQXKjgpfdj1/K7HFI2brO+UWAGoM"),
    };
    try stretched.check(description);
    const wrong = try Key.fromPassphrase("It's a secret to nobody", "IuLnH7S85YtZmkkBJKwNUKxWF42g9O1H", 10);
    try testing.expectError(error.AuthenticationFailed, wrong.check(description));
}

test "a secret decrypts under its own name and key only" {
    const io = testing.io;
    const key: Key = .{ .bytes = @splat(7) };
    const secret = "the master key in base64";
    var ciphertext: [secret.len]u8 = undefined;
    const sealed = key.encrypt(io, "m.cross_signing.master", secret, &ciphertext);
    try testing.expectEqual(0, sealed.iv[8] & 0x80);
    var plaintext: [secret.len]u8 = undefined;
    try key.decrypt("m.cross_signing.master", &ciphertext, sealed, &plaintext);
    try testing.expectEqualStrings(secret, &plaintext);
    try testing.expectError(error.AuthenticationFailed, key.decrypt("m.cross_signing.self_signing", &ciphertext, sealed, &plaintext));
    const other: Key = .{ .bytes = @splat(8) };
    try testing.expectError(error.AuthenticationFailed, other.decrypt("m.cross_signing.master", &ciphertext, sealed, &plaintext));
    try key.check(key.describe(io));
    try testing.expectError(error.AuthenticationFailed, other.check(key.describe(io)));
}
