//! Base58 with Bitcoin's alphabet, the form the Matrix specification gives
//! a recovery key in ("Key representation" under secret storage). No
//! library on the owner's forge does it, and std has none, so it is here.
//!
//! The encoding reads its input as one big-endian number and writes it in
//! base 58, with one `1` for each leading zero byte; decoding reverses it.
//! The work grows with the square of the length, which a key of 35 bytes
//! keeps small. Modelled on `std.base64`: an alphabet, a size bound, and
//! `encode` and `decode` into a buffer the caller gives.

const std = @import("std");

pub const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".*;

comptime {
    std.debug.assert(alphabet.len == 58);
}

pub const Error = error{
    /// A character outside the alphabet.
    InvalidCharacter,
    /// The buffer is too small for the result.
    NoSpaceLeft,
};

/// The most characters `encode` writes for `source_len` bytes: each byte
/// takes log(256)/log(58), under 1.37, characters.
pub fn calcSize(source_len: usize) usize {
    return source_len * 137 / 100 + 1;
}

/// The most bytes `decode` writes for `source_len` characters: each
/// character gives log(58)/log(256), under 0.74, bytes.
pub fn calcSizeUpperBound(source_len: usize) usize {
    return source_len * 733 / 1000 + 1;
}

/// Writes `source` in base58 into `dest` and returns the characters.
pub fn encode(dest: []u8, source: []const u8) Error![]const u8 {
    var zeros: usize = 0;
    while (zeros < source.len and source[zeros] == 0) zeros += 1;
    // Base-58 digits, least significant first, as the number grows.
    var digits_len: usize = 0;
    for (source[zeros..]) |byte| {
        var carry: u32 = byte;
        for (dest[0..digits_len]) |*d| {
            carry += @as(u32, d.*) << 8;
            d.* = @intCast(carry % 58);
            carry /= 58;
        }
        while (carry != 0) {
            if (digits_len == dest.len) return error.NoSpaceLeft;
            dest[digits_len] = @intCast(carry % 58);
            digits_len += 1;
            carry /= 58;
        }
    }
    if (zeros + digits_len > dest.len) return error.NoSpaceLeft;
    // Most significant first, after the leading ones.
    std.mem.reverse(u8, dest[0..digits_len]);
    std.mem.copyBackwards(u8, dest[zeros..][0..digits_len], dest[0..digits_len]);
    for (dest[zeros..][0..digits_len]) |*d| d.* = alphabet[d.*];
    @memset(dest[0..zeros], alphabet[0]);
    return dest[0 .. zeros + digits_len];
}

const decode_table: [256]u8 = blk: {
    var table: [256]u8 = @splat(0xff);
    for (alphabet, 0..) |c, i| table[c] = i;
    break :blk table;
};

/// Reads the base58 `source` into `dest` and returns the bytes.
pub fn decode(dest: []u8, source: []const u8) Error![]u8 {
    var zeros: usize = 0;
    while (zeros < source.len and source[zeros] == alphabet[0]) zeros += 1;
    // Bytes, least significant first, as the number grows.
    var bytes_len: usize = 0;
    for (source[zeros..]) |c| {
        const value = decode_table[c];
        if (value == 0xff) return error.InvalidCharacter;
        var carry: u32 = value;
        for (dest[0..bytes_len]) |*b| {
            carry += @as(u32, b.*) * 58;
            b.* = @truncate(carry);
            carry >>= 8;
        }
        while (carry != 0) {
            if (bytes_len == dest.len) return error.NoSpaceLeft;
            dest[bytes_len] = @truncate(carry);
            bytes_len += 1;
            carry >>= 8;
        }
    }
    if (zeros + bytes_len > dest.len) return error.NoSpaceLeft;
    std.mem.reverse(u8, dest[0..bytes_len]);
    std.mem.copyBackwards(u8, dest[zeros..][0..bytes_len], dest[0..bytes_len]);
    @memset(dest[0..zeros], 0);
    return dest[0 .. zeros + bytes_len];
}

const testing = std.testing;

test "base58 round-trips, and keeps leading zeros as ones" {
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "", "" },
        .{ "\x00", "1" },
        .{ "\x00\x00\x01", "112" },
        .{ "Hello World!", "2NEpo7TZRRrLZSi2U" },
        .{ "\x00\x00\x28\x7f\xb4\xcd", "11233QC4" },
    };
    for (cases) |case| {
        var encoded: [64]u8 = undefined;
        try testing.expectEqualStrings(case[1], try encode(&encoded, case[0]));
        var decoded: [64]u8 = undefined;
        try testing.expectEqualSlices(u8, case[0], try decode(&decoded, case[1]));
    }
}

test "base58 refuses a character outside the alphabet and a buffer too small" {
    var out: [64]u8 = undefined;
    try testing.expectError(error.InvalidCharacter, decode(&out, "0OIl"));
    try testing.expectError(error.NoSpaceLeft, decode(out[0..1], "2NEpo7TZRRrLZSi2U"));
    try testing.expectError(error.NoSpaceLeft, encode(out[0..2], "Hello World!"));
}
