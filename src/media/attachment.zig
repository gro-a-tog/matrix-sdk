//! Encrypted attachments, as the client-server API's `EncryptedFile` has
//! them: a file encrypted with AES-256 in counter mode under a key and an
//! IV of its own, uploaded as it is, and described in the event by its URI,
//! its key as a JSON Web Key, its IV, and the SHA-256 hash of what was
//! uploaded.
//!
//!     var key: attachment.Key = .generate(io);
//!     var hashed: Io.Writer.Hashed(Sha256) = .initHasher(body, .init(.{}), &.{});
//!     var cipher: attachment.Cipher = .init(&hashed.writer, key, &buffer);
//!     _ = try plaintext.streamRemaining(&cipher.writer);
//!     try cipher.writer.flush();
//!     const file: attachment.EncryptedFile = .{ .url = uri, .key = key, .sha256 = hashed.hasher.finalResult() };
//!
//! A download checks the hash of the whole ciphertext before it decrypts a
//! byte, so that no plaintext of a file that was changed ever leaves the
//! library. Counter mode keeps no state beyond its position, so `Cipher`
//! both encrypts and decrypts.

const std = @import("std");
const Io = std.Io;
const Aes256 = std.crypto.core.aes.Aes256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const json = @import("../json.zig");
const native_endian = @import("builtin").cpu.arch.endian();

/// The key and the IV of one attachment.
pub const Key = struct {
    key: [32]u8,
    /// Eight random bytes and eight zero bytes: the first value of a
    /// 128-bit big-endian counter, as the specification's version 2 has it.
    iv: [16]u8,

    /// A new key and IV from the system's source of randomness.
    pub fn generate(io: Io) Key {
        var k: Key = undefined;
        io.random(&k.key);
        io.random(k.iv[0..8]);
        @memset(k.iv[8..], 0);
        return k;
    }
};

/// AES-256 in counter mode, with the whole of the IV as a 128-bit
/// big-endian counter, applied to a stream in pieces of any length. The
/// whole blocks of a piece go through the cipher several counters at once,
/// as `std.crypto.core.modes.ctr` sends them; the keystream left from a
/// block that a piece ended inside is kept for the next.
pub const Ctr = struct {
    aes: std.crypto.core.aes.AesEncryptCtx(Aes256),
    /// The counter of the next block of keystream.
    counter: [16]u8,
    keystream: [16]u8 = undefined,
    /// How much of `keystream` is used.
    used: u8 = 16,

    pub fn init(key: Key) Ctr {
        return .{ .aes = Aes256.initEnc(key.key), .counter = key.iv };
    }

    /// Writes `src` with the keystream applied into `dst`, which may be
    /// `src` itself, and moves past it.
    pub fn apply(c: *Ctr, dst: []u8, src: []const u8) void {
        std.debug.assert(dst.len >= src.len);
        var i: usize = 0;
        while (c.used < 16 and i < src.len) : (i += 1) {
            dst[i] = src[i] ^ c.keystream[c.used];
            c.used += 1;
        }
        const whole = (src.len - i) / 16 * 16;
        if (whole != 0) {
            c.applyBlocks(dst[i..][0..whole], src[i..][0..whole]);
            i += whole;
        }
        if (i < src.len) {
            c.aes.encrypt(&c.keystream, &c.counter);
            c.advance(1);
            c.used = 0;
            while (i < src.len) : (i += 1) {
                dst[i] = src[i] ^ c.keystream[c.used];
                c.used += 1;
            }
        }
    }

    fn advance(c: *Ctr, blocks: usize) void {
        const n = std.mem.readInt(u128, &c.counter, .big);
        std.mem.writeInt(u128, &c.counter, n +% blocks, .big);
    }

    /// Applies the keystream to whole blocks, a group of counters at a time
    /// through the cipher's `xorWide`, as `std.crypto.core.modes.ctrSlice`
    /// does. It departs from `ctrSlice` in how it makes the counters:
    /// `ctrSlice` writes each as a 128-bit integer with `std.mem.writeInt`,
    /// which the compiler turns into byte shifts and moves that cost four
    /// times what the cipher does, where here each is the counter's two
    /// halves in the lanes of a vector, added to and byte-swapped there. A
    /// group whose low half would carry goes a block at a time.
    fn applyBlocks(c: *Ctr, dst: []u8, src: []const u8) void {
        const count = @TypeOf(c.aes).block.parallel.optimal_parallel_blocks;
        const wide = 16 * count;
        const Lanes = @Vector(2, u64);
        const Bytes = @Vector(16, u8);
        // Each half big-endian, the high half first.
        const order: @Vector(16, i32) = switch (native_endian) {
            .little => .{ 7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8 },
            .big => .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        };
        var high = std.mem.readInt(u64, c.counter[0..8], .big);
        var low = std.mem.readInt(u64, c.counter[8..16], .big);
        var i: usize = 0;
        while (i < src.len) {
            if (i + wide <= src.len and low <= std.math.maxInt(u64) - count) {
                const base: Lanes = .{ high, low };
                var counters: [wide]u8 = undefined;
                inline for (0..count) |j| {
                    const lanes: Bytes = @bitCast(base + Lanes{ 0, j });
                    // A store of each vector: a bit cast of the array of
                    // vectors to bytes takes them apart byte by byte.
                    counters[16 * j ..][0..16].* = @shuffle(u8, lanes, undefined, order);
                }
                c.aes.xorWide(count, dst[i..][0..wide], src[i..][0..wide], counters);
                low += count;
                i += wide;
                continue;
            }
            var counter: [16]u8 = undefined;
            std.mem.writeInt(u64, counter[0..8], high, .big);
            std.mem.writeInt(u64, counter[8..16], low, .big);
            c.aes.xor(dst[i..][0..16], src[i..][0..16], counter);
            low +%= 1;
            high +%= @intFromBool(low == 0);
            i += 16;
        }
        std.mem.writeInt(u64, c.counter[0..8], high, .big);
        std.mem.writeInt(u64, c.counter[8..16], low, .big);
    }
};

/// A `Writer` that applies `Ctr` to everything written to it and sends the
/// result to an underlying `Writer`, modelled on `std.Io.Writer.Hashed`,
/// which passes on what it hashes. Its buffer is where the bytes are
/// transformed, so it must not be empty.
pub const Cipher = struct {
    out: *Io.Writer,
    ctr: Ctr,
    writer: Io.Writer,

    pub fn init(out: *Io.Writer, key: Key, buffer: []u8) Cipher {
        std.debug.assert(buffer.len != 0);
        return .{
            .out = out,
            .ctr = .init(key),
            .writer = .{
                .buffer = buffer,
                .vtable = &.{ .drain = drain },
            },
        };
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const c: *Cipher = @alignCast(@fieldParentPtr("writer", w));
        const buffered = w.buffer[0..w.end];
        c.ctr.apply(buffered, buffered);
        try c.out.writeAll(buffered);
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |bytes| {
            try c.writeThrough(bytes);
            n += bytes.len;
        }
        const pattern = data[data.len - 1];
        for (0..splat) |_| try c.writeThrough(pattern);
        return n + pattern.len * splat;
    }

    /// Transforms `bytes` through the buffer, a buffer's length at a time.
    fn writeThrough(c: *Cipher, bytes: []const u8) Io.Writer.Error!void {
        const buffer = c.writer.buffer;
        var rest = bytes;
        while (rest.len != 0) {
            const n = @min(rest.len, buffer.len);
            c.ctr.apply(buffer[0..n], rest[0..n]);
            try c.out.writeAll(buffer[0..n]);
            rest = rest[n..];
        }
    }
};

/// An encrypted file of an event: where it is, and what decrypts and
/// checks it. `url` points into the JSON it was read from.
pub const EncryptedFile = struct {
    url: []const u8,
    key: Key,
    /// The SHA-256 hash of the ciphertext.
    sha256: [32]u8,

    pub const ReadError = json.Error || error{
        /// A version other than 2, or a key that is not AES-256 in counter
        /// mode.
        UnsupportedEncryption,
        /// A field is missing, or its base64 does not decode to the length
        /// it must have.
        InvalidEncryptedFile,
    };

    /// Reads the `EncryptedFile` object that starts at the reader's
    /// position.
    pub fn read(r: *json.Reader) ReadError!EncryptedFile {
        var url: ?[]const u8 = null;
        var has_key = false;
        var has_iv = false;
        var has_hash = false;
        var file: EncryptedFile = undefined;
        try r.beginObject();
        while (try r.nextKey()) |name| {
            if (std.mem.eql(u8, name, "url")) {
                url = try r.optionalString();
            } else if (std.mem.eql(u8, name, "v")) {
                const v = (try r.optionalString()) orelse return error.UnsupportedEncryption;
                if (!std.mem.eql(u8, v, "v2")) return error.UnsupportedEncryption;
            } else if (std.mem.eql(u8, name, "iv")) {
                try decodeExact(&file.key.iv, try r.string());
                has_iv = true;
            } else if (std.mem.eql(u8, name, "key")) {
                try readJwk(r, &file.key.key);
                has_key = true;
            } else if (std.mem.eql(u8, name, "hashes")) {
                try r.beginObject();
                while (try r.nextKey()) |algorithm| {
                    if (std.mem.eql(u8, algorithm, "sha256")) {
                        try decodeExact(&file.sha256, try r.string());
                        has_hash = true;
                    } else try r.skip();
                }
            } else try r.skip();
        }
        if (!has_key or !has_iv or !has_hash) return error.InvalidEncryptedFile;
        file.url = url orelse return error.InvalidEncryptedFile;
        return file;
    }

    /// Reads `document`, an `EncryptedFile` object on its own.
    pub fn parse(document: []const u8, arena: std.mem.Allocator) ReadError!EncryptedFile {
        var nesting: json.Nesting = .{};
        var r = nesting.reader(document, arena);
        return read(&r);
    }

    /// Writes the object as the specification has it, with the key as a
    /// JSON Web Key in unpadded URL-safe base64 and the rest in unpadded
    /// standard base64.
    pub fn write(file: *const EncryptedFile, w: *Io.Writer) Io.Writer.Error!void {
        var k: [43]u8 = undefined;
        var iv: [22]u8 = undefined;
        var hash: [43]u8 = undefined;
        try w.writeAll("{\"v\":\"v2\",\"url\":");
        try json.writeString(w, file.url);
        try w.print(
            \\,"key":{{"kty":"oct","key_ops":["encrypt","decrypt"],"alg":"A256CTR","k":"{s}","ext":true}},"iv":"{s}","hashes":{{"sha256":"{s}"}}}}
        , .{
            std.base64.url_safe_no_pad.Encoder.encode(&k, &file.key.key),
            std.base64.standard_no_pad.Encoder.encode(&iv, &file.key.iv),
            std.base64.standard_no_pad.Encoder.encode(&hash, &file.sha256),
        });
    }

    /// Whether `ciphertext_hash`, the SHA-256 of what was downloaded, is
    /// the one the event gave, compared in time that does not depend on
    /// where they differ.
    pub fn isHash(file: *const EncryptedFile, ciphertext_hash: [32]u8) bool {
        return std.crypto.timing_safe.eql([32]u8, file.sha256, ciphertext_hash);
    }
};

/// Reads a JSON Web Key for AES-256 in counter mode into `key`.
fn readJwk(r: *json.Reader, key: *[32]u8) EncryptedFile.ReadError!void {
    var has_k = false;
    try r.beginObject();
    while (try r.nextKey()) |name| {
        if (std.mem.eql(u8, name, "k")) {
            try decodeExact(key, try r.string());
            has_k = true;
        } else if (std.mem.eql(u8, name, "alg")) {
            if (!std.mem.eql(u8, try r.string(), "A256CTR")) return error.UnsupportedEncryption;
        } else if (std.mem.eql(u8, name, "kty")) {
            if (!std.mem.eql(u8, try r.string(), "oct")) return error.UnsupportedEncryption;
        } else try r.skip();
    }
    if (!has_k) return error.InvalidEncryptedFile;
}

/// Decodes base64 of either alphabet, padded or not, as other clients
/// send both, into exactly `out.len` bytes.
fn decodeExact(out: []u8, text: []const u8) EncryptedFile.ReadError!void {
    const trimmed = std.mem.trimEnd(u8, text, "=");
    const codec = if (std.mem.findAny(u8, trimmed, "-_") != null) &std.base64.url_safe_no_pad else &std.base64.standard_no_pad;
    const n = codec.Decoder.calcSizeForSlice(trimmed) catch return error.InvalidEncryptedFile;
    if (n != out.len) return error.InvalidEncryptedFile;
    codec.Decoder.decode(out, trimmed) catch return error.InvalidEncryptedFile;
}

test Ctr {
    // NIST SP 800-38A, F.5.5: CTR-AES256.Encrypt.
    const key: Key = .{
        .key = .{ 0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4 },
        .iv = .{ 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff },
    };
    const plaintext = [_]u8{
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
        0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
    };
    const expected = [_]u8{
        0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28,
        0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90, 0xca, 0xca, 0xf5, 0xc5,
        0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c, 0xe8, 0x70, 0x17, 0xba, 0x2d, 0x84, 0x98, 0x8d,
        0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6, 0x13, 0xc2, 0xdd, 0x08, 0x45, 0x79, 0x41, 0xa6,
    };
    // Whole, and in pieces of every length that cut blocks.
    for (1..plaintext.len + 1) |piece| {
        var ctr: Ctr = .init(key);
        var out: [plaintext.len]u8 = undefined;
        var i: usize = 0;
        while (i < plaintext.len) : (i += piece) {
            const n = @min(piece, plaintext.len - i);
            ctr.apply(out[i..][0..n], plaintext[i..][0..n]);
        }
        try std.testing.expectEqualSlices(u8, &expected, &out);
    }
}

test "whole blocks agree with std's counter mode, across a carry into the high half" {
    var message: [4096 + 48]u8 = undefined;
    for (&message, 0..) |*b, i| b.* = @truncate(i *% 13);
    const lows = [_]u64{ 0, 5, std.math.maxInt(u64) - 3, std.math.maxInt(u64) };
    for (lows) |low| {
        var key: Key = .{ .key = @splat(9), .iv = undefined };
        std.mem.writeInt(u64, key.iv[0..8], 0x0102030405060708, .big);
        std.mem.writeInt(u64, key.iv[8..16], low, .big);
        var expected: [message.len]u8 = undefined;
        std.crypto.core.modes.ctr(std.crypto.core.aes.AesEncryptCtx(Aes256), Aes256.initEnc(key.key), &expected, &message, key.iv, .big);
        var ctr: Ctr = .init(key);
        var out: [message.len]u8 = undefined;
        ctr.apply(&out, &message);
        try std.testing.expectEqualSlices(u8, &expected, &out);
        const next = std.mem.readInt(u128, &key.iv, .big) +% (message.len / 16);
        try std.testing.expectEqual(next, std.mem.readInt(u128, &ctr.counter, .big));
    }
}

test "a counter that wraps carries into the IV's random half" {
    var key: Key = .{ .key = @splat(7), .iv = @splat(0) };
    @memset(key.iv[8..], 0xff);
    var ctr: Ctr = .init(key);
    var zeros: [32]u8 = @splat(0);
    ctr.apply(&zeros, &zeros);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1 }, &ctr.counter);
}

test Cipher {
    const key: Key = .{ .key = @splat(1), .iv = .{ 2, 2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0 } };
    var message: [1000]u8 = undefined;
    for (&message, 0..) |*b, i| b.* = @truncate(i *% 31);
    var expected: [message.len]u8 = undefined;
    var ctr: Ctr = .init(key);
    ctr.apply(&expected, &message);

    var out: [message.len]u8 = undefined;
    var sink: Io.Writer = .fixed(&out);
    var buffer: [48]u8 = undefined;
    var cipher: Cipher = .init(&sink, key, &buffer);
    try cipher.writer.writeAll(message[0..7]);
    try cipher.writer.writeAll(message[7..300]);
    try cipher.writer.writeVecAll(@constCast(&[_][]const u8{ message[300..301], message[301..900] }));
    try cipher.writer.writeAll(message[900..]);
    try cipher.writer.flush();
    try std.testing.expectEqualSlices(u8, &expected, sink.buffered());

    // Counter mode undoes itself.
    var back: [message.len]u8 = undefined;
    var plain: Io.Writer = .fixed(&back);
    var decrypt: Cipher = .init(&plain, key, &buffer);
    try decrypt.writer.writeAll(sink.buffered());
    try decrypt.writer.flush();
    try std.testing.expectEqualSlices(u8, &message, plain.buffered());
}

test EncryptedFile {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const file: EncryptedFile = .{
        .url = "mxc://example.org/abc",
        .key = .{ .key = @splat(0xab), .iv = .{ 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0 } },
        .sha256 = @splat(0xcd),
    };
    var buffer: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try file.write(&w);
    const back = try EncryptedFile.parse(w.buffered(), arena.allocator());
    try std.testing.expectEqualStrings(file.url, back.url);
    try std.testing.expectEqual(file.key, back.key);
    try std.testing.expect(back.isHash(file.sha256));

    // As another client writes it: padded base64, and the URL-safe
    // alphabet for the key.
    const other = try EncryptedFile.parse(
        \\{"url":"mxc://x/y","key":{"alg":"A256CTR","ext":true,"k":"qrvM3e7_ABEiM0RVZneImaq7zN3u_wARIjNEVWZ3iJk","key_ops":["encrypt","decrypt"],"kty":"oct"},"iv":"AQIDBAUGBwgAAAAAAAAAAA==","hashes":{"sha256":"zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0="},"v":"v2"}
    , arena.allocator());
    try std.testing.expectEqual(@as(u8, 0xaa), other.key.key[0]);
    try std.testing.expectEqual(file.key.iv, other.key.iv);

    try std.testing.expectError(error.UnsupportedEncryption, EncryptedFile.parse(
        \\{"v":"v1","url":"mxc://x/y"}
    , arena.allocator()));
    try std.testing.expectError(error.InvalidEncryptedFile, EncryptedFile.parse(
        \\{"v":"v2","url":"mxc://x/y","iv":"AQID"}
    , arena.allocator()));
}
