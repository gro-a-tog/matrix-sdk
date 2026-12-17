//! Reading JSON that is whole in memory, as the client-server API sends
//! it, with `std.json.Scanner` and no tree in between. A reader walks the
//! document once and keeps slices of it: the bytes of a string that has no
//! escapes, and the bytes of a whole value, such as an event or its
//! content, to store as they came.
//!
//! Modelled on how `std/json/static.zig` drives a `Scanner` in
//! `innerParse`: it peeks at the next token's type where a value may be of
//! several, takes object keys without a copy when they have no escapes,
//! and skips what it does not know with `skipValue`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Scanner = std.json.Scanner;

/// What reading a document fails with: the scanner's errors, a value of
/// another type than the reader expects, and running out of memory for a
/// string with escapes or for the nesting of the document.
pub const Error = Scanner.Error || Allocator.Error || error{UnexpectedToken};

/// A reader over one document. It borrows the document, which must outlive
/// every slice it returns.
pub const Reader = struct {
    scanner: Scanner,
    /// Where a string with escapes is decoded, so that it stays where it is
    /// while the reader goes on. The caller resets it when no decoded
    /// string is needed any more.
    arena: Allocator,

    /// Starts a reader over `input`. `stack` is the scanner's record of
    /// nesting, which a caller that reads many documents keeps between them
    /// so that a steady stream of documents allocates nothing, unlike
    /// `Scanner.initCompleteInput`, which starts each scanner empty. `finish`
    /// hands the stack back.
    pub fn init(gpa: Allocator, input: []const u8, stack: std.BitStackUnmanaged, arena: Allocator) Reader {
        var kept = stack;
        kept.bit_len = 0;
        return .{
            .scanner = .{
                .stack = kept,
                .allocator = gpa,
                .input = input,
                .is_end_of_input = true,
            },
            .arena = arena,
        };
    }

    /// Returns the scanner's stack, to pass to the next `init`.
    pub fn finish(r: *Reader) std.BitStackUnmanaged {
        const stack = r.scanner.stack;
        r.* = undefined;
        return stack;
    }

    /// The document the reader reads.
    pub fn document(r: *const Reader) []const u8 {
        return r.scanner.input;
    }

    pub fn peek(r: *Reader) Error!std.json.TokenType {
        return r.scanner.peekNextTokenType() catch |err| switch (err) {
            error.BufferUnderrun => unreachable, // The input is complete.
            else => |e| return e,
        };
    }

    fn next(r: *Reader) Error!std.json.Token {
        return r.scanner.next() catch |err| switch (err) {
            error.BufferUnderrun => unreachable, // The input is complete.
            else => |e| return e,
        };
    }

    /// Reads the `{` that starts an object.
    pub fn beginObject(r: *Reader) Error!void {
        if (try r.next() != .object_begin) return error.UnexpectedToken;
    }

    /// Reads the `[` that starts an array.
    pub fn beginArray(r: *Reader) Error!void {
        if (try r.next() != .array_begin) return error.UnexpectedToken;
    }

    /// Returns the next key of the object being read, or null at its end.
    /// A key with escapes is decoded into the arena. It takes the token
    /// without a peek, since the scanner allows only a key or the end of
    /// the object here.
    pub fn nextKey(r: *Reader) Error!?[]const u8 {
        const token = try r.next();
        if (token == .object_end) return null;
        return try r.finishString(token);
    }

    /// Whether the array being read has another value. Reads the `]` when
    /// it has none.
    pub fn hasNextItem(r: *Reader) Error!bool {
        if (try r.peek() == .array_end) {
            _ = try r.next();
            return false;
        }
        return true;
    }

    /// The type of the next value of the array being read, or null at its
    /// end, whose `]` it reads. It peeks once, where `hasNextItem` and a
    /// look at the value peek twice.
    pub fn nextItem(r: *Reader) Error!?std.json.TokenType {
        const next_type = try r.peek();
        if (next_type == .array_end) {
            _ = try r.next();
            return null;
        }
        return next_type;
    }

    /// Reads a string. One without escapes is a slice of the document, and
    /// one with escapes is decoded into the arena.
    pub fn string(r: *Reader) Error![]const u8 {
        if (try r.peek() != .string) return error.UnexpectedToken;
        return r.finishString(try r.next());
    }

    /// Reads the string that starts with `first`, the token the reader
    /// took, without peeking again, as `Scanner.nextAllocMax` takes the
    /// value it peeked at.
    fn finishString(r: *Reader, first: std.json.Token) Error![]const u8 {
        var decoded: std.ArrayList(u8) = .empty;
        var token = first;
        while (true) : (token = try r.next()) {
            switch (token) {
                .string => |s| {
                    if (decoded.items.len == 0) return s;
                    try decoded.appendSlice(r.arena, s);
                    return decoded.items;
                },
                .partial_string => |s| try decoded.appendSlice(r.arena, s),
                .partial_string_escaped_1 => |b| try decoded.appendSlice(r.arena, &b),
                .partial_string_escaped_2 => |b| try decoded.appendSlice(r.arena, &b),
                .partial_string_escaped_3 => |b| try decoded.appendSlice(r.arena, &b),
                .partial_string_escaped_4 => |b| try decoded.appendSlice(r.arena, &b),
                else => return error.UnexpectedToken,
            }
        }
    }

    /// Reads a string, or null for `null` and for a value of another type,
    /// which it skips.
    pub fn optionalString(r: *Reader) Error!?[]const u8 {
        if (try r.peek() == .string) return try r.finishString(try r.next());
        try r.skip();
        return null;
    }

    /// Reads an integer, or null for `null` and for any other value, which
    /// it skips.
    pub fn optionalInt(r: *Reader, comptime T: type) Error!?T {
        if (try r.peek() != .number) {
            try r.skip();
            return null;
        }
        const token = try r.next();
        const text = switch (token) {
            .number => |n| n,
            else => return error.UnexpectedToken,
        };
        return std.fmt.parseInt(T, text, 10) catch null;
    }

    /// Reads an integer, or 0 for anything else.
    pub fn int(r: *Reader, comptime T: type) Error!T {
        return (try r.optionalInt(T)) orelse 0;
    }

    /// Reads `true` or `false`, or false for anything else.
    pub fn boolean(r: *Reader) Error!bool {
        switch (try r.peek()) {
            .true => {
                _ = try r.next();
                return true;
            },
            .false => {
                _ = try r.next();
                return false;
            },
            else => {
                try r.skip();
                return false;
            },
        }
    }

    /// Skips the next value.
    pub fn skip(r: *Reader) Error!void {
        return r.scanner.skipValue();
    }

    /// Skips the next value and returns its bytes, as they are in the
    /// document.
    pub fn raw(r: *Reader) Error![]const u8 {
        _ = try r.peek(); // Moves the cursor to the first byte of the value.
        const start = r.scanner.cursor;
        try r.skip();
        return r.scanner.input[start..r.scanner.cursor];
    }

    /// Whether the object being read is at its end, without reading it.
    pub fn isObjectEnd(r: *Reader) Error!bool {
        return try r.peek() == .object_end;
    }
};

/// Room for the nesting of a small document read while a bigger one is
/// being read, such as an event's content during a sync. Each reader keeps
/// its nesting apart, since two scanners that shared one stack would
/// overwrite each other's. 64 bytes hold 512 levels, and a document nested
/// deeper fails with `error.OutOfMemory`, which a caller takes as content
/// it cannot read.
pub const Nesting = struct {
    buffer: [64]u8 = undefined,

    /// A reader over `input` that keeps its nesting in `n`, which must not
    /// move while the reader is in use. The stack borrows the buffer, and
    /// `refusing` refuses to grow it past.
    pub fn reader(n: *Nesting, input: []const u8, arena: Allocator) Reader {
        return .init(refusing, input, .{ .bytes = &n.buffer, .bit_len = 0 }, arena);
    }

    /// An allocator that refuses every request, built as
    /// `Allocator.failing` is but from `Allocator.noRemap` and its kin:
    /// `std.BitStack` asks to remap the buffer before it asks for new
    /// bytes, and `failing` takes a remap of memory it never gave for one
    /// that cannot happen, and reaches `unreachable`.
    const refusing: Allocator = .{
        .ptr = undefined,
        .vtable = &.{
            .alloc = Allocator.noAlloc,
            .resize = Allocator.noResize,
            .remap = Allocator.noRemap,
            .free = Allocator.noFree,
        },
    };
};

/// Reads the string at `path` in the object `document`, such as
/// `&.{ "m.relates_to", "event_id" }`, or null when the path leads to no
/// string. For the few fields of an event's content that the client reads.
pub fn findString(document: []const u8, path: []const []const u8, arena: Allocator) Error!?[]const u8 {
    var nesting: Nesting = .{};
    var r = nesting.reader(document, arena);
    return findIn(&r, path);
}

fn findIn(r: *Reader, path: []const []const u8) Error!?[]const u8 {
    if (!try seek(r, path[0 .. path.len - 1])) return null;
    return if (try findKey(r, path[path.len - 1])) try r.optionalString() else null;
}

/// Reads the integer at `path` in the object `document`, or null when the
/// path leads to no integer that fits `T`.
pub fn findInt(comptime T: type, document: []const u8, path: []const []const u8, arena: Allocator) Error!?T {
    var nesting: Nesting = .{};
    var r = nesting.reader(document, arena);
    if (!try seek(&r, path[0 .. path.len - 1])) return null;
    return if (try findKey(&r, path[path.len - 1])) try r.optionalInt(T) else null;
}

/// Moves the reader into the object at `path`, and returns whether there
/// is one.
fn seek(r: *Reader, path: []const []const u8) Error!bool {
    for (path) |key| {
        if (!try findKey(r, key)) return false;
    }
    return true;
}

/// Moves the reader to the value of `key` in the object that starts at its
/// position, and returns whether the object has the key.
fn findKey(r: *Reader, key: []const u8) Error!bool {
    if (try r.peek() != .object_begin) return false;
    try r.beginObject();
    while (try r.nextKey()) |k| {
        if (std.mem.eql(u8, k, key)) return true;
        try r.skip();
    }
    return false;
}

/// Writes `s` as a JSON string, with its quotes. Wraps
/// `std.json.Stringify.encodeJsonString`.
pub fn writeString(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    return std.json.Stringify.encodeJsonString(s, .{}, w);
}

test Reader {
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const doc =
        \\{"a": "plain", "bA": "esc\naped", "n": 42, "obj": {"x": [1, 2, {"y": true}]}, "t": true}
    ;
    var r: Reader = .init(gpa, doc, .empty, arena.allocator());
    var stack: std.BitStackUnmanaged = .empty;
    defer stack.deinit(gpa);
    errdefer stack = r.finish();
    try r.beginObject();
    try std.testing.expectEqualStrings("a", (try r.nextKey()).?);
    const plain = try r.string();
    try std.testing.expectEqualStrings("plain", plain);
    // A string without escapes is a slice of the document.
    try std.testing.expect(plain.ptr == doc.ptr + 7);
    try std.testing.expectEqualStrings("bA", (try r.nextKey()).?);
    try std.testing.expectEqualStrings("esc\naped", try r.string());
    try std.testing.expectEqualStrings("n", (try r.nextKey()).?);
    try std.testing.expectEqual(@as(i64, 42), try r.int(i64));
    try std.testing.expectEqualStrings("obj", (try r.nextKey()).?);
    try std.testing.expectEqualStrings(
        \\{"x": [1, 2, {"y": true}]}
    , try r.raw());
    try std.testing.expectEqualStrings("t", (try r.nextKey()).?);
    try std.testing.expect(try r.boolean());
    try std.testing.expectEqual(null, try r.nextKey());
    stack = r.finish();
}

test Nesting {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const deepest = @as([512]u8, @splat('[')) ++ @as([512]u8, @splat(']'));
    var fits: Nesting = .{};
    var r = fits.reader(&deepest, arena.allocator());
    try r.skip();
    // One level more fails as the reader's callers expect, as content they
    // cannot read.
    const deeper = "[" ++ deepest ++ "]";
    var full: Nesting = .{};
    var too_deep = full.reader(deeper, arena.allocator());
    try std.testing.expectError(error.OutOfMemory, too_deep.skip());
}

test findString {
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const scratch = arena.allocator();
    const content =
        \\{"body": "hi", "m.relates_to": {"rel_type": "m.annotation", "event_id": "$abc", "key": "+1"}}
    ;
    try std.testing.expectEqualStrings("$abc", (try findString(content, &.{ "m.relates_to", "event_id" }, scratch)).?);
    try std.testing.expectEqualStrings("hi", (try findString(content, &.{"body"}, scratch)).?);
    try std.testing.expectEqual(null, try findString(content, &.{"missing"}, scratch));
    try std.testing.expectEqual(null, try findString("[1]", &.{"body"}, scratch));
    try std.testing.expectEqual(@as(?u32, 7), try findInt(u32, "{\"a\":{\"b\":7}}", &.{ "a", "b" }, scratch));
    try std.testing.expectEqual(@as(?u32, null), try findInt(u32, "{\"a\":{\"c\":7}}", &.{ "a", "b" }, scratch));
}
