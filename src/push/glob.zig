//! The glob patterns of push rules, matched as the specification and
//! matrix-rust-sdk match them: case-insensitively, `*` for any run of
//! characters and `?` for one character, against the whole value, or for
//! `content.body` against words of it.
//!
//! Both the pattern and the value are folded to lower case as they are
//! compared, so a match allocates nothing, and a pattern such as a display
//! name needs no copy. Folding covers ASCII only, where ruma folds all of
//! Unicode; a value that differs from a pattern only in the case of a
//! letter beyond ASCII does not match here.
//!
//! The search for a pattern's first byte is modelled on
//! `std.mem.findScalarPos`, a block of bytes compared at once, and the
//! rest on `std.ascii.findIgnoreCasePos`.

const std = @import("std");

/// Whether the whole of `value` matches `pattern`.
pub fn matches(pattern: []const u8, value: []const u8) bool {
    return matchesFrom(pattern, value, .any);
}

/// Whether `pattern` matches a run of words in
/// `value`: a match whose either end is the end of the value or lies
/// beside a character that is no word character, those being `[A-Za-z0-9_]`.
pub fn matchesWords(pattern: []const u8, value: []const u8) bool {
    if (eqlFolded(pattern, value)) return true;
    if (pattern.len == 0) return false;
    if (std.mem.findAny(u8, pattern, "*?") == null) return matchesLiteralWords(pattern, value);
    return matchesGlobWords(pattern, value);
}

/// What `?` and `*` may stand for: any character in a whole-value match,
/// and any character but a line feed in a word match, which ruma makes a
/// regular expression of, whose `.` stops at one.
const Wild = enum { any, no_newline };

fn matchesFrom(pattern: []const u8, value: []const u8, wild: Wild) bool {
    // Backtracks to the last `*` only, as wildcard matchers do, so a
    // match takes time in the product of the lengths at worst.
    var p: usize = 0;
    var v: usize = 0;
    var star: ?usize = null;
    var star_v: usize = 0;
    while (v < value.len) {
        if (p < pattern.len) switch (pattern[p]) {
            '*' => {
                star = p;
                p += 1;
                star_v = v;
                continue;
            },
            '?' => if (wild == .any or value[v] != '\n') {
                p += 1;
                v += charLen(value, v);
                continue;
            },
            else => if (std.ascii.toLower(pattern[p]) == std.ascii.toLower(value[v])) {
                p += 1;
                v += 1;
                continue;
            },
        };
        const s = star orelse return false;
        if (wild == .no_newline and value[star_v] == '\n') return false;
        star_v += charLen(value, star_v);
        p = s + 1;
        v = star_v;
    }
    while (p < pattern.len and pattern[p] == '*') p += 1;
    return p == pattern.len;
}

/// The length of the UTF-8 character that starts at `i`, or 1 for a byte
/// that starts none, so that `?` stands for a character as ruma's does.
fn charLen(value: []const u8, i: usize) usize {
    const n = std.unicode.utf8ByteSequenceLength(value[i]) catch return 1;
    return @min(n, value.len - i);
}

fn isWordChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

/// Whether a match may start at `i`: at the start of the value, after a
/// character that is no word character, or on one.
fn isWordStart(value: []const u8, i: usize) bool {
    return i == 0 or i == value.len or !isWordChar(value[i - 1]) or !isWordChar(value[i]);
}

/// Whether a match may end at `i`, by the same test from the other side.
fn isWordEnd(value: []const u8, i: usize) bool {
    return i == value.len or i == 0 or !isWordChar(value[i]) or !isWordChar(value[i - 1]);
}

/// `matchesWords` for a pattern with no `*` or `?`, which a caller that
/// keeps the pattern has checked once: the literal search of ruma's
/// `matches_word`, the first place the pattern occurs, and when that is
/// inside a word, the search again from the next word. It is kept as ruma
/// has it, so that both libraries give the same answer for the same rules.
pub fn matchesLiteralWords(pattern: []const u8, value: []const u8) bool {
    if (pattern.len == 0) return value.len == 0;
    var rest = value;
    while (findFolded(rest, 0, pattern)) |start| {
        const end = start + pattern.len;
        if (isWordStart(rest, start) and isWordEnd(rest, end)) return true;
        const non_word = for (rest[start..], start..) |c, i| {
            if (!isWordChar(c)) break i;
        } else return false;
        const word = for (rest[non_word..], non_word..) |c, i| {
            if (isWordChar(c)) break i;
        } else return false;
        rest = rest[word..];
    }
    return false;
}

/// A glob that matches a run of words: the regular expression
/// `(^|\W|\b)glob(\b|\W|$)` that ruma builds, tried at each start and end
/// that bounds a word.
fn matchesGlobWords(pattern: []const u8, value: []const u8) bool {
    for (0..value.len + 1) |start| {
        if (!isWordStart(value, start)) continue;
        if (start < value.len and value[start] & 0xc0 == 0x80) continue; // Inside a character.
        var end = value.len + 1;
        while (end > start) {
            end -= 1;
            if (!isWordEnd(value, end)) continue;
            if (end < value.len and value[end] & 0xc0 == 0x80) continue;
            if (matchesFrom(pattern, value[start..end], .no_newline)) return true;
        }
    }
    return false;
}

fn eqlFolded(pattern: []const u8, value: []const u8) bool {
    if (pattern.len != value.len) return false;
    for (pattern, value) |p, v| {
        if (std.ascii.toLower(p) != std.ascii.toLower(v)) return false;
    }
    return true;
}

/// Finds `pattern` in `value` from `start`, ignoring the case of ASCII
/// letters. The candidates are found sixteen places at a time, by the
/// pattern's first two bytes together, as the "packed pair" searches of
/// memchr libraries do, so that a common first letter, such as the `a` of
/// "alice", costs no compare of the rest at each place it occurs. A byte
/// ORed with 0x20 equals a lower-case letter only when it is that letter
/// in either case.
pub fn findFolded(value: []const u8, start: usize, pattern: []const u8) ?usize {
    if (pattern.len == 0) return start;
    if (pattern.len > value.len) return null;
    const last = value.len - pattern.len;
    const first = std.ascii.toLower(pattern[0]);
    var i = start;
    if (pattern.len >= 2) {
        const n = 16;
        const Block = @Vector(n, u8);
        const second = std.ascii.toLower(pattern[1]);
        const want_first: Block = @splat(first);
        const want_second: Block = @splat(second);
        const case_first: Block = @splat(if (std.ascii.isLower(first)) 0x20 else 0);
        const case_second: Block = @splat(if (std.ascii.isLower(second)) 0x20 else 0);
        // Each block reads the byte after it too, for the second byte. The
        // last block ends at the value's end and may cover places a block
        // before it covered, which found nothing there.
        if (i + n < value.len) while (true) {
            const x: Block = value[i..][0..n].*;
            const y: Block = value[i + 1 ..][0..n].*;
            const first_hits: u16 = @bitCast((x | case_first) == want_first);
            const second_hits: u16 = @bitCast((y | case_second) == want_second);
            var hits = first_hits & second_hits;
            while (hits != 0) : (hits &= hits - 1) {
                const at = i + @ctz(hits);
                if (at > last) return null;
                if (eqlFolded(pattern[2..], value[at + 2 ..][0 .. pattern.len - 2])) return at;
            }
            if (i + n + 1 == value.len) return null;
            i = @min(i + n, value.len - n - 1);
        };
    }
    while (i <= last) : (i += 1) {
        if (std.ascii.toLower(value[i]) == first and eqlFolded(pattern[1..], value[i + 1 ..][0 .. pattern.len - 1])) return i;
    }
    return null;
}

test matches {
    try std.testing.expect(matches("m.notice", "m.notice"));
    try std.testing.expect(matches("m.notice", "M.Notice"));
    try std.testing.expect(!matches("m.notice", "m.notices"));
    try std.testing.expect(matches("m.*", "m.room.message"));
    try std.testing.expect(matches("*", ""));
    try std.testing.expect(matches("a?c", "abc"));
    try std.testing.expect(matches("a?c", "a\u{e9}c"));
    try std.testing.expect(!matches("a?c", "ac"));
    try std.testing.expect(matches("*b*d", "abcbd"));
    try std.testing.expect(!matches("*b*d", "abcbde"));
}

test matchesWords {
    try std.testing.expect(matchesWords("alice", "hello alice!"));
    try std.testing.expect(matchesWords("alice", "ALICE"));
    try std.testing.expect(matchesWords("alice", "Alice, hi"));
    try std.testing.expect(!matchesWords("alice", "malice aforethought"));
    try std.testing.expect(matchesWords("alice", "malice and alice"));
    try std.testing.expect(matchesWords("@room", "hey @room"));
    try std.testing.expect(matchesWords("@room", "foo@roomx @room"));
    try std.testing.expect(!matchesWords("@room", "@roomy"));
    // A pattern that starts or ends on no word character bounds itself.
    try std.testing.expect(matchesWords("@room", "x@room"));
    try std.testing.expect(matchesWords("ali*", "say alison"));
    try std.testing.expect(!matchesWords("ali?", "say alison"));
    try std.testing.expect(matchesWords("ali??n", "say alison"));
    try std.testing.expect(!matchesWords("a*b", "a\nb"));
    try std.testing.expect(!matchesWords("", "anything"));
    try std.testing.expect(matchesWords("", ""));
}

test findFolded {
    const long = "the quick brown fox jumps over the lazy dog and then Alice arrived";
    try std.testing.expectEqual(@as(?usize, 53), findFolded(long, 0, "alice"));
    try std.testing.expectEqual(@as(?usize, 53), findFolded(long, 0, "ALICE"));
    try std.testing.expectEqual(@as(?usize, null), findFolded(long, 0, "bob"));
    try std.testing.expectEqual(@as(?usize, 1), findFolded("x@room", 0, "@room"));
    // Each length from below one block to past two, with the pattern at
    // each place, and in no place.
    var buffer: [40]u8 = undefined;
    for (2..buffer.len) |len| {
        @memset(buffer[0..len], 'x');
        try std.testing.expectEqual(@as(?usize, null), findFolded(buffer[0..len], 0, "aL"));
        for (0..len - 1) |at| {
            @memset(buffer[0..len], 'a');
            buffer[at] = 'A';
            buffer[at + 1] = 'l';
            try std.testing.expectEqual(@as(?usize, at), findFolded(buffer[0..len], 0, "al"));
            try std.testing.expectEqual(@as(?usize, at), findFolded(buffer[0..len], at, "al"));
        }
    }
}
