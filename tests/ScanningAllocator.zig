//! An allocator that looks for a secret in what it hands out: in each
//! block as it is let go of, or moved by `remap`, and, when asked, in every
//! block still held. It looks for each run of `window` bytes of the secret,
//! and of the secret as the characters of a JSON string, as a request
//! carries it, so that a part of a copy counts too.
//!
//! `std.mem.Allocator.free` marks a block undefined before the allocator
//! sees it, which a safe build writes over, so a block let go of through
//! `free` shows nothing here. A block let go of with `rawFree`, or moved,
//! shows what it held.
//!
//! Modelled on `std.testing.FailingAllocator`, an allocator that wraps
//! another to watch what passes through it.

const ScanningAllocator = @This();

const std = @import("std");
const mem = std.mem;

internal_allocator: mem.Allocator,
/// The secret, and the secret as the characters of a JSON string.
needles: [2][]const u8,
json: []u8,
/// The blocks held, by address, with their lengths.
blocks: std.array_hash_map.Auto(usize, usize),
/// The number of blocks let go of, or moved, that held part of the secret.
found: usize,

/// The length of the runs of the secret looked for.
pub const window = 8;

pub fn init(internal_allocator: mem.Allocator, secret: []const u8) mem.Allocator.Error!ScanningAllocator {
    var json: std.Io.Writer.Allocating = .init(internal_allocator);
    errdefer json.deinit();
    std.json.Stringify.encodeJsonStringChars(secret, .{}, &json.writer) catch return error.OutOfMemory;
    const json_bytes = try json.toOwnedSlice();
    return .{
        .internal_allocator = internal_allocator,
        .needles = .{ secret, json_bytes },
        .json = json_bytes,
        .blocks = .empty,
        .found = 0,
    };
}

pub fn deinit(self: *ScanningAllocator) void {
    self.internal_allocator.free(self.json);
    self.blocks.deinit(self.internal_allocator);
    self.* = undefined;
}

pub fn allocator(self: *ScanningAllocator) mem.Allocator {
    return .{
        .ptr = self,
        .vtable = &.{
            .alloc = alloc,
            .resize = resize,
            .remap = remap,
            .free = free,
        },
    };
}

/// Whether `bytes` hold a run of `window` bytes of the secret, or all of
/// it if it is shorter.
pub fn holdsSecret(self: *const ScanningAllocator, bytes: []const u8) bool {
    for (self.needles) |needle| {
        const n = @min(window, needle.len);
        if (n == 0) continue;
        for (0..needle.len - n + 1) |i| {
            if (mem.find(u8, bytes, needle[i..][0..n]) != null) return true;
        }
    }
    return false;
}

/// The number of blocks still held that hold part of the secret.
pub fn countHeld(self: *const ScanningAllocator) usize {
    var n: usize = 0;
    for (self.blocks.keys(), self.blocks.values()) |address, len| {
        const block: [*]const u8 = @ptrFromInt(address);
        if (self.holdsSecret(block[0..len])) n += 1;
    }
    return n;
}

fn alloc(ctx: *anyopaque, len: usize, alignment: mem.Alignment, ra: usize) ?[*]u8 {
    const self: *ScanningAllocator = @ptrCast(@alignCast(ctx));
    const result = self.internal_allocator.rawAlloc(len, alignment, ra) orelse return null;
    self.blocks.put(self.internal_allocator, @intFromPtr(result), len) catch {
        self.internal_allocator.rawFree(result[0..len], alignment, ra);
        return null;
    };
    return result;
}

fn resize(ctx: *anyopaque, memory: []u8, alignment: mem.Alignment, new_len: usize, ra: usize) bool {
    const self: *ScanningAllocator = @ptrCast(@alignCast(ctx));
    // What a shrink lets go of, read while it is still the caller's.
    const lets_go = new_len < memory.len and self.holdsSecret(memory[new_len..]);
    if (!self.internal_allocator.rawResize(memory, alignment, new_len, ra)) return false;
    if (lets_go) self.found += 1;
    self.blocks.getPtr(@intFromPtr(memory.ptr)).?.* = new_len;
    return true;
}

fn remap(ctx: *anyopaque, memory: []u8, alignment: mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
    const self: *ScanningAllocator = @ptrCast(@alignCast(ctx));
    // A move lets go of the whole block, and a shrink in place of its end.
    const held = self.holdsSecret(memory);
    const lets_go = new_len < memory.len and self.holdsSecret(memory[new_len..]);
    // Room for the new entry before the move, which then cannot fail.
    self.blocks.ensureUnusedCapacity(self.internal_allocator, 1) catch return null;
    const new_ptr = self.internal_allocator.rawRemap(memory, alignment, new_len, ra) orelse return null;
    if (new_ptr != memory.ptr) {
        if (held) self.found += 1;
        _ = self.blocks.swapRemove(@intFromPtr(memory.ptr));
        self.blocks.putAssumeCapacityNoClobber(@intFromPtr(new_ptr), new_len);
    } else {
        if (lets_go) self.found += 1;
        self.blocks.getPtr(@intFromPtr(memory.ptr)).?.* = new_len;
    }
    return new_ptr;
}

fn free(ctx: *anyopaque, old_mem: []u8, alignment: mem.Alignment, ra: usize) void {
    const self: *ScanningAllocator = @ptrCast(@alignCast(ctx));
    if (self.holdsSecret(old_mem)) self.found += 1;
    _ = self.blocks.swapRemove(@intFromPtr(old_mem.ptr));
    self.internal_allocator.rawFree(old_mem, alignment, ra);
}

test ScanningAllocator {
    var scanning: ScanningAllocator = try .init(std.testing.allocator, "a \"quoted\" secret");
    defer scanning.deinit();
    const gpa = scanning.allocator();

    // Part of the secret, held and then let go of. `free` writes over the
    // block in a safe build before the allocator sees it, so whether it
    // counts as found depends on the build.
    const kept = try gpa.dupe(u8, "the \"quoted\" one");
    try std.testing.expectEqual(1, scanning.countHeld());
    gpa.free(kept);
    try std.testing.expectEqual(0, scanning.countHeld());
    const found = scanning.found;

    // The secret as JSON, let go of as it was.
    const sent = try gpa.dupe(u8, "{\"password\":\"a \\\"quoted\\\" secret\"}");
    try std.testing.expectEqual(1, scanning.countHeld());
    gpa.rawFree(sent, .of(u8), @returnAddress());
    try std.testing.expectEqual(found + 1, scanning.found);

    // The secret, zeroed before it is let go of.
    const zeroed = try gpa.dupe(u8, "a \"quoted\" secret");
    std.crypto.secureZero(u8, zeroed);
    gpa.rawFree(zeroed, .of(u8), @returnAddress());
    try std.testing.expectEqual(found + 1, scanning.found);
    try std.testing.expectEqual(0, scanning.countHeld());
}
