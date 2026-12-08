//! A cache of media on disk: one file for each download or thumbnail,
//! under a size limit, which drops the files used least recently first.
//!
//! The directory is its own index. A file's name is the first half of the
//! SHA-256 of its request in hex, so a hit opens the file by its name and
//! reads no list; its time of modification is when it was last used, which
//! a hit sets. Only a file going in needs to know what the directory holds,
//! to keep under the limit, so the first one lists the directory and the
//! cache keeps the list from then on. SQLite holds nothing of it, so that
//! opening the store costs what it did.
//!
//! Each file starts with a header, the magic bytes and the content type the
//! server gave, and then the bytes it served. A file is written unnamed and
//! named only once it is whole, as `std.Io.File.Atomic` does, so that a
//! download that fails leaves nothing, and a reader never sees half a file.
//!
//! With no path, the cache keeps nothing, and its unnamed files, which an
//! encrypted download needs while it checks a hash, go in the working
//! directory.
//!
//! Modelled on `std.Io.Dir` for the operations on a directory and their
//! errors, and on `std.Io.File.Atomic` for `Pending`.

const Cache = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const File = Io.File;
const Sha256 = std.crypto.hash.sha2.Sha256;

const log = std.log.scoped(.matrix_media);

gpa: Allocator,
io: Io,
/// The directory, or null for none, which the cache does not copy, and
/// `path_suffix` after it.
path: ?[]const u8,
path_suffix: []const u8 = "",
/// How many bytes the files may take together, headers included.
max_bytes: u64,
dir: ?Io.Dir = null,
/// The files, the one used least recently first, once one has gone in.
entries: std.ArrayList(Entry) = .empty,
total_bytes: u64 = 0,
is_listed: bool = false,

/// A file's name: 32 hex digits.
pub const Name = [32]u8;

pub const Entry = struct {
    name: Name,
    size: u64,
    used: i96,
};

pub const magic = "mxc\x01";

pub const Options = struct {
    /// The directory, which must outlive the cache, or null for none.
    path: ?[]const u8 = null,
    /// What follows `path` in the directory's name, such as ".media" after
    /// the path of a store.
    path_suffix: []const u8 = "",
    max_bytes: u64 = 256 * 1024 * 1024,
};

/// Makes a cache that touches the disk only when first used, so that a
/// client that never downloads pays nothing for it.
pub fn init(gpa: Allocator, io: Io, options: Options) Cache {
    return .{
        .gpa = gpa,
        .io = io,
        .path = options.path,
        .path_suffix = options.path_suffix,
        .max_bytes = if (options.path == null) 0 else options.max_bytes,
    };
}

pub fn deinit(cache: *Cache) void {
    if (cache.dir) |d| if (cache.path != null) d.close(cache.io);
    cache.entries.deinit(cache.gpa);
    cache.* = undefined;
}

/// The name of the file for `key`, a request written out, such as
/// "download mxc://example.org/abc".
pub fn nameOf(key: []const u8) Name {
    var hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(key, &hash, .{});
    return std.fmt.bytesToHex(hash[0..16], .lower);
}

/// Whether the cache keeps files at all.
pub fn isEnabled(cache: *const Cache) bool {
    return cache.max_bytes != 0;
}

/// The directory, created and opened the first time it is needed.
pub fn directory(cache: *Cache) !Io.Dir {
    if (cache.dir) |d| return d;
    const d = if (cache.path) |p| blk: {
        var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
        const full = std.mem.print(&buffer, "{s}{s}", .{ p, cache.path_suffix }) catch return error.NameTooLong;
        break :blk try Io.Dir.cwd().createDirPathOpen(cache.io, full, .{ .open_options = .{ .iterate = true } });
    } else Io.Dir.cwd();
    cache.dir = d;
    return d;
}

/// A file that the cache holds, open at the first byte after its header.
pub const Hit = struct {
    reader: File.Reader,
    /// How many bytes follow the header.
    size: u64,
    header_len: u16,
    content_type_buffer: [255]u8,
    content_type_len: u8,

    pub fn contentType(hit: *const Hit) []const u8 {
        return hit.content_type_buffer[0..hit.content_type_len];
    }

    /// Moves back to the first byte after the header, to read the file again.
    pub fn rewind(hit: *Hit) File.Reader.SeekError!void {
        return hit.reader.seekTo(hit.header_len);
    }

    pub fn close(hit: *Hit) void {
        hit.reader.file.close(hit.reader.io);
        hit.* = undefined;
    }
};

/// Opens the file `name`, reading it through `buffer`, and marks it used.
/// Returns null when the cache does not hold it, or holds a file it cannot
/// read, which it removes.
pub fn open(cache: *Cache, name: *const Name, buffer: []u8) !?Hit {
    if (!cache.isEnabled()) return null;
    const io = cache.io;
    const d = try cache.directory();
    const file = d.openFile(io, name, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |e| return e,
    };
    var hit: Hit = .{
        .reader = file.reader(io, buffer),
        .size = 0,
        .header_len = 0,
        .content_type_buffer = undefined,
        .content_type_len = 0,
    };
    errdefer hit.close();
    if (!(readHeader(&hit) catch false)) {
        hit.close();
        cache.remove(name);
        return null;
    }
    d.setTimestampsNow(io, name, .{}) catch |err| log.warn("cannot mark {s} used: {t}", .{ name, err });
    if (cache.find(name)) |i| {
        var entry = cache.entries.orderedRemove(i);
        entry.used = Io.Timestamp.now(io, .real).nanoseconds;
        cache.entries.appendAssumeCapacity(entry);
    }
    return hit;
}

fn readHeader(hit: *Hit) !bool {
    const r = &hit.reader.interface;
    const head = try r.takeArray(magic.len + 1);
    if (!std.mem.eql(u8, head[0..magic.len], magic)) return false;
    const n = head[magic.len];
    @memcpy(hit.content_type_buffer[0..n], try r.take(n));
    hit.content_type_len = n;
    hit.header_len = @as(u16, magic.len + 1) + n;
    const size = try hit.reader.getSize();
    if (size < hit.header_len) return false;
    hit.size = size - hit.header_len;
    return true;
}

/// A file being written, which `commit` names and keeps, or `abandon`
/// drops. It must not move once `begin` has filled it, since its atomic
/// file points at its name.
pub const Pending = struct {
    name: Name,
    atomic: File.Atomic,
    writer: File.Writer,
    header_len: u16,
    /// The file opened again to read it, when the atomic file cannot be
    /// read itself.
    read_file: ?File = null,

    /// A reader of what was written after the header, through `buffer`.
    /// The writer must be flushed first, and the reader stays valid until
    /// `commit` or `abandon`.
    pub fn reader(pending: *Pending, io: Io, buffer: []u8) !File.Reader {
        const af = &pending.atomic;
        const file = if (af.file_exists) blk: {
            // A named temporary file, which `std.Io.File.Atomic` opens for
            // writing only.
            if (pending.read_file == null) {
                const tmp_sub_path = std.fmt.hex(af.file_basename_hex);
                pending.read_file = try af.dir.openFile(io, &tmp_sub_path, .{});
            }
            break :blk pending.read_file.?;
        } else af.file; // An unnamed file, open for reading and writing.
        var r = file.reader(io, buffer);
        try r.seekTo(pending.header_len);
        return r;
    }

    /// How many bytes were written after the header.
    pub fn size(pending: *const Pending) u64 {
        return pending.writer.pos + pending.writer.interface.end - pending.header_len;
    }

    fn deinit(pending: *Pending, io: Io) void {
        if (pending.read_file) |f| f.close(io);
        pending.atomic.deinit(io);
        pending.* = undefined;
    }
};

/// Starts the file `name` in `pending`, with the header for
/// `content_type`, writing through `buffer`. The caller writes the bytes to
/// `pending.writer.interface`.
pub fn begin(cache: *Cache, pending: *Pending, name: Name, content_type: []const u8, buffer: []u8) !void {
    const io = cache.io;
    const d = try cache.directory();
    pending.name = name;
    pending.read_file = null;
    pending.atomic = try d.createFileAtomic(io, &pending.name, .{});
    errdefer pending.atomic.deinit(io);
    pending.writer = pending.atomic.file.writer(io, buffer);
    const n: u8 = @intCast(@min(content_type.len, 255));
    pending.header_len = @as(u16, magic.len + 1) + n;
    const w = &pending.writer.interface;
    try w.writeAll(magic);
    try w.writeByte(n);
    try w.writeAll(content_type[0..n]);
}

/// Names the file and keeps it, when it fits under the limit, and then
/// drops the files used least recently until all fit. Returns whether it
/// kept the file. `pending` is done with either way.
pub fn commit(cache: *Cache, pending: *Pending) !bool {
    const io = cache.io;
    defer pending.deinit(io);
    try pending.writer.interface.flush();
    const size = pending.writer.pos;
    if (size > cache.max_bytes) return false;
    if (pending.read_file) |f| {
        f.close(io);
        pending.read_file = null;
    }
    try cache.list();
    pending.atomic.link(io) catch |err| switch (err) {
        // Another download of the same request went in first.
        error.PathAlreadyExists => return false,
        else => |e| return e,
    };
    try cache.entries.ensureUnusedCapacity(cache.gpa, 1);
    if (cache.find(&pending.name)) |i| {
        cache.total_bytes -= cache.entries.items[i].size;
        _ = cache.entries.orderedRemove(i);
    }
    cache.entries.appendAssumeCapacity(.{ .name = pending.name, .size = size, .used = Io.Timestamp.now(io, .real).nanoseconds });
    cache.total_bytes += size;
    cache.evict();
    return true;
}

/// Drops the file being written.
pub fn abandon(cache: *Cache, pending: *Pending) void {
    pending.deinit(cache.io);
}

/// Removes the file `name`, if the cache holds it.
pub fn remove(cache: *Cache, name: *const Name) void {
    const d = cache.directory() catch return;
    d.deleteFile(cache.io, name) catch {};
    if (cache.find(name)) |i| {
        cache.total_bytes -= cache.entries.items[i].size;
        _ = cache.entries.orderedRemove(i);
    }
}

fn find(cache: *const Cache, name: *const Name) ?usize {
    for (cache.entries.items, 0..) |e, i| {
        if (std.mem.eql(u8, &e.name, name)) return i;
    }
    return null;
}

/// Reads what the directory holds into `entries`, the first time a file
/// goes in.
fn list(cache: *Cache) !void {
    if (cache.is_listed) return;
    const io = cache.io;
    const d = try cache.directory();
    var it = d.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file or !isName(entry.name)) continue;
        const stat = d.statFile(io, entry.name, .{}) catch continue;
        try cache.entries.append(cache.gpa, .{ .name = entry.name[0..32].*, .size = stat.size, .used = stat.mtime.nanoseconds });
        cache.total_bytes += stat.size;
    }
    std.sort.pdq(Entry, cache.entries.items, {}, isUsedBefore);
    cache.is_listed = true;
}

fn isUsedBefore(_: void, a: Entry, b: Entry) bool {
    if (a.used != b.used) return a.used < b.used;
    return std.mem.order(u8, &a.name, &b.name) == .lt;
}

fn isName(name: []const u8) bool {
    if (name.len != 32) return false;
    for (name) |c| if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return false;
    return true;
}

/// Drops the files used least recently until the rest fit, keeping the
/// newest, which `commit` has checked fits alone.
fn evict(cache: *Cache) void {
    const d = cache.dir orelse return;
    var n: usize = 0;
    while (cache.total_bytes > cache.max_bytes and n + 1 < cache.entries.items.len) : (n += 1) {
        const e = &cache.entries.items[n];
        d.deleteFile(cache.io, &e.name) catch |err| switch (err) {
            error.FileNotFound => {},
            else => log.warn("cannot drop {s}: {t}", .{ &e.name, err }),
        };
        cache.total_bytes -= e.size;
    }
    if (n == 0) return;
    const items = cache.entries.items;
    std.mem.copyForwards(Entry, items, items[n..]);
    cache.entries.shrinkRetainingCapacity(items.len - n);
}

test "a file goes in whole, comes out with its type, and the oldest goes first" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const base = try std.mem.print(&path_buffer, ".zig-cache/tmp/{s}/media", .{tmp.sub_path});

    var cache: Cache = .init(std.testing.allocator, io, .{ .path = base, .max_bytes = 2 * (magic.len + 1 + "image/png".len + 100) });
    defer cache.deinit();
    var buffer: [64]u8 = undefined;
    var read_buffer: [64]u8 = undefined;

    const names = [_]Name{ nameOf("a"), nameOf("b"), nameOf("c") };
    for (names, 0..) |name, i| {
        var pending: Pending = undefined;
        try cache.begin(&pending, name, "image/png", &buffer);
        const bytes: [100]u8 = @splat(@intCast('a' + i));
        try pending.writer.interface.writeAll(&bytes);
        try pending.writer.interface.flush();
        try std.testing.expectEqual(@as(u64, 100), pending.size());
        // What was written reads back before it is named.
        var r = try pending.reader(io, &read_buffer);
        try std.testing.expectEqual(@as(u8, @intCast('a' + i)), try r.interface.takeByte());
        try std.testing.expect(try cache.commit(&pending));
    }
    // The first went to make room for the third.
    try std.testing.expectEqual(@as(?Hit, null), try cache.open(&names[0], &read_buffer));
    var hit = (try cache.open(&names[2], &read_buffer)).?;
    defer hit.close();
    try std.testing.expectEqualStrings("image/png", hit.contentType());
    try std.testing.expectEqual(@as(u64, 100), hit.size);
    try std.testing.expectEqual(@as(u8, 'c'), try hit.reader.interface.takeByte());

    // A file too big for the cache is not kept.
    var pending: Pending = undefined;
    try cache.begin(&pending, nameOf("big"), "", &buffer);
    try pending.writer.interface.splatByteAll(0, 1000);
    try std.testing.expect(!try cache.commit(&pending));
    try std.testing.expect(try cache.open(&nameOf("big"), &read_buffer) == null);

    // A new cache lists what the directory holds, with the second file
    // used before the third.
    var again: Cache = .init(std.testing.allocator, io, .{ .path = base, .max_bytes = cache.max_bytes });
    defer again.deinit();
    try again.list();
    try std.testing.expectEqual(@as(usize, 2), again.entries.items.len);
    try std.testing.expectEqualSlices(u8, &names[1], &again.entries.items[0].name);
}

test "a cache with no path keeps nothing" {
    var cache: Cache = .init(std.testing.allocator, std.testing.io, .{});
    defer cache.deinit();
    try std.testing.expect(!cache.isEnabled());
    var buffer: [64]u8 = undefined;
    try std.testing.expect(try cache.open(&nameOf("a"), &buffer) == null);
}
