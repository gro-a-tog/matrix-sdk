//! The Zig side of the benchmark. `bench/rival/src/main.rs` does the same
//! with matrix-rust-sdk, against the same fake homeserver.
//!
//!     matrix-bench sync URL STORE       initial sync, incremental sync, paging back
//!     matrix-bench open STORE           opening from the store left by `sync`
//!     matrix-bench e2ee URL STORE       the same in encrypted rooms, and sending
//!     matrix-bench e2ee-open STORE      opening from the store left by `e2ee`
//!
//! Both sides run with end-to-end encryption on, in every mode: the rival
//! is built with matrix-sdk's `e2e-encryption`, and this side's client has
//! a pickle key. `e2ee-open` is `open` under the name the run script gives
//! it for the encrypted world.
//!
//! `e2ee` runs against the fake's bench-e2ee world. After logging in, which
//! uploads the device's keys, it asks the fake to send the device every
//! room key, as the other members' clients would have. Then it measures
//! the initial sync of the encrypted rooms with their room keys, paging
//! back 1,000 encrypted events in the first room, and sending 100 messages
//! to the second, whose members have 50 devices, key sharing included.
//!
//! It prints one line for each measure:
//!
//!     <measure> wall_ns=<n> instructions=<n> rss_kib=<n> hwm_kib=<n> <detail>
//!
//! `instructions` counts the user-space instructions of every thread of
//! the process during the measure. `rss_kib` is the resident memory after
//! it, and `hwm_kib` the most the process has held so far.
//!
//! The counter is opened as `.audit/probes/sheet-speed/time.zig` of zui
//! opens one, with `inherit` set, so that threads started after it count
//! too.

const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;
const posix = std.posix;
const matrix = @import("matrix");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var counter = try Counter.init();
    defer counter.deinit();
    var buffer: [1024]u8 = undefined;
    var stdout = Io.File.stdout().writerStreaming(init.io, &buffer);
    const out = &stdout.interface;
    defer out.flush() catch {};
    const bench: Bench = .{ .gpa = init.gpa, .io = init.io, .counter = counter, .out = out };
    if (args.len == 4 and std.mem.eql(u8, args[1], "sync")) return bench.sync(args[2], args[3]);
    if (args.len == 3 and (std.mem.eql(u8, args[1], "open") or std.mem.eql(u8, args[1], "e2ee-open"))) return bench.open(args[2]);
    if (args.len == 4 and std.mem.eql(u8, args[1], "e2ee")) return bench.e2ee(args[2], args[3]);
    std.process.fatal("usage: {s} sync URL STORE | open STORE | e2ee URL STORE | e2ee-open STORE", .{args[0]});
}

/// The key that the encryption benchmark's store pickles its secrets with.
const pickle_key = "bench pickle key";

/// Counts the events of `room`'s timeline from `start` on that decrypted.
fn countDecrypted(room: *const matrix.Room, start: usize, end: usize) usize {
    var count: usize = 0;
    for (start..end) |i| {
        if (room.timeline.get(i).encryption == .decrypted) count += 1;
    }
    return count;
}

/// A counter of the process's user-space instructions.
const Counter = struct {
    fd: linux.fd_t,

    fn init() posix.PerfEventOpenError!Counter {
        var attr: linux.perf_event_attr = .{
            .type = .HARDWARE,
            .config = @backingInt(linux.PERF.COUNT.HW.INSTRUCTIONS),
            .flags = .{ .exclude_kernel = true, .exclude_hv = true, .inherit = true },
        };
        return .{ .fd = try posix.perf_event_open(&attr, 0, -1, -1, linux.PERF.FLAG.FD_CLOEXEC) };
    }

    fn deinit(counter: *Counter) void {
        _ = linux.close(counter.fd);
        counter.fd = -1;
    }

    fn read(counter: Counter) posix.ReadError!u64 {
        var count: u64 = undefined;
        _ = try posix.read(counter.fd, std.mem.asBytes(&count));
        return count;
    }
};

const Mark = struct {
    ns: i96,
    instructions: u64,
};

const Bench = struct {
    gpa: std.mem.Allocator,
    io: Io,
    counter: Counter,
    out: *Io.Writer,

    fn mark(b: Bench) !Mark {
        return .{ .instructions = try b.counter.read(), .ns = Io.Clock.awake.now(b.io).nanoseconds };
    }

    /// Prints the measure that started at `start`.
    fn report(b: Bench, name: []const u8, start: Mark, comptime detail: []const u8, args: anytype) !void {
        const end = try b.mark();
        const memory = try b.readMemory();
        try b.out.print("{s} wall_ns={d} instructions={d} rss_kib={d} hwm_kib={d} " ++ detail ++ "\n", .{
            name, end.ns - start.ns, end.instructions - start.instructions, memory.rss_kib, memory.hwm_kib,
        } ++ args);
        try b.out.flush();
    }

    const Memory = struct { rss_kib: u64 = 0, hwm_kib: u64 = 0 };

    fn readMemory(b: Bench) !Memory {
        var buffer: [4096]u8 = undefined;
        const status = try Io.Dir.cwd().readFile(b.io, "/proc/self/status", &buffer);
        var memory: Memory = .{};
        var lines = std.mem.splitScalar(u8, status, '\n');
        while (lines.next()) |line| {
            const field: *u64 = if (std.mem.startsWith(u8, line, "VmRSS:"))
                &memory.rss_kib
            else if (std.mem.startsWith(u8, line, "VmHWM:"))
                &memory.hwm_kib
            else
                continue;
            var words = std.mem.tokenizeAny(u8, line[6..], " \t");
            field.* = try std.fmt.parseInt(u64, words.next() orelse "0", 10);
        }
        return memory;
    }

    fn storePath(b: Bench, dir: []const u8, buffer: []u8) ![:0]const u8 {
        _ = b;
        return std.mem.printSentinel(buffer, "{s}/zig.db", .{dir}, 0);
    }

    fn sync(b: Bench, url: []const u8, dir: []const u8) !void {
        var path_buffer: [512]u8 = undefined;
        const path = try b.storePath(dir, &path_buffer);
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = path, .homeserver = url, .timeline_limit = 100, .pickle_key = pickle_key });
        defer client.deinit();
        try client.login(.{ .user = "alice", .password = "wonderland" });

        var start = try b.mark();
        const initial = try client.sync(.{});
        var events: usize = 0;
        for (client.rooms.values()) |room| events += room.timeline.len();
        try b.report("initial_sync", start, "rooms={d} events={d}", .{ initial.rooms.items.len, events });

        try b.inject(url);
        start = try b.mark();
        const incremental = try client.sync(.{});
        var new_events: u32 = 0;
        for (incremental.rooms.items) |change| new_events += change.new_events;
        try b.report("incremental_sync", start, "rooms={d} events={d}", .{ incremental.rooms.items.len, new_events });

        const room = client.getRoom("!room0:fake.local") orelse return error.NoDeepRoom;
        start = try b.mark();
        var gained: usize = 0;
        while (gained < 1000) {
            const page = try client.paginateBack(room, 1000 - gained);
            gained += page.count;
            if (page.is_start or page.count == 0) break;
        }
        try b.report("paginate_back", start, "events={d}", .{gained});
    }

    /// Asks the fake homeserver for 20 new events in 10 rooms.
    fn inject(b: Bench, url: []const u8) !void {
        var http: std.http.Client = .{ .allocator = b.gpa, .io = b.io };
        defer http.deinit();
        var buffer: [256]u8 = undefined;
        const result = try http.fetch(.{
            .location = .{ .url = try std.mem.print(&buffer, "{s}/_fake/inject?events=20&rooms=10", .{url}) },
            .method = .POST,
            .payload = "",
        });
        if (result.status != .ok) return error.InjectFailed;
    }

    fn e2ee(b: Bench, url: []const u8, dir: []const u8) !void {
        var path_buffer: [512]u8 = undefined;
        const path = try b.storePath(dir, &path_buffer);
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = path, .homeserver = url, .timeline_limit = 100, .pickle_key = pickle_key });
        defer client.deinit();
        try client.login(.{ .user = "alice", .password = "wonderland" });
        const shared = try b.shareRoomKeys(url);

        var start = try b.mark();
        const initial = try client.sync(.{});
        var events: usize = 0;
        var decrypted: usize = 0;
        for (client.rooms.values()) |room| {
            events += room.timeline.len();
            decrypted += countDecrypted(room, 0, room.timeline.len());
        }
        try b.report("initial_sync", start, "rooms={d} events={d} decrypted={d} room_keys={d}", .{ initial.rooms.items.len, events, decrypted, shared });

        const deep = client.getRoom("!room0:fake.local") orelse return error.NoDeepRoom;
        start = try b.mark();
        var gained: usize = 0;
        while (gained < 1000) {
            const page = try client.paginateBack(deep, 1000 - gained);
            gained += page.count;
            if (page.is_start or page.count == 0) break;
        }
        try b.report("decrypt_back", start, "events={d} decrypted={d}", .{ gained, countDecrypted(deep, 0, gained) });

        const crowd = client.getRoom("!room1:fake.local") orelse return error.NoCrowdRoom;
        start = try b.mark();
        var body_buffer: [64]u8 = undefined;
        for (0..100) |i| _ = try client.sendText(crowd, try std.mem.print(&body_buffer, "message {d} to the crowd", .{i}), .{});
        try b.report("send_100", start, "sent=100", .{});
        try b.out.print("to_device count={d}\n", .{try b.fetchCount(url, "/_fake/to-device-count?sender=%40alice%3Afake.local")});
    }

    /// Asks the fake homeserver to send alice's device the room keys of
    /// the encrypted rooms, and returns how many it sent.
    fn shareRoomKeys(b: Bench, url: []const u8) !u32 {
        const count = try b.fetchCount(url, "/_fake/share-room-keys?user=%40alice%3Afake.local");
        if (count == 0) return error.ShareFailed;
        return count;
    }

    /// Asks the fake homeserver for a count: POST for a route that shares
    /// keys, and GET otherwise. Its answer is one object with one number.
    fn fetchCount(b: Bench, url: []const u8, route: []const u8) !u32 {
        var http: std.http.Client = .{ .allocator = b.gpa, .io = b.io };
        defer http.deinit();
        var buffer: [256]u8 = undefined;
        var body: Io.Writer.Allocating = .init(b.gpa);
        defer body.deinit();
        const is_share = std.mem.startsWith(u8, route, "/_fake/share-room-keys");
        const result = try http.fetch(.{
            .location = .{ .url = try std.mem.print(&buffer, "{s}{s}", .{ url, route }) },
            .method = if (is_share) .POST else .GET,
            .payload = if (is_share) "" else null,
            .response_writer = &body.writer,
        });
        if (result.status != .ok) return error.FakeRequestFailed;
        const parsed = try std.json.parseFromSlice(std.json.Value, b.gpa, body.written(), .{});
        defer parsed.deinit();
        if (parsed.value != .object or parsed.value.object.count() != 1) return error.FakeRequestFailed;
        const value = parsed.value.object.values()[0];
        if (value != .integer) return error.FakeRequestFailed;
        return @intCast(value.integer);
    }

    fn open(b: Bench, dir: []const u8) !void {
        var path_buffer: [512]u8 = undefined;
        const path = try b.storePath(dir, &path_buffer);
        const start = try b.mark();
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = path, .pickle_key = pickle_key });
        defer client.deinit();
        // Every room's name, as a room list shows it.
        var discarding: Io.Writer.Discarding = .init(&.{});
        for (client.rooms.values()) |room| try room.writeDisplayName(&discarding.writer);
        try b.report("open_store", start, "rooms={d} logged_in={} has_keys={}", .{ client.rooms.count(), client.isLoggedIn(), client.identityKeys() != null });
    }
};
