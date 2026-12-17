//! The Zig side of the benchmark. `bench/rival/src/main.rs` does the same
//! with matrix-rust-sdk, against the same fake homeserver.
//!
//!     matrix-bench sync URL STORE       initial sync, incremental sync, paging back
//!     matrix-bench open STORE           opening from the store left by `sync`
//!     matrix-bench e2ee URL STORE       the same in encrypted rooms, and sending
//!     matrix-bench e2ee-open STORE      opening from the store left by `e2ee`
//!     matrix-bench push URL DIR         the push rules over the first sync's events
//!     matrix-bench media URL DIR        a cached thumbnail, and 10 MiB encrypted up and down
//!     matrix-bench trust URL DIR        a first sync among cross-signed users, a backup of
//!                                       1,000 room keys and its restore, and a verification
//!     matrix-bench rooms URL DIR        an encrypted room made for ten and its first message,
//!                                       and a join of a room of 1,000 members
//!
//! and, as no measure, the steps of `.audit/probes/sdk-media/interop.sh`:
//!
//!     matrix-bench push-defaults USER   the default push rules of USER, as JSON
//!     matrix-bench push-decisions URL DIR
//!                                       what the rules decide for each event of the first sync
//!     matrix-bench interop-login URL DIR
//!                                       alice logs in, keeping her store in DIR
//!     matrix-bench interop-media URL DIR
//!                                       alice decrypts bob's picture and sends her own
//!
//! and of `.audit/probes/sdk-rooms/interop.sh`:
//!
//!     matrix-bench interop-rooms URL DIR
//!                                       alice, a step for each line on stdin: a room
//!                                       made and an invite taken, messages, a leave
//!
//! and of `.audit/probes/sdk-room-info/interop.sh`:
//!
//!     matrix-bench interop-info URL DIR
//!                                       alice, a step for each line on stdin: a room
//!                                       made with power levels, an invite taken, and
//!                                       the inviter, levels and rights read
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
//! `trust` runs against the fake's bench-trust world, whose other users
//! each have a cross-signing identity that signs their devices, and whose
//! rooms have 20 writers each, so that the room keys come to 1,000. It
//! measures the first sync as `e2ee` does, now that each device of the
//! other users comes with a chain of signatures to check. After making
//! the user's cross-signing keys it measures a backup: a new backup
//! version, the upload of every room key, and secret storage made to keep
//! the backup key and the private keys. A second device then logs in and
//! asks for its own user's keys, and the restore is measured: secret
//! storage opened with the recovery key, and every room key downloaded,
//! decrypted and imported. Once each device has synced and so learnt of
//! the other, the last measure is a verification by emoji between the two,
//! from the second device's request to both sides' done, each side
//! syncing in turn and acting as soon as its flow allows.
//!
//! `rooms` runs against the fake's bench-rooms world. After logging in
//! and a first sync, it measures making an encrypted room that invites
//! ten users and sending its first message, which shares the room's key
//! with their twenty devices: the members asked for, their devices'
//! keys queried and one-time keys claimed, twenty Olm messages, and the
//! message itself. Then it measures joining the public room of 1,000
//! members by its alias, with the sync that brings the room, as a room
//! list needs it.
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
const Sha256 = std.crypto.hash.sha2.Sha256;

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
    if (args.len == 4 and std.mem.eql(u8, args[1], "trust")) return bench.trust(args[2], args[3]);
    if (args.len == 4 and std.mem.eql(u8, args[1], "rooms")) return bench.createAndJoin(args[2], args[3]);
    if (args.len == 4 and std.mem.eql(u8, args[1], "push")) return bench.evaluatePush(args[2]);
    if (args.len == 4 and std.mem.eql(u8, args[1], "media")) return bench.media(args[2], args[3]);
    if (args.len == 3 and std.mem.eql(u8, args[1], "push-defaults")) return bench.writePushDefaults(args[2]);
    if (args.len == 4 and std.mem.eql(u8, args[1], "push-decisions")) return bench.writePushDecisions(args[2]);
    if (args.len == 4 and std.mem.eql(u8, args[1], "interop-login")) return bench.interopLogin(args[2], args[3]);
    if (args.len == 4 and std.mem.eql(u8, args[1], "interop-media")) return bench.interopMedia(args[2], args[3]);
    if (args.len == 4 and std.mem.eql(u8, args[1], "interop-rooms")) return bench.interopRooms(args[2], args[3]);
    if (args.len == 4 and std.mem.eql(u8, args[1], "interop-info")) return bench.interopInfo(args[2], args[3]);
    std.process.fatal("usage: {s} sync URL STORE | open STORE | e2ee URL STORE | e2ee-open STORE | rooms URL DIR | push URL DIR | media URL DIR" ++
        " | push-defaults USER | push-decisions URL DIR | interop-login URL DIR | interop-media URL DIR | interop-rooms URL DIR | interop-info URL DIR", .{args[0]});
}

/// The size of the encrypted attachment that `media` sends and fetches.
const attachment_size = 10 * 1024 * 1024;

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

    fn createAndJoin(b: Bench, url: []const u8, dir: []const u8) !void {
        var path_buffer: [512]u8 = undefined;
        const path = try b.storePath(dir, &path_buffer);
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = path, .homeserver = url, .timeline_limit = 100, .pickle_key = pickle_key });
        defer client.deinit();
        try client.login(.{ .user = "alice", .password = "wonderland" });
        _ = try client.sync(.{});

        var names: [10][32]u8 = undefined;
        var invitees: [10][]const u8 = undefined;
        for (&invitees, &names, 0..) |*id, *name, i| id.* = try std.mem.print(name, "@invitee{d}:fake.local", .{i});
        var start = try b.mark();
        const room = try client.createRoom(.{ .name = "Ten of us", .invite = &invitees });
        _ = try client.sendText(room, "the first message", .{});
        try b.report("create_room_send", start, "invited={d}", .{invitees.len});

        start = try b.mark();
        const crowd = try client.join("#crowd:fake.local", .{});
        _ = try client.sync(.{});
        try b.report("join_1000", start, "members={d} events={d}", .{ crowd.joined_member_count, crowd.timeline.len() });
        try b.out.print("to_device count={d}\n", .{try b.fetchCount(url, "/_fake/to-device-count?sender=%40alice%3Afake.local")});
    }

    fn trust(b: Bench, url: []const u8, dir: []const u8) !void {
        const alice = "@alice:fake.local";
        var path_buffer: [512]u8 = undefined;
        const path = try std.mem.printSentinel(&path_buffer, "{s}/zig.db", .{dir}, 0);
        var first = try matrix.Client.init(b.gpa, b.io, .{ .store_path = path, .homeserver = url, .timeline_limit = 100, .pickle_key = pickle_key });
        defer first.deinit();
        try first.login(.{ .user = "alice", .password = "wonderland" });
        const shared = try b.shareRoomKeys(url);

        var start = try b.mark();
        const initial = try first.sync(.{});
        var events: usize = 0;
        var decrypted: usize = 0;
        for (first.rooms.values()) |room| {
            events += room.timeline.len();
            decrypted += countDecrypted(room, 0, room.timeline.len());
        }
        try b.report("initial_sync", start, "rooms={d} events={d} decrypted={d} room_keys={d}", .{ initial.rooms.items.len, events, decrypted, shared });

        try first.bootstrapCrossSigning(.{ .password = "wonderland" });
        start = try b.mark();
        _ = try first.enableBackup();
        try first.uploadBackup();
        const recovery_key = try first.enableSecretStorage(.{});
        const backed_up = try b.fetchCount(url, "/_fake/backup-count?user=%40alice%3Afake.local");
        try b.report("backup", start, "keys={d}", .{backed_up});

        const second_path = try std.mem.printSentinel(&path_buffer, "{s}/zig2.db", .{dir}, 0);
        var second = try matrix.Client.init(b.gpa, b.io, .{ .store_path = second_path, .homeserver = url, .timeline_limit = 100, .pickle_key = pickle_key });
        defer second.deinit();
        try second.login(.{ .user = "alice", .password = "wonderland" });
        _ = try second.queryKeys(&.{alice});
        start = try b.mark();
        try second.openSecretStorage(.{ .recovery_key = recovery_key.text() });
        _ = try second.restoreBackup();
        try b.report("restore", start, "keys={d}", .{backed_up});

        // Each device learns of the other before the verification starts.
        _ = try second.sync(.{});
        _ = try first.sync(.{});
        start = try b.mark();
        const v2 = try second.requestVerification(alice, .{ .device_id = first.device_id.? });
        var v1: ?*matrix.crypto.Verification = null;
        var syncs: u32 = 0;
        while (v2.state != .done or v1 == null or v1.?.state != .done) : (syncs += 2) {
            if (syncs > 100 or v2.state == .cancelled) return error.VerificationStuck;
            _ = try first.sync(.{});
            if (v1 == null) {
                for (first.verifications()) |v| {
                    if (v.state == .requested and !v.we_requested) {
                        try first.acceptVerification(v);
                        v1 = v;
                    }
                }
            }
            if (v1) |v| if (v.state == .keys_exchanged) try first.confirmSas(v);
            _ = try second.sync(.{});
            if (v2.state == .ready) try second.startSas(v2);
            if (v2.state == .keys_exchanged) try second.confirmSas(v2);
        }
        try b.report("verification", start, "syncs={d}", .{syncs});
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

    /// Evaluates the push rules over every event of the first sync, after
    /// the sync, each room's context made first, as matrix-rust-sdk's
    /// `Ruleset::get_actions` does for each event of a sync. The rules are
    /// those of the account data, which the run script sets to the default
    /// rules in full, as Synapse sends them, so that both sides evaluate
    /// the same rules. The sync evaluated each event already; this measures
    /// that work alone, reading each content again, as ruma reads each
    /// event again.
    fn evaluatePush(b: Bench, url: []const u8) !void {
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = ":memory:", .homeserver = url, .timeline_limit = 100 });
        defer client.deinit();
        try client.login(.{ .user = "alice", .password = "wonderland" });
        _ = try client.sync(.{});
        const rules = try client.pushRules();
        var arena_state: std.heap.ArenaAllocator = .init(b.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const rooms = client.rooms.values();
        const contexts = try arena.alloc(matrix.push.Context, rooms.len);
        for (rooms, contexts) |room, *context| context.* = (try client.pushContext(room)) orelse return error.NoPushContext;
        var scratch: std.heap.ArenaAllocator = .init(b.gpa);
        defer scratch.deinit();

        var events: usize = 0;
        var notify: usize = 0;
        var highlight: usize = 0;
        const start = try b.mark();
        for (rooms, contexts) |room, *context| {
            for (0..room.timeline.len()) |i| {
                const entry = room.timeline.get(i);
                const view: matrix.push.Event = .{
                    .type = entry.type,
                    .sender = entry.sender,
                    .state_key = entry.state_key,
                    .content = .readFrom(entry.content, scratch.allocator()),
                    .raw = entry.raw,
                };
                const actions = rules.evaluate(&view, context);
                events += 1;
                notify += @intFromBool(actions.notify);
                highlight += @intFromBool(actions.highlight);
            }
            _ = scratch.reset(.retain_capacity);
        }
        try b.report("push_evaluate", start, "events={d} notify={d} highlight={d} rooms={d}", .{ events, notify, highlight, rooms.len });
    }

    /// The media cache, and an encrypted attachment: a thumbnail of the
    /// fake's first picture from the server, the same thumbnail 100 times
    /// from the cache, each into memory as a program that shows it takes
    /// it; then 10 MiB from a file, encrypted as it uploads, and fetched,
    /// checked and decrypted into another file, whose SHA-256 is then
    /// compared with the first's.
    fn media(b: Bench, url: []const u8, dir: []const u8) !void {
        var path_buffer: [512]u8 = undefined;
        const path = try std.mem.printSentinel(&path_buffer, "{s}/media.db", .{dir}, 0);
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = path, .homeserver = url, .pickle_key = pickle_key });
        defer client.deinit();
        try client.login(.{ .user = "alice", .password = "wonderland" });

        const uri = "mxc://fake.local/photo0";
        const size: matrix.Client.ThumbnailOptions = .{ .width = 320, .height = 240 };
        var thumbnail_buffer: [64 * 1024]u8 = undefined;
        var start = try b.mark();
        var thumbnail: Io.Writer = .fixed(&thumbnail_buffer);
        const first = try client.downloadThumbnail(uri, size, &thumbnail);
        if (first.is_cached) return error.CachedTooSoon;
        try b.report("thumbnail_first", start, "bytes={d}", .{first.size});
        start = try b.mark();
        var bytes: u64 = 0;
        for (0..100) |_| {
            thumbnail = .fixed(&thumbnail_buffer);
            const got = try client.downloadThumbnail(uri, size, &thumbnail);
            if (!got.is_cached) return error.NotCached;
            bytes += thumbnail.end;
        }
        try b.report("thumbnail_cached_100", start, "bytes={d}", .{bytes});
        try b.out.print("media_requests count={d}\n", .{try b.fetchCount(url, "/_fake/media-requests")});

        const plain_path = try std.mem.print(path_buffer[0..256], "{s}/attachment.bin", .{dir});
        const out_path = try std.mem.print(path_buffer[256..], "{s}/attachment.out", .{dir});
        try b.writeRandomFile(plain_path, attachment_size);
        var file_buffer: [64 * 1024]u8 = undefined;
        start = try b.mark();
        const encrypted = blk: {
            const file = try Io.Dir.cwd().openFile(b.io, plain_path, .{});
            defer file.close(b.io);
            var reader = file.reader(b.io, &file_buffer);
            break :blk try client.uploadEncrypted(&reader.interface, attachment_size);
        };
        try b.report("upload_encrypted_10mib", start, "bytes={d}", .{attachment_size});
        // The URL lives until the next request.
        var url_buffer: [256]u8 = undefined;
        var attachment = encrypted;
        attachment.url = url_buffer[0..encrypted.url.len];
        @memcpy(url_buffer[0..encrypted.url.len], encrypted.url);

        start = try b.mark();
        const got = blk: {
            const file = try Io.Dir.cwd().createFile(b.io, out_path, .{});
            defer file.close(b.io);
            var writer = file.writer(b.io, &file_buffer);
            const got = try client.downloadEncrypted(&attachment, &writer.interface);
            try writer.interface.flush();
            break :blk got;
        };
        try b.report("download_encrypted_10mib", start, "bytes={d}", .{got.size});
        const sent = try b.hashFile(plain_path);
        const fetched = try b.hashFile(out_path);
        if (!std.mem.eql(u8, &sent, &fetched)) return error.AttachmentChanged;
    }

    /// Writes `size` bytes of a fixed pseudo-random sequence to `path`.
    fn writeRandomFile(b: Bench, path: []const u8, size: usize) !void {
        const file = try Io.Dir.cwd().createFile(b.io, path, .{});
        defer file.close(b.io);
        var buffer: [64 * 1024]u8 = undefined;
        var writer = file.writer(b.io, &buffer);
        var prng: std.Random.DefaultPrng = .init(size);
        var left = size;
        while (left > 0) {
            const chunk = try writer.interface.writableSliceGreedy(1);
            const n = @min(chunk.len, left);
            prng.random().bytes(chunk[0..n]);
            writer.interface.advance(n);
            left -= n;
        }
        try writer.interface.flush();
    }

    fn hashFile(b: Bench, path: []const u8) ![Sha256.digest_length]u8 {
        const file = try Io.Dir.cwd().openFile(b.io, path, .{});
        defer file.close(b.io);
        var buffer: [64 * 1024]u8 = undefined;
        var reader = file.reader(b.io, &buffer);
        // A reader's stream asks its writer for room, so the writer needs a
        // buffer.
        var hash_buffer: [4096]u8 = undefined;
        var hashing: Io.Writer.Hashing(Sha256) = .initHasher(.init(.{}), &hash_buffer);
        _ = try reader.interface.streamRemaining(&hashing.writer);
        try hashing.writer.flush();
        return hashing.hasher.finalResult();
    }

    /// Prints the default push rules of `user_id` as the content of
    /// `m.push_rules`, for the fake's account data.
    fn writePushDefaults(b: Bench, user_id: []const u8) !void {
        var arena_state: std.heap.ArenaAllocator = .init(b.gpa);
        defer arena_state.deinit();
        try b.out.writeAll(try matrix.push.Ruleset.writeDefaults(arena_state.allocator(), user_id));
        try b.out.writeByte('\n');
    }

    /// Prints what the push rules decide for each event of the first sync
    /// of every joined room, one line for each, as the rival's
    /// `push-decisions` prints them: the room, the event, whether it
    /// notifies and highlights, and its sound.
    fn writePushDecisions(b: Bench, url: []const u8) !void {
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = ":memory:", .homeserver = url, .timeline_limit = 200 });
        defer client.deinit();
        try client.login(.{ .user = "alice", .password = "wonderland" });
        _ = try client.sync(.{});
        for (client.rooms.values()) |room| {
            if (room.membership != .join) continue;
            for (0..room.timeline.len()) |i| {
                const actions = try client.pushActions(room, i);
                try b.out.print("{s} {s} notify={} highlight={} sound={s}\n", .{
                    room.id, room.timeline.get(i).id, actions.notify, actions.highlight, actions.sound orelse "-",
                });
            }
        }
    }

    fn interopStore(dir: []const u8, buffer: []u8) ![:0]const u8 {
        return std.mem.printSentinel(buffer, "{s}/alice.db", .{dir}, 0);
    }

    /// Logs alice in, which uploads her device's keys, so that bob's client
    /// shares its room key with her device when it sends.
    fn interopLogin(b: Bench, url: []const u8, dir: []const u8) !void {
        var path_buffer: [512]u8 = undefined;
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = try interopStore(dir, &path_buffer), .homeserver = url, .pickle_key = pickle_key });
        defer client.deinit();
        try client.login(.{ .user = "alice", .password = "wonderland" });
        _ = try client.sync(.{});
        try b.out.print("alice logged in as device {s}\n", .{client.device_id.?});
    }

    /// Alice, from the store `interop-login` left: syncs, downloads the
    /// newest picture bob sent to the vault and its thumbnail, decrypted,
    /// into DIR/from-rust.png and DIR/from-rust-thumbnail.png, and then
    /// sends DIR/zig.png with the thumbnail DIR/zig-thumbnail.png.
    fn interopMedia(b: Bench, url: []const u8, dir: []const u8) !void {
        var path_buffer: [512]u8 = undefined;
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = try interopStore(dir, &path_buffer), .homeserver = url, .pickle_key = pickle_key });
        defer client.deinit();
        _ = try client.sync(.{});
        const vault = client.getRoom("!vault:fake.local") orelse return error.NoVault;
        const index = for (0..vault.timeline.len()) |back| {
            const i = vault.timeline.len() - 1 - back;
            const entry = vault.timeline.get(i);
            if (std.mem.eql(u8, entry.sender, "@bob:fake.local") and entry.encryption == .decrypted and
                std.mem.find(u8, entry.content, "\"m.image\"") != null) break i;
        } else return error.NoPicture;
        const picture = try b.downloadInto(&client, vault, index, null, dir, "from-rust.png");
        const thumbnail = try b.downloadInto(&client, vault, index, .{ .width = 96, .height = 96 }, dir, "from-rust-thumbnail.png");
        try b.out.print("alice decrypted bob's picture, {d} bytes, {s}, and its thumbnail, {d} bytes\n", .{ picture.size, picture.content_type, thumbnail.size });

        var name_buffer: [512]u8 = undefined;
        const file = try Io.Dir.cwd().openFile(b.io, try std.mem.print(&name_buffer, "{s}/zig.png", .{dir}), .{});
        defer file.close(b.io);
        const thumbnail_file = try Io.Dir.cwd().openFile(b.io, try std.mem.print(&name_buffer, "{s}/zig-thumbnail.png", .{dir}), .{});
        defer thumbnail_file.close(b.io);
        var file_buffer: [4096]u8 = undefined;
        var thumbnail_buffer: [4096]u8 = undefined;
        var reader = file.reader(b.io, &file_buffer);
        var thumbnail_reader = thumbnail_file.reader(b.io, &thumbnail_buffer);
        const event_id = try client.sendMedia(vault, .{
            .kind = .image,
            .body = "zig.png",
            .content_type = "image/png",
            .reader = &reader.interface,
            .size = try file.length(b.io),
            .width = 64,
            .height = 48,
            .thumbnail = .{
                .reader = &thumbnail_reader.interface,
                .size = try thumbnail_file.length(b.io),
                .content_type = "image/png",
                .width = 32,
                .height = 24,
            },
        }, .{});
        try b.out.print("alice sent zig.png as {s}\n", .{event_id});
    }

    /// Alice, a step for each line on stdin, beside
    /// `.audit/probes/sdk-rooms/interop.sh`, which drives bob in
    /// matrix-rust-sdk and the fake: `create` makes an encrypted room that
    /// invites bob; `accept ROOM` waits for bob's invite to ROOM and joins
    /// it; `send TEXT` syncs and sends TEXT to the room; `read TEXT`
    /// syncs until bob's TEXT decrypted there, printing each message of
    /// bob's it sees; `leave` leaves the room; `check TEXT` syncs and says
    /// whether bob's TEXT decrypted; `quit` ends. Each step prints a line
    /// that starts with "alice" when it is done.
    /// Alice, a step for each line on stdin, beside
    /// `.audit/probes/sdk-room-info/interop.sh`, which drives bob through
    /// `rival interop-info`: `create` makes a room with power levels of
    /// alice's and invites bob; `accept ROOM` waits for bob's invite to
    /// ROOM, says who sent it, joins, and reads the room's levels; `levels
    /// ROOM` syncs and reads them again; `quit` ends. The levels and rights
    /// come out as `printLevels` writes them, which the rival writes the
    /// same way.
    fn interopInfo(b: Bench, url: []const u8, dir: []const u8) !void {
        const bob = "@bob:fake.local";
        var path_buffer: [512]u8 = undefined;
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = try interopStore(dir, &path_buffer), .homeserver = url });
        defer client.deinit();
        try client.login(.{ .user = "alice", .password = "wonderland" });
        _ = try client.sync(.{});
        try b.out.print("alice logged in as device {s}\n", .{client.device_id.?});
        try b.out.flush();
        var room_buffer: [256]u8 = undefined;
        var line_buffer: [1024]u8 = undefined;
        var stdin = Io.File.stdin().readerStreaming(b.io, &line_buffer);
        while (try stdin.interface.takeDelimiter('\n')) |line| {
            const step, const text = std.mem.cutScalar(u8, line, ' ') orelse .{ line, "" };
            if (std.mem.eql(u8, step, "create")) {
                const room = try client.createRoom(.{
                    .name = "Levels by matrix-sdk",
                    .invite = &.{bob},
                    .is_encrypted = false,
                    .initial_state = &.{.{
                        .type = "m.room.power_levels",
                        .content = "{\"users\":{\"@alice:fake.local\":100,\"@bob:fake.local\":40},\"users_default\":5," ++
                            "\"ban\":30,\"invite\":50,\"state_default\":45,\"events\":{\"m.room.topic\":20}}",
                    }},
                });
                try b.out.print("alice made {s} and invited {s}\n", .{ room.id, bob });
            } else if (std.mem.eql(u8, step, "accept")) {
                const room_id = try std.mem.print(&room_buffer, "{s}", .{text});
                const invited = while (true) {
                    if (client.getRoom(room_id)) |room| if (room.membership == .invite) break room;
                    _ = try client.sync(.{ .timeout_ms = 5000 });
                };
                try client.load(invited);
                try b.out.print("alice was invited to {s} by {s}\n", .{ room_id, client.getInviter(invited) orelse "no one" });
                const room = try client.join(room_id, .{});
                _ = try client.sync(.{});
                try b.printLevels("alice", room_id, try client.getPowerLevels(room));
                try b.out.print("alice joined {s}\n", .{room_id});
            } else if (std.mem.eql(u8, step, "levels")) {
                _ = try client.sync(.{});
                const room = client.getRoom(text) orelse return error.NoRoom;
                try b.printLevels("alice", room.id, try client.getPowerLevels(room));
                try b.out.print("alice read the levels of {s}\n", .{room.id});
            } else if (std.mem.eql(u8, step, "quit")) {
                break;
            } else {
                std.process.fatal("unknown step {s}", .{step});
            }
            try b.out.flush();
        }
    }

    /// Writes the levels of alice, bob and carol in a room, and what each
    /// may do there, as `rival interop-info` writes them, for
    /// `.audit/probes/sdk-room-info/interop.sh` to compare.
    fn printLevels(b: Bench, who: []const u8, room_id: []const u8, levels: *const matrix.room.PowerLevels) !void {
        const alice = "@alice:fake.local";
        const bob = "@bob:fake.local";
        const carol = "@carol:fake.local";
        try b.out.print("{s} levels {s}:", .{ who, room_id });
        for ([_][]const u8{ alice, bob, carol }, 0..) |user_id, i| {
            const level = levels.getUserLevel(user_id);
            const name = user_id[1..std.mem.findScalar(u8, user_id, ':').?];
            try b.out.print("{s} {s} ", .{ if (i == 0) "" else ",", name });
            if (level == matrix.room.PowerLevels.infinite) try b.out.writeAll("infinite") else try b.out.print("{d}", .{level});
        }
        const rights = [_]struct { []const u8, []const u8, matrix.room.PowerLevels.Action }{
            .{ "alice invite", alice, .invite },
            .{ "bob invite", bob, .invite },
            .{ "alice kick bob", alice, .{ .kick = bob } },
            .{ "bob kick alice", bob, .{ .kick = alice } },
            .{ "alice ban carol", alice, .{ .ban = carol } },
            .{ "bob ban carol", bob, .{ .ban = carol } },
            .{ "alice name", alice, .{ .send_state = "m.room.name" } },
            .{ "bob name", bob, .{ .send_state = "m.room.name" } },
            .{ "alice topic", alice, .{ .send_state = "m.room.topic" } },
            .{ "bob topic", bob, .{ .send_state = "m.room.topic" } },
            .{ "carol message", carol, .{ .send_message = "m.room.message" } },
            .{ "alice redact", alice, .redact_other },
            .{ "bob redact", bob, .redact_other },
            .{ "alice notify", alice, .{ .notify = "room" } },
            .{ "bob notify", bob, .{ .notify = "room" } },
        };
        try b.out.print("\n{s} rights {s}:", .{ who, room_id });
        for (rights, 0..) |r, i| try b.out.print("{s} {s} {}", .{ if (i == 0) "" else ",", r[0], levels.allows(r[1], r[2]) });
        try b.out.writeByte('\n');
    }

    fn interopRooms(b: Bench, url: []const u8, dir: []const u8) !void {
        const bob = "@bob:fake.local";
        var path_buffer: [512]u8 = undefined;
        var client = try matrix.Client.init(b.gpa, b.io, .{ .store_path = try interopStore(dir, &path_buffer), .homeserver = url, .pickle_key = pickle_key });
        defer client.deinit();
        try client.login(.{ .user = "alice", .password = "wonderland" });
        _ = try client.sync(.{});
        try b.out.print("alice logged in as device {s}\n", .{client.device_id.?});
        try b.out.flush();
        var room_buffer: [256]u8 = undefined;
        var room_id: []const u8 = "";
        var line_buffer: [1024]u8 = undefined;
        var stdin = Io.File.stdin().readerStreaming(b.io, &line_buffer);
        while (try stdin.interface.takeDelimiter('\n')) |line| {
            const step, const text = std.mem.cutScalar(u8, line, ' ') orelse .{ line, "" };
            if (std.mem.eql(u8, step, "create")) {
                const room = try client.createRoom(.{ .name = "Made by matrix-sdk", .invite = &.{bob} });
                room_id = try std.mem.print(&room_buffer, "{s}", .{room.id});
                try b.out.print("alice made {s}, encrypted {}, and invited {s}\n", .{ room_id, room.isEncrypted(), bob });
            } else if (std.mem.eql(u8, step, "accept")) {
                room_id = try std.mem.print(&room_buffer, "{s}", .{text});
                while (true) {
                    if (client.getRoom(room_id)) |room| if (room.membership == .invite) break;
                    _ = try client.sync(.{ .timeout_ms = 5000 });
                }
                const room = try client.join(room_id, .{});
                _ = try client.sync(.{});
                try b.out.print("alice's m.direct: {s}\n", .{client.account_data.get("m.direct") orelse "none"});
                try b.out.print("alice joined {s}, encrypted {}\n", .{ room_id, room.isEncrypted() });
            } else if (std.mem.eql(u8, step, "send")) {
                _ = try client.sync(.{});
                const room = client.getRoom(room_id) orelse return error.NoRoom;
                const event_id = try client.sendText(room, text, .{});
                try b.out.print("alice sent \"{s}\" as {s}\n", .{ text, event_id });
            } else if (std.mem.eql(u8, step, "read")) {
                var seen: usize = 0;
                const deadline = Io.Clock.awake.now(b.io).toSeconds() + 120;
                const found = while (Io.Clock.awake.now(b.io).toSeconds() < deadline) {
                    _ = try client.sync(.{ .timeout_ms = 5000 });
                    const room = client.getRoom(room_id) orelse return error.NoRoom;
                    if (try b.showFrom(room, bob, &seen, text)) break true;
                } else false;
                try b.out.print("alice {s} \"{s}\"\n", .{ if (found) "read" else "did not read", text });
            } else if (std.mem.eql(u8, step, "leave")) {
                try client.leave(client.getRoom(room_id) orelse return error.NoRoom, null);
                _ = try client.sync(.{});
                try b.out.print("alice left {s}\n", .{room_id});
            } else if (std.mem.eql(u8, step, "check")) {
                _ = try client.sync(.{});
                const room = client.getRoom(room_id) orelse return error.NoRoom;
                var seen: usize = 0;
                const found = try b.showFrom(room, bob, &seen, text);
                try b.out.print("alice {s} \"{s}\" after she left\n", .{ if (found) "read" else "did not read", text });
            } else if (std.mem.eql(u8, step, "quit")) {
                break;
            } else {
                std.process.fatal("unknown step {s}", .{step});
            }
            try b.out.flush();
        }
    }

    /// Prints each message of `sender` in `room`'s timeline from `seen.*`
    /// on, as alice sees it, and returns whether one decrypted to `body`.
    fn showFrom(b: Bench, room: *const matrix.Room, sender: []const u8, seen: *usize, body: []const u8) !bool {
        var arena: std.heap.ArenaAllocator = .init(b.gpa);
        defer arena.deinit();
        var found = false;
        while (seen.* < room.timeline.len()) : (seen.* += 1) {
            const entry = room.timeline.get(seen.*);
            if (!std.mem.eql(u8, entry.sender, sender) or !entry.isEncrypted()) continue;
            if (entry.encryption != .decrypted) {
                try b.out.print("alice cannot decrypt {s}'s {s}\n", .{ sender, entry.id });
                continue;
            }
            const text = (try matrix.json.findString(entry.content, &.{"body"}, arena.allocator())) orelse continue;
            try b.out.print("alice sees {s}: {s}\n", .{ sender, text });
            if (std.mem.eql(u8, text, body)) found = true;
        }
        return found;
    }

    /// Downloads the file of the event at `index`, or its thumbnail, into
    /// DIR/NAME.
    fn downloadInto(b: Bench, client: *matrix.Client, room: *const matrix.Room, index: usize, thumbnail: ?matrix.Client.ThumbnailOptions, dir: []const u8, name: []const u8) !matrix.Client.Media {
        var path_buffer: [512]u8 = undefined;
        const file = try Io.Dir.cwd().createFile(b.io, try std.mem.print(&path_buffer, "{s}/{s}", .{ dir, name }), .{});
        defer file.close(b.io);
        var buffer: [4096]u8 = undefined;
        var writer = file.writer(b.io, &buffer);
        const got = try client.downloadEventMedia(room, index, thumbnail, &writer.interface);
        try writer.interface.flush();
        return got;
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
