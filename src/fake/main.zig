//! The fake homeserver as a program. It fills a world, listens on
//! 127.0.0.1, prints the line `listening on http://127.0.0.1:PORT`, and
//! serves until it is killed.
//!
//!     matrix-fake [--port N] [--world small|bench|bench-e2ee|bench-trust|bench-rooms]
//!                 [--rooms N] [--messages N] [--deep-messages N] [--members N]
//!                 [--log] [--real-time] [--no-identities]
//!
//! The small world is the tests' (alice, password "wonderland"). The bench
//! world is the benchmark's, 500 rooms by default, and the bench-e2ee world
//! the encryption benchmark's, 50 encrypted rooms by default, whose other
//! users' devices are `fake.Bots`. The bench-trust world is the
//! encrypted one with 20 members writing in each room, so that the
//! benchmark's device gets 1,000 room keys to back up, and with a
//! cross-signing identity for each other user, which signs their devices;
//! `--no-identities` leaves the identities out, so that the cost of
//! checking them shows. The bench-rooms world is the rooms benchmark's:
//! ten users with devices for alice to invite to a room she makes, and a
//! public room of 1,000 members for her to join. `--log` prints each request.
//! `--real-time` dates new events by the clock, as a client that checks a
//! verification request's age needs.

const std = @import("std");
const fake = @import("fake");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var port: u16 = 0;
    const Kind = enum { small, bench, @"bench-e2ee", @"bench-trust", @"bench-rooms" };
    var kind: Kind = .small;
    var options: fake.World.BenchOptions = .{};
    var e2ee_options: fake.Bots.Options = .{};
    var is_logging = false;
    var is_real_time = false;
    var has_identities = true;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--log")) {
            is_logging = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--real-time")) {
            is_real_time = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-identities")) {
            has_identities = false;
            continue;
        }
        if (i + 1 == args.len) usage(args[0]);
        const value = args[i + 1];
        i += 1;
        if (std.mem.eql(u8, arg, "--port")) {
            port = std.fmt.parseInt(u16, value, 10) catch usage(args[0]);
        } else if (std.mem.eql(u8, arg, "--world")) {
            kind = std.meta.stringToEnum(Kind, value) orelse usage(args[0]);
            if (kind == .@"bench-trust") {
                e2ee_options.writers = 20;
                e2ee_options.members = 20;
            }
        } else if (std.mem.eql(u8, arg, "--rooms")) {
            options.rooms = std.fmt.parseInt(u32, value, 10) catch usage(args[0]);
            e2ee_options.rooms = options.rooms;
        } else if (std.mem.eql(u8, arg, "--messages")) {
            options.messages = std.fmt.parseInt(u32, value, 10) catch usage(args[0]);
            e2ee_options.messages = options.messages;
        } else if (std.mem.eql(u8, arg, "--deep-messages")) {
            options.deep_messages = std.fmt.parseInt(u32, value, 10) catch usage(args[0]);
            e2ee_options.deep_messages = options.deep_messages;
        } else if (std.mem.eql(u8, arg, "--members")) {
            options.members = std.fmt.parseInt(u32, value, 10) catch usage(args[0]);
            e2ee_options.members = options.members;
        } else usage(args[0]);
    }

    var bots: fake.Bots = .init(gpa);
    defer bots.deinit();
    var world = switch (kind) {
        .small => try fake.World.initSmall(gpa),
        .bench => try fake.World.initBench(gpa, options),
        .@"bench-e2ee" => blk: {
            var world: fake.World = .init(gpa);
            errdefer world.deinit();
            try bots.fillWorld(&world, io, e2ee_options);
            break :blk world;
        },
        .@"bench-trust" => blk: {
            var world: fake.World = .init(gpa);
            errdefer world.deinit();
            try bots.fillWorld(&world, io, e2ee_options);
            if (has_identities) try bots.crossSign(&world, io);
            break :blk world;
        },
        .@"bench-rooms" => blk: {
            var world: fake.World = .init(gpa);
            errdefer world.deinit();
            try bots.fillRoomsWorld(&world, io, .{});
            break :blk world;
        },
    };
    defer world.deinit();
    if (is_real_time) world.clock = io;
    const hs = try fake.Homeserver.start(gpa, io, &world, port);
    defer hs.stop();
    if (kind == .@"bench-e2ee" or kind == .@"bench-trust") hs.bots = &bots;

    var buffer: [256]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buffer);
    var url_buffer: [64]u8 = undefined;
    try stdout.interface.print("listening on {s}\n", .{hs.url(&url_buffer)});
    try stdout.interface.flush();
    if (is_logging) hs.request_log = &stdout.interface;
    while (true) try io.sleep(.fromSeconds(3600), .awake);
}

fn usage(argv0: []const u8) noreturn {
    std.process.fatal("usage: {s} [--port N] [--world small|bench|bench-e2ee|bench-trust|bench-rooms] [--rooms N] [--messages N] [--deep-messages N] [--members N] [--log] [--real-time] [--no-identities]", .{argv0});
}
