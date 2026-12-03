//! The fake homeserver as a program. It fills a world, listens on
//! 127.0.0.1, prints the line `listening on http://127.0.0.1:PORT`, and
//! serves until it is killed.
//!
//!     matrix-fake [--port N] [--world small|bench] [--rooms N] [--messages N]
//!                 [--deep-messages N] [--members N] [--log]
//!
//! The small world is the tests' (alice, password "wonderland"). The bench
//! world is the benchmark's, 500 rooms by default. `--log` prints each
//! request.

const std = @import("std");
const fake = @import("fake");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var port: u16 = 0;
    var is_bench = false;
    var options: fake.World.BenchOptions = .{};
    var is_logging = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--log")) {
            is_logging = true;
            continue;
        }
        if (i + 1 == args.len) usage(args[0]);
        const value = args[i + 1];
        i += 1;
        if (std.mem.eql(u8, arg, "--port")) {
            port = std.fmt.parseInt(u16, value, 10) catch usage(args[0]);
        } else if (std.mem.eql(u8, arg, "--world")) {
            if (std.mem.eql(u8, value, "bench")) is_bench = true else if (!std.mem.eql(u8, value, "small")) usage(args[0]);
        } else if (std.mem.eql(u8, arg, "--rooms")) {
            options.rooms = std.fmt.parseInt(u32, value, 10) catch usage(args[0]);
        } else if (std.mem.eql(u8, arg, "--messages")) {
            options.messages = std.fmt.parseInt(u32, value, 10) catch usage(args[0]);
        } else if (std.mem.eql(u8, arg, "--deep-messages")) {
            options.deep_messages = std.fmt.parseInt(u32, value, 10) catch usage(args[0]);
        } else if (std.mem.eql(u8, arg, "--members")) {
            options.members = std.fmt.parseInt(u32, value, 10) catch usage(args[0]);
        } else usage(args[0]);
    }

    var world = if (is_bench) try fake.World.initBench(gpa, options) else try fake.World.initSmall(gpa);
    defer world.deinit();
    const hs = try fake.Homeserver.start(gpa, io, &world, port);
    defer hs.stop();

    var buffer: [256]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buffer);
    var url_buffer: [64]u8 = undefined;
    try stdout.interface.print("listening on {s}\n", .{hs.url(&url_buffer)});
    try stdout.interface.flush();
    if (is_logging) hs.request_log = &stdout.interface;
    while (true) try io.sleep(.fromSeconds(3600), .awake);
}

fn usage(argv0: []const u8) noreturn {
    std.process.fatal("usage: {s} [--port N] [--world small|bench] [--rooms N] [--messages N] [--deep-messages N] [--members N] [--log]", .{argv0});
}
