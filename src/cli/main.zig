//! A small Matrix client on the command line. It keeps its session and
//! rooms in a store file, so each command is one run of the program:
//!
//!     matrix [--store PATH] [--homeserver URL] [--pickle-key-file PATH] login USER
//!     matrix [--store PATH] sync [--timeout MS]
//!     matrix [--store PATH] rooms
//!     matrix [--store PATH] timeline ROOM [COUNT]
//!     matrix [--store PATH] send ROOM TEXT
//!     matrix [--store PATH] logout
//!
//! and the commands of trust that `trust.zig` describes: `cross-signing`,
//! `trust`, `verify`, `secrets` and `backup`.
//!
//! `login` reads the password from the terminal, with its echo off, or
//! from stdin up to the first line feed, as in
//! `printf '%s\n' "$PASSWORD" | matrix login USER`, and never from the
//! arguments, where any process on the machine could read it
//! (`secret.zig`). An old invocation that passes it there fails, saying
//! so. The passphrase and recovery key of `secrets` come the same way.
//!
//! The store is `matrix.db` unless `--store` names another. `rooms` reads
//! the store alone and sends no request. `timeline` prints the newest
//! COUNT events of ROOM, 20 by default, from the store and then from the
//! server.
//!
//! With a pickle key, from the file that `--pickle-key-file` names or from
//! the environment variable `MATRIX_PICKLE_KEY`, the client is a device of
//! end-to-end encryption: it decrypts encrypted rooms and sends to them
//! encrypted. Each run must give the key that the store was made with.
//!
//! Modelled on the `main` of `matrix-fake`, which takes
//! `std.process.Init` and writes to a streaming `std.Io.File` writer.

const std = @import("std");
const matrix = @import("matrix");
const trust = @import("trust.zig");
const secret = @import("secret.zig");

const Command = enum { login, sync, rooms, timeline, send, logout };

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var options: matrix.Client.Options = .{ .store_path = "matrix.db" };
    var i: usize = 1;
    while (i + 1 < args.len and std.mem.startsWith(u8, args[i], "--")) : (i += 2) {
        if (std.mem.eql(u8, args[i], "--store")) {
            options.store_path = args[i + 1];
        } else if (std.mem.eql(u8, args[i], "--homeserver")) {
            options.homeserver = args[i + 1];
        } else if (std.mem.eql(u8, args[i], "--pickle-key-file")) {
            const key = std.Io.Dir.cwd().readFileAlloc(io, args[i + 1], init.arena.allocator(), .limited(4096)) catch |err|
                std.process.fatal("cannot read the pickle key from {s}: {t}", .{ args[i + 1], err });
            options.pickle_key = std.mem.trimEnd(u8, key, "\n");
        } else usage(args[0]);
    }
    if (options.pickle_key == null) options.pickle_key = init.environ_map.get("MATRIX_PICKLE_KEY");
    if (i == args.len) usage(args[0]);
    const command = std.meta.stringToEnum(Command, args[i]);
    const trust_command = std.meta.stringToEnum(trust.Command, args[i]);
    if (command == null and trust_command == null) usage(args[0]);
    const rest = args[i + 1 ..];

    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buffer);
    const out = &stdout.interface;
    // The buffer keeps a copy of what went out, the recovery key that
    // `secrets enable` prints among it, until it is zeroed.
    defer {
        out.flush() catch {};
        std.crypto.secureZero(u8, &buffer);
    }

    var client = try matrix.Client.init(gpa, io, options);
    defer client.deinit();
    const result = if (command) |c| run(&client, c, rest, out) else trust.run(&client, trust_command.?, rest, out);
    result catch |err| {
        out.flush() catch {};
        std.crypto.secureZero(u8, &buffer);
        if (err == error.Usage) usage(args[0]);
        if (err == error.PasswordArgument or err == error.PassphraseArgument or err == error.RecoveryKeyArgument) {
            refuseSecretArgument(args[0], args[i..], err);
        }
        if (client.diagnostics.status != 0) {
            std.process.fatal("{s} failed: {t} ({f})", .{ args[i], err, client.diagnostics });
        }
        std.process.fatal("{s} failed: {t}", .{ args[i], err });
    };
}

fn run(client: *matrix.Client, command: Command, args: []const [:0]const u8, out: *std.Io.Writer) !void {
    switch (command) {
        .login => {
            if (args.len == 2) return error.PasswordArgument;
            if (args.len != 1) return error.Usage;
            var password = try secret.read(client.gpa, client.io, "password: ");
            defer password.deinit(client.gpa);
            try client.login(.{ .user = args[0], .password = password.text });
            try out.print("logged in as {s}, device {s}\n", .{ client.user_id.?, client.device_id.? });
        },
        .sync => {
            var timeout_ms: u32 = 0;
            if (args.len == 2 and std.mem.eql(u8, args[0], "--timeout")) {
                timeout_ms = try std.fmt.parseInt(u32, args[1], 10);
            } else if (args.len != 0) return error.Usage;
            const changes = try client.sync(.{ .timeout_ms = timeout_ms });
            try out.print("{s} sync: {d} rooms changed\n", .{ if (changes.is_initial) "first" else "incremental", changes.rooms.items.len });
            for (changes.rooms.items) |change| {
                try out.print("  {s}  {f}: {f}", .{ change.room.id, change.room, change.what });
                if (change.new_events != 0) try out.print(", {d} new events", .{change.new_events});
                if (change.decrypted_events != 0) try out.print(", {d} decrypted", .{change.decrypted_events});
                try out.writeByte('\n');
            }
        },
        .rooms => {
            if (args.len != 0) return error.Usage;
            for (client.rooms.values()) |room| {
                // A name made of members' names needs the members, which
                // the store gives only to a loaded room.
                try client.load(room);
                try out.print("{s}  {f}  {t}", .{ room.id, room, room.membership });
                if (room.isEncrypted()) try out.writeAll("  encrypted");
                if (room.notification_count != 0) try out.print("  {d} unread", .{room.notification_count});
                try out.writeByte('\n');
            }
        },
        .timeline => {
            if (args.len != 1 and args.len != 2) return error.Usage;
            const room = client.getRoom(args[0]) orelse return error.UnknownRoom;
            const count = if (args.len == 2) try std.fmt.parseInt(usize, args[1], 10) else 20;
            try client.load(room);
            while (room.timeline.len() < count) {
                const page = try client.paginateBack(room, count - room.timeline.len());
                if (page.is_start or page.count == 0) break;
            }
            const len = room.timeline.len();
            for (len -| count..len) |index| try printEntry(out, room.timeline.get(index));
        },
        .send => {
            if (args.len != 2) return error.Usage;
            const room = client.getRoom(args[0]) orelse return error.UnknownRoom;
            const event_id = try client.sendText(room, args[1], .{});
            try out.print("sent {s}\n", .{event_id});
        },
        .logout => {
            if (args.len != 0) return error.Usage;
            try client.logout();
            try out.writeAll("logged out\n");
        },
    }
}

fn printEntry(out: *std.Io.Writer, e: matrix.room.Timeline.Entry) !void {
    var buffer: [512]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&buffer);
    try out.print("{d}  {s}  ", .{ e.origin_server_ts, e.sender });
    if (e.is_redacted) return out.writeAll("(redacted)\n");
    switch (e.encryption) {
        .none => {},
        .decrypted => try out.writeAll("[decrypted] "),
        .missing_session => return out.writeAll("(encrypted)\n"),
        .failed => return out.writeAll("(encrypted, does not decrypt)\n"),
    }
    if (e.state_key != null) return out.print("* {s}\n", .{e.type});
    if (std.mem.eql(u8, e.type, "m.room.message")) {
        const body = matrix.json.findString(e.content, &.{"body"}, fba.allocator()) catch null;
        return out.print("{s}\n", .{body orelse "(no body)"});
    }
    if (std.mem.eql(u8, e.type, "m.reaction")) return out.print("reacts {s} to {s}\n", .{ e.relation.key, e.relation.event_id });
    try out.print("({s})\n", .{e.type});
}

/// Refuses a secret among the arguments of a command, as an invocation
/// from before secrets came from the terminal or stdin passes it, and says
/// how to give it now. `words` are the command and its arguments; `err`
/// names the secret.
fn refuseSecretArgument(argv0: []const u8, words: []const [:0]const u8, err: anyerror) noreturn {
    const what: []const u8 = switch (err) {
        error.PasswordArgument => "password",
        error.PassphraseArgument => "passphrase",
        else => "recovery key",
    };
    const variable: []const u8 = switch (err) {
        error.PasswordArgument => "PASSWORD",
        error.PassphraseArgument => "PASSPHRASE",
        else => "RECOVERY_KEY",
    };
    const command = words[0];
    const is_secrets = std.mem.eql(u8, command, "secrets");
    const how = if (std.mem.eql(u8, command, "login"))
        "login USER"
    else if (!is_secrets)
        "cross-signing --password"
    else if (std.mem.eql(u8, words[1], "enable"))
        "secrets enable --passphrase"
    else if (err == error.PassphraseArgument)
        "secrets open --passphrase"
    else
        "secrets open";
    std.process.fatal(
        \\{s}{s}{s} takes no {s} among its arguments, where any process on the machine could read it.
        \\Type it when asked, or pipe it on stdin, as in
        \\  printf '%s\n' "${s}" | {s} {s}
    , .{ command, if (is_secrets) " " else "", if (is_secrets) words[1] else "", what, variable, argv0, how });
}

fn usage(argv0: []const u8) noreturn {
    std.process.fatal(
        \\usage: {s} [--store PATH] [--homeserver URL] [--pickle-key-file PATH] COMMAND
        \\  login USER | sync [--timeout MS] | rooms | timeline ROOM [COUNT] | send ROOM TEXT | logout
        \\  cross-signing [--password] | trust USER | verify USER [DEVICE] [--room ROOM] | verify --wait
        \\  secrets enable [--passphrase] | secrets open [--passphrase]
        \\  backup enable | backup upload | backup restore
    , .{argv0});
}
