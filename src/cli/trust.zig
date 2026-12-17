//! The command-line client's commands of trust: cross-signing, the trust
//! of users and devices, verification by emoji, secret storage and key
//! backup.
//!
//!     matrix cross-signing [--password]
//!     matrix trust USER
//!     matrix verify USER [DEVICE] [--room ROOM]
//!     matrix verify --wait
//!     matrix secrets enable [--passphrase]
//!     matrix secrets open [--passphrase]
//!     matrix backup enable | upload | restore
//!
//! `cross-signing` makes the user's cross-signing keys, with the password
//! for a server that asks for it, which `--password` reads from the
//! terminal or stdin, as `login` does (`secret.zig`). `secrets enable`
//! makes secret storage and prints its recovery key, and with
//! `--passphrase` reads a passphrase that opens it too. `secrets open`
//! reads the recovery key, or with `--passphrase` the passphrase, and
//! opens it. Each secret comes from the terminal or stdin, as in
//! `printf '%s\n' "$RECOVERY_KEY" | matrix secrets open`, and never from
//! the arguments, where any process on the machine could read it; an old
//! invocation that passes it there fails, saying so. `trust` asks the
//! server for the user's keys and prints the user's trust, master key and
//! devices. `verify`
//! asks USER to verify by emoji, one device or every device, or in ROOM;
//! with `--wait` it waits for another device's request and accepts it.
//! Either way it prints the seven emoji and the decimal form once both
//! keys are known, and reads a line from stdin: `yes` confirms that the
//! other device shows the same, and anything else says it does not. A
//! verification lives in memory, so `verify` runs the whole of it in one
//! run of the program, syncing until it ends or two minutes pass.
//!
//! Modelled on `main.zig` beside it, whose `run` takes the client and the
//! writer, and reading stdin as `std.Io.File.stdin().readerStreaming` and
//! `std.Io.Reader.takeDelimiter` give it.

const std = @import("std");
const matrix = @import("matrix");
const Client = matrix.Client;
const Verification = matrix.crypto.Verification;
const secret = @import("secret.zig");

pub const Command = enum { @"cross-signing", trust, verify, secrets, backup };

/// `secrets enable [--passphrase]` and `secrets open [--passphrase]`. A
/// secret where an invocation from before passed it among the arguments
/// fails with the error that names it, `PassphraseArgument` or
/// `RecoveryKeyArgument`, for `main` to say how to give it now.
fn secrets(client: *Client, args: []const [:0]const u8, out: *std.Io.Writer) !void {
    if (args.len == 0 or args.len > 3) return error.Usage;
    const is_enable = std.mem.eql(u8, args[0], "enable");
    if (!is_enable and !std.mem.eql(u8, args[0], "open")) return error.Usage;
    const flags = args[1..];
    const asks_passphrase = flags.len != 0 and std.mem.eql(u8, flags[0], "--passphrase");
    if (asks_passphrase and flags.len == 2) return error.PassphraseArgument;
    if (!asks_passphrase and flags.len == 1 and !std.mem.startsWith(u8, flags[0], "--")) {
        return if (is_enable) error.PassphraseArgument else error.RecoveryKeyArgument;
    }
    if (flags.len != @intFromBool(asks_passphrase)) return error.Usage;
    if (is_enable) {
        var passphrase: ?secret.Secret = if (asks_passphrase) try secret.read(client.gpa, client.io, "passphrase: ") else null;
        defer if (passphrase) |*p| p.deinit(client.gpa);
        var key = try client.enableSecretStorage(.{ .passphrase = if (passphrase) |p| p.text else null });
        defer std.crypto.secureZero(u8, &key.buffer);
        // `main` zeroes the copy that the writer's buffer keeps.
        try out.print("recovery key: {s}\n", .{key.text()});
        return;
    }
    var unlock = try secret.read(client.gpa, client.io, if (asks_passphrase) "passphrase: " else "recovery key: ");
    defer unlock.deinit(client.gpa);
    try client.openSecretStorage(if (asks_passphrase) .{ .passphrase = unlock.text } else .{ .recovery_key = unlock.text });
    try out.writeAll("opened secret storage\n");
    try printTrust(client, client.user_id.?, out);
}

/// How long `verify` syncs before it gives up.
const verify_timeout_ms = 120_000;

pub fn run(client: *Client, command: Command, args: []const [:0]const u8, out: *std.Io.Writer) !void {
    switch (command) {
        .@"cross-signing" => {
            if (args.len > 1) return error.Usage;
            const asks_password = args.len == 1 and std.mem.eql(u8, args[0], "--password");
            if (args.len == 1 and !asks_password) {
                return if (std.mem.startsWith(u8, args[0], "--")) error.Usage else error.PasswordArgument;
            }
            var password: ?secret.Secret = if (asks_password) try secret.read(client.gpa, client.io, "password: ") else null;
            defer if (password) |*p| p.deinit(client.gpa);
            try client.bootstrapCrossSigning(.{ .password = if (password) |p| p.text else null });
            const user_id = client.user_id.?;
            const master = (try client.masterKey(user_id)) orelse return error.NoIdentity;
            try out.print("made the cross-signing keys of {s}, master key {s}\n", .{ user_id, &encodeKey(master) });
        },
        .trust => {
            if (args.len != 1) return error.Usage;
            try printTrust(client, args[0], out);
        },
        .verify => try verify(client, args, out),
        .secrets => try secrets(client, args, out),
        .backup => {
            if (args.len != 1) return error.Usage;
            if (std.mem.eql(u8, args[0], "enable")) {
                const version = try client.enableBackup();
                try out.print("backup version {s}\n", .{version});
            } else if (std.mem.eql(u8, args[0], "upload")) {
                try client.uploadBackup();
                try out.writeAll("uploaded every room key the backup lacked\n");
            } else if (std.mem.eql(u8, args[0], "restore")) {
                const changes = try client.restoreBackup();
                try out.print("restored the backup: {d} rooms changed\n", .{changes.rooms.items.len});
                for (changes.rooms.items) |change| {
                    try out.print("  {s}  {d} decrypted\n", .{ change.room.id, change.decrypted_events });
                }
            } else return error.Usage;
        },
    }
}

/// Asks the server for the keys of `user_id`, and prints the user's trust,
/// master key and devices with theirs.
fn printTrust(client: *Client, user_id: []const u8, out: *std.Io.Writer) !void {
    for (try client.queryKeys(&.{user_id})) |change| {
        try out.print("{s}: {t}\n", .{ change.user_id, change.kind });
    }
    try out.print("{s} is {t}", .{ user_id, try client.userTrust(user_id) });
    if (try client.masterKey(user_id)) |master| try out.print(", master key {s}", .{&encodeKey(master)});
    try out.writeByte('\n');
    const Devices = struct {
        arena: std.mem.Allocator,
        ids: std.ArrayList([]const u8) = .empty,

        pub fn device(d: *@This(), device_id: []const u8, curve25519: []const u8, ed25519: []const u8) !void {
            _ = curve25519;
            _ = ed25519;
            try d.ids.append(d.arena, try d.arena.dupe(u8, device_id));
        }
    };
    var arena_state: std.heap.ArenaAllocator = .init(client.gpa);
    defer arena_state.deinit();
    var devices: Devices = .{ .arena = arena_state.allocator() };
    try client.loadDevices(user_id, &devices);
    // The store lists the other devices; this one comes first.
    if (std.mem.eql(u8, user_id, client.user_id.?)) {
        const device_id = client.device_id.?;
        try out.print("  device {s} is {t}  (this device)\n", .{ device_id, try client.deviceTrust(user_id, device_id) });
    }
    // The trust of a device reads the store, so it waits until the
    // statement that lists them is done.
    for (devices.ids.items) |device_id| {
        try out.print("  device {s} is {t}\n", .{ device_id, try client.deviceTrust(user_id, device_id) });
    }
}

fn verify(client: *Client, args: []const [:0]const u8, out: *std.Io.Writer) !void {
    const io = client.io;
    const deadline = std.Io.Clock.awake.now(io).toMilliseconds() + verify_timeout_ms;
    const v: *Verification = if (args.len == 1 and std.mem.eql(u8, args[0], "--wait")) found: {
        while (std.Io.Clock.awake.now(io).toMilliseconds() < deadline) {
            _ = try client.sync(.{ .timeout_ms = 1000 });
            for (client.verifications()) |v| {
                if (v.state == .requested and !v.we_requested) {
                    try client.acceptVerification(v);
                    try out.print("{s} asked to verify from device {s}; accepted\n", .{ v.other_user, v.other_device orelse "?" });
                    try out.flush();
                    break :found v;
                }
            }
        } else return error.Timeout;
    } else asked: {
        if (args.len == 0) return error.Usage;
        var options: Client.RequestOptions = .{};
        var i: usize = 1;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--room") and i + 1 < args.len) {
                i += 1;
                options.room = client.getRoom(args[i]) orelse return error.UnknownRoom;
            } else if (options.device_id == null) {
                options.device_id = args[i];
            } else return error.Usage;
        }
        const v = try client.requestVerification(args[0], options);
        try out.print("asked {s} to verify, flow {s}\n", .{ args[0], v.flow_id });
        try out.flush();
        break :asked v;
    };

    var buffer: [256]u8 = undefined;
    var stdin = std.Io.File.stdin().readerStreaming(io, &buffer);
    var is_shown = false;
    while (true) {
        switch (v.state) {
            .ready => if (v.we_requested and !v.we_started) try client.startSas(v),
            .keys_exchanged => if (!is_shown) {
                is_shown = true;
                try printSas(v, out);
                try out.writeAll("do they match? ");
                try out.flush();
                const answer = try stdin.interface.takeDelimiter('\n') orelse "";
                if (std.mem.eql(u8, std.mem.trim(u8, answer, " \r"), "yes")) {
                    try out.writeAll("confirmed\n");
                    try client.confirmSas(v);
                } else {
                    try out.writeAll("they differ\n");
                    try client.mismatchSas(v);
                }
                try out.flush();
            },
            .done => {
                try out.print("verified device {s} of {s}\n", .{ v.other_device orelse "?", v.other_user });
                try out.print("  device {s} is {t}\n", .{ v.other_device orelse "?", try client.deviceTrust(v.other_user, v.other_device orelse "") });
                return;
            },
            .cancelled => {
                try out.print("cancelled with {s} by {s}\n", .{ v.cancel_code.?.text(), if (v.is_cancelled_by_us) "us" else "them" });
                return error.Cancelled;
            },
            else => {},
        }
        if (std.Io.Clock.awake.now(io).toMilliseconds() >= deadline) return error.Timeout;
        _ = try client.sync(.{ .timeout_ms = 1000 });
    }
}

/// Prints the seven emoji with their names and the decimal form, in the
/// form the rival's interop prints them, so that a script compares them.
fn printSas(v: *const Verification, out: *std.Io.Writer) !void {
    try out.writeAll("emoji:");
    for (v.emoji().?) |e| try out.print(" {s} ({s})", .{ e.symbol, e.description });
    const d = v.decimals().?;
    try out.print("\ndecimals: {d} {d} {d}\n", .{ d[0], d[1], d[2] });
}

fn encodeKey(key: [32]u8) [43]u8 {
    var buffer: [43]u8 = undefined;
    _ = std.base64.standard_no_pad.Encoder.encode(&buffer, &key);
    return buffer;
}
