//! The password that `login` and `cross-signing --password` need, read
//! from the terminal with its echo off, or, when stdin is no terminal, from
//! stdin up to the first line feed, so that a script can pipe it in. A
//! password in the program's arguments would show to every process on the
//! machine in `/proc/PID/cmdline`, and stay in the shell's history.
//!
//! The password lives in a buffer of its own, the reader's, which `deinit`
//! zeroes with `std.crypto.secureZero` and frees, as `Client.sendSecret`
//! does with the body that carries it.
//!
//! Modelled on getpass(3), with what std offers for it: `std.Io.File.isTty`
//! to tell a terminal, `std.posix.tcgetattr` and `std.posix.tcsetattr`
//! (`std/posix.zig`) to turn the echo off and back on, and
//! `std.Io.Reader.takeDelimiter` (`std/Io/Reader.zig`) to read the line.
//! std has no function that reads a password, so this is one.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;

/// The longest password read, in bytes.
pub const max_len = 1024;

/// Whether the target has POSIX terminals, whose echo can be turned off.
/// Elsewhere the password is read with the echo on.
const has_termios = builtin.os.tag != .windows and builtin.os.tag != .wasi;

pub const Password = struct {
    /// The buffer the password was read into, which may hold more of
    /// stdin after it.
    buffer: []u8,
    text: []const u8,

    /// Zeroes the buffer and frees it.
    pub fn deinit(password: *Password, gpa: Allocator) void {
        std.crypto.secureZero(u8, password.buffer);
        gpa.free(password.buffer);
        password.* = undefined;
    }
};

pub const ReadError = error{
    /// Stdin ended before a password, or held an empty line.
    NoPassword,
    /// The line is longer than `max_len`.
    PasswordTooLong,
} || Allocator.Error || Io.Cancelable || Io.Reader.ShortError || std.posix.TermiosSetError;

/// Reads the password from stdin. When stdin is a terminal, writes
/// `prompt` to stderr and turns the terminal's echo off until the line is
/// read. A carriage return before the line feed is not part of it.
pub fn read(gpa: Allocator, io: Io, prompt: []const u8) ReadError!Password {
    const buffer = try gpa.alloc(u8, max_len + 1);
    errdefer {
        std.crypto.secureZero(u8, buffer);
        gpa.free(buffer);
    }
    const stdin: Io.File = .stdin();
    const stderr: Io.File = .stderr();
    const is_tty = try stdin.isTty(io);
    var saved: if (has_termios) ?std.posix.termios else void = if (has_termios) null else {};
    if (is_tty) {
        if (has_termios) {
            const old = try std.posix.tcgetattr(stdin.handle);
            var quiet = old;
            quiet.lflag.ECHO = false;
            try std.posix.tcsetattr(stdin.handle, .FLUSH, quiet);
            saved = old;
        }
        stderr.writeStreamingAll(io, prompt) catch {};
    }
    defer if (is_tty) {
        if (has_termios) if (saved) |old| std.posix.tcsetattr(stdin.handle, .FLUSH, old) catch {};
        // The line feed the user typed did not show.
        stderr.writeStreamingAll(io, "\n") catch {};
    };
    var reader = stdin.readerStreaming(io, buffer);
    const taken = reader.interface.takeDelimiter('\n') catch |err| switch (err) {
        error.StreamTooLong => return error.PasswordTooLong,
        error.ReadFailed => return error.ReadFailed,
    };
    const line = taken orelse return error.NoPassword;
    const text = std.mem.trimEnd(u8, line, "\r");
    if (text.len == 0) return error.NoPassword;
    return .{ .buffer = buffer, .text = text };
}
