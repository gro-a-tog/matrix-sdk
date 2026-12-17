//! An `Io` that passes every call to another `Io`, and gives each read and
//! write of a socket a timeout, which `std.Io.net.Stream` has none of: one
//! that waits longer ends with `error.ConnectionTimedOut`, as one does when
//! the system gives up on a peer that stopped answering. The client's
//! `std.http.Client` works through it, so that a server that never answers
//! fails the request instead of holding it forever, such as a server on
//! plain HTTP that reads a TLS handshake as the start of a request line and
//! waits for its end.
//!
//! Modelled on `std.Io.failing`, an `Io` whose table names a function for
//! each call. Here every one but `operate` passes the call on as it came,
//! and the table is made at compile time from `std.Io.VTable`, so that it
//! follows the table as Zig changes it. A read or a write with a timeout
//! goes through a `std.Io.Batch`, as `std.Io.operateTimeout` does it, and
//! the batch is cancelled on a timeout, which `operateTimeout` leaves to
//! the caller, so that nothing stays in flight. `std.Io.Threaded` waits
//! for it with `poll`, which takes no thread and no allocation.
//!
//! A connect has no timeout: `std.Io.Threaded` takes none for one yet, and
//! the system bounds it.

const std = @import("std");
const Io = std.Io;

const TimedIo = @This();

/// The `Io` that does the work.
inner: Io,
/// How long a read or a write of a socket may wait. `.none` waits forever.
timeout: Io.Timeout = .none,
/// Whether a read or a write ended for its timeout since the caller last
/// cleared it.
has_timed_out: bool = false,

pub fn io(t: *TimedIo) Io {
    return .{ .userdata = t, .vtable = &vtable };
}

const vtable: Io.VTable = vtable: {
    const names = std.meta.fieldNames(Io.VTable);
    @setEvalBranchQuota(100 * names.len);
    var v: Io.VTable = undefined;
    for (names) |name| {
        @field(v, name) = if (std.mem.eql(u8, name, "operate")) &operate else forward(name);
    }
    break :vtable v;
};

fn operate(userdata: ?*anyopaque, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
    const t: *TimedIo = @ptrCast(@alignCast(userdata));
    switch (operation) {
        .net_read, .net_write => if (t.timeout != .none) return t.operateTimeout(operation),
        else => {},
    }
    return t.inner.vtable.operate(t.inner.userdata, operation);
}

fn operateTimeout(t: *TimedIo, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
    var storage: [1]Io.Operation.Storage = undefined;
    var batch: Io.Batch = .init(&storage);
    batch.addAt(0, operation);
    batch.awaitConcurrent(t.inner, t.timeout) catch |err| {
        batch.cancel(t.inner);
        switch (err) {
            error.Canceled => |e| return e,
            // An `Io` that cannot wait with a timeout does the operation
            // without one.
            error.ConcurrencyUnavailable => return t.inner.vtable.operate(t.inner.userdata, operation),
            error.Timeout => {
                // The operation may have finished as the cancel came.
                if (batch.next()) |completion| return completion.result;
                t.has_timed_out = true;
                return switch (operation) {
                    .net_read => .{ .net_read = error.ConnectionTimedOut },
                    .net_write => .{ .net_write = error.ConnectionTimedOut },
                    else => unreachable,
                };
            },
        }
    };
    return batch.next().?.result;
}

/// The function for the table's entry `name`, which calls the same entry of
/// the other `Io`.
fn forward(comptime name: []const u8) @FieldType(Io.VTable, name) {
    const info = @typeInfo(@typeInfo(@FieldType(Io.VTable, name)).pointer.child).@"fn";
    const P = info.param_types;
    const R = info.return_type.?;
    const Call = switch (P.len) {
        1 => struct {
            fn call(u: ?*anyopaque) R {
                const t: *TimedIo = @ptrCast(@alignCast(u));
                return @field(t.inner.vtable, name)(t.inner.userdata);
            }
        },
        2 => struct {
            fn call(u: ?*anyopaque, a: P[1].?) R {
                const t: *TimedIo = @ptrCast(@alignCast(u));
                return @field(t.inner.vtable, name)(t.inner.userdata, a);
            }
        },
        3 => struct {
            fn call(u: ?*anyopaque, a: P[1].?, b: P[2].?) R {
                const t: *TimedIo = @ptrCast(@alignCast(u));
                return @field(t.inner.vtable, name)(t.inner.userdata, a, b);
            }
        },
        4 => struct {
            fn call(u: ?*anyopaque, a: P[1].?, b: P[2].?, c: P[3].?) R {
                const t: *TimedIo = @ptrCast(@alignCast(u));
                return @field(t.inner.vtable, name)(t.inner.userdata, a, b, c);
            }
        },
        5 => struct {
            fn call(u: ?*anyopaque, a: P[1].?, b: P[2].?, c: P[3].?, d: P[4].?) R {
                const t: *TimedIo = @ptrCast(@alignCast(u));
                return @field(t.inner.vtable, name)(t.inner.userdata, a, b, c, d);
            }
        },
        6 => struct {
            fn call(u: ?*anyopaque, a: P[1].?, b: P[2].?, c: P[3].?, d: P[4].?, e: P[5].?) R {
                const t: *TimedIo = @ptrCast(@alignCast(u));
                return @field(t.inner.vtable, name)(t.inner.userdata, a, b, c, d, e);
            }
        },
        7 => struct {
            fn call(u: ?*anyopaque, a: P[1].?, b: P[2].?, c: P[3].?, d: P[4].?, e: P[5].?, f: P[6].?) R {
                const t: *TimedIo = @ptrCast(@alignCast(u));
                return @field(t.inner.vtable, name)(t.inner.userdata, a, b, c, d, e, f);
            }
        },
        else => @compileError("std.Io.VTable." ++ name ++ " takes more parameters than TimedIo passes on"),
    };
    return &Call.call;
}

test TimedIo {
    const testing = std.testing;
    var timed: TimedIo = .{ .inner = testing.io, .timeout = .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } } };
    const timed_io = timed.io();
    // A server that takes the connection in the kernel and never answers.
    const address = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try address.listen(testing.io, .{});
    defer server.deinit(testing.io);
    const stream = try server.socket.address.connect(timed_io, .{ .mode = .stream });
    defer stream.close(timed_io);
    var buffer: [16]u8 = undefined;
    var reader = stream.reader(timed_io, &buffer);
    try testing.expectError(error.ReadFailed, reader.interface.takeByte());
    try testing.expectEqual(error.ConnectionTimedOut, reader.err.?);
    try testing.expect(timed.has_timed_out);

    // What the server sends comes through within the timeout.
    timed.has_timed_out = false;
    const accepted = try server.accept(testing.io);
    defer accepted.close(testing.io);
    var write_buffer: [16]u8 = undefined;
    var writer = accepted.writer(testing.io, &write_buffer);
    try writer.interface.writeAll("hi");
    try writer.interface.flush();
    reader = stream.reader(timed_io, &buffer);
    try testing.expectEqualStrings("hi", try reader.interface.takeArray(2));
    try testing.expect(!timed.has_timed_out);
}
