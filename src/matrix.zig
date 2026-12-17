//! A Matrix client library: the client-server API, the sync loop, rooms
//! and their timelines, and a store that keeps them between runs.
//!
//!     var client: matrix.Client = try .init(gpa, io, .{ .store_path = "alice.db" });
//!     defer client.deinit();
//!     try client.discover("example.org");
//!     try client.login(.{ .user = "alice", .password = password });
//!     const changes = try client.sync(.{});
//!     for (changes.rooms.items) |change| std.log.info("{f} changed", .{change.room});
//!
//! With a `pickle_key` in its options, the client encrypts and decrypts
//! the events of encrypted rooms, as `crypto` describes.
//!
//! `include/matrix-sdk.h` offers the same calls to C.

pub const json = @import("json.zig");
pub const event = @import("event.zig");
pub const Event = event.Event;
pub const Room = @import("Room.zig");
pub const room = struct {
    pub const Timeline = @import("room/Timeline.zig");
    pub const PowerLevels = @import("room/PowerLevels.zig");
};
pub const Store = @import("Store.zig");
pub const sync = @import("sync.zig");
pub const Changes = sync.Changes;
pub const Client = @import("Client.zig");
pub const crypto = @import("crypto.zig");
pub const push = @import("push/root.zig");
pub const media = @import("media/root.zig");

test {
    _ = json;
    _ = event;
    _ = Room;
    _ = room.Timeline;
    _ = room.PowerLevels;
    _ = Store;
    _ = sync;
    _ = Client;
    _ = crypto;
    _ = push;
    _ = media;
}
