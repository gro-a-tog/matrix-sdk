//! Profiles: the display name and avatar of any user, as
//! `GET /_matrix/client/v3/profile/{userId}` gives them, and the user's own,
//! which the client keeps in `Client.profile` and in the store.
//!
//! The own profile follows what is newest: a profile call for the user, or
//! a join of the user's own that is newer than every one the client saw,
//! since the server tells of a change of the profile with a member event
//! in every room the user is in. A display name the user set for one room
//! alone comes the same way, and the client takes it until the next
//! profile call or change.
//!
//! The functions take the client and are its methods, as those of
//! `room/membership.zig` are: `Client` names each. A request is written
//! into the client's buffers and read with `json.Reader`, as
//! `Client.mediaConfig` reads its answer.

const std = @import("std");
const Allocator = std.mem.Allocator;
const json = @import("json.zig");
const Client = @import("Client.zig");

/// What a profile holds: each field is null when the user set none.
pub const Profile = struct {
    display_name: ?[]const u8 = null,
    /// An `mxc://` URI.
    avatar_url: ?[]const u8 = null,
};

/// The user's own profile as the client keeps it, and the time of the
/// member event it came from.
pub const OwnProfile = struct {
    profile: Profile = .{},
    /// The `origin_server_ts` of the newest join of the user's own that the
    /// client saw, in milliseconds since the epoch, or 0 before any.
    ts: i64 = 0,
    /// Whether it changed since the store last had it. A sync writes it
    /// once, at its end, however many joins of the user's own it brought,
    /// as `std.Io.Writer` gathers bytes until a flush.
    is_unsaved: bool = false,

    pub fn deinit(own: *OwnProfile, gpa: Allocator) void {
        if (own.profile.display_name) |s| gpa.free(s);
        if (own.profile.avatar_url) |s| gpa.free(s);
        own.* = .{};
    }
};

/// The key of the own profile in the store's values.
const value_key = "profile";

/// Asks the server for the profile of `user_id`, whose strings stay valid
/// until the next request. A user the server knows no profile of fails
/// with `error.NotFound`, and a server that will not tell, with
/// `error.Forbidden`. A call for the user's own profile also keeps it, in
/// `Client.profile` and in the store.
pub fn fetchProfile(client: *Client, user_id: []const u8) !Profile {
    const w = try client.beginUrl("/_matrix/client/v3/profile/");
    Client.writeSegment(w, user_id) catch return error.OutOfMemory;
    // The specification asks no access token, and a server may want one.
    try client.send(.GET, null, if (client.authorization != null) .token else .none);
    var r = client.readBody();
    defer client.json_stack = r.finish();
    var profile: Profile = .{};
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "displayname")) {
            profile.display_name = try r.optionalString();
        } else if (std.mem.eql(u8, key, "avatar_url")) {
            profile.avatar_url = try r.optionalString();
        } else try r.skip();
    }
    const me = client.user_id orelse return profile;
    if (!std.mem.eql(u8, me, user_id)) return profile;
    _ = try keepOwnProfile(client, profile, null);
    try client.begin();
    errdefer client.rollback();
    try saveOwnProfile(client);
    try client.commit();
    return profile;
}

/// Keeps `profile` as the user's own when it is news: when `ts`, the time
/// of the join it came in, is newer than that of every join before, or
/// when it came from a profile call, for a null `ts`. Returns whether it
/// changed. `saveOwnProfile` writes it to the store.
pub fn keepOwnProfile(client: *Client, profile: Profile, ts: ?i64) !bool {
    const gpa = client.gpa;
    const own = &client.profile;
    var new_ts = own.ts;
    if (ts) |t| {
        if (t <= own.ts) return false;
        new_ts = t;
    }
    const old = own.profile;
    if (eqlOptional(old.display_name, profile.display_name) and eqlOptional(old.avatar_url, profile.avatar_url)) {
        // Only the time moved, which the store keeps, so that an older join
        // does not win after a restart.
        if (new_ts == own.ts) return false;
        own.ts = new_ts;
        own.is_unsaved = true;
        return false;
    }
    const display_name = if (profile.display_name) |s| try gpa.dupe(u8, s) else null;
    errdefer if (display_name) |s| gpa.free(s);
    const avatar_url = if (profile.avatar_url) |s| try gpa.dupe(u8, s) else null;
    errdefer if (avatar_url) |s| gpa.free(s);
    if (old.display_name) |s| gpa.free(s);
    if (old.avatar_url) |s| gpa.free(s);
    own.* = .{ .profile = .{ .display_name = display_name, .avatar_url = avatar_url }, .ts = new_ts, .is_unsaved = true };
    return true;
}

/// Writes the own profile to the store, in the caller's transaction, when
/// it changed since the store last had it.
pub fn saveOwnProfile(client: *Client) !void {
    const own = &client.profile;
    if (!own.is_unsaved) return;
    try writeOwnProfile(client, own.profile, own.ts);
    own.is_unsaved = false;
}

fn eqlOptional(a: ?[]const u8, b: ?[]const u8) bool {
    if (a) |x| if (b) |y| return std.mem.eql(u8, x, y);
    return a == null and b == null;
}

/// Writes the own profile to the store's values, as one JSON object.
fn writeOwnProfile(client: *Client, profile: Profile, ts: i64) !void {
    client.scratch.clearRetainingCapacity();
    const w = &client.scratch.writer;
    writeOwnJson(w, profile, ts) catch return error.OutOfMemory;
    try client.store.putValue(value_key, client.scratch.written());
}

fn writeOwnJson(w: *std.Io.Writer, profile: Profile, ts: i64) std.Io.Writer.Error!void {
    try w.writeByte('{');
    if (profile.display_name) |s| {
        try w.writeAll("\"displayname\":");
        try json.writeString(w, s);
        try w.writeByte(',');
    }
    if (profile.avatar_url) |s| {
        try w.writeAll("\"avatar_url\":");
        try json.writeString(w, s);
        try w.writeByte(',');
    }
    try w.print("\"ts\":{d}}}", .{ts});
}

/// Reads the own profile from the store, as `Client.init` does. A value
/// that does not read leaves the profile empty.
pub fn loadOwnProfile(client: *Client) !void {
    const gpa = client.gpa;
    const value = (try client.store.getValue(gpa, value_key)) orelse return;
    defer gpa.free(value);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var nesting: json.Nesting = .{};
    var r = nesting.reader(value, arena.allocator());
    var profile: Profile = .{};
    var ts: i64 = 0;
    readOwnJson(&r, &profile, &ts) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return,
    };
    const own = &client.profile;
    own.deinit(gpa);
    own.profile.display_name = if (profile.display_name) |s| try gpa.dupe(u8, s) else null;
    own.profile.avatar_url = if (profile.avatar_url) |s| try gpa.dupe(u8, s) else null;
    own.ts = ts;
}

fn readOwnJson(r: *json.Reader, profile: *Profile, ts: *i64) json.Error!void {
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "displayname")) {
            profile.display_name = try r.optionalString();
        } else if (std.mem.eql(u8, key, "avatar_url")) {
            profile.avatar_url = try r.optionalString();
        } else if (std.mem.eql(u8, key, "ts")) {
            ts.* = try r.int(i64);
        } else try r.skip();
    }
}

/// Forgets the own profile, in memory and in the store, as `logout` does.
pub fn forgetOwnProfile(client: *Client) !void {
    try client.store.deleteValue(value_key);
    client.profile.deinit(client.gpa);
}

test writeOwnJson {
    var buffer: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try writeOwnJson(&w, .{ .display_name = "Al \"Ice\"", .avatar_url = null }, 42);
    try std.testing.expectEqualStrings("{\"displayname\":\"Al \\\"Ice\\\"\",\"ts\":42}", w.buffered());

    var nesting: json.Nesting = .{};
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var r = nesting.reader(w.buffered(), arena.allocator());
    var profile: Profile = .{};
    var ts: i64 = 0;
    try readOwnJson(&r, &profile, &ts);
    try std.testing.expectEqualStrings("Al \"Ice\"", profile.display_name.?);
    try std.testing.expectEqual(null, profile.avatar_url);
    try std.testing.expectEqual(@as(i64, 42), ts);
}
