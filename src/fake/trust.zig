//! What the fake homeserver keeps and serves of trust: each user's
//! cross-signing keys and the signatures uploaded for them and for
//! devices, the global account data that secret storage reads back, and
//! server-side key backup with its versions and room keys.
//!
//! The routes are those of the specification's "Cross-signing", "Secret
//! storage" and "Server-side key backups": `/keys/device_signing/upload`,
//! `/keys/signatures/upload`, the cross-signing keys of `/keys/query`,
//! `/user/{userId}/account_data/{type}`, and `/room_keys/version` and
//! `/room_keys/keys`. As Synapse does, a signature of another user's
//! master key shows only to the user who made it, and an upload of new
//! keys or signatures puts the user among `device_lists.changed`.
//!
//! `handle` writes the body of each answer and returns its status, so the
//! homeserver keeps its own way of responding; it runs under the world's
//! lock. Modelled on the homeserver's own `handleKeys`, with
//! `std.json.Value` holding each object a signature is merged into.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Status = std.http.Status;
const World = @import("World.zig");

pub const State = struct {
    identities: std.ArrayList(Identity) = .empty,
    backups: std.ArrayList(Backup) = .empty,
    /// The number of the latest backup version made.
    latest_version: u32 = 0,
    /// Whether an upload of cross-signing keys must prove who the user is
    /// with their password, as a server asks by interactive
    /// authentication, in the session `uia_session`.
    is_password_required: bool = false,

    pub fn deinit(state: *State, gpa: Allocator) void {
        state.identities.deinit(gpa);
        for (state.backups.items) |*b| b.keys.deinit(gpa);
        state.backups.deinit(gpa);
        state.* = undefined;
    }
};

/// A user's cross-signing keys, each the JSON of its object with every
/// signature uploaded for it.
pub const Identity = struct {
    user_id: []const u8,
    master: ?[]const u8 = null,
    self_signing: ?[]const u8 = null,
    user_signing: ?[]const u8 = null,
};

pub const Backup = struct {
    user_id: []const u8,
    version: []const u8,
    algorithm: []const u8,
    auth_data: []const u8,
    /// Changes whenever the keys change, as the specification's `etag`.
    etag: u32 = 0,
    is_deleted: bool = false,
    keys: std.ArrayList(RoomKey) = .empty,
};

pub const RoomKey = struct { room_id: []const u8, session_id: []const u8, data: []const u8 };

/// An answer: its status, and its body in the writer `handle` was given.
pub const Answer = struct {
    status: Status,
    /// The error code of a failure, which the homeserver writes as the
    /// body.
    errcode: ?[]const u8 = null,
    message: []const u8 = "",
};

fn fail(status: Status, errcode: []const u8, message: []const u8) Answer {
    return .{ .status = status, .errcode = errcode, .message = message };
}

/// Answers a request of trust, or returns null when `path` is no route of
/// trust. `query` is the part of the target after `?`.
pub fn handle(world: *World, arena: Allocator, user_id: []const u8, method: std.http.Method, path: []const u8, query: []const u8, body: []const u8, w: *Writer) !?Answer {
    if (std.mem.eql(u8, path, "/_matrix/client/v3/keys/device_signing/upload")) {
        return try uploadDeviceSigning(world, arena, user_id, body, w);
    }
    if (std.mem.eql(u8, path, "/_matrix/client/v3/keys/signatures/upload")) {
        return try uploadSignatures(world, arena, user_id, body, w);
    }
    const user_prefix = "/_matrix/client/v3/user/";
    if (std.mem.startsWith(u8, path, user_prefix)) {
        var parts: [4][]const u8 = undefined;
        const n = split(arena, path[user_prefix.len..], &parts) catch return null;
        if (n != 3 or !std.mem.eql(u8, parts[1], "account_data")) return null;
        if (!std.mem.eql(u8, parts[0], user_id)) return fail(.forbidden, "M_FORBIDDEN", "Not your account data");
        return try accountData(world, user_id, method, parts[2], body, w);
    }
    const backup_prefix = "/_matrix/client/v3/room_keys/";
    if (std.mem.startsWith(u8, path, backup_prefix)) {
        var parts: [4][]const u8 = undefined;
        const n = split(arena, path[backup_prefix.len..], &parts) catch return fail(.bad_request, "M_UNRECOGNIZED", "Bad path");
        if (n == 0) return null;
        if (std.mem.eql(u8, parts[0], "version")) return try backupVersion(world, arena, user_id, method, parts[1..n], body, w);
        if (std.mem.eql(u8, parts[0], "keys")) return try backupKeys(world, arena, user_id, method, parts[1..n], query, body, w);
        return null;
    }
    return null;
}

/// Splits `path` at its slashes into `out`, percent-decoding each part.
fn split(arena: Allocator, path: []const u8, out: [][]const u8) !usize {
    var it = std.mem.splitScalar(u8, path, '/');
    var n: usize = 0;
    while (it.next()) |segment| {
        if (n == out.len) return error.TooManyParts;
        out[n] = std.Uri.percentDecodeInPlace(try arena.dupe(u8, segment));
        n += 1;
    }
    return n;
}

fn queryParam(query: []const u8, name: []const u8, arena: Allocator) !?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        if (!std.mem.eql(u8, pair[0..eq], name)) continue;
        return std.Uri.percentDecodeInPlace(try arena.dupe(u8, pair[eq + 1 ..]));
    }
    return null;
}

fn parseObject(arena: Allocator, text: []const u8) ?std.json.ObjectMap {
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, text, .{}) catch return null;
    return if (value == .object) value.object else null;
}

fn stringify(arena: Allocator, value: std.json.Value) Allocator.Error![]const u8 {
    return std.json.Stringify.valueAlloc(arena, value, .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn getIdentity(world: *World, user_id: []const u8) Allocator.Error!*Identity {
    const state = &world.trust;
    for (state.identities.items) |*i| if (std.mem.eql(u8, i.user_id, user_id)) return i;
    try state.identities.append(world.gpa, .{ .user_id = try world.arena.allocator().dupe(u8, user_id) });
    return &state.identities.items[state.identities.items.len - 1];
}

pub fn findIdentity(world: *const World, user_id: []const u8) ?*Identity {
    for (world.trust.identities.items) |*i| if (std.mem.eql(u8, i.user_id, user_id)) return i;
    return null;
}

/// Puts `user_id` among the users whose keys changed, as an upload of
/// device keys does.
fn noteKeyChange(world: *World, user_id: []const u8) Allocator.Error!void {
    world.stream += 1;
    try world.key_changes.append(world.gpa, .{ .pos = world.stream, .user_id = try world.arena.allocator().dupe(u8, user_id) });
}

// Cross-signing.

fn uploadDeviceSigning(world: *World, arena: Allocator, user_id: []const u8, body: []const u8, w: *Writer) !Answer {
    const root = parseObject(arena, body) orelse return fail(.bad_request, "M_BAD_JSON", "Bad cross-signing keys");
    if (world.trust.is_password_required and !isPasswordGiven(world, user_id, root)) {
        // The answer of interactive authentication: the flow, and the
        // session the retry names.
        try w.writeAll("{\"flows\":[{\"stages\":[\"m.login.password\"]}],\"params\":{},\"session\":\"" ++ uia_session ++ "\"}");
        return .{ .status = .unauthorized };
    }
    const identity = try getIdentity(world, user_id);
    const keep = world.arena.allocator();
    inline for (.{ .{ "master_key", "master" }, .{ "self_signing_key", "self_signing" }, .{ "user_signing_key", "user_signing" } }) |pair| {
        if (root.get(pair[0])) |key| {
            if (key != .object) return fail(.bad_request, "M_INVALID_PARAM", "A key is no object");
            @field(identity, pair[1]) = try keep.dupe(u8, try stringify(arena, key));
        }
    }
    try noteKeyChange(world, user_id);
    try w.writeAll("{}");
    return .{ .status = .ok };
}

/// The session of the interactive authentication that an upload of
/// cross-signing keys goes through.
const uia_session = "cross-signing";

/// Whether the `auth` of an upload gives `user_id`'s password with
/// `m.login.password`, in the session `uia_session`.
fn isPasswordGiven(world: *const World, user_id: []const u8, upload: std.json.ObjectMap) bool {
    const auth = upload.get("auth") orelse return false;
    if (auth != .object) return false;
    const fields = [_][]const u8{ "type", "password", "session" };
    var values: [fields.len][]const u8 = undefined;
    for (fields, &values) |name, *value| {
        const v = auth.object.get(name) orelse return false;
        if (v != .string) return false;
        value.* = v.string;
    }
    if (!std.mem.eql(u8, values[0], "m.login.password") or !std.mem.eql(u8, values[2], uia_session)) return false;
    for (world.users.items) |u| {
        if (std.mem.eql(u8, u.id, user_id)) return std.mem.eql(u8, u.password, values[1]);
    }
    return false;
}

/// The public key a cross-signing key's JSON names, as "ed25519:<key>".
fn keyName(arena: Allocator, object_text: []const u8) ?[]const u8 {
    const object = parseObject(arena, object_text) orelse return null;
    const keys = object.get("keys") orelse return null;
    if (keys != .object or keys.object.count() != 1) return null;
    return keys.object.keys()[0];
}

/// Merges the signatures of `signed` into the object `target_text`, and
/// returns the merged JSON.
fn mergeSignatures(arena: Allocator, target_text: []const u8, signed: std.json.ObjectMap) !?[]const u8 {
    var target = parseObject(arena, target_text) orelse return null;
    const incoming = signed.get("signatures") orelse return null;
    if (incoming != .object) return null;
    var signatures = if (target.get("signatures")) |s| (if (s == .object) s.object else std.json.ObjectMap.empty) else std.json.ObjectMap.empty;
    var users = incoming.object.iterator();
    while (users.next()) |user| {
        if (user.value_ptr.* != .object) continue;
        var by = if (signatures.get(user.key_ptr.*)) |s| (if (s == .object) s.object else std.json.ObjectMap.empty) else std.json.ObjectMap.empty;
        var it = user.value_ptr.object.iterator();
        while (it.next()) |sig| try by.put(arena, sig.key_ptr.*, sig.value_ptr.*);
        try signatures.put(arena, user.key_ptr.*, .{ .object = by });
    }
    try target.put(arena, "signatures", .{ .object = signatures });
    return try stringify(arena, .{ .object = target });
}

fn uploadSignatures(world: *World, arena: Allocator, user_id: []const u8, body: []const u8, w: *Writer) !Answer {
    _ = user_id;
    const root = parseObject(arena, body) orelse return fail(.bad_request, "M_BAD_JSON", "Bad signatures");
    const keep = world.arena.allocator();
    var users = root.iterator();
    while (users.next()) |user| {
        if (user.value_ptr.* != .object) continue;
        const target_user = user.key_ptr.*;
        var keys = user.value_ptr.object.iterator();
        while (keys.next()) |entry| {
            if (entry.value_ptr.* != .object) continue;
            const key_id = entry.key_ptr.*;
            // A device, by its id, or the master key, by its public key.
            if (world.findDevice(target_user, key_id)) |device| {
                const keys_text = device.keys orelse continue;
                const merged = (try mergeSignatures(arena, keys_text, entry.value_ptr.object)) orelse continue;
                device.keys = try keep.dupe(u8, merged);
            } else if (findIdentity(world, target_user)) |identity| {
                const master = identity.master orelse continue;
                const name = keyName(arena, master) orelse continue;
                if (!std.mem.eql(u8, name["ed25519:".len..], key_id)) continue;
                const merged = (try mergeSignatures(arena, master, entry.value_ptr.object)) orelse continue;
                identity.master = try keep.dupe(u8, merged);
            } else continue;
            try noteKeyChange(world, target_user);
        }
    }
    try w.writeAll("{\"failures\":{}}");
    return .{ .status = .ok };
}

/// Writes the cross-signing sections of a `/keys/query` answer for the
/// users `wanted` names, as `querier` may see them: each master key with
/// only its owner's and the querier's signatures, each self-signing key,
/// and the querier's own user-signing key. Starts with a comma.
pub fn writeQuerySections(world: *const World, arena: Allocator, querier: []const u8, wanted: []const []const u8, w: *Writer) !void {
    try w.writeAll(",\"master_keys\":{");
    var first = true;
    for (wanted) |user_id| {
        const identity = findIdentity(world, user_id) orelse continue;
        const master = identity.master orelse continue;
        if (!first) try w.writeByte(',');
        first = false;
        try std.json.Stringify.encodeJsonString(user_id, .{}, w);
        try w.writeByte(':');
        try w.writeAll(try visibleMaster(arena, master, user_id, querier));
    }
    try w.writeAll("},\"self_signing_keys\":{");
    first = true;
    for (wanted) |user_id| {
        const identity = findIdentity(world, user_id) orelse continue;
        const key = identity.self_signing orelse continue;
        if (!first) try w.writeByte(',');
        first = false;
        try std.json.Stringify.encodeJsonString(user_id, .{}, w);
        try w.writeByte(':');
        try w.writeAll(key);
    }
    try w.writeAll("},\"user_signing_keys\":{");
    for (wanted) |user_id| {
        if (!std.mem.eql(u8, user_id, querier)) continue;
        const identity = findIdentity(world, user_id) orelse continue;
        const key = identity.user_signing orelse continue;
        try std.json.Stringify.encodeJsonString(user_id, .{}, w);
        try w.writeByte(':');
        try w.writeAll(key);
        break;
    }
    try w.writeByte('}');
}

fn visibleMaster(arena: Allocator, master: []const u8, owner: []const u8, querier: []const u8) ![]const u8 {
    var object = parseObject(arena, master) orelse return master;
    const signatures = object.get("signatures") orelse return master;
    if (signatures != .object) return master;
    var kept = std.json.ObjectMap.empty;
    var it = signatures.object.iterator();
    while (it.next()) |entry| {
        if (std.mem.eql(u8, entry.key_ptr.*, owner) or std.mem.eql(u8, entry.key_ptr.*, querier)) try kept.put(arena, entry.key_ptr.*, entry.value_ptr.*);
    }
    try object.put(arena, "signatures", .{ .object = kept });
    return stringify(arena, .{ .object = object });
}

// Account data.

fn accountData(world: *World, user_id: []const u8, method: std.http.Method, event_type: []const u8, body: []const u8, w: *Writer) !Answer {
    if (method == .PUT) {
        if (parseObject(world.arena.allocator(), body) == null) return fail(.bad_request, "M_BAD_JSON", "Account data is no object");
        try world.setAccountData(null, user_id, event_type, body);
        try w.writeAll("{}");
        return .{ .status = .ok };
    }
    var i = world.account_data.items.len;
    while (i > 0) {
        i -= 1;
        const data = world.account_data.items[i];
        if (!std.mem.eql(u8, data.user_id, user_id) or !std.mem.eql(u8, data.type, event_type)) continue;
        try w.writeAll(data.content);
        return .{ .status = .ok };
    }
    return fail(.not_found, "M_NOT_FOUND", "No account data");
}

// Key backup.

fn latestBackup(world: *World, user_id: []const u8) ?*Backup {
    var i = world.trust.backups.items.len;
    while (i > 0) {
        i -= 1;
        const b = &world.trust.backups.items[i];
        if (std.mem.eql(u8, b.user_id, user_id) and !b.is_deleted) return b;
    }
    return null;
}

/// The number of room keys in the current backup of `user_id`.
pub fn backupKeyCount(world: *World, user_id: []const u8) usize {
    const b = latestBackup(world, user_id) orelse return 0;
    return b.keys.items.len;
}

fn findBackup(world: *World, user_id: []const u8, version: []const u8) ?*Backup {
    for (world.trust.backups.items) |*b| {
        if (std.mem.eql(u8, b.user_id, user_id) and std.mem.eql(u8, b.version, version) and !b.is_deleted) return b;
    }
    return null;
}

fn writeVersion(b: *const Backup, w: *Writer) !void {
    try w.writeAll("{\"algorithm\":");
    try std.json.Stringify.encodeJsonString(b.algorithm, .{}, w);
    try w.print(",\"auth_data\":{s},\"count\":{d},\"etag\":\"{d}\",\"version\":", .{ b.auth_data, b.keys.items.len, b.etag });
    try std.json.Stringify.encodeJsonString(b.version, .{}, w);
    try w.writeByte('}');
}

fn backupVersion(world: *World, arena: Allocator, user_id: []const u8, method: std.http.Method, parts: []const []const u8, body: []const u8, w: *Writer) !Answer {
    const keep = world.arena.allocator();
    if (parts.len == 0 or (parts.len == 1 and parts[0].len == 0)) {
        switch (method) {
            .POST => {
                const root = parseObject(arena, body) orelse return fail(.bad_request, "M_BAD_JSON", "Bad backup version");
                const algorithm = root.get("algorithm") orelse return fail(.bad_request, "M_MISSING_PARAM", "No algorithm");
                const auth_data = root.get("auth_data") orelse return fail(.bad_request, "M_MISSING_PARAM", "No auth_data");
                if (algorithm != .string or auth_data != .object) return fail(.bad_request, "M_INVALID_PARAM", "Bad backup version");
                world.trust.latest_version += 1;
                const version = try std.fmt.allocPrint(keep, "{d}", .{world.trust.latest_version});
                try world.trust.backups.append(world.gpa, .{
                    .user_id = try keep.dupe(u8, user_id),
                    .version = version,
                    .algorithm = try keep.dupe(u8, algorithm.string),
                    .auth_data = try keep.dupe(u8, try stringify(arena, auth_data)),
                });
                try w.print("{{\"version\":\"{s}\"}}", .{version});
                return .{ .status = .ok };
            },
            .GET => {
                const b = latestBackup(world, user_id) orelse return fail(.not_found, "M_NOT_FOUND", "No current backup version");
                try writeVersion(b, w);
                return .{ .status = .ok };
            },
            else => return fail(.method_not_allowed, "M_UNRECOGNIZED", "Unrecognized method"),
        }
    }
    const b = findBackup(world, user_id, parts[0]) orelse return fail(.not_found, "M_NOT_FOUND", "Unknown backup version");
    switch (method) {
        .GET => try writeVersion(b, w),
        .PUT => {
            const root = parseObject(arena, body) orelse return fail(.bad_request, "M_BAD_JSON", "Bad backup version");
            const auth_data = root.get("auth_data") orelse return fail(.bad_request, "M_MISSING_PARAM", "No auth_data");
            b.auth_data = try keep.dupe(u8, try stringify(arena, auth_data));
            try w.writeAll("{}");
        },
        .DELETE => {
            b.is_deleted = true;
            try w.writeAll("{}");
        },
        else => return fail(.method_not_allowed, "M_UNRECOGNIZED", "Unrecognized method"),
    }
    return .{ .status = .ok };
}

fn backupKeys(world: *World, arena: Allocator, user_id: []const u8, method: std.http.Method, parts: []const []const u8, query: []const u8, body: []const u8, w: *Writer) !Answer {
    const version = (try queryParam(query, "version", arena)) orelse return fail(.bad_request, "M_MISSING_PARAM", "No version");
    const latest = latestBackup(world, user_id) orelse return fail(.not_found, "M_NOT_FOUND", "No current backup version");
    const b = findBackup(world, user_id, version) orelse return fail(.not_found, "M_NOT_FOUND", "Unknown backup version");
    const room_filter: ?[]const u8 = if (parts.len >= 1 and parts[0].len != 0) parts[0] else null;
    const session_filter: ?[]const u8 = if (parts.len >= 2) parts[1] else null;
    switch (method) {
        .PUT => {
            if (b != latest) {
                try w.print("{{\"errcode\":\"M_WRONG_ROOM_KEYS_VERSION\",\"error\":\"Wrong backup version\",\"current_version\":\"{s}\"}}", .{latest.version});
                return .{ .status = .forbidden };
            }
            const root = parseObject(arena, body) orelse return fail(.bad_request, "M_BAD_JSON", "Bad room keys");
            const rooms = root.get("rooms") orelse return fail(.bad_request, "M_MISSING_PARAM", "No rooms");
            if (rooms != .object) return fail(.bad_request, "M_BAD_JSON", "Bad room keys");
            var it = rooms.object.iterator();
            while (it.next()) |room| {
                if (room.value_ptr.* != .object) continue;
                const sessions = room.value_ptr.object.get("sessions") orelse continue;
                if (sessions != .object) continue;
                var s = sessions.object.iterator();
                while (s.next()) |session| try putKey(world, b, room.key_ptr.*, session.key_ptr.*, try stringify(arena, session.value_ptr.*));
            }
            b.etag += 1;
            try w.print("{{\"count\":{d},\"etag\":\"{d}\"}}", .{ b.keys.items.len, b.etag });
        },
        .GET => {
            if (session_filter) |session_id| {
                for (b.keys.items) |k| {
                    if (std.mem.eql(u8, k.room_id, room_filter.?) and std.mem.eql(u8, k.session_id, session_id)) {
                        try w.writeAll(k.data);
                        return .{ .status = .ok };
                    }
                }
                return fail(.not_found, "M_NOT_FOUND", "No such room key");
            }
            if (room_filter) |room_id| {
                try w.writeAll("{\"sessions\":{");
                try writeSessions(b, room_id, w);
                try w.writeAll("}}");
                return .{ .status = .ok };
            }
            try w.writeAll("{\"rooms\":{");
            var rooms: std.ArrayList([]const u8) = .empty;
            for (b.keys.items) |k| {
                for (rooms.items) |r| {
                    if (std.mem.eql(u8, r, k.room_id)) break;
                } else try rooms.append(arena, k.room_id);
            }
            for (rooms.items, 0..) |room_id, i| {
                if (i != 0) try w.writeByte(',');
                try std.json.Stringify.encodeJsonString(room_id, .{}, w);
                try w.writeAll(":{\"sessions\":{");
                try writeSessions(b, room_id, w);
                try w.writeAll("}}");
            }
            try w.writeAll("}}");
        },
        else => return fail(.method_not_allowed, "M_UNRECOGNIZED", "Unrecognized method"),
    }
    return .{ .status = .ok };
}

fn writeSessions(b: *const Backup, room_id: []const u8, w: *Writer) !void {
    var first = true;
    for (b.keys.items) |k| {
        if (!std.mem.eql(u8, k.room_id, room_id)) continue;
        if (!first) try w.writeByte(',');
        first = false;
        try std.json.Stringify.encodeJsonString(k.session_id, .{}, w);
        try w.writeByte(':');
        try w.writeAll(k.data);
    }
}

fn putKey(world: *World, b: *Backup, room_id: []const u8, session_id: []const u8, data: []const u8) !void {
    const keep = world.arena.allocator();
    for (b.keys.items) |*k| {
        if (std.mem.eql(u8, k.room_id, room_id) and std.mem.eql(u8, k.session_id, session_id)) {
            k.data = try keep.dupe(u8, data);
            return;
        }
    }
    try b.keys.append(world.gpa, .{ .room_id = try keep.dupe(u8, room_id), .session_id = try keep.dupe(u8, session_id), .data = try keep.dupe(u8, data) });
}

/// Puts the auth data of `user_id`'s current backup in place of its own,
/// as a server that wants the room keys would.
pub fn replaceBackupAuthData(world: *World, user_id: []const u8, auth_data: []const u8) Allocator.Error!bool {
    const b = latestBackup(world, user_id) orelse return false;
    b.auth_data = try world.arena.allocator().dupe(u8, auth_data);
    return true;
}
