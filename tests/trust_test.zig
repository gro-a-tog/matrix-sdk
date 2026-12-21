//! Trust against the fake homeserver, with two or three clients:
//! cross-signing, verification by emoji over to-device messages and in a
//! room, secret storage, and key backup. Each test starts a fresh small
//! world, whose events the clock dates, since a client takes a request
//! in a room only while it is young.

const std = @import("std");
const matrix = @import("matrix");
const fake = @import("fake");
const ScanningAllocator = @import("ScanningAllocator.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;

const Client = matrix.Client;
const Verification = matrix.crypto.Verification;
const DeviceTrust = matrix.crypto.Trust.DeviceTrust;
const UserTrust = matrix.crypto.Trust.UserTrust;

const alice = "@alice:fake.local";
const bob = "@bob:fake.local";
const vault_id = "!vault:fake.local";

const Server = struct {
    world: fake.World,
    hs: *fake.Homeserver,
    url_buffer: [64]u8,

    fn start() !*Server {
        const s = try gpa.create(Server);
        errdefer gpa.destroy(s);
        s.world = try fake.World.initSmall(gpa);
        errdefer s.world.deinit();
        s.world.clock = io;
        s.hs = try fake.Homeserver.start(gpa, io, &s.world, 0);
        return s;
    }

    fn stop(s: *Server) void {
        s.hs.stop();
        s.world.deinit();
        gpa.destroy(s);
    }

    /// Starts `c` in place as a new encrypting device of `user`, after its
    /// first sync.
    fn device(s: *Server, c: *Client, user: []const u8, password: []const u8) !void {
        c.* = try Client.init(gpa, io, .{ .homeserver = s.hs.url(&s.url_buffer), .pickle_key = user });
        errdefer c.deinit();
        try c.login(.{ .user = user, .password = password });
        _ = try c.sync(.{});
    }
};

/// The newest flow `c` knows.
fn newest(c: *Client) *Verification {
    const list = c.verifications();
    return list[list.len - 1];
}

/// Walks a flow that `x` asked `y` for, from `y`'s ready to both sides'
/// done, as the people behind both would, and checks that both show the
/// same emoji.
fn walk(x: *Client, vx: *Verification, y: *Client) !*Verification {
    _ = try y.sync(.{});
    const vy = newest(y);
    try expectEqual(Verification.State.requested, vy.state);
    try y.acceptVerification(vy);
    _ = try x.sync(.{});
    try expectEqual(Verification.State.ready, vx.state);
    try x.startSas(vx);
    // The start, which y accepts; the accept, for which x sends its key;
    // that key, for which y sends its own; and y's key.
    _ = try y.sync(.{});
    _ = try x.sync(.{});
    _ = try y.sync(.{});
    _ = try x.sync(.{});
    try expectEqual(Verification.State.keys_exchanged, vx.state);
    try expectEqual(Verification.State.keys_exchanged, vy.state);
    try expectEqual(vx.emojiIndices().?, vy.emojiIndices().?);
    try expectEqual(vx.decimals().?, vy.decimals().?);
    try x.confirmSas(vx);
    _ = try y.sync(.{});
    try y.confirmSas(vy);
    _ = try x.sync(.{});
    _ = try y.sync(.{});
    return vy;
}

/// A password with bytes that JSON escapes, so that its text and its JSON
/// differ, and with nothing in common with what else the client keeps.
const dodo_password = "the Duchess's \"pepper\"\tsneeze\\baby\x02pig, and off with their heads";

test "a cross-signing upload that asks for the password leaves no copy of it" {
    const s = try Server.start();
    defer s.stop();
    const dodo = dodo: {
        const world = s.hs.lock();
        defer s.hs.unlock();
        world.trust.is_password_required = true;
        break :dodo try world.addUser("dodo", dodo_password);
    };
    var scanning: ScanningAllocator = try .init(gpa, dodo_password);
    defer scanning.deinit();
    var c = try Client.init(scanning.allocator(), io, .{ .homeserver = s.hs.url(&s.url_buffer), .pickle_key = "dodo" });
    defer c.deinit();
    try c.login(.{ .user = "dodo", .password = dodo_password });
    _ = try c.sync(.{});

    // Without the password, the server's question stands.
    try expectError(error.Unauthorized, c.bootstrapCrossSigning(.{}));
    try c.bootstrapCrossSigning(.{ .password = dodo_password });
    try expectEqual(UserTrust.verified, try c.userTrust(dodo));
    try expectEqual(0, scanning.found);
    try expectEqual(0, scanning.countHeld());
}

test "two devices of one user verify by emoji, and then trust each other" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    try expectEqual(UserTrust.verified, try a1.userTrust(alice));
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();

    _ = try a1.queryKeys(&.{alice});
    try expectEqual(DeviceTrust.unverified, try a1.deviceTrust(alice, a2.device_id.?));
    const v2 = try a2.requestVerification(alice, .{});
    const v1 = try walk(&a2, v2, &a1);
    try expectEqual(Verification.State.done, v1.state);
    try expectEqual(Verification.State.done, v2.state);
    try expectEqual(DeviceTrust.verified, try a1.deviceTrust(alice, a2.device_id.?));
    try expectEqual(DeviceTrust.verified, try a2.deviceTrust(alice, a1.device_id.?));

    // a1 signed a2 with the self-signing key, and a2 asked a1 for the
    // private keys, which a1, now trusting a2, sent: a2 now holds the
    // master key and trusts the user's identity as its own.
    _ = try a1.sync(.{});
    _ = try a2.sync(.{});
    try expectEqual(UserTrust.verified, try a2.userTrust(alice));

    // Bob sees a2 as alice's identity signed it.
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    _ = try b.queryKeys(&.{alice});
    try expectEqual(DeviceTrust.cross_signed, try b.deviceTrust(alice, a2.device_id.?));
    try expectEqual(UserTrust.unverified, try b.userTrust(alice));
}

test "a secret that comes after the device that asked for it restarts still counts" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.mem.printSentinel(&path_buffer, ".zig-cache/tmp/{s}/a2.db", .{tmp.sub_path}, 0);
    const options: Client.Options = .{ .homeserver = s.hs.url(&s.url_buffer), .pickle_key = "alice", .store_path = path };

    // a2 verifies a1, asks it for the private keys, and stops before a1
    // answers, as a program closed right after a verification would.
    {
        var a2 = try Client.init(gpa, io, options);
        defer a2.deinit();
        try a2.login(.{ .user = "alice", .password = "wonderland" });
        _ = try a2.sync(.{});
        const v2 = try a2.requestVerification(alice, .{});
        const v1 = try walk(&a2, v2, &a1);
        try expectEqual(Verification.State.done, v1.state);
        try expectEqual(Verification.State.done, v2.state);
        const keys = try matrix.crypto.Trust.privateKeys(&a2.crypto.?, &a2.store);
        try expect(!keys.has(.master));
    }
    _ = try a1.sync(.{});

    var a2 = try Client.init(gpa, io, options);
    defer a2.deinit();
    _ = try a2.sync(.{});
    const keys = try matrix.crypto.Trust.privateKeys(&a2.crypto.?, &a2.store);
    try expect(keys.has(.master));
    try expect(keys.has(.self_signing));
    try expect(keys.has(.user_signing));
}

test "the private keys a device keeps come back after a restart with their public halves, and sign" {
    const s = try Server.start();
    defer s.stop();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.mem.printSentinel(&path_buffer, ".zig-cache/tmp/{s}/a1.db", .{tmp.sub_path}, 0);
    const options: Client.Options = .{ .homeserver = s.hs.url(&s.url_buffer), .pickle_key = "alice", .store_path = path };
    const Usage = matrix.crypto.cross_signing.Usage;
    var public: std.enums.EnumArray(Usage, [32]u8) = .initUndefined();
    {
        var a1 = try Client.init(gpa, io, options);
        defer a1.deinit();
        try a1.login(.{ .user = "alice", .password = "wonderland" });
        try a1.bootstrapCrossSigning(.{});
        const keys = try matrix.crypto.Trust.privateKeys(&a1.crypto.?, &a1.store);
        for (std.enums.values(Usage)) |u| public.set(u, keys.publicKey(u).?);
    }

    var a1 = try Client.init(gpa, io, options);
    defer a1.deinit();
    // The user's own keys come again, and their master key is the one the
    // private keys hold, so the device keeps them and trusts the user.
    _ = try a1.queryKeys(&.{alice});
    const keys = try matrix.crypto.Trust.privateKeys(&a1.crypto.?, &a1.store);
    for (std.enums.values(Usage)) |u| try expectEqual(@as(?[32]u8, public.get(u)), keys.publicKey(u));
    try expectEqual(UserTrust.verified, try a1.userTrust(alice));

    // The self-signing key signs a new device that it verifies, and bob
    // reads that signature as valid.
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    const v2 = try a2.requestVerification(alice, .{ .device_id = a1.device_id.? });
    _ = try walk(&a2, v2, &a1);
    try expectEqual(Verification.State.done, v2.state);
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    _ = try b.queryKeys(&.{alice});
    try expectEqual(DeviceTrust.cross_signed, try b.deviceTrust(alice, a2.device_id.?));
}

test "a private cross-signing key passes from one device to another only when its public half is the identity's" {
    const Trust = matrix.crypto.Trust;
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    _ = try a2.queryKeys(&.{alice});
    var master_buffer: [64]u8 = undefined;
    const master = (try Trust.secretFor(&a1.crypto.?, &a1.store, "m.cross_signing.master", &master_buffer)).?;
    var ssk_buffer: [64]u8 = undefined;
    const ssk = (try Trust.secretFor(&a1.crypto.?, &a1.store, "m.cross_signing.self_signing", &ssk_buffer)).?;
    // The self-signing key, offered as the master key, is refused.
    try expectError(error.WrongSecret, Trust.importSecret(&a2.crypto.?, &a2.store, "m.cross_signing.master", ssk));
    try expect(!(try Trust.privateKeys(&a2.crypto.?, &a2.store)).has(.master));
    try expect(try Trust.importSecret(&a2.crypto.?, &a2.store, "m.cross_signing.master", master));
    const own = (try Trust.privateKeys(&a1.crypto.?, &a1.store)).publicKey(.master).?;
    try expectEqual(own, (try Trust.privateKeys(&a2.crypto.?, &a2.store)).publicKey(.master).?);
}

test "a verification of another user in a room marks every device that user cross-signed" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.device(&a, "alice", "wonderland");
    defer a.deinit();
    try a.bootstrapCrossSigning(.{});
    var b1: Client = undefined;
    try s.device(&b1, "bob", "builder");
    defer b1.deinit();
    try b1.bootstrapCrossSigning(.{});
    const recovery = try b1.enableSecretStorage(.{});
    // Bob's second device takes the self-signing key from secret storage
    // and signs itself.
    var b2: Client = undefined;
    try s.device(&b2, "bob", "builder");
    defer b2.deinit();
    try b2.openSecretStorage(.{ .recovery_key = recovery.text() });

    _ = try a.queryKeys(&.{bob});
    try expectEqual(UserTrust.unverified, try a.userTrust(bob));
    try expectEqual(DeviceTrust.cross_signed, try a.deviceTrust(bob, b2.device_id.?));

    const vault = a.getRoom(vault_id).?;
    const va = try a.requestVerification(bob, .{ .room = vault });
    try expect(va.room_id != null);
    const vb = try walk(&a, va, &b1);
    try expectEqual(Verification.State.done, va.state);
    try expectEqual(Verification.State.done, vb.state);

    try expectEqual(UserTrust.verified, try a.userTrust(bob));
    try expectEqual(DeviceTrust.verified, try a.deviceTrust(bob, b1.device_id.?));
    try expectEqual(DeviceTrust.verified, try a.deviceTrust(bob, b2.device_id.?));
    try expectEqual(UserTrust.verified, try b1.userTrust(alice));

    // An event carries its sender device's trust.
    _ = try b2.sync(.{});
    _ = try b2.sendText(b2.getRoom(vault_id).?, "from bob's second device", .{});
    _ = try a.sync(.{});
    const timeline = &vault.timeline;
    try expectEqual(DeviceTrust.verified, (try a.eventTrust(vault, timeline.len() - 1)).?);
}

/// Changes one character of the last signature in `object`, as a server
/// that forges a link of the chain would.
fn breakLastSignature(world: *fake.World, object: *?[]const u8) !void {
    const text = try world.arena.allocator().dupe(u8, object.*.?);
    const end = std.mem.findLast(u8, text, "\"").?;
    const middle = end - 20;
    text[middle] = if (text[middle] == 'A') 'B' else 'A';
    object.* = text;
}

test "a broken signature chain, and a changed master key, are reported and trust nothing" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.device(&a, "alice", "wonderland");
    defer a.deinit();
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    try b.bootstrapCrossSigning(.{});
    try expectEqual(@as(usize, 0), (try a.queryKeys(&.{bob})).len);
    try expectEqual(DeviceTrust.cross_signed, try a.deviceTrust(bob, b.device_id.?));

    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const identity = fake.trust.findIdentity(world, bob).?;
        try breakLastSignature(world, &identity.self_signing);
    }
    const broken = try a.queryKeys(&.{bob});
    try expectEqual(@as(usize, 1), broken.len);
    try expectEqualStrings(bob, broken[0].user_id);
    try expectEqual(matrix.Changes.IdentityChange.Kind.broken_chain, broken[0].kind);
    try expectEqual(DeviceTrust.unverified, try a.deviceTrust(bob, b.device_id.?));

    // Bob makes new keys: a new master key, which alice did not pin.
    try b.bootstrapCrossSigning(.{});
    const changed = try a.queryKeys(&.{bob});
    try expectEqual(@as(usize, 1), changed.len);
    try expectEqual(matrix.Changes.IdentityChange.Kind.master_key_changed, changed[0].kind);
    try expectEqual(UserTrust.changed, try a.userTrust(bob));
    try expectEqual(DeviceTrust.unverified, try a.deviceTrust(bob, b.device_id.?));
    try a.acceptIdentityChange(bob);
    try expectEqual(UserTrust.unverified, try a.userTrust(bob));
    try expectEqual(DeviceTrust.cross_signed, try a.deviceTrust(bob, b.device_id.?));
}

test "a device's keys that come again with their own signature forged drop the device, though the same keys passed before" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.device(&a, "alice", "wonderland");
    defer a.deinit();
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    _ = try a.queryKeys(&.{bob});
    _ = try a.queryKeys(&.{bob});
    try expectEqual(DeviceTrust.unverified, try a.deviceTrust(bob, b.device_id.?));

    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try breakLastSignature(world, &world.findDevice(bob, b.device_id.?).?.keys);
    }
    _ = try a.queryKeys(&.{bob});
    try expectEqual(DeviceTrust.unknown, try a.deviceTrust(bob, b.device_id.?));
}

test "a device's keys that come again with the self-signing key's signature forged break the chain, though the same keys passed before" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.device(&a, "alice", "wonderland");
    defer a.deinit();
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    try b.bootstrapCrossSigning(.{});
    try expectEqual(@as(usize, 0), (try a.queryKeys(&.{bob})).len);
    try expectEqual(@as(usize, 0), (try a.queryKeys(&.{bob})).len);
    try expectEqual(DeviceTrust.cross_signed, try a.deviceTrust(bob, b.device_id.?));

    // The self-signing key's signature comes after the device's own.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try breakLastSignature(world, &world.findDevice(bob, b.device_id.?).?.keys);
    }
    const broken = try a.queryKeys(&.{bob});
    try expectEqual(@as(usize, 1), broken.len);
    try expectEqual(matrix.Changes.IdentityChange.Kind.broken_chain, broken[0].kind);
    try expectEqual(DeviceTrust.unverified, try a.deviceTrust(bob, b.device_id.?));
}

test "a cancelled verification ends with m.user" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    const v2 = try a2.requestVerification(alice, .{});
    _ = try a1.sync(.{});
    const v1 = newest(&a1);
    try a1.cancelVerification(v1);
    try expectEqual(@as(?Verification.CancelCode, .user), v1.cancel_code);
    try expect(v1.is_cancelled_by_us);
    const changes = try a2.sync(.{});
    try expect(changes.has_verifications);
    try expectEqual(Verification.State.cancelled, v2.state);
    try expectEqual(@as(?Verification.CancelCode, .user), v2.cancel_code);
    try expect(!v2.is_cancelled_by_us);
}

test "a verification that waits too long ends with m.timeout" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    const v2 = try a2.requestVerification(alice, .{});
    _ = try a1.sync(.{});
    const v1 = newest(&a1);
    // Eleven minutes pass on a1 with no answer.
    a1.crypto.?.trust.now_offset_ms = 11 * 60 * 1000;
    _ = try a1.sync(.{});
    try expectEqual(@as(?Verification.CancelCode, .timeout), v1.cancel_code);
    _ = try a2.sync(.{});
    try expectEqual(@as(?Verification.CancelCode, .timeout), v2.cancel_code);
}

/// Changes the MAC of the key ids in the newest `m.key.verification.mac`
/// the server holds, as a device in the middle would.
fn tamperMac(s: *Server) !void {
    const world = s.hs.lock();
    defer s.hs.unlock();
    var i = world.to_device.items.len;
    while (i > 0) {
        i -= 1;
        const m = &world.to_device.items[i];
        if (std.mem.find(u8, m.json, "\"m.key.verification.mac\"") == null) continue;
        const text = try world.arena.allocator().dupe(u8, m.json);
        const at = std.mem.find(u8, text, "\"keys\":\"").? + "\"keys\":\"".len;
        text[at] = if (text[at] == 'A') 'B' else 'A';
        m.json = text;
        return;
    }
    return error.NoMac;
}

test "a verification whose MAC does not match ends with m.key_mismatch" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    const v2 = try a2.requestVerification(alice, .{});
    _ = try a1.sync(.{});
    const v1 = newest(&a1);
    try a1.acceptVerification(v1);
    _ = try a2.sync(.{});
    try a2.startSas(v2);
    _ = try a1.sync(.{});
    _ = try a2.sync(.{});
    _ = try a1.sync(.{});
    _ = try a2.sync(.{});
    try a2.confirmSas(v2);
    try tamperMac(s);
    _ = try a1.sync(.{});
    try a1.confirmSas(v1);
    try expectEqual(@as(?Verification.CancelCode, .key_mismatch), v1.cancel_code);
    try expect(v1.verified_device == null);
    _ = try a2.sync(.{});
    try expectEqual(@as(?Verification.CancelCode, .key_mismatch), v2.cancel_code);
    try expectEqual(DeviceTrust.unverified, try a1.deviceTrust(alice, a2.device_id.?));
}

test "this device reads as verified only once its user's self-signing key signed it" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try expectEqual(DeviceTrust.unverified, try a1.deviceTrust(alice, a1.device_id.?));
    try a1.bootstrapCrossSigning(.{});
    try expectEqual(DeviceTrust.verified, try a1.deviceTrust(alice, a1.device_id.?));
    const recovery = try a1.enableSecretStorage(.{});

    // A new device that nobody verified knows the user's identity but is
    // not verified, until it opens secret storage and signs itself.
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    _ = try a2.queryKeys(&.{alice});
    try expectEqual(UserTrust.unverified, try a2.userTrust(alice));
    try expectEqual(DeviceTrust.unverified, try a2.deviceTrust(alice, a2.device_id.?));
    try a2.openSecretStorage(.{ .recovery_key = recovery.text() });
    try expectEqual(DeviceTrust.verified, try a2.deviceTrust(alice, a2.device_id.?));
}

test "a device that signed out reads as unknown, and so does the message it sent" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.device(&a, "alice", "wonderland");
    defer a.deinit();
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    var device_buffer: [32]u8 = undefined;
    const device_id = try std.mem.print(&device_buffer, "{s}", .{b.device_id.?});
    _ = try b.sendText(b.getRoom(vault_id).?, "from a device about to sign out", .{});
    _ = try a.sync(.{});
    const vault = a.getRoom(vault_id).?;
    const index = vault.timeline.len() - 1;
    try expectEqual(DeviceTrust.unverified, try a.deviceTrust(bob, device_id));
    try expectEqual(DeviceTrust.unverified, (try a.eventTrust(vault, index)).?);

    // The server deletes the device and names bob among the users whose
    // devices changed, which the client asks for again.
    try b.logout();
    _ = try a.sync(.{});
    _ = try a.queryKeys(&.{bob});
    try expectEqual(DeviceTrust.unknown, try a.deviceTrust(bob, device_id));
    try expectEqual(DeviceTrust.unknown, (try a.eventTrust(vault, index)).?);
    // A device the client never saw reads the same.
    try expectEqual(DeviceTrust.unknown, try a.deviceTrust(bob, "NEVERSEEN"));
}

test "a waiting event says why its key is missing, and decrypts or says anew when a key comes" {
    const s = try Server.start();
    defer s.stop();
    const Missing = matrix.room.Timeline.Missing;
    var a: Client = undefined;
    try s.device(&a, "alice", "wonderland");
    defer a.deinit();
    var b1: Client = undefined;
    try s.device(&b1, "bob", "builder");
    defer b1.deinit();
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        try world.holdToDevice(bob);
    }
    _ = try a.sendText(a.getRoom(vault_id).?, "before the second device", .{});
    // b1 was there when the message went, and its key is late.
    _ = try b1.sync(.{});
    const vault1 = b1.getRoom(vault_id).?;
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, vault1.timeline.last().?.encryption);
    try expectEqual(Missing.unknown_session, vault1.timeline.last().?.missing);

    // b2 was made after the message went, which no key was sent for.
    try io.sleep(.fromMilliseconds(2), .awake);
    var b2: Client = undefined;
    try s.device(&b2, "bob", "builder");
    defer b2.deinit();
    const vault2 = b2.getRoom(vault_id).?;
    const before = vault2.timeline.len() - 1;
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, vault2.timeline.get(before).encryption);
    try expectEqual(Missing.sent_before_device, vault2.timeline.get(before).missing);

    // The late key decrypts b1's event, and the sync says so.
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        _ = try world.releaseToDevice();
    }
    var changes = try b1.sync(.{});
    try expect(changes.get(vault1).?.what.decrypted);
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, vault1.timeline.last().?.encryption);
    try expectEqual(Missing.none, vault1.timeline.last().?.missing);

    // alice shares the same session with b2 from her next message on:
    // b2's older event now waits for an older copy of a key it holds.
    _ = try a.sync(.{});
    _ = try a.sendText(a.getRoom(vault_id).?, "after the second device", .{});
    changes = try b2.sync(.{});
    const change = changes.get(vault2).?;
    try expect(change.what.missing and !change.what.decrypted);
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, vault2.timeline.get(before).encryption);
    try expectEqual(Missing.unknown_message_index, vault2.timeline.get(before).missing);
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, vault2.timeline.last().?.encryption);
    try expectEqual(Missing.none, vault2.timeline.last().?.missing);
}

/// How many to-device messages `sender` sent to the device `device_id` of
/// `user_id` whose JSON holds each of `parts`.
fn countToDevice(s: *Server, sender: []const u8, user_id: []const u8, device_id: []const u8, parts: []const []const u8) usize {
    const world = s.hs.lock();
    defer s.hs.unlock();
    var count: usize = 0;
    next: for (world.to_device.items) |m| {
        if (!std.mem.eql(u8, m.sender, sender) or !std.mem.eql(u8, m.user_id, user_id) or !std.mem.eql(u8, m.device_id, device_id)) continue;
        for (parts) |part| if (std.mem.find(u8, m.json, part) == null) continue :next;
        count += 1;
    }
    return count;
}

const encrypted: []const []const u8 = &.{"\"type\":\"m.room.encrypted\""};
const key_request: []const []const u8 = &.{ "\"type\":\"m.room_key_request\"", "\"action\":\"request\"" };
const key_cancel: []const []const u8 = &.{ "\"type\":\"m.room_key_request\"", "\"action\":\"request_cancellation\"" };

/// The session id of the encrypted event at `index` of `room`.
fn sessionOf(room: *const matrix.Room, index: usize, arena: std.mem.Allocator) ![]const u8 {
    return (try matrix.json.findString(room.timeline.get(index).raw, &.{ "content", "session_id" }, arena)).?;
}

/// Sends, as `sender`, a request from the device `requesting` for the key
/// of `session_id` of the vault to the device `device_id` of alice.
fn requestKey(s: *Server, sender: []const u8, requesting: []const u8, device_id: []const u8, session_id: []const u8, request_id: []const u8) !void {
    var content: std.Io.Writer.Allocating = .init(gpa);
    defer content.deinit();
    try content.writer.print("{{\"action\":\"request\",\"body\":{{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"room_id\":\"{s}\",\"session_id\":\"{s}\"}},\"request_id\":\"{s}\",\"requesting_device_id\":\"{s}\"}}", .{ vault_id, session_id, request_id, requesting });
    const world = s.hs.lock();
    defer s.hs.unlock();
    try world.sendToDevice(sender, "m.room_key_request", alice, device_id, content.written());
}

test "a new device asks its user's verified devices for the key of an old message, reads it once forwarded, and cancels the request" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    _ = try b.sendText(b.getRoom(vault_id).?, "before the new device", .{});
    _ = try a1.sync(.{});
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, a1.getRoom(vault_id).?.timeline.last().?.encryption);

    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    const a1_device = a1.device_id.?;
    const a2_device = a2.device_id.?;
    const vault = a2.getRoom(vault_id).?;
    const index = vault.timeline.len() - 1;
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, vault.timeline.get(index).encryption);
    const session_id = try sessionOf(vault, index, arena.allocator());
    // The vault holds older messages whose keys no one has, which a2 asks
    // for too.
    const request: []const []const u8 = &.{ key_request[0], key_request[1], session_id };
    // a2 has verified no device, so it asks none.
    try expectEqual(0, countToDevice(s, alice, alice, a1_device, request));

    // Once a1 and a2 verified each other, a2 asks a1, which answers.
    _ = try a1.queryKeys(&.{alice});
    const v2 = try a2.requestVerification(alice, .{});
    _ = try walk(&a2, v2, &a1);
    try expectEqual(1, countToDevice(s, alice, alice, a1_device, request));
    _ = try a1.sync(.{});
    const changes = try a2.sync(.{});
    try expect(changes.get(vault).?.what.decrypted);
    const entry = vault.timeline.get(index);
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, entry.encryption);
    try expectEqualStrings("before the new device", (try matrix.json.findString(entry.content, &.{"body"}, arena.allocator())).?);
    // The key came, so a2 tells a1 to drop the request, and asks no more.
    try expectEqual(1, countToDevice(s, alice, alice, a1_device, key_cancel));
    _ = try a2.sync(.{});
    try expectEqual(1, countToDevice(s, alice, alice, a1_device, request));

    // a2 holds the session only as a1 forwarded it, unsigned, so it does
    // not pass it on, though a1 is verified.
    const answers = countToDevice(s, alice, alice, a1_device, encrypted);
    try requestKey(s, alice, a1_device, a2_device, session_id, "fromA1");
    _ = try a2.sync(.{});
    try expectEqual(answers, countToDevice(s, alice, alice, a1_device, encrypted));
}

test "a device answers a request for a room key from its user's verified devices alone" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    var a3: Client = undefined;
    try s.device(&a3, "alice", "wonderland");
    defer a3.deinit();
    _ = try b.sendText(b.getRoom(vault_id).?, "for alice alone", .{});
    _ = try a1.sync(.{});
    _ = try a1.queryKeys(&.{alice});
    const vault = a1.getRoom(vault_id).?;
    const session_id = try sessionOf(vault, vault.timeline.len() - 1, arena.allocator());
    const a1_device = a1.device_id.?;
    const a3_device = a3.device_id.?;
    const b_device = b.device_id.?;

    // A device of alice that a1 has not verified, and a device of bob,
    // which a1 verified, ask a1 for the session it holds, and hear
    // nothing.
    const vb = try a1.requestVerification(bob, .{});
    _ = try walk(&a1, vb, &b);
    try expectEqual(DeviceTrust.verified, try a1.deviceTrust(bob, b_device));
    try requestKey(s, alice, a3_device, a1_device, session_id, "fromA3");
    try requestKey(s, bob, b_device, a1_device, session_id, "fromBob");
    _ = try a1.sync(.{});
    try expectEqual(0, countToDevice(s, alice, alice, a3_device, encrypted));
    try expectEqual(0, countToDevice(s, alice, bob, b_device, encrypted));

    // Once a1 verified a3, the same request gets the key.
    const v3 = try a3.requestVerification(alice, .{});
    _ = try walk(&a3, v3, &a1);
    const before = countToDevice(s, alice, alice, a3_device, encrypted);
    try requestKey(s, alice, a3_device, a1_device, session_id, "fromA3again");
    _ = try a1.sync(.{});
    try expect(countToDevice(s, alice, alice, a3_device, encrypted) > before);
    _ = try a3.sync(.{});
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, a3.getRoom(vault_id).?.timeline.last().?.encryption);
}

/// Makes `truster` count the device of `trusted`, a device of the same
/// user, as verified, as a verification by emoji does, on its side alone.
fn trustOneWay(truster: *Client, trusted: *Client) !void {
    const ed25519 = try matrix.crypto.canonical_json.decodeKey(trusted.identityKeys().?.ed25519);
    try matrix.crypto.Trust.markDeviceVerified(&truster.crypto.?, &truster.store, trusted.user_id.?, trusted.device_id.?, ed25519);
}

test "a device takes a forwarded room key only from its user's devices it verified, and only for a session it asked for" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    _ = try b.sendText(b.getRoom(vault_id).?, "before the new device", .{});
    _ = try a1.sync(.{});
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    _ = try a1.queryKeys(&.{alice});
    _ = try a2.queryKeys(&.{alice});
    const a1_device = a1.device_id.?;
    const a2_device = a2.device_id.?;
    const vault = a2.getRoom(vault_id).?;
    const index = vault.timeline.len() - 1;
    const session_id = try sessionOf(vault, index, arena.allocator());
    const asked = matrix.crypto.Machine.keyRequestKey(&matrix.crypto.Machine.sessionKey(session_id).?);
    const answers = countToDevice(s, alice, alice, a2_device, encrypted);

    // a1 verified a2, and a2 asked for the key, as its store says, but a2
    // has not verified a1: a1 answers, and a2 drops what a1 sent.
    try trustOneWay(&a1, &a2);
    try a2.store.putValue(&asked, "planted");
    try requestKey(s, alice, a2_device, a1_device, session_id, "first");
    _ = try a1.sync(.{});
    try expectEqual(answers + 1, countToDevice(s, alice, alice, a2_device, encrypted));
    _ = try a2.sync(.{});
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, vault.timeline.get(index).encryption);

    // a2 verified a1 now, but had not asked when the key came: it drops
    // it, asks after that sync, and takes a1's answer to its own request.
    try a2.store.deleteValue(&asked);
    try trustOneWay(&a2, &a1);
    try requestKey(s, alice, a2_device, a1_device, session_id, "second");
    _ = try a1.sync(.{});
    try expectEqual(answers + 2, countToDevice(s, alice, alice, a2_device, encrypted));
    _ = try a2.sync(.{});
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, vault.timeline.get(index).encryption);
    _ = try a1.sync(.{});
    try expectEqual(answers + 3, countToDevice(s, alice, alice, a2_device, encrypted));
    _ = try a2.sync(.{});
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, vault.timeline.get(index).encryption);
}

/// Whether `identities` names `user_id` as one whose trust changed.
fn hasTrustChange(identities: []const matrix.Changes.IdentityChange, user_id: []const u8) bool {
    for (identities) |c| if (c.kind == .trust_changed and std.mem.eql(u8, c.user_id, user_id)) return true;
    return false;
}

test "a sync names each user whose trust, or a device's, changed elsewhere" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    const recovery = try a1.enableSecretStorage(.{});
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    try a2.openSecretStorage(.{ .recovery_key = recovery.text() });
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    try b.bootstrapCrossSigning(.{});
    _ = try a2.queryKeys(&.{bob});
    try expectEqual(UserTrust.unverified, try a2.userTrust(bob));
    _ = try a2.sync(.{});

    // The first device verifies bob, and the second hears of it from its
    // next sync alone.
    const va = try a1.requestVerification(bob, .{ .room = a1.getRoom(vault_id).? });
    _ = try walk(&a1, va, &b);
    try expectEqual(UserTrust.verified, try a1.userTrust(bob));
    var changes = try a2.sync(.{});
    try expectEqual(UserTrust.verified, try a2.userTrust(bob));
    try expect(hasTrustChange(changes.identities, bob));
    // Bob's signature of alice's identity is his alone to see, so her
    // trust reads as before.
    try expect(!hasTrustChange(changes.identities, alice));
    changes = try a2.sync(.{});
    try expectEqual(0, changes.identities.len);

    // A new device of alice comes, unverified, and then signs itself.
    var a3: Client = undefined;
    try s.device(&a3, "alice", "wonderland");
    defer a3.deinit();
    changes = try a2.sync(.{});
    try expectEqual(DeviceTrust.unverified, try a2.deviceTrust(alice, a3.device_id.?));
    try expect(hasTrustChange(changes.identities, alice));
    try a3.openSecretStorage(.{ .recovery_key = recovery.text() });
    changes = try a2.sync(.{});
    try expectEqual(DeviceTrust.verified, try a2.deviceTrust(alice, a3.device_id.?));
    try expect(hasTrustChange(changes.identities, alice));

    // Bob's device signs out.
    var device_buffer: [32]u8 = undefined;
    const device_id = try std.mem.print(&device_buffer, "{s}", .{b.device_id.?});
    try b.logout();
    changes = try a2.sync(.{});
    try expectEqual(DeviceTrust.unknown, try a2.deviceTrust(bob, device_id));
    try expect(hasTrustChange(changes.identities, bob));
}

test "a message of this device's own session names this device, and reads as verified once it is" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    const vault = a1.getRoom(vault_id).?;
    _ = try a1.sendText(vault, "from this device", .{});
    _ = try a1.sync(.{});
    const entry = vault.timeline.last().?;
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, entry.encryption);
    try expectEqualStrings(a1.device_id.?, entry.sender_device orelse "");
    try expectEqual(DeviceTrust.verified, (try a1.eventTrust(vault, vault.timeline.len() - 1)).?);
}

test "a recovery key and a passphrase open secret storage, and a wrong one is refused" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    const recovery = try a1.enableSecretStorage(.{ .passphrase = "correct horse battery staple", .iterations = 1000 });

    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    var wrong = recovery;
    // A recovery key whose parity holds but whose key is another's.
    var other = matrix.crypto.secret_storage.Key.generate(io);
    wrong.len = other.encodeRecoveryKey(&wrong.buffer).len;
    try expectError(error.WrongRecoveryKey, a2.openSecretStorage(.{ .recovery_key = wrong.text() }));
    try expectError(error.WrongRecoveryKey, a2.openSecretStorage(.{ .passphrase = "incorrect horse" }));
    try expectEqual(UserTrust.unverified, try a2.userTrust(alice));
    try a2.openSecretStorage(.{ .recovery_key = recovery.text() });
    try expectEqual(UserTrust.verified, try a2.userTrust(alice));

    var a3: Client = undefined;
    try s.device(&a3, "alice", "wonderland");
    defer a3.deinit();
    try a3.openSecretStorage(.{ .passphrase = "correct horse battery staple" });
    try expectEqual(UserTrust.verified, try a3.userTrust(alice));
    // Each device that opened it signed itself, which a1 sees.
    _ = try a1.queryKeys(&.{alice});
    try expectEqual(DeviceTrust.verified, try a1.deviceTrust(alice, a2.device_id.?));
    try expectEqual(DeviceTrust.verified, try a1.deviceTrust(alice, a3.device_id.?));
}

test "a new device restores room keys from backup and reads earlier messages" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    _ = try a1.enableBackup();
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    _ = try b.sendText(b.getRoom(vault_id).?, "before the new device", .{});
    _ = try a1.sync(.{});
    const recovery = try a1.enableSecretStorage(.{});
    {
        const world = s.hs.lock();
        defer s.hs.unlock();
        const backed_up = world.trust.backups.items[0].keys.items.len;
        try expectEqual(@as(usize, 1), backed_up);
    }

    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    const vault = a2.getRoom(vault_id).?;
    try expectEqual(matrix.room.Timeline.Encryption.missing_session, vault.timeline.last().?.encryption);
    try a2.openSecretStorage(.{ .recovery_key = recovery.text() });
    const changes = try a2.restoreBackup();
    const change = changes.get(vault).?;
    try expect(change.what.decrypted);
    try expectEqual(@as(u32, 1), change.decrypted_events);
    const entry = vault.timeline.last().?;
    try expectEqual(matrix.room.Timeline.Encryption.decrypted, entry.encryption);
    try expectEqualStrings("before the new device", (try matrix.json.findString(entry.content, &.{"body"}, arena.allocator())).?);
}

test "a backup that no trusted key signed is refused" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    _ = try a1.enableBackup();
    const recovery = try a1.enableSecretStorage(.{});
    {
        // The server keeps the public key but drops every signature.
        const world = s.hs.lock();
        defer s.hs.unlock();
        const b = &world.trust.backups.items[0];
        const start = std.mem.find(u8, b.auth_data, "\"public_key\":\"").?;
        const key = b.auth_data[start..][0 .. "\"public_key\":\"".len + 43 + 1];
        var buffer: [128]u8 = undefined;
        _ = try fake.trust.replaceBackupAuthData(world, alice, try std.mem.print(&buffer, "{{{s}}}", .{key}));
    }
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    try a2.openSecretStorage(.{ .recovery_key = recovery.text() });
    try expectError(error.UntrustedBackup, a2.restoreBackup());
    // Nor does a2 upload to it.
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    _ = try b.sendText(b.getRoom(vault_id).?, "a key the backup must not get", .{});
    _ = try a2.sync(.{});
    try a2.uploadBackup();
    const status = try a2.getKeyStatus();
    try expect(status.has_backup_key and !status.is_backing_up);
    try expectEqual(@as(u64, 1), try a2.countUnbackedKeys());
    const world = s.hs.lock();
    defer s.hs.unlock();
    try expectEqual(@as(usize, 0), world.trust.backups.items[0].keys.items.len);
}

/// A copy of what alice's newest backup on the fake holds for each room
/// key, in the order it took them. An upload encrypts a key afresh, so a
/// key that went up again holds other bytes.
fn backupData(s: *Server, arena: std.mem.Allocator) ![]const []const u8 {
    const world = s.hs.lock();
    defer s.hs.unlock();
    const b = &world.trust.backups.items[world.trust.backups.items.len - 1];
    const data = try arena.alloc([]const u8, b.keys.items.len);
    for (b.keys.items, data) |k, *d| d.* = try arena.dupe(u8, k.data);
    return data;
}

fn backupOf(c: *Client) !*matrix.crypto.Trust.KeyBackup {
    return matrix.crypto.Trust.loadBackup(&c.crypto.?, &c.store);
}

/// The body of the newest event of `r` that holds one, as it decrypted.
fn lastBody(r: *matrix.Room, arena: std.mem.Allocator) !?[]const u8 {
    const entry = r.timeline.last() orelse return null;
    if (entry.encryption == .missing_session) return null;
    return matrix.json.findString(entry.content, &.{"body"}, arena);
}

test "a device that opened secret storage adds its own room keys to the backup, after a restart too" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    _ = try a1.enableBackup();
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    _ = try b.sendText(b.getRoom(vault_id).?, "before the new device", .{});
    _ = try a1.sync(.{});
    const recovery = try a1.enableSecretStorage(.{});
    const before = try backupData(s, arena.allocator());
    try expectEqual(@as(usize, 1), before.len);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.mem.printSentinel(&path_buffer, ".zig-cache/tmp/{s}/a2.db", .{tmp.sub_path}, 0);
    const options: Client.Options = .{ .homeserver = s.hs.url(&s.url_buffer), .pickle_key = "alice", .store_path = path };
    {
        var a2 = try Client.init(gpa, io, options);
        defer a2.deinit();
        try a2.login(.{ .user = "alice", .password = "wonderland" });
        _ = try a2.sync(.{});
        try a2.openSecretStorage(.{ .recovery_key = recovery.text() });
        // It uses the backup at once, before it has a key to add.
        try expect((try backupOf(&a2)).version != null);
        _ = try a2.restoreBackup();
        _ = try a2.sendText(a2.getRoom(vault_id).?, "from the new device", .{});
        _ = try a2.sync(.{});
        const after = try backupData(s, arena.allocator());
        try expectEqual(@as(usize, 2), after.len);
        // The key it restored did not go up again.
        try expectEqualStrings(before[0], after[0]);
    }
    // After a restart, the key of a room it makes goes up too.
    {
        var a2 = try Client.init(gpa, io, options);
        defer a2.deinit();
        const garden = try a2.createRoom(.{ .name = "garden", .is_encrypted = true });
        _ = try a2.sendText(garden, "after a restart", .{});
        _ = try a2.sync(.{});
        try expectEqual(@as(usize, 3), (try backupData(s, arena.allocator())).len);
    }

    // A device that comes after reads what it sent from the backup.
    var a3: Client = undefined;
    try s.device(&a3, "alice", "wonderland");
    defer a3.deinit();
    try a3.openSecretStorage(.{ .recovery_key = recovery.text() });
    _ = try a3.restoreBackup();
    try expectEqualStrings("from the new device", (try lastBody(a3.getRoom(vault_id).?, arena.allocator())).?);
}

test "a device that took the backup key from another device adds its own room keys to the backup" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    _ = try a1.enableBackup();
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    _ = try a1.queryKeys(&.{alice});
    const v2 = try a2.requestVerification(alice, .{});
    _ = try walk(&a2, v2, &a1);
    // a1 answers a2's requests for the secrets, which a2 takes.
    _ = try a1.sync(.{});
    _ = try a2.sync(.{});
    const backup = try backupOf(&a2);
    try expect(backup.decryption != null);
    try expect(backup.version != null);

    _ = try a2.sendText(a2.getRoom(vault_id).?, "from the verified device", .{});
    _ = try a2.sync(.{});
    try expectEqual(@as(usize, 1), fake.trust.backupKeyCount(s.hs.lock(), alice));
    s.hs.unlock();
}

test "a device that holds the backup key and uses no backup, as one before this fix, uses it at a restore or the next upload" {
    const s = try Server.start();
    defer s.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    try a1.bootstrapCrossSigning(.{});
    _ = try a1.enableBackup();
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    _ = try b.sendText(b.getRoom(vault_id).?, "before the new devices", .{});
    _ = try a1.sync(.{});
    const recovery = try a1.enableSecretStorage(.{});
    const before = try backupData(s, arena.allocator());
    try expectEqual(@as(usize, 1), before.len);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "restores", "uploads" }, 0..) |name, i| {
        var path_buffer: [256]u8 = undefined;
        const path = try std.mem.printSentinel(&path_buffer, ".zig-cache/tmp/{s}/{s}.db", .{ tmp.sub_path, name }, 0);
        const options: Client.Options = .{ .homeserver = s.hs.url(&s.url_buffer), .pickle_key = "alice", .store_path = path };
        // The device takes the key, and then forgets the backup's version,
        // as a device that took the key before this fix never kept it.
        {
            var c = try Client.init(gpa, io, options);
            defer c.deinit();
            try c.login(.{ .user = "alice", .password = "wonderland" });
            _ = try c.sync(.{});
            try c.openSecretStorage(.{ .recovery_key = recovery.text() });
            try c.store.deleteValue("key_backup");
        }
        var c = try Client.init(gpa, io, options);
        defer c.deinit();
        try expect((try backupOf(&c)).decryption != null);
        try expect((try backupOf(&c)).version == null);
        if (i == 0) {
            // A restore uses the backup before it marks the keys it brings
            // as backed up, so that none of them goes up again.
            _ = try c.restoreBackup();
            try expect((try backupOf(&c)).version != null);
        }
        _ = try c.sendText(c.getRoom(vault_id).?, name, .{});
        _ = try c.sync(.{});
        const after = try backupData(s, arena.allocator());
        try expectEqual(i + 2, after.len);
        if (i == 0) try expectEqualStrings(before[0], after[0]);
    }
}

test "the client says which private keys this device holds, whether it backs up, and how many room keys the backup lacks" {
    const s = try Server.start();
    defer s.stop();
    var a1: Client = undefined;
    try s.device(&a1, "alice", "wonderland");
    defer a1.deinit();
    const none: Client.KeyStatus = .{ .has_master = false, .has_self_signing = false, .has_user_signing = false, .has_backup_key = false, .is_backing_up = false };
    try expectEqual(none, try a1.getKeyStatus());
    try expectEqual(@as(u64, 0), try a1.countUnbackedKeys());
    try a1.bootstrapCrossSigning(.{});
    var status = try a1.getKeyStatus();
    try expect(status.has_master and status.has_self_signing and status.has_user_signing);
    try expect(!status.has_backup_key and !status.is_backing_up);

    // A room key with no backup is one the backup lacks.
    var b: Client = undefined;
    try s.device(&b, "bob", "builder");
    defer b.deinit();
    _ = try b.sendText(b.getRoom(vault_id).?, "a key for alice", .{});
    _ = try a1.sync(.{});
    try expectEqual(@as(u64, 1), try a1.countUnbackedKeys());
    _ = try a1.enableBackup();
    status = try a1.getKeyStatus();
    try expect(status.has_backup_key and status.is_backing_up);
    try expectEqual(@as(u64, 1), try a1.countUnbackedKeys());
    try a1.uploadBackup();
    try expectEqual(@as(u64, 0), try a1.countUnbackedKeys());
    // A key of its own is lacking until the sync after it.
    _ = try a1.sendText(a1.getRoom(vault_id).?, "a key of alice's own", .{});
    try expectEqual(@as(u64, 1), try a1.countUnbackedKeys());
    _ = try a1.sync(.{});
    try expectEqual(@as(u64, 0), try a1.countUnbackedKeys());
    const recovery = try a1.enableSecretStorage(.{});

    // A new device holds nothing until it opens secret storage.
    var a2: Client = undefined;
    try s.device(&a2, "alice", "wonderland");
    defer a2.deinit();
    try expectEqual(none, try a2.getKeyStatus());
    try a2.openSecretStorage(.{ .recovery_key = recovery.text() });
    try expectEqual(Client.KeyStatus{ .has_master = true, .has_self_signing = true, .has_user_signing = true, .has_backup_key = true, .is_backing_up = true }, try a2.getKeyStatus());
}

test "the fake reads the backup version of an upload larger than its buffer" {
    const s = try Server.start();
    defer s.stop();
    var a: Client = undefined;
    try s.device(&a, "alice", "wonderland");
    defer a.deinit();
    const version = try a.enableBackup();
    // 60 keys of about 600 bytes each: more than the 16 KiB in which the
    // fake reads a request's head, so that the body's reading reuses it.
    var body: std.Io.Writer.Allocating = .init(gpa);
    defer body.deinit();
    try body.writer.writeAll("{\"rooms\":{\"!vault:fake.local\":{\"sessions\":{");
    for (0..60) |i| {
        if (i != 0) try body.writer.writeByte(',');
        try body.writer.print("\"session{d}\":{{\"first_message_index\":0,\"forwarded_count\":0,\"is_verified\":false,\"session_data\":{{\"padding\":\"", .{i});
        try body.writer.splatByteAll('x', 600);
        try body.writer.writeAll("\"}}");
    }
    try body.writer.writeAll("}}}}");
    var url_buffer: [256]u8 = undefined;
    var base_buffer: [64]u8 = undefined;
    const url = try std.mem.print(&url_buffer, "{s}/_matrix/client/v3/room_keys/keys?version={s}", .{ s.hs.url(&base_buffer), version });
    var authorization_buffer: [256]u8 = undefined;
    var http: std.http.Client = .{ .allocator = gpa, .io = io };
    defer http.deinit();
    const result = try http.fetch(.{
        .location = .{ .url = url },
        .method = .PUT,
        .payload = body.written(),
        .headers = .{ .authorization = .{ .override = try std.mem.print(&authorization_buffer, "Bearer {s}", .{a.access_token.?}) } },
    });
    try expectEqual(std.http.Status.ok, result.status);
    try expectEqual(@as(usize, 60), fake.trust.backupKeyCount(s.hs.lock(), alice));
    s.hs.unlock();
}
