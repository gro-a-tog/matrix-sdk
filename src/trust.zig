//! What `Client` does for trust: it makes and uploads cross-signing keys,
//! asks for others' and decides whom to trust, walks verifications by
//! emoji over to-device messages or a room, keeps secrets in secret
//! storage and shares them between the user's verified devices, and keeps
//! room keys in server-side key backup and restores them.
//!
//! The functions take the client and are its methods: `Client` names each
//! (`pub const bootstrapCrossSigning = trust.bootstrapCrossSigning`), so
//! that the client file keeps its own requests and this one trust's.
//! `crypto/Trust.zig` holds the state and decides; this file makes the
//! requests, as `Client` does for the rest of `Machine`.
//!
//! After each sync, `afterSync` hands the trust events the sync carried
//! to their flows, ends the flows that waited too long, sends what the
//! flows wrote, answers the user's other devices that ask for a secret,
//! and backs up the room keys that came. A sync that carries none of
//! these and leaves no flow running does nothing here.
//!
//! Modelled on `Client.zig` itself: each request is written into the
//! client's buffers, and each change to the store is one transaction.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Writer = Io.Writer;
const olm = @import("olm");
const json = @import("json.zig");
const Client = @import("Client.zig");
const Room = @import("Room.zig");
const Store = @import("Store.zig");
const Changes = @import("sync.zig").Changes;
const Machine = @import("crypto/Machine.zig");
const Trust = @import("crypto/Trust.zig");
const Verification = @import("crypto/Verification.zig");
const canonical_json = @import("crypto/canonical_json.zig");
const cross_signing = @import("crypto/cross_signing.zig");
const secret_storage = @import("crypto/secret_storage.zig");
const backup = @import("crypto/backup.zig");

const log = std.log.scoped(.matrix);

pub const DeviceTrust = Trust.DeviceTrust;
pub const UserTrust = Trust.UserTrust;
pub const IdentityChange = Changes.IdentityChange;

fn machine(client: *Client) !*Machine {
    const m = if (client.crypto) |*m| m else return error.EncryptionUnavailable;
    if (!m.hasAccount()) return error.NotLoggedIn;
    return m;
}

// Requests that trust shares.

/// Sends `content` as a to-device event of `event_type`, in the clear, to
/// the device `device_id` of `user_id`, or "*" for every one.
fn sendToDevice(client: *Client, event_type: []const u8, user_id: []const u8, device_id: []const u8, content: []const u8) !void {
    return sendToDevices(client, event_type, user_id, &.{device_id}, content);
}

/// Sends `content` as a to-device event of `event_type`, in the clear, to
/// each of the devices `device_ids` of `user_id`, in one request.
fn sendToDevices(client: *Client, event_type: []const u8, user_id: []const u8, device_ids: []const []const u8, content: []const u8) !void {
    client.payload.clearRetainingCapacity();
    const w = &client.payload.writer;
    w.writeAll("{\"messages\":{") catch return error.OutOfMemory;
    json.writeString(w, user_id) catch return error.OutOfMemory;
    w.writeByte(':') catch return error.OutOfMemory;
    w.writeByte('{') catch return error.OutOfMemory;
    for (device_ids, 0..) |device_id, i| {
        if (i != 0) w.writeByte(',') catch return error.OutOfMemory;
        json.writeString(w, device_id) catch return error.OutOfMemory;
        w.writeByte(':') catch return error.OutOfMemory;
        w.writeAll(content) catch return error.OutOfMemory;
    }
    w.writeAll("}}}") catch return error.OutOfMemory;
    try putToDevice(client, event_type);
}

fn putToDevice(client: *Client, event_type: []const u8) !void {
    var txn_buffer: [64]u8 = undefined;
    const txn = client.newTransactionId(&txn_buffer);
    const url = try client.beginUrl("/_matrix/client/v3/sendToDevice/");
    Client.writeSegment(url, event_type) catch return error.OutOfMemory;
    url.writeByte('/') catch return error.OutOfMemory;
    Client.writeSegment(url, txn) catch return error.OutOfMemory;
    try client.send(.PUT, client.payload.written(), .token);
}

fn findDevice(m: *Machine, user_id: []const u8, device_id: []const u8, client: *Client) !?*const Machine.Device {
    const user = try m.getUser(&client.store, user_id);
    for (user.devices.items) |*d| if (std.mem.eql(u8, d.device_id, device_id)) return d;
    return null;
}

/// Sends `content` as an event of `event_type` to the device `device_id`
/// of `user_id`, encrypted with Olm, claiming a one-time key for a new
/// session when the client has none with it.
fn sendEncrypted(client: *Client, m: *Machine, user_id: []const u8, device_id: []const u8, event_type: []const u8, content: []const u8) !void {
    const store = &client.store;
    if (try findDevice(m, user_id, device_id, client) == null) _ = try queryKeys(client, &.{user_id});
    const device = (try findDevice(m, user_id, device_id, client)) orelse return error.UnknownDevice;
    if (!try m.hasOlmSession(store, device.curve25519)) {
        const rc: Machine.Recipient = .{ .user_id = user_id, .device = device };
        client.payload.clearRetainingCapacity();
        _ = try m.writeKeysClaim(store, &client.payload.writer, &.{rc}, .every);
        _ = try client.beginUrl("/_matrix/client/v3/keys/claim");
        try client.send(.POST, client.payload.written(), .token);
        try client.begin();
        errdefer client.rollback();
        try m.receiveKeysClaim(store, client.body.written());
        try client.commit();
    }
    // A rollback forgets the devices, so the device is found again.
    const rc: Machine.Recipient = .{ .user_id = user_id, .device = (try findDevice(m, user_id, device_id, client)) orelse return error.UnknownDevice };
    client.payload.clearRetainingCapacity();
    {
        try client.begin();
        errdefer client.rollback();
        if (!try m.writeEncryptedMessage(store, &client.payload.writer, rc, event_type, content)) return error.NoOneTimeKey;
        try client.commit();
    }
    try putToDevice(client, "m.room.encrypted");
}

/// The raw value at `path` of objects in `document`, or null.
fn findRaw(document: []const u8, path: []const []const u8, arena: Allocator) json.Error!?[]const u8 {
    var nesting: json.Nesting = .{};
    var r = nesting.reader(document, arena);
    for (path) |name| {
        if (try r.peek() != .object_begin) return null;
        try r.beginObject();
        while (true) {
            const key = (try r.nextKey()) orelse return null;
            if (std.mem.eql(u8, key, name)) break;
            try r.skip();
        }
    }
    return try r.raw();
}

/// Writes `object` in canonical form with `signature` as its only
/// signature, as `/keys/signatures/upload` takes it; `signed` holds the
/// canonical form the signature covers.
fn writeSigned(w: *Writer, signed: []const u8, signature: cross_signing.Signature) Writer.Error!void {
    try w.writeAll(signed[0 .. signed.len - 1]);
    try cross_signing.writeSignatures(w, &.{signature});
    try w.writeByte('}');
}

/// Uploads `object`, the key of `target_user` named `key_id`, signed by
/// the cross-signing key for `usage`.
fn uploadSignature(client: *Client, m: *Machine, target_user: []const u8, key_id: []const u8, object: []const u8, usage: cross_signing.Usage) !void {
    const gpa = client.gpa;
    const private = try Trust.privateKeys(m, &client.store);
    if (!private.has(usage)) return;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var canonical: Writer.Allocating = .init(gpa);
    defer canonical.deinit();
    canonical_json.write(&canonical.writer, object, arena_state.allocator(), .{ .omit = canonical_json.unsigned_keys }) catch return error.OutOfMemory;
    var name_buffer: [8 + 43]u8 = undefined;
    const signature = private.signature(usage, m.user_id, canonical.written(), &name_buffer).?;
    client.payload.clearRetainingCapacity();
    const w = &client.payload.writer;
    w.writeByte('{') catch return error.OutOfMemory;
    json.writeString(w, target_user) catch return error.OutOfMemory;
    w.writeAll(":{") catch return error.OutOfMemory;
    json.writeString(w, key_id) catch return error.OutOfMemory;
    w.writeByte(':') catch return error.OutOfMemory;
    writeSigned(w, canonical.written(), signature) catch return error.OutOfMemory;
    w.writeAll("}}") catch return error.OutOfMemory;
    _ = try client.beginUrl("/_matrix/client/v3/keys/signatures/upload");
    try client.send(.POST, client.payload.written(), .token);
}

/// Signs the device `device_id` of this user with the self-signing key,
/// when the client holds it, and uploads the signature.
fn signOwnDevice(client: *Client, m: *Machine, device_id: []const u8) !void {
    const gpa = client.gpa;
    const private = try Trust.privateKeys(m, &client.store);
    if (!private.has(.self_signing)) return;
    client.payload.clearRetainingCapacity();
    const w = &client.payload.writer;
    w.writeAll("{\"device_keys\":{") catch return error.OutOfMemory;
    json.writeString(w, m.user_id) catch return error.OutOfMemory;
    w.writeAll(":[") catch return error.OutOfMemory;
    json.writeString(w, device_id) catch return error.OutOfMemory;
    w.writeAll("]}}") catch return error.OutOfMemory;
    _ = try client.beginUrl("/_matrix/client/v3/keys/query");
    try client.send(.POST, client.payload.written(), .token);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const raw = (try findRaw(client.body.written(), &.{ "device_keys", m.user_id, device_id }, arena_state.allocator())) orelse return error.UnknownDevice;
    const object = try gpa.dupe(u8, raw);
    defer gpa.free(object);
    try uploadSignature(client, m, m.user_id, device_id, object, .self_signing);
}

// Cross-signing.

pub const BootstrapOptions = struct {
    /// The account's password, for a server that asks the user to prove
    /// who they are before it takes new cross-signing keys.
    password: ?[]const u8 = null,
};

/// Makes the user's cross-signing keys, uploads them, keeps their private
/// halves in the store, signs the master key with this device's key and
/// this device with the self-signing key, and reads the identity back.
/// The keys replace any the user had, so the user's other devices and
/// other users see a new identity.
pub fn bootstrapCrossSigning(client: *Client, options: BootstrapOptions) !void {
    const m = try machine(client);
    const gpa = client.gpa;
    const store = &client.store;
    var keys: cross_signing.PrivateKeys = .generate(client.io);
    defer keys.deinit();
    try writeDeviceSigning(client, m.user_id, &keys);
    _ = try client.beginUrl("/_matrix/client/v3/keys/device_signing/upload");
    client.send(.POST, client.payload.written(), .token) catch |err| switch (err) {
        error.Unauthorized => {
            // The server asks who the user is: once more with the password
            // and the session of its answer, through `sendSecret`, which
            // leaves no copy of the password.
            const password = options.password orelse return err;
            const session = try gpa.dupe(u8, (try client.bodyString("session")) orelse return err);
            defer gpa.free(session);
            const upload = client.payload.written();
            const body: PasswordUpload = .{
                .keys = upload[0 .. upload.len - 1],
                .user_id = m.user_id,
                .password = password,
                .session = session,
            };
            try client.sendSecret(.POST, body, .token);
        },
        else => return err,
    };
    {
        try client.begin();
        errdefer client.rollback();
        for (std.enums.values(cross_signing.Usage)) |u| try Trust.savePrivateKey(m, store, u, keys.signing.get(u).?);
        try client.commit();
    }
    // The master key, signed by this device, which other clients show as
    // the device vouching for its identity.
    const master = keys.publicKey(.master).?;
    var master_text: Writer.Allocating = .init(gpa);
    defer master_text.deinit();
    cross_signing.writeCanonicalKey(&master_text.writer, m.user_id, .master, master) catch return error.OutOfMemory;
    const device_signature = m.account.?.sign(master_text.written());
    client.payload.clearRetainingCapacity();
    const w = &client.payload.writer;
    w.writeByte('{') catch return error.OutOfMemory;
    json.writeString(w, m.user_id) catch return error.OutOfMemory;
    w.print(":{{\"{s}\":", .{&canonical_json.encodeKey(master)}) catch return error.OutOfMemory;
    var name_buffer: [64]u8 = undefined;
    const device_name = std.mem.print(&name_buffer, "ed25519:{s}", .{m.device_id}) catch return error.InvalidArgument;
    writeSigned(w, master_text.written(), .{ .user_id = m.user_id, .key_name = device_name, .signature = device_signature }) catch return error.OutOfMemory;
    w.writeAll("}}") catch return error.OutOfMemory;
    _ = try client.beginUrl("/_matrix/client/v3/keys/signatures/upload");
    try client.send(.POST, client.payload.written(), .token);
    try signOwnDevice(client, m, m.device_id);
    _ = try queryKeys(client, &.{m.user_id});
}

/// The upload of cross-signing keys with the user's password, which
/// `sendSecret` writes: `keys`, the upload that `writeDeviceSigning` wrote
/// without its closing brace, so that nothing is signed twice, then the
/// `auth` of `m.login.password`.
const PasswordUpload = struct {
    keys: []const u8,
    user_id: []const u8,
    password: []const u8,
    session: []const u8,

    pub fn format(upload: PasswordUpload, w: *Writer) Writer.Error!void {
        try w.writeAll(upload.keys);
        try w.writeAll(",\"auth\":{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":");
        try json.writeString(w, upload.user_id);
        try w.writeAll("},\"password\":");
        try json.writeString(w, upload.password);
        try w.writeAll(",\"session\":");
        try json.writeString(w, upload.session);
        try w.writeAll("}}");
    }
};

/// Writes the upload of the public halves of `keys` into `client.payload`:
/// the master key, and the self-signing and user-signing keys it signs.
fn writeDeviceSigning(client: *Client, user_id: []const u8, keys: *const cross_signing.PrivateKeys) !void {
    const gpa = client.gpa;
    client.payload.clearRetainingCapacity();
    const w = &client.payload.writer;
    var canonical: Writer.Allocating = .init(gpa);
    defer canonical.deinit();
    var name_buffer: [8 + 43]u8 = undefined;
    w.writeAll("{\"master_key\":") catch return error.OutOfMemory;
    cross_signing.writeKey(w, user_id, .master, keys.publicKey(.master).?, &.{}) catch return error.OutOfMemory;
    for ([_]cross_signing.Usage{ .self_signing, .user_signing }) |usage| {
        const key = keys.publicKey(usage).?;
        canonical.clearRetainingCapacity();
        cross_signing.writeCanonicalKey(&canonical.writer, user_id, usage, key) catch return error.OutOfMemory;
        const signature = keys.signature(.master, user_id, canonical.written(), &name_buffer).?;
        w.print(",\"{s}\":", .{usage.section(.upload)}) catch return error.OutOfMemory;
        cross_signing.writeKey(w, user_id, usage, key, &.{signature}) catch return error.OutOfMemory;
    }
    w.writeByte('}') catch return error.OutOfMemory;
}

/// Asks the server for the devices and cross-signing keys of `user_ids`,
/// follows their changes from now on, checks every signature chain, and
/// returns the changes of identities it found, and any found since the
/// latest sync, which stay valid until the next sync or query.
pub fn queryKeys(client: *Client, user_ids: []const []const u8) ![]const IdentityChange {
    const m = try machine(client);
    const store = &client.store;
    {
        try client.begin();
        errdefer client.rollback();
        try m.trackUsers(store, user_ids);
        try client.commit();
    }
    for (user_ids) |user_id| try m.markOutdated(store, user_id);
    client.payload.clearRetainingCapacity();
    if (try m.writeKeysQuery(store, &client.payload.writer, user_ids) != 0) {
        _ = try client.beginUrl("/_matrix/client/v3/keys/query");
        try client.send(.POST, client.payload.written(), .token);
        try client.begin();
        errdefer client.rollback();
        try m.receiveKeysQuery(store, client.body.written());
        try client.commit();
    }
    m.trust.reportNotices(&client.changes);
    return client.changes.identities;
}

/// The trust of the device `device_id` of `user_id`, as what the client
/// knows of devices and identities says now.
pub fn deviceTrust(client: *Client, user_id: []const u8, device_id: []const u8) !DeviceTrust {
    const m = try machine(client);
    return Trust.deviceTrust(m, &client.store, user_id, device_id);
}

pub fn userTrust(client: *Client, user_id: []const u8) !UserTrust {
    const m = try machine(client);
    return Trust.userTrust(m, &client.store, user_id);
}

/// The master key of `user_id` that the client knows, or null when it
/// knows no cross-signing identity of the user.
pub fn masterKey(client: *Client, user_id: []const u8) !?[32]u8 {
    const m = try machine(client);
    const identity = (try Trust.getIdentity(m, &client.store, user_id)) orelse return null;
    return identity.master;
}

/// What this device holds of its user's private keys, and whether it adds
/// its room keys to the server's key backup, which decide what it can do
/// for its user. As matrix-rust-sdk's `CrossSigningStatus`, with the
/// backup beside it.
pub const KeyStatus = struct {
    /// The private master key, which signs the user's other keys.
    has_master: bool,
    /// The private self-signing key, which signs the user's devices.
    has_self_signing: bool,
    /// The private user-signing key, which signs the users the user
    /// verified.
    has_user_signing: bool,
    /// The backup's private key, which reads the room keys in it.
    has_backup_key: bool,
    /// Whether the device adds its room keys to a backup: one it made,
    /// restored from, or took the key of, which this user's keys vouch for
    /// as far as the client has checked.
    is_backing_up: bool,
};

pub fn getKeyStatus(client: *Client) !KeyStatus {
    const m = try machine(client);
    const private = try Trust.privateKeys(m, &client.store);
    const b = try Trust.loadBackup(m, &client.store);
    return .{
        .has_master = private.has(.master),
        .has_self_signing = private.has(.self_signing),
        .has_user_signing = private.has(.user_signing),
        .has_backup_key = b.decryption != null,
        .is_backing_up = b.version != null and (!b.is_checked or b.is_trusted),
    };
}

/// How many of the room keys the device holds have not gone to the key
/// backup: every one, when it adds to no backup. A device that signs out
/// loses those that no other device holds.
pub fn countUnbackedKeys(client: *Client) !u64 {
    _ = try machine(client);
    return client.store.countUnbacked();
}

/// Calls `visitor.device(device_id, curve25519, ed25519)` for each device
/// of `user_id` that the client knows, with its keys in base64.
pub fn loadDevices(client: *Client, user_id: []const u8, visitor: anytype) !void {
    return client.store.loadDevices(user_id, visitor);
}

/// The trust of the device that sent the event at `index` of `r`'s
/// timeline, or null for an event that did not come decrypted.
pub fn eventTrust(client: *Client, r: *const Room, index: usize) !?DeviceTrust {
    const e = r.timeline.get(index);
    if (e.encryption != .decrypted) return null;
    const device_id = e.sender_device orelse return .unverified;
    return try deviceTrust(client, e.sender, device_id);
}

/// Takes the master key `user_id` has now as theirs, after a change the
/// app showed: it trusts what that key signs from now on.
pub fn acceptIdentityChange(client: *Client, user_id: []const u8) !void {
    const m = try machine(client);
    try client.begin();
    errdefer client.rollback();
    try Trust.acceptIdentity(m, &client.store, user_id);
    try client.commit();
}

// Verification.

pub const RequestOptions = struct {
    /// The device to ask, or null for every device of the user.
    device_id: ?[]const u8 = null,
    /// The room to ask in, for another user, or null to ask over
    /// to-device messages.
    room: ?*Room = null,
};

/// Asks `user_id` to verify by emoji: one device, every device, or the
/// user in a room. The flow lives until `dismissVerification`.
pub fn requestVerification(client: *Client, user_id: []const u8, options: RequestOptions) !*Verification {
    const m = try machine(client);
    const gpa = client.gpa;
    _ = try queryKeys(client, &.{user_id});
    var content: Writer.Allocating = .init(gpa);
    defer content.deinit();
    if (options.room) |r| {
        if (std.mem.eql(u8, user_id, m.user_id)) return error.InvalidArgument;
        Verification.writeRoomRequest(&content.writer, m.user_id, m.device_id, user_id) catch return error.OutOfMemory;
        const event_id = try client.sendEvent(r, "m.room.message", content.written(), .{});
        return Trust.addRequest(m, event_id, r.id, user_id, null);
    }
    var txn_buffer: [64]u8 = undefined;
    const flow_id = client.newTransactionId(&txn_buffer);
    Verification.writeRequest(&content.writer, m.device_id, flow_id, Trust.nowMs(m)) catch return error.OutOfMemory;
    const v = try Trust.addRequest(m, flow_id, null, user_id, options.device_id);
    errdefer removeVerification(m, v);
    try sendToDevice(client, "m.key.verification.request", user_id, options.device_id orelse "*", content.written());
    return v;
}

/// The verifications the client knows, running or ended, newest last.
pub fn verifications(client: *Client) []const *Verification {
    const m = if (client.crypto) |*m| m else return &.{};
    return m.trust.verifications.items;
}

/// Accepts a request that came: says this device is ready.
pub fn acceptVerification(client: *Client, v: *Verification) !void {
    const m = try machine(client);
    _ = try queryKeys(client, &.{v.other_user});
    try v.accept(&m.trust.outbox, m.device_id, Trust.nowMs(m));
    try flush(client, m);
}

/// Starts the emoji once both sides are ready.
pub fn startSas(client: *Client, v: *Verification) !void {
    const m = try machine(client);
    try v.start(&m.trust.outbox, m.device_id, Trust.nowMs(m));
    try flush(client, m);
}

/// The person saw the same emoji on both devices.
pub fn confirmSas(client: *Client, v: *Verification) !void {
    const m = try machine(client);
    const keys = try Trust.keysFor(m, &client.store, v);
    try v.confirm(&m.trust.outbox, keys, Trust.nowMs(m));
    try flush(client, m);
}

/// The person saw different emoji: the flow ends with `m.mismatched_sas`.
pub fn mismatchSas(client: *Client, v: *Verification) !void {
    const m = try machine(client);
    try v.reject(&m.trust.outbox);
    try flush(client, m);
}

/// Ends the flow with `m.user`.
pub fn cancelVerification(client: *Client, v: *Verification) !void {
    const m = try machine(client);
    try v.cancel(&m.trust.outbox, .user);
    try flush(client, m);
}

/// Forgets the flow `v`, which must not be used after.
pub fn dismissVerification(client: *Client, v: *Verification) void {
    const m = if (client.crypto) |*m| m else return;
    removeVerification(m, v);
}

fn removeVerification(m: *Machine, v: *Verification) void {
    const list = &m.trust.verifications;
    const i = std.mem.findScalar(*Verification, list.items, v) orelse return;
    _ = list.orderedRemove(i);
    v.deinit();
}

/// Sends what the flows wrote, and records what each flow that ended
/// proved.
fn flush(client: *Client, m: *Machine) !void {
    const t = &m.trust;
    var i: usize = 0;
    while (i < t.outbox.items.items.len) : (i += 1) {
        const item = t.outbox.items.items[i];
        const bytes = t.outbox.bytes.items;
        const content = item.content.slice(bytes);
        const event_type = item.event_type.name();
        if (item.room_id) |room_span| {
            const r = client.getRoom(room_span.slice(bytes)) orelse continue;
            // The room's send copies what it needs before the outbox moves.
            _ = client.sendEvent(r, event_type, content, .{}) catch |err| {
                log.warn("could not send {s} to {s}: {t}", .{ event_type, r.id, err });
                continue;
            };
        } else {
            sendToDevice(client, event_type, item.user_id.slice(bytes), item.device_id.slice(bytes), content) catch |err| {
                log.warn("could not send {s}: {t}", .{ event_type, err });
            };
        }
    }
    t.outbox.clear();
    try recordFinished(client, m);
}

/// Records, once, what each flow that ended well proved: the other device
/// and the other user's master key are verified, and the matching
/// cross-signing key signs them. A verification of this user's own
/// identity asks the other device for the secrets this one lacks.
fn recordFinished(client: *Client, m: *Machine) !void {
    const store = &client.store;
    for (m.trust.verifications.items) |v| {
        if (v.state != .done or v.is_recorded) continue;
        v.is_recorded = true;
        const other_device = v.other_device orelse continue;
        {
            try client.begin();
            errdefer client.rollback();
            if (v.verified_device) |key| try Trust.markDeviceVerified(m, store, v.other_user, other_device, key);
            if (v.verified_master) |master| try Trust.markMasterVerified(m, store, v.other_user, master);
            try client.commit();
        }
        const is_own = std.mem.eql(u8, v.other_user, m.user_id);
        if (is_own) {
            signOwnDevice(client, m, other_device) catch |err| log.warn("could not sign device {s}: {t}", .{ other_device, err });
            requestSecrets(client) catch |err| log.warn("could not ask for the secrets: {t}", .{err});
        } else if (v.verified_master != null) {
            signUser(client, m, v.other_user) catch |err| log.warn("could not sign the identity of {s}: {t}", .{ v.other_user, err });
        }
    }
}

/// Signs `user_id`'s master key with this user's user-signing key, when
/// the client holds it, and uploads the signature.
fn signUser(client: *Client, m: *Machine, user_id: []const u8) !void {
    const gpa = client.gpa;
    const identity = (try Trust.getIdentity(m, &client.store, user_id)) orelse return;
    const object = try gpa.dupe(u8, identity.master_object);
    defer gpa.free(object);
    const key_id = canonical_json.encodeKey(identity.master);
    try uploadSignature(client, m, user_id, &key_id, object, .user_signing);
    _ = try queryKeys(client, &.{user_id});
}

/// Hands the trust events a sync carried to their flows, ends the flows
/// that waited too long, answers requests for secrets, sends what the
/// flows wrote, and backs up the room keys that came. `Client.sync` calls
/// it when `Trust.hasWork` says there is something to do.
pub fn afterSync(client: *Client) !void {
    const m = &client.crypto.?;
    const t = &m.trust;
    if (t.inbox.items.len != 0) {
        // A step may make requests whose rollback forgets the inbox, so it
        // is taken out first.
        const gpa = client.gpa;
        const items = try gpa.dupe(Trust.Incoming, t.inbox.items);
        defer gpa.free(items);
        const bytes = try gpa.dupe(u8, t.inbox_bytes.items);
        defer {
            std.crypto.secureZero(u8, bytes);
            gpa.free(bytes);
        }
        t.clearInbox();
        for (items) |item| {
            receiveIncoming(client, m, item, bytes) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => log.warn("could not take a trust event: {t}", .{err}),
            };
        }
    }
    const now = Trust.nowMs(m);
    var i: usize = 0;
    while (i < t.verifications.items.len) {
        const v = t.verifications.items[i];
        if (!v.state.isFinished()) {
            try v.checkTimeout(&t.outbox, now);
            if (v.state.isFinished()) client.changes.has_verifications = true;
        } else if (now - v.last_ms > Verification.request_timeout_ms) {
            // A flow that ended long ago, which the app left, goes.
            _ = t.verifications.orderedRemove(i);
            v.deinit();
            continue;
        }
        i += 1;
    }
    if (t.outbox.items.items.len != 0) try flush(client, m);
    if (t.has_new_sessions) {
        t.has_new_sessions = false;
        uploadBackup(client) catch |err| log.warn("could not back up the room keys: {t}", .{err});
    }
}

fn receiveIncoming(client: *Client, m: *Machine, item: Trust.Incoming, bytes: []const u8) !void {
    const t = &m.trust;
    const gpa = client.gpa;
    const event_type = item.event_type.slice(bytes);
    const sender = item.sender.slice(bytes);
    const content = item.content.slice(bytes);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    if (std.mem.eql(u8, event_type, "m.secret.request")) return answerSecretRequest(client, m, sender, content, arena);
    if (std.mem.eql(u8, event_type, "m.room_key_request")) return answerKeyRequest(client, m, sender, content, arena);
    if (std.mem.eql(u8, event_type, "m.secret.send")) return receiveSecret(client, m, sender, item.sender_key, content, arena);
    const is_room = item.origin == .room;
    if (is_room and std.mem.eql(u8, event_type, "m.room.message")) {
        const fields = try Trust.readRequest(content, arena);
        if (!std.mem.eql(u8, fields.msgtype orelse "", "m.key.verification.request")) return;
        _ = try Trust.receiveRequest(m, item.event_id.slice(bytes), item.room_id.slice(bytes), sender, fields, item.origin_server_ts) orelse return;
        client.changes.has_verifications = true;
        return flush(client, m);
    }
    const kind = Verification.Type.parse(event_type) orelse return;
    if (kind == .request) {
        const fields = try Trust.readRequest(content, arena);
        const flow_id = fields.transaction_id orelse return;
        _ = try Trust.receiveRequest(m, flow_id, null, sender, fields, fields.timestamp orelse 0) orelse return;
        client.changes.has_verifications = true;
        return flush(client, m);
    }
    const flow_id = (try Trust.flowIdOf(content, is_room, arena)) orelse return;
    const v = t.findVerification(flow_id, sender) orelse return;
    // A flow in a room runs in that room only, and one over to-device
    // messages outside any.
    if ((v.room_id != null) != is_room) return;
    // The other device's keys must be known before its MAC comes.
    const from_device = (try json.findString(content, &.{"from_device"}, arena)) orelse v.other_device;
    if (from_device) |d| if (try findDevice(m, v.other_user, d, client) == null) {
        _ = try queryKeys(client, &.{v.other_user});
    };
    const was_requested = v.state == .requested;
    const keys = try Trust.keysFor(m, &client.store, v);
    try v.receive(&t.outbox, kind, content, keys, Trust.nowMs(m));
    // A device of this user took a request sent to them all: the others
    // hear that it was taken.
    if (was_requested and v.state == .ready and v.is_broadcast and std.mem.eql(u8, v.other_user, m.user_id)) try Trust.cancelOthers(m, &client.store, v);
    client.changes.has_verifications = true;
    try flush(client, m);
}

// Secrets.

/// The secrets that devices of one user share: the private cross-signing
/// keys and the backup key.
const secret_names = [_][]const u8{
    cross_signing.Usage.master.secretName(),
    cross_signing.Usage.self_signing.secretName(),
    cross_signing.Usage.user_signing.secretName(),
    backup.secret_name,
};

const secret_request_prefix = "secret_request:";

/// The store's key of the request `request_id` for a secret, whose value
/// is the secret's name.
fn secretRequestKey(request_id: *const [16]u8) [secret_request_prefix.len + 16]u8 {
    var key: [secret_request_prefix.len + 16]u8 = undefined;
    @memcpy(key[0..secret_request_prefix.len], secret_request_prefix);
    @memcpy(key[secret_request_prefix.len..], request_id);
    return key;
}

/// Asks the user's other devices for each secret this device lacks: the
/// private cross-signing keys and the backup key. A verified device that
/// holds one sends it encrypted. The store keeps the requests, so that an
/// answer counts in a later run of the program too, as an answer waits
/// for the other device to sync and often to claim a key of this one.
pub fn requestSecrets(client: *Client) !void {
    const m = try machine(client);
    const gpa = client.gpa;
    const store = &client.store;
    var is_wanted: [secret_names.len]bool = undefined;
    var out: [64]u8 = undefined;
    for (secret_names, &is_wanted) |name, *w| w.* = try Trust.secretFor(m, store, name, &out) == null;
    std.crypto.secureZero(u8, &out);
    var ids: [secret_names.len][16]u8 = undefined;
    {
        try client.begin();
        errdefer client.rollback();
        for (secret_names, is_wanted, &ids) |name, w, *id| {
            if (!w) continue;
            randomId(client.io, id);
            try store.putValue(&secretRequestKey(id), name);
        }
        try client.commit();
    }
    for (secret_names, is_wanted, &ids) |name, w, *id| {
        if (!w) continue;
        var content: Writer.Allocating = .init(gpa);
        defer content.deinit();
        const writer = &content.writer;
        writer.print("{{\"action\":\"request\",\"name\":\"{s}\",\"request_id\":\"{s}\",\"requesting_device_id\":", .{ name, id }) catch return error.OutOfMemory;
        json.writeString(writer, m.device_id) catch return error.OutOfMemory;
        writer.writeByte('}') catch return error.OutOfMemory;
        try sendToDevice(client, "m.secret.request", m.user_id, "*", content.written());
    }
}

fn randomId(io: Io, out: []u8) void {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    io.random(out);
    for (out) |*c| c.* = alphabet[c.* % alphabet.len];
}

/// Answers a request for a secret from a device of this user, which must
/// be verified, with the secret encrypted for that device.
fn answerSecretRequest(client: *Client, m: *Machine, sender: []const u8, content: []const u8, arena: Allocator) !void {
    if (!std.mem.eql(u8, sender, m.user_id)) return;
    const action = (try json.findString(content, &.{"action"}, arena)) orelse return;
    if (!std.mem.eql(u8, action, "request")) return;
    const name = (try json.findString(content, &.{"name"}, arena)) orelse return;
    const request_id = (try json.findString(content, &.{"request_id"}, arena)) orelse return;
    const device_id = (try json.findString(content, &.{"requesting_device_id"}, arena)) orelse return;
    if (std.mem.eql(u8, device_id, m.device_id)) return;
    if (try Trust.deviceTrust(m, &client.store, m.user_id, device_id) != .verified) {
        log.info("device {s} asked for {s} but is not verified", .{ device_id, name });
        return;
    }
    var out: [64]u8 = undefined;
    const secret = (try Trust.secretFor(m, &client.store, name, &out)) orelse return;
    defer std.crypto.secureZero(u8, &out);
    var answer: Writer.Allocating = .init(client.gpa);
    defer {
        std.crypto.secureZero(u8, answer.writer.buffer);
        answer.deinit();
    }
    answer.writer.writeAll("{\"request_id\":") catch return error.OutOfMemory;
    json.writeString(&answer.writer, request_id) catch return error.OutOfMemory;
    answer.writer.print(",\"secret\":\"{s}\"}}", .{secret}) catch return error.OutOfMemory;
    try sendEncrypted(client, m, m.user_id, device_id, "m.secret.send", answer.written());
}

/// Takes a secret a device of this user sent, for a request of this
/// device, when the device is verified.
fn receiveSecret(client: *Client, m: *Machine, sender: []const u8, sender_key: [32]u8, content: []const u8, arena: Allocator) !void {
    const store = &client.store;
    if (!std.mem.eql(u8, sender, m.user_id)) return;
    const request_id = (try json.findString(content, &.{"request_id"}, arena)) orelse return;
    if (request_id.len != 16) return;
    const request_key = secretRequestKey(request_id[0..16]);
    const asked = (try store.getValue(arena, &request_key)) orelse return;
    const name = for (secret_names) |n| {
        if (std.mem.eql(u8, n, asked)) break n;
    } else return;
    const device = (try m.findDevice(&client.store, m.user_id, sender_key)) orelse return;
    if (try Trust.deviceTrust(m, &client.store, m.user_id, device.device_id) != .verified) {
        log.warn("an unverified device sent {s}; it is ignored", .{name});
        return;
    }
    const secret = (try json.findString(content, &.{"secret"}, arena)) orelse return;
    try client.begin();
    errdefer client.rollback();
    _ = Trust.importSecret(m, &client.store, name, secret) catch |err| switch (err) {
        error.BadSecret, error.WrongSecret => {
            log.warn("the secret {s} does not fit this user's keys: {t}", .{ name, err });
            client.rollback();
            return;
        },
        else => return err,
    };
    try store.deleteValue(&request_key);
    try client.commit();
    // A device that now holds the self-signing key vouches for itself, and
    // one that holds the backup key adds its own room keys to the backup.
    if (std.mem.eql(u8, name, cross_signing.Usage.self_signing.secretName())) {
        signOwnDevice(client, m, m.device_id) catch |err| log.warn("could not sign this device: {t}", .{err});
    }
    if (std.mem.eql(u8, name, backup.secret_name)) _ = try useHeldBackup(client, m);
}

// Room key requests, as the Client-Server API's module of key sharing has
// them, with matrix-rust-sdk's rule of whom to ask and to answer: the
// user's own devices that this device verified, and no one else, so that
// no key goes to, or comes from, a device that an attacker added.

/// Whether the user has another device that this device verified, which a
/// request for a room key goes to. A list of the user's devices that is
/// out of date may hold one, and counts as having it.
pub fn hasDeviceToAsk(client: *Client) !bool {
    const m = try machine(client);
    const store = &client.store;
    const own = try m.getUser(store, m.user_id);
    if (!own.is_tracked or own.is_outdated) return true;
    for (own.devices.items) |d| {
        if (std.mem.eql(u8, d.device_id, m.device_id)) continue;
        if (try Trust.deviceTrust(m, store, m.user_id, d.device_id) == .verified) return true;
    }
    return false;
}

/// Asks the user's other verified devices for the room keys of the
/// sessions that events began to wait for, once for each session, and
/// tells them to drop the requests whose sessions came. The store keeps
/// each request until its session comes, so that the answer counts in a
/// later run of the program too, and a session is asked for only once.
/// A device with no verified device to ask asks no one, and asks again
/// for a session when a later event waits for it.
pub fn sendKeyRequests(client: *Client) !void {
    const m = try machine(client);
    const gpa = client.gpa;
    const store = &client.store;
    defer {
        client.key_wants.clearRetainingCapacity();
        client.key_cancels.clearRetainingCapacity();
    }
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var cancels: std.ArrayList(struct { key: Machine.KeyRequestKey, request_id: []const u8 }) = .empty;
    for (client.key_cancels.items) |*session_id| {
        const key = Machine.keyRequestKey(session_id);
        const request_id = (try store.getValue(arena, &key)) orelse continue;
        try cancels.append(arena, .{ .key = key, .request_id = request_id });
    }
    if (client.key_wants.items.len == 0 and cancels.items.len == 0) return;

    const own = try m.getUser(store, m.user_id);
    if (!own.is_tracked or own.is_outdated) _ = try queryKeys(client, &.{m.user_id});
    var devices: std.ArrayList([]const u8) = .empty;
    for ((try m.getUser(store, m.user_id)).devices.items) |d| {
        if (std.mem.eql(u8, d.device_id, m.device_id)) continue;
        if (try Trust.deviceTrust(m, store, m.user_id, d.device_id) == .verified) try devices.append(arena, try arena.dupe(u8, d.device_id));
    }
    var wants: std.ArrayList(Client.KeyWant) = .empty;
    if (devices.items.len != 0) for (client.key_wants.items) |want| {
        if (try store.getValue(arena, &Machine.keyRequestKey(&want.session_id)) != null) continue;
        for (wants.items) |w| {
            if (std.mem.eql(u8, &w.session_id, &want.session_id)) break;
        } else try wants.append(arena, want);
    };

    var content: Writer.Allocating = .init(arena);
    const w = &content.writer;
    for (cancels.items) |cancel| {
        // A device that no longer counts as verified hears the end of a
        // request it got, which does no harm.
        if (devices.items.len != 0) {
            content.clearRetainingCapacity();
            w.writeAll("{\"action\":\"request_cancellation\",\"request_id\":") catch return error.OutOfMemory;
            json.writeString(w, cancel.request_id) catch return error.OutOfMemory;
            w.writeAll(",\"requesting_device_id\":") catch return error.OutOfMemory;
            json.writeString(w, m.device_id) catch return error.OutOfMemory;
            w.writeByte('}') catch return error.OutOfMemory;
            try sendToDevices(client, "m.room_key_request", m.user_id, devices.items, content.written());
        }
        try client.begin();
        errdefer client.rollback();
        try store.deleteValue(&cancel.key);
        try client.commit();
    }
    if (devices.items.len == 0) return;
    for (wants.items) |want| {
        const room = for (client.rooms.values()) |r| {
            if (r.store_id == want.room) break r;
        } else continue;
        var request_id: [16]u8 = undefined;
        randomId(client.io, &request_id);
        content.clearRetainingCapacity();
        w.writeAll("{\"action\":\"request\",\"body\":{\"algorithm\":\"" ++ Machine.megolm_algorithm ++ "\",\"room_id\":") catch return error.OutOfMemory;
        json.writeString(w, room.id) catch return error.OutOfMemory;
        w.print(",\"session_id\":\"{s}\"}},\"request_id\":\"{s}\",\"requesting_device_id\":", .{ &want.session_id, &request_id }) catch return error.OutOfMemory;
        json.writeString(w, m.device_id) catch return error.OutOfMemory;
        w.writeByte('}') catch return error.OutOfMemory;
        try sendToDevices(client, "m.room_key_request", m.user_id, devices.items, content.written());
        try client.begin();
        errdefer client.rollback();
        try store.putValue(&Machine.keyRequestKey(&want.session_id), &request_id);
        try client.commit();
    }
}

/// Answers a request for a room key from another device of this user that
/// this device verified, with the session encrypted for that device, when
/// this device holds it and trusts it. Every other request goes
/// unanswered.
fn answerKeyRequest(client: *Client, m: *Machine, sender: []const u8, content: []const u8, arena: Allocator) !void {
    const action = (try json.findString(content, &.{"action"}, arena)) orelse return;
    if (!std.mem.eql(u8, action, "request")) return;
    const device_id = (try json.findString(content, &.{"requesting_device_id"}, arena)) orelse return;
    if (!std.mem.eql(u8, sender, m.user_id)) {
        log.info("{s} asked for a room key of this user's; refused", .{sender});
        return;
    }
    if (std.mem.eql(u8, device_id, m.device_id)) return;
    if (try Trust.deviceTrust(m, &client.store, m.user_id, device_id) != .verified) {
        log.info("device {s} asked for a room key but is not verified; refused", .{device_id});
        return;
    }
    const algorithm = (try json.findString(content, &.{ "body", "algorithm" }, arena)) orelse return;
    if (!std.mem.eql(u8, algorithm, Machine.megolm_algorithm)) return;
    const room_id = (try json.findString(content, &.{ "body", "room_id" }, arena)) orelse return;
    const session_text = (try json.findString(content, &.{ "body", "session_id" }, arena)) orelse return;
    const session_id = Machine.sessionKey(session_text) orelse return;
    var forwarded: Writer.Allocating = .init(client.gpa);
    defer {
        std.crypto.secureZero(u8, forwarded.writer.buffer);
        forwarded.deinit();
    }
    if (!(m.writeForwardedKey(&client.store, &forwarded.writer, room_id, &session_id) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    })) return;
    try sendEncrypted(client, m, m.user_id, device_id, "m.forwarded_room_key", forwarded.written());
}

// Secret storage.

pub const StorageOptions = struct {
    /// A passphrase that opens secret storage beside the recovery key,
    /// stretched with PBKDF2.
    passphrase: ?[]const u8 = null,
    iterations: u32 = secret_storage.default_iterations,
};

/// A recovery key in its printed form: base58 in groups of four.
pub const RecoveryKey = struct {
    buffer: [secret_storage.max_recovery_key_length]u8,
    len: usize,

    pub fn text(key: *const RecoveryKey) []const u8 {
        return key.buffer[0..key.len];
    }
};

/// Makes a new key for secret storage, makes it the default, and keeps in
/// it every secret this device holds: the private cross-signing keys and
/// the backup key. Returns the recovery key, which opens it.
pub fn enableSecretStorage(client: *Client, options: StorageOptions) !RecoveryKey {
    const m = try machine(client);
    const gpa = client.gpa;
    var salt: [32]u8 = undefined;
    randomId(client.io, &salt);
    var key: secret_storage.Key = if (options.passphrase) |p|
        try secret_storage.Key.fromPassphrase(p, &salt, options.iterations)
    else
        .generate(client.io);
    defer key.deinit();
    var key_id: [32]u8 = undefined;
    randomId(client.io, &key_id);

    var content: Writer.Allocating = .init(gpa);
    defer content.deinit();
    const w = &content.writer;
    const sealed = key.describe(client.io);
    var iv_text: [olm.base64.encodedLength(secret_storage.iv_length)]u8 = undefined;
    var mac_text: [olm.base64.encodedLength(secret_storage.mac_length)]u8 = undefined;
    w.print("{{\"algorithm\":\"" ++ secret_storage.algorithm ++ "\",\"iv\":\"{s}\",\"mac\":\"{s}\"", .{
        olm.base64.encode(&iv_text, &sealed.iv), olm.base64.encode(&mac_text, &sealed.mac),
    }) catch return error.OutOfMemory;
    if (options.passphrase != null) {
        w.print(",\"passphrase\":{{\"algorithm\":\"" ++ secret_storage.passphrase_algorithm ++ "\",\"iterations\":{d},\"salt\":\"{s}\"}}", .{ options.iterations, &salt }) catch return error.OutOfMemory;
    }
    w.writeByte('}') catch return error.OutOfMemory;
    var type_buffer: [64]u8 = undefined;
    try putAccountData(client, m.user_id, std.mem.print(&type_buffer, "m.secret_storage.key.{s}", .{&key_id}) catch unreachable, content.written());
    content.clearRetainingCapacity();
    w.print("{{\"key\":\"{s}\"}}", .{&key_id}) catch return error.OutOfMemory;
    try putAccountData(client, m.user_id, "m.secret_storage.default_key", content.written());
    try storeSecrets(client, m, &key, &key_id);
    var recovery: RecoveryKey = .{ .buffer = undefined, .len = 0 };
    recovery.len = key.encodeRecoveryKey(&recovery.buffer).len;
    return recovery;
}

/// Keeps every secret this device holds in secret storage under the key
/// `key_id`.
fn storeSecrets(client: *Client, m: *Machine, key: *const secret_storage.Key, key_id: []const u8) !void {
    const names = [_][]const u8{
        cross_signing.Usage.master.secretName(),
        cross_signing.Usage.self_signing.secretName(),
        cross_signing.Usage.user_signing.secretName(),
        backup.secret_name,
    };
    var content: Writer.Allocating = .init(client.gpa);
    defer content.deinit();
    for (names) |name| {
        var out: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &out);
        const secret = (try Trust.secretFor(m, &client.store, name, &out)) orelse continue;
        var ciphertext: [64]u8 = undefined;
        const sealed = key.encrypt(client.io, name, secret, ciphertext[0..secret.len]);
        var ct_text: [olm.base64.encodedLength(64)]u8 = undefined;
        var iv_text: [olm.base64.encodedLength(secret_storage.iv_length)]u8 = undefined;
        var mac_text: [olm.base64.encodedLength(secret_storage.mac_length)]u8 = undefined;
        content.clearRetainingCapacity();
        content.writer.print("{{\"encrypted\":{{\"{s}\":{{\"ciphertext\":\"{s}\",\"iv\":\"{s}\",\"mac\":\"{s}\"}}}}}}", .{
            key_id,
            olm.base64.encode(&ct_text, ciphertext[0..secret.len]),
            olm.base64.encode(&iv_text, &sealed.iv),
            olm.base64.encode(&mac_text, &sealed.mac),
        }) catch return error.OutOfMemory;
        try putAccountData(client, m.user_id, name, content.written());
    }
}

/// What opens secret storage.
pub const Unlock = union(enum) {
    recovery_key: []const u8,
    passphrase: []const u8,
};

/// Opens the default key of secret storage with a recovery key or a
/// passphrase, and takes each secret it holds that fits this user's
/// identity and backup: the private cross-signing keys and the backup
/// key. A key that does not open it fails with `error.WrongRecoveryKey`.
/// This device then vouches for itself with the self-signing key, and
/// adds its own room keys to the server's backup when it took the key of
/// that backup.
pub fn openSecretStorage(client: *Client, unlock: Unlock) !void {
    const m = try machine(client);
    const gpa = client.gpa;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // The identity whose private keys come must be known.
    _ = try queryKeys(client, &.{m.user_id});
    const default = (try getAccountData(client, m.user_id, "m.secret_storage.default_key")) orelse return error.NoSecretStorage;
    const key_id = try arena.dupe(u8, (try json.findString(default, &.{"key"}, arena)) orelse return error.NoSecretStorage);
    var type_buffer: [128]u8 = undefined;
    const key_type = std.mem.print(&type_buffer, "m.secret_storage.key.{s}", .{key_id}) catch return error.NoSecretStorage;
    const description = try arena.dupe(u8, (try getAccountData(client, m.user_id, key_type)) orelse return error.NoSecretStorage);
    if (!std.mem.eql(u8, (try json.findString(description, &.{"algorithm"}, arena)) orelse "", secret_storage.algorithm)) return error.NoSecretStorage;
    var key: secret_storage.Key = switch (unlock) {
        .recovery_key => |text| secret_storage.Key.fromRecoveryKey(text) catch return error.WrongRecoveryKey,
        .passphrase => |text| blk: {
            const salt = (try json.findString(description, &.{ "passphrase", "salt" }, arena)) orelse return error.WrongRecoveryKey;
            const iterations = (try json.findInt(u32, description, &.{ "passphrase", "iterations" }, arena)) orelse return error.WrongRecoveryKey;
            break :blk secret_storage.Key.fromPassphrase(text, salt, iterations) catch return error.WrongRecoveryKey;
        },
    };
    defer key.deinit();
    if (try json.findString(description, &.{"mac"}, arena)) |mac_text| {
        const sealed = readSealed((try json.findString(description, &.{"iv"}, arena)) orelse "", mac_text) orelse return error.NoSecretStorage;
        key.check(sealed) catch return error.WrongRecoveryKey;
    }
    const names = [_][]const u8{
        cross_signing.Usage.master.secretName(),
        cross_signing.Usage.self_signing.secretName(),
        cross_signing.Usage.user_signing.secretName(),
        backup.secret_name,
    };
    var has_backup_key = false;
    for (names) |name| {
        const data = (try getAccountData(client, m.user_id, name)) orelse continue;
        const encrypted = (try findRaw(data, &.{ "encrypted", key_id }, arena)) orelse continue;
        const ct_text = (try json.findString(encrypted, &.{"ciphertext"}, arena)) orelse continue;
        const sealed = readSealed((try json.findString(encrypted, &.{"iv"}, arena)) orelse "", (try json.findString(encrypted, &.{"mac"}, arena)) orelse "") orelse continue;
        var ciphertext: [128]u8 = undefined;
        const ct = canonical_json.decodeBase64(&ciphertext, ct_text) catch continue;
        var plaintext: [128]u8 = undefined;
        defer std.crypto.secureZero(u8, &plaintext);
        key.decrypt(name, ct, sealed, plaintext[0..ct.len]) catch return error.WrongRecoveryKey;
        try client.begin();
        errdefer client.rollback();
        const is_taken = Trust.importSecret(m, &client.store, name, plaintext[0..ct.len]) catch |err| switch (err) {
            error.BadSecret, error.WrongSecret => {
                log.warn("secret storage holds a {s} that does not fit this user's keys", .{name});
                client.rollback();
                continue;
            },
            else => return err,
        };
        try client.commit();
        if (is_taken and std.mem.eql(u8, name, backup.secret_name)) has_backup_key = true;
    }
    try signOwnDevice(client, m, m.device_id);
    _ = try queryKeys(client, &.{m.user_id});
    // The device adds its own room keys to the backup whose key it took,
    // once its own keys vouch for it.
    if (has_backup_key) _ = try useHeldBackup(client, m);
}

fn readSealed(iv_text: []const u8, mac_text: []const u8) ?secret_storage.Sealed {
    var sealed: secret_storage.Sealed = undefined;
    const iv = canonical_json.decodeBase64(&sealed.iv, iv_text) catch return null;
    const mac = canonical_json.decodeBase64(&sealed.mac, mac_text) catch return null;
    if (iv.len != sealed.iv.len or mac.len != sealed.mac.len) return null;
    return sealed;
}

/// The global account data `event_type` of `user_id` from the server: a
/// slice of the answer, valid until the next request, or null.
fn getAccountData(client: *Client, user_id: []const u8, event_type: []const u8) !?[]const u8 {
    const url = try client.beginUrl("/_matrix/client/v3/user/");
    Client.writeSegment(url, user_id) catch return error.OutOfMemory;
    url.writeAll("/account_data/") catch return error.OutOfMemory;
    Client.writeSegment(url, event_type) catch return error.OutOfMemory;
    client.send(.GET, null, .token) catch |err| switch (err) {
        error.NotFound => return null,
        else => return err,
    };
    return client.body.written();
}

fn putAccountData(client: *Client, user_id: []const u8, event_type: []const u8, content: []const u8) !void {
    const url = try client.beginUrl("/_matrix/client/v3/user/");
    Client.writeSegment(url, user_id) catch return error.OutOfMemory;
    url.writeAll("/account_data/") catch return error.OutOfMemory;
    Client.writeSegment(url, event_type) catch return error.OutOfMemory;
    try client.send(.PUT, content, .token);
}

// Key backup.

/// Makes a new backup version to a new key, signed by this device and,
/// when the client holds it, the master key, and uses it from now on: the
/// room keys the device has go to it after the next sync, or at
/// `uploadBackup`. Keep its key in secret storage with
/// `enableSecretStorage` afterwards.
pub fn enableBackup(client: *Client) ![]const u8 {
    const m = try machine(client);
    const gpa = client.gpa;
    const store = &client.store;
    var decryption: olm.pk.Decryption = .generate(client.io);
    errdefer decryption.deinit();
    const public = decryption.key_pair.public_key;
    var canonical: Writer.Allocating = .init(gpa);
    defer canonical.deinit();
    backup.writeCanonicalAuthData(&canonical.writer, public) catch return error.OutOfMemory;
    // Signed by the master key, when the client holds it, and by this
    // device.
    var signatures: [2]cross_signing.Signature = undefined;
    var count: usize = 0;
    const private = try Trust.privateKeys(m, store);
    var master_name: [8 + 43]u8 = undefined;
    if (private.signature(.master, m.user_id, canonical.written(), &master_name)) |s| {
        signatures[count] = s;
        count += 1;
    }
    var device_name: [64]u8 = undefined;
    signatures[count] = .{
        .user_id = m.user_id,
        .key_name = std.mem.print(&device_name, "ed25519:{s}", .{m.device_id}) catch return error.InvalidArgument,
        .signature = m.account.?.sign(canonical.written()),
    };
    count += 1;
    client.payload.clearRetainingCapacity();
    const w = &client.payload.writer;
    w.writeAll("{\"algorithm\":\"" ++ backup.algorithm ++ "\",\"auth_data\":") catch return error.OutOfMemory;
    backup.writeAuthData(w, public, signatures[0..count]) catch return error.OutOfMemory;
    w.writeByte('}') catch return error.OutOfMemory;
    _ = try client.beginUrl("/_matrix/client/v3/room_keys/version");
    try client.send(.POST, client.payload.written(), .token);
    const version = try gpa.dupe(u8, (try client.bodyString("version")) orelse return error.BadResponse);
    defer gpa.free(version);
    try client.begin();
    errdefer client.rollback();
    try Trust.setBackup(m, store, version, public);
    try Trust.saveBackupKey(m, store, decryption);
    try client.commit();
    const b = try Trust.loadBackup(m, store);
    b.is_trusted = true;
    return b.version.?;
}

/// Checks, once for each run of the client, that the server's current
/// backup is the one the device uses and that this user's keys vouch for
/// it. A backup the device does not trust takes no room key.
fn checkBackup(client: *Client, m: *Machine) !?*Trust.KeyBackup {
    const store = &client.store;
    const b = try Trust.loadBackup(m, store);
    if (b.is_checked) return if (b.is_trusted) b else null;
    // A device that took the key of the server's backup from secret
    // storage or another device, and could not ask the server then, uses
    // it now.
    const version = b.version orelse return if (try useHeldBackup(client, m)) b else null;
    _ = try client.beginUrl("/_matrix/client/v3/room_keys/version");
    client.send(.GET, null, .token) catch |err| switch (err) {
        error.NotFound => {
            b.is_checked = true;
            b.is_trusted = false;
            return null;
        },
        else => return err,
    };
    var arena_state: std.heap.ArenaAllocator = .init(client.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const current = try backup.readVersion(client.body.written(), arena);
    const public = backup.readPublicKey(current.auth_data, arena) catch return error.BadResponse;
    const auth_data = try arena.dupe(u8, current.auth_data);
    b.is_checked = true;
    b.is_trusted = std.mem.eql(u8, current.version, version) and
        std.mem.eql(u8, &public, &b.public_key.?) and
        std.mem.eql(u8, current.algorithm, backup.algorithm) and
        try Trust.isBackupTrusted(m, store, auth_data);
    if (!b.is_trusted) log.warn("the server's key backup is not one this user's keys vouch for; no room key goes to it", .{});
    return if (b.is_trusted) b else null;
}

/// Uploads, in batches, each room key the backup lacks.
pub fn uploadBackup(client: *Client) !void {
    const m = try machine(client);
    const gpa = client.gpa;
    const store = &client.store;
    const b = (try checkBackup(client, m)) orelse return;
    const public = b.public_key.?;
    var plaintext: Writer.Allocating = .init(gpa);
    defer plaintext.deinit();
    var ciphertext: std.ArrayList(u8) = .empty;
    defer ciphertext.deinit(gpa);
    var ids: std.ArrayList(u8) = .empty;
    defer ids.deinit(gpa);
    while (true) {
        client.payload.clearRetainingCapacity();
        ids.clearRetainingCapacity();
        const Visitor = struct {
            m: *Machine,
            w: *Writer,
            public: [32]u8,
            plaintext: *Writer.Allocating,
            ciphertext: *std.ArrayList(u8),
            ids: *std.ArrayList(u8),
            room: ?[]const u8 = null,
            room_buffer: std.ArrayList(u8) = .empty,
            count: usize = 0,

            pub fn session(v: *@This(), row: Store.UnbackedRow) !void {
                const mm = v.m;
                try mm.pickle_buffer.resize(mm.gpa, row.pickle.len);
                @memcpy(mm.pickle_buffer.items, row.pickle);
                var s = try olm.megolm.InboundSession.unpickle(mm.pickle_key, mm.pickle_buffer.items);
                defer s.deinit();
                const is_new_room = if (v.room) |r| !std.mem.eql(u8, r, row.room_id) else true;
                if (is_new_room) {
                    if (v.room != null) try v.w.writeAll("}},");
                    try json.writeString(v.w, row.room_id);
                    try v.w.writeAll(":{\"sessions\":{");
                    v.room_buffer.clearRetainingCapacity();
                    try v.room_buffer.appendSlice(mm.gpa, row.room_id);
                    v.room = v.room_buffer.items;
                } else try v.w.writeByte(',');
                try json.writeString(v.w, row.session_id);
                try v.w.writeByte(':');
                try backup.writeSessionData(v.w, mm.io, mm.gpa, v.public, &s, .{
                    .sender_key = canonical_json.decodeKey(row.sender_key) catch return error.BadStore,
                    .signing_key = canonical_json.decodeKey(row.signing_key) catch return error.BadStore,
                    .is_imported = row.is_imported,
                }, v.plaintext, v.ciphertext);
                try v.ids.appendSlice(mm.gpa, row.session_id);
                try v.ids.append(mm.gpa, 0);
                v.count += 1;
            }
        };
        var visitor: Visitor = .{ .m = m, .w = &client.payload.writer, .public = public, .plaintext = &plaintext, .ciphertext = &ciphertext, .ids = &ids };
        defer visitor.room_buffer.deinit(gpa);
        client.payload.writer.writeAll("{\"rooms\":{") catch return error.OutOfMemory;
        try store.loadUnbacked(backup.batch_size, &visitor);
        if (visitor.count == 0) return;
        client.payload.writer.writeAll("}}}}") catch return error.OutOfMemory;
        const url = try client.beginUrl("/_matrix/client/v3/room_keys/keys?version=");
        Client.writeSegment(url, b.version.?) catch return error.OutOfMemory;
        try client.send(.PUT, client.payload.written(), .token);
        try client.begin();
        errdefer client.rollback();
        var it = std.mem.splitScalar(u8, ids.items[0 .. ids.items.len - 1], 0);
        while (it.next()) |id| try store.putBackedUp(id);
        try client.commit();
    }
}

/// The server's current backup, which this user's keys vouch for.
const CurrentBackup = struct {
    version: []const u8,
    public_key: [32]u8,
};

/// Asks the server for its current backup, which must be of the algorithm
/// the client knows and which this user's keys must vouch for. Fails with
/// `error.NotFound` when there is none, and with `error.UntrustedBackup`
/// when the user's keys do not vouch for it.
fn readCurrentBackup(client: *Client, m: *Machine, arena: Allocator) !CurrentBackup {
    _ = try client.beginUrl("/_matrix/client/v3/room_keys/version");
    try client.send(.GET, null, .token);
    const current = try backup.readVersion(client.body.written(), arena);
    if (!std.mem.eql(u8, current.algorithm, backup.algorithm)) return error.UntrustedBackup;
    const auth_data = try arena.dupe(u8, current.auth_data);
    const version = try arena.dupe(u8, current.version);
    const public = backup.readPublicKey(auth_data, arena) catch return error.BadResponse;
    if (!try Trust.isBackupTrusted(m, &client.store, auth_data)) return error.UntrustedBackup;
    return .{ .version = version, .public_key = public };
}

/// Makes `current`, whose private key this device holds, the backup that
/// the device's room keys go to after the next sync, or at
/// `uploadBackup`, as `enableBackup` does with a new one.
fn useBackup(client: *Client, m: *Machine, current: CurrentBackup) !void {
    try client.begin();
    errdefer client.rollback();
    try Trust.setBackup(m, &client.store, current.version, current.public_key);
    try client.commit();
    const b = try Trust.loadBackup(m, &client.store);
    b.is_checked = true;
    b.is_trusted = true;
}

/// Uses the server's current backup when this device holds its private
/// key, from secret storage or another device, and this user's keys vouch
/// for it. Returns whether it does. Without the key it asks nothing.
fn useHeldBackup(client: *Client, m: *Machine) !bool {
    const b = try Trust.loadBackup(m, &client.store);
    const held = if (b.decryption) |*d| d.key_pair.public_key else return false;
    var arena_state: std.heap.ArenaAllocator = .init(client.gpa);
    defer arena_state.deinit();
    const current = readCurrentBackup(client, m, arena_state.allocator()) catch |err| switch (err) {
        error.NotFound, error.UntrustedBackup => {
            b.is_checked = true;
            b.is_trusted = false;
            return false;
        },
        else => return err,
    };
    if (!std.mem.eql(u8, &held, &current.public_key)) {
        b.is_checked = true;
        b.is_trusted = false;
        return false;
    }
    try useBackup(client, m, current);
    return true;
}

/// Restores every room key of the server's current backup, which this
/// user's keys must vouch for and whose private key the device must hold,
/// from secret storage or another device. Events that waited for a key
/// decrypt, and the rooms they are in are among the changes it returns,
/// which stay valid until the next sync or restore. The device adds its
/// own room keys to that backup from then on.
pub fn restoreBackup(client: *Client) !*const Changes {
    const m = try machine(client);
    const gpa = client.gpa;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const current = try readCurrentBackup(client, m, arena);
    const b = try Trust.loadBackup(m, &client.store);
    const decryption = if (b.decryption) |*d| d else return error.NoBackupKey;
    if (!std.mem.eql(u8, &decryption.key_pair.public_key, &current.public_key)) return error.NoBackupKey;
    // The device adds its own room keys to the backup it restores from.
    // A backup new to it forgets which keys went to the one before, so it
    // comes first, and the keys it restores count as backed up after.
    try useBackup(client, m, current);

    const url = try client.beginUrl("/_matrix/client/v3/room_keys/keys?version=");
    Client.writeSegment(url, current.version) catch return error.OutOfMemory;
    try client.send(.GET, null, .token);
    const body = try gpa.dupe(u8, client.body.written());
    defer gpa.free(body);

    for (client.changes.rooms.items) |change| change.room.change_index = Room.no_change;
    client.changes.rooms.clearRetainingCapacity();
    client.changes.has_account_data = false;
    client.changes.is_initial = false;
    var ciphertext: std.ArrayList(u8) = .empty;
    defer ciphertext.deinit(gpa);
    var plaintext: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, plaintext.allocatedSlice());
        plaintext.deinit(gpa);
    }
    try client.begin();
    errdefer client.rollback();
    var nesting: json.Nesting = .{};
    var r = nesting.reader(body, arena);
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (!std.mem.eql(u8, key, "rooms") or try r.peek() != .object_begin) {
            try r.skip();
            continue;
        }
        try r.beginObject();
        while (try r.nextKey()) |room_id| {
            if (try r.peek() != .object_begin) {
                try r.skip();
                continue;
            }
            try r.beginObject();
            while (try r.nextKey()) |field| {
                if (!std.mem.eql(u8, field, "sessions") or try r.peek() != .object_begin) {
                    try r.skip();
                    continue;
                }
                try r.beginObject();
                while (try r.nextKey()) |session_id| {
                    const data = try r.raw();
                    try restoreKey(client, m, room_id, session_id, data, decryption, &ciphertext, &plaintext);
                }
            }
        }
    }
    try client.commit();
    // The other devices drop the requests for the keys that came.
    if (client.key_cancels.items.len != 0) sendKeyRequests(client) catch |err| log.warn("could not cancel the requests for room keys: {t}", .{err});
    return &client.changes;
}

fn restoreKey(client: *Client, m: *Machine, room_id: []const u8, session_id: []const u8, data: []const u8, decryption: *const olm.pk.Decryption, ciphertext: *std.ArrayList(u8), plaintext: *std.ArrayList(u8)) !void {
    const gpa = client.gpa;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const session_data = (try findRaw(data, &.{"session_data"}, arena)) orelse return;
    const text = backup.decryptSessionData(decryption, session_data, arena, gpa, ciphertext, plaintext) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            log.warn("the backed-up key {s} does not decrypt: {t}", .{ session_id, err });
            return;
        },
    };
    defer std.crypto.secureZero(u8, text);
    const key = backup.readPlaintext(text, arena) catch return;
    const restored = (try m.importRoomKey(&client.store, .{
        .room_id = room_id,
        .session_id = session_id,
        .sender_key = key.sender_key,
        .signing_key = key.signing_key,
        .session_key = key.session_key,
    })) orelse return;
    // The backup has it, so it does not go there again.
    try client.store.putBackedUp(&restored.session_id);
    const room = client.rooms.get(restored.room_id) orelse return;
    try client.decryptWaiting(room, &restored.session_id);
}
