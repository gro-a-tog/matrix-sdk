//! matrix-sdk against a running Synapse. `run.sh` starts the server,
//! registers two users and calls:
//!
//!     matrix-synapse-driver URL ALICE BOB PASSWORD DIR
//!
//! ALICE and BOB are full user ids with the password PASSWORD, and DIR is an
//! empty directory for the devices' stores. Each part stops at its first
//! failed step, and the driver exits 1 when any step failed.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const matrix = @import("matrix");
const Client = matrix.Client;
const Room = matrix.Room;
const Timeline = matrix.room.Timeline;
const Verification = matrix.crypto.Verification;
const DeviceTrust = matrix.crypto.Trust.DeviceTrust;
const UserTrust = matrix.crypto.Trust.UserTrust;

pub const std_options: std.Options = .{ .logFn = logFn, .log_level = .info };

/// How many warnings and errors the library logged. A global, since
/// `std.Options.logFn` takes no context.
var logged: u32 = 0;

fn logFn(comptime level: std.log.Level, comptime scope: @EnumLiteral(), comptime format: []const u8, args: anytype) void {
    if (level == .warn or level == .err) logged += 1;
    std.log.defaultLog(level, scope, format, args);
}

/// How long a step waits for the server to deliver what it waits for.
const wait_ms = 30_000;

/// How long each sync of a wait lets the server hold the request.
const poll_ms = 1_000;

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 6) {
        std.process.fatal("usage: {s} URL ALICE BOB PASSWORD DIR", .{args[0]});
    }
    var buffer: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writerStreaming(io, &buffer);
    var d: Driver = .{
        .gpa = gpa,
        .io = io,
        .url = args[1],
        .alice = args[2],
        .bob = args[3],
        .password = args[4],
        .dir = args[5],
        .out = &stdout.interface,
        .arena = .init(gpa),
    };
    defer d.deinit();
    inline for (.{
        .{ "session", session },
        .{ "rooms", rooms },
        .{ "room information", roomInformation },
        .{ "push rules", pushRules },
        .{ "encryption", encryption },
        .{ "trust", trustPart },
        .{ "media", media },
    }) |part| d.run(part[0], part[1]);
    try d.out.print("signed out the {d} devices the run made\n", .{d.signed_out});
    try d.out.print("{d} steps passed, {d} failed\n", .{ d.passed, d.failed });
    try d.out.flush();
    if (d.failed != 0) std.process.exit(1);
}

const Driver = struct {
    gpa: Allocator,
    io: Io,
    url: []const u8,
    alice: []const u8,
    bob: []const u8,
    password: []const u8,
    dir: []const u8,
    out: *Io.Writer,
    /// What a part keeps until it ends: ids it copied, and bytes it made.
    arena: std.heap.ArenaAllocator,
    part: []const u8 = "",
    step_name: []const u8 = "",
    /// `logged` when the step began.
    step_logged: u32 = 0,
    passed: u32 = 0,
    failed: u32 = 0,
    /// The devices of the part being run, which stay in place, since a
    /// client that made a request must not move.
    devices: [8]Client = undefined,
    device_count: usize = 0,
    /// How many stores the run named, for their files' names.
    store_count: u32 = 0,
    /// How many devices the run signed out as its parts ended.
    signed_out: u32 = 0,

    fn deinit(d: *Driver) void {
        d.closeDevices();
        d.arena.deinit();
    }

    fn run(d: *Driver, name: []const u8, part: fn (*Driver) anyerror!void) void {
        d.part = name;
        defer {
            d.signOutDevices();
            _ = d.arena.reset(.retain_capacity);
        }
        part(d) catch |err| return d.fail(err);
        d.endStep() catch |err| d.fail(err);
    }

    /// Ends the step before, and begins the step `name`.
    fn step(d: *Driver, name: []const u8) !void {
        try d.endStep();
        d.step_name = name;
        d.step_logged = logged;
        for (d.devices[0..d.device_count]) |*c| c.diagnostics = .{};
    }

    fn endStep(d: *Driver) !void {
        if (d.step_name.len == 0) return;
        if (logged != d.step_logged) return error.LoggedWarning;
        d.passed += 1;
        d.out.print("ok    {s}: {s}\n", .{ d.part, d.step_name }) catch {};
        d.out.flush() catch {};
        d.step_name = "";
    }

    fn fail(d: *Driver, err: anyerror) void {
        d.failed += 1;
        d.out.print("FAIL  {s}: {s}: {t}\n", .{ d.part, d.step_name, err }) catch {};
        for (d.devices[0..d.device_count], 0..) |*c, i| {
            if (c.diagnostics.status != 0) d.out.print("      device {d} ({s}) last heard {f}\n", .{ i, c.user_id orelse "-", c.diagnostics }) catch {};
        }
        d.out.flush() catch {};
        d.step_name = "";
    }

    /// Fails the step, saying what it wanted, unless `ok`.
    fn want(d: *Driver, ok: bool, comptime what: []const u8, args: anytype) !void {
        if (ok) return;
        d.out.print("      wanted " ++ what ++ "\n", args) catch {};
        return error.Unexpected;
    }

    fn wantError(d: *Driver, expected: anyerror, result: anytype) !void {
        if (result) |_| {
            try d.want(false, "{t}, and it succeeded", .{expected});
        } else |err| {
            try d.want(err == expected, "{t}, not {t}", .{ expected, err });
        }
    }

    fn dupe(d: *Driver, s: []const u8) ![]const u8 {
        return d.arena.allocator().dupe(u8, s);
    }

    fn print(d: *Driver, comptime format: []const u8, args: anytype) ![]const u8 {
        return std.fmt.allocPrint(d.arena.allocator(), format, args);
    }

    /// A new store's file in the run's directory.
    fn storePath(d: *Driver, name: []const u8) ![:0]const u8 {
        d.store_count += 1;
        return std.fmt.allocPrintSentinel(d.arena.allocator(), "{s}/{d}-{s}.db", .{ d.dir, d.store_count, name }, 0);
    }

    /// Starts a client in place among the part's devices.
    fn newClient(d: *Driver, options: Client.Options) !*Client {
        std.debug.assert(d.device_count < d.devices.len);
        const o = options;
        const c = &d.devices[d.device_count];
        c.* = try Client.init(d.gpa, d.io, o);
        d.device_count += 1;
        return c;
    }

    /// A new encrypting device of `user`, logged in, after its first sync,
    /// with a store on disk and its media cache beside it.
    fn device(d: *Driver, user: []const u8, options: Client.Options) !*Client {
        var o = options;
        if (std.mem.eql(u8, o.store_path, ":memory:")) o.store_path = try d.storePath("device");
        if (o.pickle_key == null) o.pickle_key = user;
        if (o.homeserver == null) o.homeserver = d.url;
        const c = try d.newClient(o);
        try c.login(.{ .user = user, .password = d.password });
        _ = try c.sync(.{});
        return c;
    }

    /// Closes `c` and opens its store again in its place, as a program
    /// started anew would.
    fn reopen(d: *Driver, c: *Client, store_path: [:0]const u8, pickle_key: []const u8) !void {
        c.deinit();
        c.* = Client.init(d.gpa, d.io, .{ .store_path = store_path, .pickle_key = pickle_key, .homeserver = d.url }) catch |err| {
            // The slot holds no client now; the last device takes it, so
            // that `closeDevices` frees each once.
            d.device_count -= 1;
            const i = c - &d.devices[0];
            if (i != d.device_count) c.* = d.devices[d.device_count];
            return err;
        };
    }

    /// Signs out each device of the part that is still signed in, so that
    /// the run leaves none on the server for others to encrypt to, and
    /// closes them. A session that a step ended through another client of
    /// the same device is refused, and was signed out already.
    fn signOutDevices(d: *Driver) void {
        for (d.devices[0..d.device_count]) |*c| {
            if (!c.isLoggedIn()) continue;
            c.logout() catch |err| switch (err) {
                error.Unauthorized => continue,
                else => {
                    d.out.print("      could not sign out {s} {s}: {t}\n", .{ c.user_id.?, c.device_id.?, err }) catch {};
                    continue;
                },
            };
            d.signed_out += 1;
        }
        d.closeDevices();
    }

    fn closeDevices(d: *Driver) void {
        while (d.device_count > 0) {
            d.device_count -= 1;
            d.devices[d.device_count].deinit();
        }
    }

    /// Syncs `c` until `condition.holds(c)`, or fails with `error.Timeout`
    /// after `wait_ms`.
    fn syncUntil(d: *Driver, c: *Client, condition: anytype) !void {
        const deadline = Io.Clock.awake.now(d.io).toMilliseconds() + wait_ms;
        while (!try condition.holds(c)) {
            if (Io.Clock.awake.now(d.io).toMilliseconds() >= deadline) {
                d.out.print("      waited {d} s for {any}\n", .{ wait_ms / 1000, condition }) catch {};
                return error.Timeout;
            }
            _ = try c.sync(.{ .timeout_ms = poll_ms });
        }
    }

    /// Sends a request of the client-server API that the library has no
    /// call for, as a test sets up what it then reads.
    fn request(d: *Driver, c: *Client, method: std.http.Method, segments: []const []const u8, body: ?[]const u8) !void {
        _ = d;
        const w = try c.beginUrl("/_matrix/client/v3");
        for (segments) |segment| {
            try w.writeByte('/');
            try Client.writeSegment(w, segment);
        }
        try c.send(method, body, .token);
    }
};

// Conditions that `syncUntil` waits for.

const HasRoom = struct {
    room_id: []const u8,
    membership: Room.Membership,

    fn holds(h: HasRoom, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        return r.membership == h.membership;
    }
};

const HasMember = struct {
    room_id: []const u8,
    user_id: []const u8,
    membership: Room.Membership,

    fn holds(h: HasMember, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        try c.load(r);
        const m = r.members.get(h.user_id) orelse return false;
        return m.membership == h.membership;
    }
};

/// The event `event_id` came back from the server, once.
const HasEvent = struct {
    room_id: []const u8,
    event_id: []const u8,

    fn holds(h: HasEvent, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        const i = findEvent(r, h.event_id) orelse return false;
        return r.timeline.get(i).send_state == .remote;
    }
};

/// A message with the body `body` decrypted, or came in the clear.
const HasBody = struct {
    room_id: []const u8,
    body: []const u8,
    encryption: Timeline.Encryption,

    fn holds(h: HasBody, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        const i = findBody(r, h.body) orelse return false;
        return r.timeline.get(i).encryption == h.encryption;
    }
};

const IsRedacted = struct {
    room_id: []const u8,
    event_id: []const u8,

    fn holds(h: IsRedacted, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        const i = findEvent(r, h.event_id) orelse return false;
        return r.timeline.get(i).is_redacted;
    }
};

const IsTyping = struct {
    room_id: []const u8,
    user_id: []const u8,
    is_typing: bool,

    fn holds(h: IsTyping, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        for (r.typing.items) |user_id| {
            if (std.mem.eql(u8, user_id, h.user_id)) return h.is_typing;
        }
        return !h.is_typing;
    }
};

const HasReceipt = struct {
    room_id: []const u8,
    user_id: []const u8,
    event_id: []const u8,

    fn holds(h: HasReceipt, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        const receipt = r.receipts.get(h.user_id) orelse return false;
        return std.mem.eql(u8, receipt.event_id, h.event_id);
    }
};

/// The room list names `room_id` `name`.
const IsNamed = struct {
    room_id: []const u8,
    name: []const u8,

    fn holds(h: IsNamed, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        try c.load(r);
        var buffer: [256]u8 = undefined;
        var w: Io.Writer = .fixed(&buffer);
        try r.writeDisplayName(&w);
        return std.mem.eql(u8, w.buffered(), h.name);
    }
};

/// `m.direct` names `room_id` under `user_id`.
const IsDirect = struct {
    user_id: []const u8,
    room_id: []const u8,

    fn holds(h: IsDirect, c: *Client) !bool {
        const content = c.account_data.get("m.direct") orelse return false;
        var parsed = std.json.parseFromSlice(std.json.Value, c.gpa, content, .{}) catch return false;
        defer parsed.deinit();
        const list = parsed.value.object.get(h.user_id) orelse return false;
        for (list.array.items) |id| {
            if (std.mem.eql(u8, id.string, h.room_id)) return true;
        }
        return false;
    }
};

const HasLevel = struct {
    room_id: []const u8,
    user_id: []const u8,
    level: i64,

    fn holds(h: HasLevel, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        const levels = try c.getPowerLevels(r);
        return levels.getUserLevel(h.user_id) == h.level;
    }
};

const HasMemberProfile = struct {
    room_id: []const u8,
    user_id: []const u8,
    display_name: []const u8,
    avatar_url: []const u8,

    fn holds(h: HasMemberProfile, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        try c.load(r);
        const m = r.members.get(h.user_id) orelse return false;
        return eql(m.display_name, h.display_name) and eql(m.avatar_url, h.avatar_url);
    }
};

const HasOwnProfile = struct {
    display_name: []const u8,
    avatar_url: []const u8,

    fn holds(h: HasOwnProfile, c: *Client) !bool {
        return eql(c.profile.profile.display_name, h.display_name) and eql(c.profile.profile.avatar_url, h.avatar_url);
    }
};

const HasAccountData = struct {
    event_type: []const u8,
    content: []const u8,

    fn holds(h: HasAccountData, c: *Client) !bool {
        return eql(c.account_data.get(h.event_type), h.content);
    }
};

const HasPushRule = struct {
    kind: matrix.push.Ruleset.Kind,
    rule_id: []const u8,
    is_enabled: bool,

    fn holds(h: HasPushRule, c: *Client) !bool {
        const rules = try c.pushRules();
        const rule = rules.find(h.kind, h.rule_id) orelse return false;
        return rule.is_enabled == h.is_enabled;
    }
};

const NoPushRule = struct {
    kind: matrix.push.Ruleset.Kind,
    rule_id: []const u8,

    fn holds(h: NoPushRule, c: *Client) !bool {
        const rules = try c.pushRules();
        return rules.find(h.kind, h.rule_id) == null;
    }
};

/// The newest verification of `c` is one that `user_id` asked for.
const HasRequest = struct {
    user_id: []const u8,

    fn holds(h: HasRequest, c: *Client) !bool {
        const list = c.verifications();
        if (list.len == 0) return false;
        const v = list[list.len - 1];
        return !v.we_requested and v.state == .requested and std.mem.eql(u8, v.other_user, h.user_id);
    }
};

const InState = struct {
    v: *const Verification,
    state: Verification.State,

    fn holds(h: InState, c: *Client) !bool {
        _ = c;
        if (h.v.state == .cancelled) return error.Cancelled;
        return h.v.state == h.state;
    }
};

const TrustsUser = struct {
    user_id: []const u8,
    trust: UserTrust,

    fn holds(h: TrustsUser, c: *Client) !bool {
        return try c.userTrust(h.user_id) == h.trust;
    }
};

/// Holds once the client's latest sync names `user_id` as one whose trust
/// changed.
const NamesTrustChange = struct {
    user_id: []const u8,

    fn holds(h: NamesTrustChange, c: *Client) !bool {
        for (c.changes.identities) |i| {
            if (i.kind == .trust_changed and eql(i.user_id, h.user_id)) return true;
        }
        return false;
    }
};

/// Holds once the message `body` came back from the server and decrypted.
const HasEcho = struct {
    room_id: []const u8,
    body: []const u8,

    fn holds(h: HasEcho, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        const e = r.timeline.get(findBody(r, h.body) orelse return false);
        return e.send_state == .remote and e.encryption == .decrypted;
    }
};

const TrustsDevice = struct {
    user_id: []const u8,
    device_id: []const u8,
    trust: DeviceTrust,

    fn holds(h: TrustsDevice, c: *Client) !bool {
        return try c.deviceTrust(h.user_id, h.device_id) == h.trust;
    }
};

fn eql(a: ?[]const u8, b: []const u8) bool {
    return if (a) |s| std.mem.eql(u8, s, b) else false;
}

fn findEvent(r: *const Room, event_id: []const u8) ?usize {
    var i = r.timeline.len();
    while (i > 0) {
        i -= 1;
        if (std.mem.eql(u8, r.timeline.get(i).id, event_id)) return i;
    }
    return null;
}

/// The newest message whose body is `body`.
fn findBody(r: *const Room, body: []const u8) ?usize {
    var i = r.timeline.len();
    var buffer: [4096]u8 = undefined;
    while (i > 0) {
        i -= 1;
        const e = r.timeline.get(i);
        if (!std.mem.eql(u8, e.type, "m.room.message")) continue;
        var fba: std.heap.FixedBufferAllocator = .init(&buffer);
        const found = matrix.json.findString(e.content, &.{"body"}, fba.allocator()) catch continue;
        if (eql(found, body)) return i;
    }
    return null;
}

fn countEvent(r: *const Room, event_id: []const u8) usize {
    var n: usize = 0;
    for (0..r.timeline.len()) |i| {
        if (std.mem.eql(u8, r.timeline.get(i).id, event_id)) n += 1;
    }
    return n;
}

/// Makes a room of `a`'s with `b` joined, and returns its id.
fn roomWith(d: *Driver, a: *Client, b: *Client, options: Client.CreateOptions) ![]const u8 {
    const r = try a.createRoom(options);
    const room_id = try d.dupe(r.id);
    const other = b.user_id.?;
    try d.syncUntil(b, HasRoom{ .room_id = room_id, .membership = .invite });
    _ = try b.join(room_id, .{});
    try d.syncUntil(a, HasMember{ .room_id = room_id, .user_id = other, .membership = .join });
    try d.syncUntil(b, HasRoom{ .room_id = room_id, .membership = .join });
    return room_id;
}

// The parts.

fn session(d: *Driver) !void {
    try d.step("discovery takes the server's address");
    const path = try d.storePath("session");
    const c = try d.newClient(.{ .store_path = path, .pickle_key = "session" });
    try c.discover(d.url);
    try d.want(eql(c.homeserver, d.url), "the homeserver {s}, not {?s}", .{ d.url, c.homeserver });

    try d.step("its name alone is asked over https, which Synapse on plain HTTP does not speak, and fails within the timeout");
    {
        const bare = try d.newClient(.{ .request_timeout_ms = 2_000 });
        const name = std.mem.cutPrefix(u8, d.url, "http://") orelse d.url;
        const start = Io.Clock.awake.now(d.io).toMilliseconds();
        const result = bare.discover(name);
        const elapsed = Io.Clock.awake.now(d.io).toMilliseconds() - start;
        // Synapse waits for the end of a request line, unless a byte of
        // the handshake ends one, and then it answers 400, which is no TLS.
        if (result) |_| {
            try d.want(false, "a failure, and it succeeded", .{});
        } else |err| switch (err) {
            error.Timeout => try d.want(std.mem.find(u8, bare.diagnostics.getMessage(), "TLS handshake") != null, "the diagnostics to name the TLS handshake, not \"{s}\"", .{bare.diagnostics.getMessage()}),
            error.TlsInitializationFailed => {},
            else => try d.want(false, "error.Timeout or a failed handshake, not {t}", .{err}),
        }
        try d.want(elapsed < 10_000, "an answer within 10 s, not after {d} ms", .{elapsed});
    }

    try d.step("a wrong password is refused with M_FORBIDDEN");
    try d.wantError(error.Forbidden, c.login(.{ .user = d.alice, .password = "not the password" }));
    try d.want(std.mem.eql(u8, c.diagnostics.getErrcode(), "M_FORBIDDEN"), "M_FORBIDDEN, not {s}", .{c.diagnostics.getErrcode()});

    try d.step("logging in, and whoami names the user and the device");
    try c.login(.{ .user = d.alice, .password = d.password });
    try d.want(eql(c.user_id, d.alice), "the user {s}, not {?s}", .{ d.alice, c.user_id });
    const me = try c.whoami();
    try d.want(std.mem.eql(u8, me.user_id, d.alice), "whoami to name {s}, not {s}", .{ d.alice, me.user_id });
    try d.want(eql(me.device_id, c.device_id.?), "whoami to name the device {s}", .{c.device_id.?});
    const device_id = try d.dupe(c.device_id.?);

    try d.step("the first sync");
    const first = try c.sync(.{});
    try d.want(first.is_initial, "the first sync to say so", .{});

    try d.step("a later sync with nothing new changes nothing");
    const later = try c.sync(.{});
    try d.want(!later.is_initial and later.rooms.items.len == 0, "no change, not {d} rooms", .{later.rooms.items.len});

    try d.step("the store opened again keeps the session, the device's keys and the sync token");
    const keys = c.identityKeys().?;
    const curve = try d.dupe(keys.curve25519);
    d.closeDevices();
    const again = try d.newClient(.{ .store_path = path, .pickle_key = "session" });
    try d.want(again.isLoggedIn() and eql(again.user_id, d.alice) and eql(again.device_id, device_id), "the session of {s} on {s}", .{ d.alice, device_id });
    try d.want(std.mem.eql(u8, again.identityKeys().?.curve25519, curve), "the same identity key", .{});
    const resumed = try again.sync(.{});
    try d.want(!resumed.is_initial, "an incremental sync", .{});
    _ = try again.whoami();

    try d.step("logging out ends the session on the server");
    const token = try d.dupe(again.access_token.?);
    try again.logout();
    try d.want(!again.isLoggedIn(), "no session after logout", .{});
    const old = try d.newClient(.{ .homeserver = d.url });
    try old.setSession(d.alice, device_id, token);
    try d.wantError(error.Unauthorized, old.whoami());
    try d.want(std.mem.eql(u8, old.diagnostics.getErrcode(), "M_UNKNOWN_TOKEN"), "M_UNKNOWN_TOKEN, not {s}", .{old.diagnostics.getErrcode()});
}

fn rooms(d: *Driver) !void {
    const a = try d.device(d.alice, .{});
    const b = try d.device(d.bob, .{});

    try d.step("alice makes a room in the clear and invites bob, who sees the invite and its name");
    const room = try a.createRoom(.{ .name = "sdk plain", .topic = "a room in the clear", .invite = &.{d.bob}, .is_encrypted = false });
    const room_id = try d.dupe(room.id);
    try d.syncUntil(b, HasRoom{ .room_id = room_id, .membership = .invite });
    try d.want(eql(b.getRoom(room_id).?.name, "sdk plain"), "the invite to carry the name", .{});

    try d.step("bob joins, and alice sees him join");
    _ = try b.join(room_id, .{});
    try d.syncUntil(a, HasMember{ .room_id = room_id, .user_id = d.bob, .membership = .join });
    try d.syncUntil(b, HasRoom{ .room_id = room_id, .membership = .join });
    const br = b.getRoom(room_id).?;
    try d.want(eql(br.topic, "a room in the clear"), "bob to see the topic", .{});

    try d.step("a message reaches bob, and its echo replaces alice's local one");
    const sent = try d.dupe(try a.sendText(room, "hello from alice", .{}));
    try d.syncUntil(b, HasEvent{ .room_id = room_id, .event_id = sent });
    try d.syncUntil(a, HasEvent{ .room_id = room_id, .event_id = sent });
    try d.want(countEvent(room, sent) == 1, "one copy of the message in alice's timeline, not {d}", .{countEvent(room, sent)});

    try d.step("bob's reaction reaches alice");
    const reaction = try d.dupe(try b.react(br, sent, "👍"));
    try d.syncUntil(a, HasEvent{ .room_id = room_id, .event_id = reaction });
    const entry = room.timeline.get(findEvent(room, reaction).?);
    try d.want(entry.relation.kind == .annotation and std.mem.eql(u8, entry.relation.event_id, sent), "an annotation of {s}", .{sent});

    try d.step("alice redacts her message, and bob sees it redacted");
    _ = try a.redact(room, sent, "a test");
    try d.syncUntil(b, IsRedacted{ .room_id = room_id, .event_id = sent });

    try d.step("alice sees bob typing, and then stop");
    try b.setTyping(br, true);
    try d.syncUntil(a, IsTyping{ .room_id = room_id, .user_id = d.bob, .is_typing = true });
    try b.setTyping(br, false);
    try d.syncUntil(a, IsTyping{ .room_id = room_id, .user_id = d.bob, .is_typing = false });

    try d.step("bob's read receipt reaches alice");
    const read = try d.dupe(try a.sendText(room, "read me", .{}));
    try d.syncUntil(b, HasEvent{ .room_id = room_id, .event_id = read });
    try b.sendReadReceipt(br, read);
    try d.syncUntil(a, HasReceipt{ .room_id = room_id, .user_id = d.bob, .event_id = read });

    try d.step("a device whose sync brings five events pages back to the room's start");
    const count = 30;
    var last: []const u8 = "";
    for (0..count) |i| last = try d.dupe(try a.sendText(room, try d.print("page {d}", .{i}), .{}));
    try d.syncUntil(b, HasEvent{ .room_id = room_id, .event_id = last });
    const pager = try d.device(d.bob, .{ .timeline_limit = 5 });
    const pr = pager.getRoom(room_id).?;
    try d.want(pr.timeline.len() <= 5, "a timeline of 5 events at most, not {d}", .{pr.timeline.len()});
    var pages: usize = 0;
    while (true) : (pages += 1) {
        const page = try pager.paginateBack(pr, 20);
        if (page.is_start) break;
        try d.want(pages < 20, "the room's start within 20 pages", .{});
    }
    try d.want(std.mem.eql(u8, pr.timeline.get(0).type, "m.room.create"), "the timeline to start at m.room.create, not {s}", .{pr.timeline.get(0).type});
    var next: usize = 0;
    var buffer: [256]u8 = undefined;
    for (0..pr.timeline.len()) |i| {
        if (next < count and findBody(pr, try std.fmt.bufPrint(&buffer, "page {d}", .{next})) == i) next += 1;
    }
    try d.want(next == count, "the {d} messages in order, and found {d}", .{ count, next });

    try d.step("a direct chat lands in m.direct for both");
    const chat = try a.createRoom(.{ .preset = .trusted_private_chat, .invite = &.{d.bob}, .is_direct = true, .is_encrypted = false });
    const chat_id = try d.dupe(chat.id);
    try d.syncUntil(a, IsDirect{ .user_id = d.bob, .room_id = chat_id });
    try d.syncUntil(b, HasRoom{ .room_id = chat_id, .membership = .invite });
    _ = try b.join(chat_id, .{});
    try d.syncUntil(b, IsDirect{ .user_id = d.alice, .room_id = chat_id });

    try d.step("the direct chat, which has no name, takes the other user's from Synapse's heroes");
    // The join files bob's membership at once, so only the name tells
    // that a sync brought the summary.
    for ([_]struct { *Client, []const u8 }{ .{ a, d.bob }, .{ b, d.alice } }) |pair| {
        const c, const other = pair;
        // Synapse names a user by their localpart until they set a name.
        const localpart = other[1..std.mem.findScalar(u8, other, ':').?];
        try d.syncUntil(c, IsNamed{ .room_id = chat_id, .name = localpart });
    }

    try d.step("a sync after sixty messages is limited, and paging back fills the gap");
    try gapAndFill(d, a, b, room_id, .none);

    try d.step("the errors Synapse answers read as the fake's");
    try d.wantError(error.NotFound, b.join(try d.print("#sdk-nowhere-{d}:localhost", .{d.store_count}), .{}));
    const closed = try a.createRoom(.{ .name = "sdk closed", .is_encrypted = false });
    const closed_id = try d.dupe(closed.id);
    try d.wantError(error.Forbidden, b.join(closed_id, .{}));
    try d.wantError(error.BadRequest, a.invite(closed, "nobody", null));
    try d.want(std.mem.eql(u8, a.diagnostics.getErrcode(), "M_INVALID_PARAM"), "M_INVALID_PARAM, not {s}", .{a.diagnostics.getErrcode()});
    // A user of the server's that it does not know is invited all the
    // same, which matrix-fake does too.
    try a.invite(closed, try d.print("@sdk-nobody-{d}:localhost", .{d.store_count}), null);
    try d.wantError(error.Forbidden, a.invite(room, d.bob, null));
    try d.wantError(error.UnsupportedRoomVersion, a.createRoom(.{ .room_version = "99" }));
    const alias = try d.print("sdk-square-{d}-{d}", .{ d.store_count, Io.Clock.real.now(d.io).toMilliseconds() });
    _ = try a.createRoom(.{ .preset = .public_chat, .alias_name = alias });
    try d.wantError(error.RoomInUse, a.createRoom(.{ .preset = .public_chat, .alias_name = alias }));
    try d.wantError(error.NotFound, a.fetchProfile(try d.print("@sdk-nobody-{d}:localhost", .{d.store_count})));
    try d.wantError(error.BadRequest, b.forget(br));

    try d.step("bob leaves, and alice sees him go");
    try b.leave(br, null);
    try d.syncUntil(a, HasMember{ .room_id = room_id, .user_id = d.bob, .membership = .leave });
    try d.syncUntil(b, HasRoom{ .room_id = room_id, .membership = .leave });

    try d.step("bob forgets the room, and no sync brings it back");
    try b.forget(b.getRoom(room_id).?);
    try d.want(b.getRoom(room_id) == null, "no room after forgetting it", .{});
    _ = try a.sendText(room, "after bob forgot", .{});
    _ = try b.sync(.{ .timeout_ms = poll_ms });
    try d.want(b.getRoom(room_id) == null, "no room after a sync", .{});
}

/// Sends sixty messages from `a` to `room_id` while `b` does not sync, so
/// that `b`'s next sync is limited, and checks that `b` pages back over
/// the gap to each of them, in order, each come as `expected` says.
fn gapAndFill(d: *Driver, a: *Client, b: *Client, room_id: []const u8, expected: Timeline.Encryption) !void {
    const count = 60;
    const ar = a.getRoom(room_id).?;
    var last: []const u8 = "";
    for (0..count) |i| last = try d.dupe(try a.sendText(ar, try d.print("gap {d}", .{i}), .{}));
    const changes = try b.sync(.{});
    const br = b.getRoom(room_id).?;
    var is_reset = false;
    for (changes.rooms.items) |change| {
        if (change.room == br) is_reset = change.what.timeline_reset;
    }
    try d.want(is_reset, "the sync to reset the timeline over the gap", .{});
    var pages: usize = 0;
    while (findBody(br, "gap 0") == null) : (pages += 1) {
        try d.want(pages < 10, "the first message within 10 pages", .{});
        const page = try b.paginateBack(br, 20);
        if (page.is_start) break;
    }
    var buffer: [32]u8 = undefined;
    var previous: usize = 0;
    for (0..count) |i| {
        const at = findBody(br, try std.fmt.bufPrint(&buffer, "gap {d}", .{i})) orelse return d.want(false, "the message gap {d}", .{i});
        try d.want(i == 0 or at > previous, "gap {d} after gap {d}", .{ i, i -| 1 });
        const e = br.timeline.get(at);
        try d.want(e.encryption == expected, "gap {d} {t}, not {t}", .{ i, expected, e.encryption });
        previous = at;
    }
    try d.want(countEvent(br, last) == 1, "one copy of the newest message", .{});
}

fn roomInformation(d: *Driver) !void {
    const a = try d.device(d.alice, .{});
    const b = try d.device(d.bob, .{});

    try d.step("an invite names who sent it");
    const room = try a.createRoom(.{ .name = "sdk levels", .invite = &.{d.bob}, .is_encrypted = false });
    const room_id = try d.dupe(room.id);
    try d.syncUntil(b, HasRoom{ .room_id = room_id, .membership = .invite });
    const br = b.getRoom(room_id).?;
    try d.want(eql(b.getInviter(br), d.alice), "alice as the inviter, not {?s}", .{b.getInviter(br)});

    // Synapse makes rooms of version 12, whose creator outranks every
    // level and is named in no `users`.
    try d.step("the power levels Synapse sets make alice the creator above every level and bob 0, with their rights");
    _ = try b.join(room_id, .{});
    try d.syncUntil(a, HasMember{ .room_id = room_id, .user_id = d.bob, .membership = .join });
    try d.syncUntil(b, HasRoom{ .room_id = room_id, .membership = .join });
    for ([_]*Client{ a, b }) |c| {
        const levels = try c.getPowerLevels(c.getRoom(room_id).?);
        try d.want(levels.isCreator(d.alice) and levels.getUserLevel(d.alice) == matrix.room.PowerLevels.infinite and levels.getUserLevel(d.bob) == 0, "alice the creator and bob at 0, not {d} and {d}", .{ levels.getUserLevel(d.alice), levels.getUserLevel(d.bob) });
        try d.want(levels.allows(d.alice, .{ .kick = d.bob }) and !levels.allows(d.bob, .{ .kick = d.alice }), "alice to kick bob and not bob alice", .{});
        try d.want(levels.allows(d.bob, .{ .send_message = "m.room.message" }) and !levels.allows(d.bob, .{ .send_state = "m.room.name" }), "bob to send messages and not to name the room", .{});
    }

    try d.step("a change of power levels reaches bob, with the rights it gives");
    const content = try d.print(
        \\{{"users":{{"{s}":50}},"users_default":0,"events_default":0,"state_default":50,"ban":50,"kick":50,"redact":50,"invite":0,"events":{{"m.room.name":50,"m.room.power_levels":100}}}}
    , .{d.bob});
    try d.request(a, .PUT, &.{ "rooms", room_id, "state", "m.room.power_levels", "" }, content);
    try d.syncUntil(b, HasLevel{ .room_id = room_id, .user_id = d.bob, .level = 50 });
    const levels = try b.getPowerLevels(br);
    try d.want(levels.allows(d.bob, .{ .send_state = "m.room.name" }) and !levels.allows(d.bob, .{ .send_state = "m.room.power_levels" }), "bob to name the room and not to change the levels", .{});

    try d.step("alice's state event reads back at once and reaches bob, under a key of any text");
    const pack = "{\"pack\":{\"display_name\":\"Cats\"}}";
    const pack_type = "org.example.pack";
    const ar = a.getRoom(room_id).?;
    try d.want(try a.fetchState(ar, pack_type, "") == null, "no pack before the first", .{});
    for ([_][]const u8{ "", "big cats/50%?" }) |state_key| {
        const sent = try d.dupe(try a.sendState(ar, pack_type, state_key, pack));
        const held = try a.fetchState(ar, pack_type, state_key);
        try d.want(eql(held, pack), "{s} under '{s}', not {?s}", .{ pack, state_key, held });
        try d.syncUntil(b, HasEvent{ .room_id = room_id, .event_id = sent });
        try d.want(newestState(br, pack_type, state_key) != null, "bob to have the state under '{s}'", .{state_key});
    }

    try d.step("global account data reads back at once and comes with the next sync");
    try d.want(try a.fetchAccountData("org.example.packs") == null, "no account data before the first", .{});
    try a.setAccountData("org.example.packs", pack);
    const data = try a.fetchAccountData("org.example.packs");
    try d.want(eql(data, pack), "{s}, not {?s}", .{ pack, data });
    try d.syncUntil(a, HasAccountData{ .event_type = "org.example.packs", .content = pack });

    try d.step("alice changes her display name and avatar, and both clients see it");
    var png: Io.Writer.Allocating = .init(d.arena.allocator());
    try writePng(&png.writer, 32, 32);
    var reader: Io.Reader = .fixed(png.written());
    const avatar = try d.dupe(try a.upload(&reader, png.written().len, .{ .content_type = "image/png", .filename = "avatar.png" }));
    try d.request(a, .PUT, &.{ "profile", d.alice, "displayname" }, "{\"displayname\":\"Alice of Synapse\"}");
    try d.request(a, .PUT, &.{ "profile", d.alice, "avatar_url" }, try d.print("{{\"avatar_url\":\"{s}\"}}", .{avatar}));
    try d.syncUntil(b, HasMemberProfile{ .room_id = room_id, .user_id = d.alice, .display_name = "Alice of Synapse", .avatar_url = avatar });
    try d.syncUntil(a, HasOwnProfile{ .display_name = "Alice of Synapse", .avatar_url = avatar });
    const profile = try b.fetchProfile(d.alice);
    try d.want(eql(profile.display_name, "Alice of Synapse") and eql(profile.avatar_url, avatar), "the profile call to give the new name and avatar", .{});

    try d.step("the member event of the change carries the content before it");
    const i = newestState(br, "m.room.member", d.alice) orelse return error.NoMemberEvent;
    const raw = br.timeline.get(i).raw;
    var parsed = try std.json.parseFromSlice(std.json.Value, d.gpa, raw, .{});
    defer parsed.deinit();
    const unsigned = parsed.value.object.get("unsigned") orelse return d.want(false, "unsigned in {s}", .{raw});
    const prev = unsigned.object.get("prev_content") orelse return d.want(false, "unsigned.prev_content in {s}", .{raw});
    try d.want(std.mem.eql(u8, prev.object.get("membership").?.string, "join"), "a prev_content with membership join in {s}", .{raw});

    // Carol is a user no one registered, whom Synapse bans all the same.
    try d.step("bob, below the kick and ban levels, is refused both; alice bans carol, lifts it, and kicks bob");
    const lowered = try d.print(
        \\{{"users":{{"{s}":10}},"users_default":0,"events_default":0,"state_default":50,"ban":50,"kick":50,"redact":50,"invite":0}}
    , .{d.bob});
    try d.request(a, .PUT, &.{ "rooms", room_id, "state", "m.room.power_levels", "" }, lowered);
    try d.syncUntil(b, HasLevel{ .room_id = room_id, .user_id = d.bob, .level = 10 });
    const carol = try std.mem.replaceOwned(u8, d.arena.allocator(), d.alice, "sdk-alice", "sdk-carol");
    const low = try b.getPowerLevels(br);
    try d.want(!low.allows(d.bob, .{ .ban = carol }) and !low.allows(d.bob, .{ .kick = d.alice }), "bob's levels not to let him ban or kick", .{});
    try d.wantError(error.Forbidden, b.ban(br, carol, null));
    try d.want(eql(b.diagnostics.getErrcode(), "M_FORBIDDEN"), "M_FORBIDDEN, not {s}", .{b.diagnostics.getErrcode()});
    try d.wantError(error.Forbidden, b.kick(br, d.alice, null));
    try d.wantError(error.Forbidden, b.sendState(br, pack_type, "", "{}"));
    try d.want(eql(b.diagnostics.getErrcode(), "M_FORBIDDEN"), "M_FORBIDDEN for a state event below its level, not {s}", .{b.diagnostics.getErrcode()});
    try a.ban(ar, carol, "for the driver");
    try d.syncUntil(b, HasMember{ .room_id = room_id, .user_id = carol, .membership = .ban });
    try d.wantError(error.Forbidden, a.kick(ar, carol, null));
    try d.want(eql(a.diagnostics.getErrcode(), "M_BAD_STATE"), "M_BAD_STATE for a kick of a banned user, not {s}", .{a.diagnostics.getErrcode()});
    try d.wantError(error.Forbidden, b.unban(br, carol, null));
    try a.unban(ar, carol, null);
    try d.syncUntil(b, HasMember{ .room_id = room_id, .user_id = carol, .membership = .leave });
    try d.wantError(error.Forbidden, a.unban(ar, carol, null));
    try d.want(eql(a.diagnostics.getErrcode(), "M_BAD_STATE"), "M_BAD_STATE for an unban of a user not banned, not {s}", .{a.diagnostics.getErrcode()});
    try a.kick(ar, d.bob, "the driver is done");
    try d.syncUntil(b, HasRoom{ .room_id = room_id, .membership = .leave });
    try d.wantError(error.Forbidden, a.kick(ar, d.bob, null));
    try d.want(eql(a.diagnostics.getErrcode(), "M_FORBIDDEN"), "M_FORBIDDEN for a kick of a user not in the room, not {s}", .{a.diagnostics.getErrcode()});
}

fn newestState(r: *const Room, event_type: []const u8, state_key: []const u8) ?usize {
    var i = r.timeline.len();
    while (i > 0) {
        i -= 1;
        const e = r.timeline.get(i);
        if (std.mem.eql(u8, e.type, event_type) and eql(e.state_key, state_key)) return i;
    }
    return null;
}

fn pushRules(d: *Driver) !void {
    const a = try d.device(d.alice, .{});
    const b = try d.device(d.bob, .{});

    try d.step("the rules Synapse sends read as the specification's defaults");
    const rules = try a.pushRules();
    for ([_]struct { matrix.push.Ruleset.Kind, []const u8 }{
        .{ .override, ".m.rule.master" },
        .{ .override, ".m.rule.suppress_notices" },
        .{ .override, ".m.rule.invite_for_me" },
        .{ .override, ".m.rule.member_event" },
        .{ .override, ".m.rule.is_user_mention" },
        .{ .override, ".m.rule.is_room_mention" },
        .{ .override, ".m.rule.tombstone" },
        .{ .override, ".m.rule.reaction" },
        .{ .override, ".m.rule.room.server_acl" },
        .{ .underride, ".m.rule.call" },
        .{ .underride, ".m.rule.encrypted_room_one_to_one" },
        .{ .underride, ".m.rule.room_one_to_one" },
        .{ .underride, ".m.rule.message" },
        .{ .underride, ".m.rule.encrypted" },
    }) |rule| {
        try d.want(rules.find(rule[0], rule[1]) != null, "the {t} rule {s}", .{ rule[0], rule[1] });
    }

    try d.step("the client counts unread messages and mentions as Synapse does");
    const room_id = try roomWith(d, a, b, .{ .name = "sdk push", .invite = &.{d.bob}, .is_encrypted = false });
    const ar = a.getRoom(room_id).?;
    const br = b.getRoom(room_id).?;
    _ = try b.sendText(br, "one", .{});
    _ = try b.sendText(br, "two", .{});
    const mention = try d.dupe(try b.sendEvent(br, "m.room.message", try d.print(
        \\{{"msgtype":"m.text","body":"Alice, look","m.mentions":{{"user_ids":["{s}"]}}}}
    , .{d.alice}), .{}));
    try d.syncUntil(a, HasEvent{ .room_id = room_id, .event_id = mention });
    try d.syncUntil(a, Unread{ .room_id = room_id, .notifications = 3, .highlights = 1 });
    try d.want(ar.push_notification_count == 3 and ar.push_highlight_count == 1, "the client's counts to be 3 and 1, not {d} and {d}", .{ ar.push_notification_count, ar.push_highlight_count });

    try d.step("a read receipt clears both counts");
    try a.sendReadReceipt(ar, mention);
    try d.syncUntil(a, Unread{ .room_id = room_id, .notifications = 0, .highlights = 0 });
    try d.want(ar.push_notification_count == 0 and ar.push_highlight_count == 0, "the client's counts to be 0, not {d} and {d}", .{ ar.push_notification_count, ar.push_highlight_count });

    try d.step("a rule alice adds decides for both, and comes back from Synapse turned off and removed");
    try a.setPushRule(.override, "sdk.quiet",
        \\{"conditions":[{"kind":"event_match","key":"content.body","pattern":"quiet*"}],"actions":[]}
    , .{});
    try d.syncUntil(a, HasPushRule{ .kind = .override, .rule_id = "sdk.quiet", .is_enabled = true });
    const quiet = try d.dupe(try b.sendText(br, "quiet please", .{}));
    try d.syncUntil(a, HasEvent{ .room_id = room_id, .event_id = quiet });
    const actions = try a.pushActions(ar, findEvent(ar, quiet).?);
    try d.want(!actions.notify and ar.notification_count == 0 and ar.push_notification_count == 0, "no notification from the quiet message", .{});
    try a.setPushRuleEnabled(.override, "sdk.quiet", false);
    try d.syncUntil(a, HasPushRule{ .kind = .override, .rule_id = "sdk.quiet", .is_enabled = false });
    try a.deletePushRule(.override, "sdk.quiet");
    try d.syncUntil(a, NoPushRule{ .kind = .override, .rule_id = "sdk.quiet" });
}

const Unread = struct {
    room_id: []const u8,
    notifications: u32,
    highlights: u32,

    fn holds(h: Unread, c: *Client) !bool {
        const r = c.getRoom(h.room_id) orelse return false;
        return r.notification_count == h.notifications and r.highlight_count == h.highlights;
    }
};

fn encryption(d: *Driver) !void {
    const a1 = try d.device(d.alice, .{});
    const bob_store = try d.storePath("bob");
    const b = try d.device(d.bob, .{ .store_path = bob_store });

    try d.step("alice makes an encrypted room, and bob joins it");
    const room_id = try roomWith(d, a1, b, .{ .name = "sdk vault", .invite = &.{d.bob}, .is_encrypted = true });
    const ar = a1.getRoom(room_id).?;
    const br = b.getRoom(room_id).?;
    try d.want(ar.isEncrypted() and br.isEncrypted(), "the room encrypted for both", .{});

    try d.step("Olm and Megolm between two users: bob reads alice's message");
    const first = try d.dupe(try a1.sendText(ar, "secret from alice", .{}));
    try d.syncUntil(b, HasBody{ .room_id = room_id, .body = "secret from alice", .encryption = .decrypted });
    // Its ciphertext, which a step below sends again.
    const replayed = try encryptedContent(d, br.timeline.get(findEvent(br, first).?).raw);

    try d.step("and alice reads bob's");
    _ = try b.sendText(br, "secret from bob", .{});
    try d.syncUntil(a1, HasBody{ .room_id = room_id, .body = "secret from bob", .encryption = .decrypted });

    try d.step("a second device of alice reads what both users send after it came");
    const a2 = try d.device(d.alice, .{});
    _ = try a1.sync(.{});
    _ = try b.sync(.{});
    _ = try a1.sendText(ar, "to both of alice's devices", .{});
    try d.syncUntil(a2, HasBody{ .room_id = room_id, .body = "to both of alice's devices", .encryption = .decrypted });
    _ = try b.sendText(br, "bob to the new device", .{});
    try d.syncUntil(a2, HasBody{ .room_id = room_id, .body = "bob to the new device", .encryption = .decrypted });

    try d.step("between two devices of one user: the first reads the second's");
    _ = try a2.sendText(a2.getRoom(room_id).?, "from alice's second device", .{});
    try d.syncUntil(a1, HasBody{ .room_id = room_id, .body = "from alice's second device", .encryption = .decrypted });
    try d.syncUntil(b, HasBody{ .room_id = room_id, .body = "from alice's second device", .encryption = .decrypted });

    try d.step("an encrypted sync after sixty messages is limited, and what paging back brings decrypts");
    try gapAndFill(d, a1, b, room_id, .decrypted);

    try d.step("bob's device opened again from its store decrypts what comes next");
    try d.reopen(b, bob_store, d.bob);
    _ = try a1.sendText(ar, "after bob's restart", .{});
    try d.syncUntil(b, HasBody{ .room_id = room_id, .body = "after bob's restart", .encryption = .decrypted });
    _ = try b.sendText(b.getRoom(room_id).?, "bob after his restart", .{});
    try d.syncUntil(a1, HasBody{ .room_id = room_id, .body = "bob after his restart", .encryption = .decrypted });

    try d.step("the first message sent again is refused as a replay, after bob's restart");
    var buffer: [64]u8 = undefined;
    try d.request(a1, .PUT, &.{ "rooms", room_id, "send", "m.room.encrypted", a1.newTransactionId(&buffer) }, replayed);
    const replay = try d.dupe((try a1.bodyString("event_id")).?);
    try d.syncUntil(b, HasEvent{ .room_id = room_id, .event_id = replay });
    const bv = b.getRoom(room_id).?;
    const entry = bv.timeline.get(findEvent(bv, replay).?);
    try d.want(entry.encryption == .failed and entry.failure == .replayed, "a replay, not {t} and {t}", .{ entry.encryption, entry.failure });

    try d.step("a message alice deletes reads as deleted, not as one that failed to decrypt, live, on a new device and after a restart");
    const gone = try d.dupe(try a1.sendText(ar, "a secret to delete", .{}));
    try d.syncUntil(b, HasBody{ .room_id = room_id, .body = "a secret to delete", .encryption = .decrypted });
    _ = try a1.redact(ar, gone, null);
    try d.syncUntil(b, IsRedacted{ .room_id = room_id, .event_id = gone });
    try wantEmptied(d, b, room_id, gone);
    // Synapse sends the new device the message already redacted.
    try wantEmptied(d, try d.device(d.bob, .{}), room_id, gone);
    try d.reopen(b, bob_store, d.bob);
    _ = try b.paginateBack(b.getRoom(room_id).?, 5);
    try wantEmptied(d, b, room_id, gone);
}

/// Wants the event `event_id` of `room_id` that `c` holds to read as an
/// encrypted message a redaction emptied: redacted, with nothing to
/// decrypt and no failure.
fn wantEmptied(d: *Driver, c: *Client, room_id: []const u8, event_id: []const u8) !void {
    const r = c.getRoom(room_id).?;
    const i = findEvent(r, event_id) orelse return d.want(false, "the event {s} in the timeline", .{event_id});
    const entry = r.timeline.get(i);
    try d.want(entry.is_redacted and entry.encryption == .none and entry.failure == .none, "redacted with nothing to decrypt, not {t} and {t}", .{ entry.encryption, entry.failure });
}

/// The content of the encrypted event `raw`, as JSON.
fn encryptedContent(d: *Driver, raw: []const u8) ![]const u8 {
    var parsed = try std.json.parseFromSlice(std.json.Value, d.gpa, raw, .{});
    defer parsed.deinit();
    return std.json.Stringify.valueAlloc(d.arena.allocator(), parsed.value.object.get("content").?, .{});
}

/// The newest flow `c` knows.
fn newest(c: *Client) *Verification {
    const list = c.verifications();
    return list[list.len - 1];
}

/// Syncs `c` and each of `others` in turn until `condition.holds(c)`.
fn syncUntilWith(d: *Driver, c: *Client, others: []const *Client, condition: anytype) !void {
    const deadline = Io.Clock.awake.now(d.io).toMilliseconds() + wait_ms;
    while (!try condition.holds(c)) {
        if (Io.Clock.awake.now(d.io).toMilliseconds() >= deadline) {
            d.out.print("      waited {d} s for {any}\n", .{ wait_ms / 1000, condition }) catch {};
            return error.Timeout;
        }
        for (others) |other| _ = try other.sync(.{});
        _ = try c.sync(.{ .timeout_ms = poll_ms / 4 });
    }
}

const BothIn = struct {
    x: *const Verification,
    y: *const Verification,
    state: Verification.State,

    fn holds(h: BothIn, c: *Client) !bool {
        _ = c;
        for ([_]*const Verification{ h.x, h.y }) |v| {
            if (v.state == .cancelled) {
                std.log.err("verification {s} cancelled: {?t}", .{ v.flow_id, v.cancel_code });
                return error.Cancelled;
            }
        }
        return h.x.state == h.state and h.y.state == h.state;
    }
};

/// Walks a flow that `x`, a device of `x_user`, asked `y` for, from `y`'s
/// ready to both sides' done, as the people behind both would, and checks
/// that both show the same emoji.
fn walk(d: *Driver, x: *Client, vx: *Verification, y: *Client, x_user: []const u8) !void {
    try d.syncUntil(y, HasRequest{ .user_id = x_user });
    const vy = newest(y);
    try y.acceptVerification(vy);
    try d.syncUntil(x, InState{ .v = vx, .state = .ready });
    try x.startSas(vx);
    try syncUntilWith(d, x, &.{y}, BothIn{ .x = vx, .y = vy, .state = .keys_exchanged });
    try d.want(std.meta.eql(vx.emojiIndices().?, vy.emojiIndices().?), "the same emoji on both sides", .{});
    try x.confirmSas(vx);
    try y.confirmSas(vy);
    try syncUntilWith(d, x, &.{y}, BothIn{ .x = vx, .y = vy, .state = .done });
}

const passphrase = "a passphrase for sdk synapse";

fn trustPart(d: *Driver) !void {
    const a1 = try d.device(d.alice, .{});

    try d.step("this device reads as unverified before its user has cross-signing keys");
    try d.want(try a1.deviceTrust(d.alice, a1.device_id.?) == .unverified, "a1 unverified, not {t}", .{try a1.deviceTrust(d.alice, a1.device_id.?)});

    try d.step("the first cross-signing keys go up, as Synapse takes them without a password, and this device is verified after");
    try a1.bootstrapCrossSigning(.{});
    try d.want(try a1.userTrust(d.alice) == .verified, "alice's own identity verified", .{});
    try d.want(try a1.deviceTrust(d.alice, a1.device_id.?) == .verified, "a1 verified, not {t}", .{try a1.deviceTrust(d.alice, a1.device_id.?)});

    try d.step("new cross-signing keys need the password that Synapse asks for, and take it");
    try d.wantError(error.Unauthorized, a1.bootstrapCrossSigning(.{}));
    try a1.bootstrapCrossSigning(.{ .password = d.password });
    try d.want(try a1.userTrust(d.alice) == .verified, "alice's own identity verified", .{});

    try d.step("a key backup");
    _ = try d.dupe(try a1.enableBackup());

    try d.step("emoji verification between two devices of alice, which then share the private keys");
    const a2 = try d.device(d.alice, .{});
    _ = try a1.queryKeys(&.{d.alice});
    const v2 = try a2.requestVerification(d.alice, .{});
    try walk(d, a2, v2, a1, d.alice);
    try d.want(try a1.deviceTrust(d.alice, a2.device_id.?) == .verified, "a1 to trust a2", .{});
    try d.want(try a2.deviceTrust(d.alice, a1.device_id.?) == .verified, "a2 to trust a1", .{});
    try syncUntilWith(d, a2, &.{a1}, TrustsUser{ .user_id = d.alice, .trust = .verified });

    try d.step("emoji verification between alice and bob in a room");
    const b = try d.device(d.bob, .{});
    try b.bootstrapCrossSigning(.{});
    const room_id = try roomWith(d, a1, b, .{ .name = "sdk trust", .invite = &.{d.bob}, .is_encrypted = true, .is_direct = true });
    _ = try a1.queryKeys(&.{d.bob});
    try d.want(try a1.userTrust(d.bob) == .unverified, "bob unverified before", .{});
    _ = try a2.queryKeys(&.{d.bob});
    try d.want(try a2.userTrust(d.bob) == .unverified, "bob unverified on a2 before", .{});
    const va = try a1.requestVerification(d.bob, .{ .room = a1.getRoom(room_id).? });
    try walk(d, a1, va, b, d.alice);
    try d.want(try a1.userTrust(d.bob) == .verified, "alice to trust bob, not {t}", .{try a1.userTrust(d.bob)});
    try d.want(try b.userTrust(d.alice) == .verified, "bob to trust alice, not {t}", .{try b.userTrust(d.alice)});
    try d.want(try a1.deviceTrust(d.bob, b.device_id.?) == .verified, "alice to trust bob's device", .{});

    try d.step("alice's other device hears from its syncs alone that she verified bob");
    try d.syncUntil(a2, NamesTrustChange{ .user_id = d.bob });
    try d.want(try a2.userTrust(d.bob) == .verified, "a2 to trust bob, not {t}", .{try a2.userTrust(d.bob)});

    try d.step("a message of this device's own session names the device, which is verified");
    const ar = a1.getRoom(room_id).?;
    _ = try a1.sendText(ar, "from a1's own session", .{});
    try d.syncUntil(a1, HasEcho{ .room_id = room_id, .body = "from a1's own session" });
    const own = ar.timeline.get(findBody(ar, "from a1's own session").?);
    try d.want(eql(own.sender_device orelse "", a1.device_id.?), "a1's message from a1, not {?s}", .{own.sender_device});
    try d.want(try a1.eventTrust(ar, findBody(ar, "from a1's own session").?) == .verified, "a1's message from a verified device", .{});

    try d.step("secret storage with a passphrase, opened by a new device with the recovery key, which is verified and holds every key only after");
    const key = try a1.enableSecretStorage(.{ .passphrase = passphrase });
    const a3 = try d.device(d.alice, .{});
    _ = try a3.queryKeys(&.{d.alice});
    try d.want(try a3.deviceTrust(d.alice, a3.device_id.?) == .unverified, "a3 unverified before, not {t}", .{try a3.deviceTrust(d.alice, a3.device_id.?)});
    try d.wantError(error.WrongRecoveryKey, a3.openSecretStorage(.{ .passphrase = "not the passphrase" }));
    try a3.openSecretStorage(.{ .recovery_key = key.text() });
    try d.want(try a3.userTrust(d.alice) == .verified, "a3 to trust alice's identity", .{});
    try d.want(try a3.deviceTrust(d.alice, a3.device_id.?) == .verified, "a3 verified after, not {t}", .{try a3.deviceTrust(d.alice, a3.device_id.?)});
    const status = try a3.getKeyStatus();
    try d.want(status.has_master and status.has_self_signing and status.has_user_signing and status.has_backup_key and status.is_backing_up, "a3 to hold every key and back up, not {any}", .{status});

    try d.step("and by another with the passphrase, and the first device trusts both");
    const a4 = try d.device(d.alice, .{});
    try a4.openSecretStorage(.{ .passphrase = passphrase });
    try d.want(try a4.userTrust(d.alice) == .verified, "a4 to trust alice's identity", .{});
    _ = try a1.queryKeys(&.{d.alice});
    try d.want(try a1.deviceTrust(d.alice, a3.device_id.?) == .verified, "a1 to trust a3", .{});
    try d.want(try a1.deviceTrust(d.alice, a4.device_id.?) == .verified, "a1 to trust a4", .{});

    try d.step("room keys backed up on one device, which then lacks none in the backup, are restored on a new one, which said the message came before it");
    const br = b.getRoom(room_id).?;
    _ = try b.sendText(br, "before the new device", .{});
    try d.syncUntil(a1, HasBody{ .room_id = room_id, .body = "before the new device", .encryption = .decrypted });
    try a1.uploadBackup();
    try d.want(try a1.countUnbackedKeys() == 0, "no room key of a1 lacking in the backup, not {d}", .{try a1.countUnbackedKeys()});
    const a5 = try d.device(d.alice, .{});
    const a5_room = a5.getRoom(room_id).?;
    const waiting = a5_room.timeline.last().?;
    try d.want(waiting.encryption == .missing_session and waiting.missing == .sent_before_device, "b's message to wait as sent before the new device, not {t}, {t}", .{ waiting.encryption, waiting.missing });
    try a5.openSecretStorage(.{ .recovery_key = key.text() });
    const restored = try a5.restoreBackup();
    try d.want(if (restored.get(a5_room)) |change| change.what.decrypted else false, "the restore to say the room's events decrypted", .{});
    try d.want(try (HasBody{ .room_id = room_id, .body = "before the new device", .encryption = .decrypted }).holds(a5), "the message decrypted after the restore", .{});

    try d.step("the device that restored adds its own room keys to the backup, from which another new device reads its message");
    _ = try a5.sendText(a5.getRoom(room_id).?, "from the restored device", .{});
    // The sync after the message's new room key uploads it.
    _ = try a5.sync(.{ .timeout_ms = 0 });
    const a6 = try d.device(d.alice, .{});
    try a6.openSecretStorage(.{ .recovery_key = key.text() });
    _ = try a6.restoreBackup();
    try d.want(try (HasBody{ .room_id = room_id, .body = "from the restored device", .encryption = .decrypted }).holds(a6), "a5's message decrypted from the backup", .{});

    try d.step("a device that signs out reads as unknown, and so does the message it sent");
    try d.syncUntil(a1, HasBody{ .room_id = room_id, .body = "from the restored device", .encryption = .decrypted });
    _ = try a1.queryKeys(&.{d.alice});
    const a5_device = try d.dupe(a5.device_id.?);
    const room = a1.getRoom(room_id).?;
    const index = findBody(room, "from the restored device").?;
    try d.want(try a1.eventTrust(room, index) == .verified, "a5's message from a verified device, not {?t}", .{try a1.eventTrust(room, index)});
    try a5.logout();
    // Synapse deletes the device and names alice among the users whose
    // devices changed, whose keys a1's sync asks for again.
    try d.syncUntil(a1, NamesTrustChange{ .user_id = d.alice });
    try d.want(try a1.deviceTrust(d.alice, a5_device) == .unknown, "a5 unknown, not {t}", .{try a1.deviceTrust(d.alice, a5_device)});
    try d.want(try a1.eventTrust(room, index) == .unknown, "a5's message from an unknown device, not {?t}", .{try a1.eventTrust(room, index)});

    try d.step("a new device that alice verifies by emoji asks her verified devices for the key of an older message, and reads it once a1 forwards it");
    _ = try b.sendText(br, "before a7", .{});
    try d.syncUntil(a1, HasBody{ .room_id = room_id, .body = "before a7", .encryption = .decrypted });
    const a7 = try d.device(d.alice, .{});
    const before_a7 = a7.getRoom(room_id).?.timeline.last().?;
    try d.want(before_a7.encryption == .missing_session and before_a7.missing == .sent_before_device, "b's message to wait as sent before a7, not {t}, {t}", .{ before_a7.encryption, before_a7.missing });
    _ = try a1.queryKeys(&.{d.alice});
    const v7 = try a7.requestVerification(d.alice, .{});
    try walk(d, a7, v7, a1, d.alice);
    try syncUntilWith(d, a7, &.{a1}, HasBody{ .room_id = room_id, .body = "before a7", .encryption = .decrypted });
}

fn media(d: *Driver) !void {
    const a = try d.device(d.alice, .{});
    const b = try d.device(d.bob, .{});
    const arena = d.arena.allocator();

    try d.step("the media repository's limit is Synapse's");
    const config = try a.mediaConfig();
    try d.want(config.upload_size == 200 * 1024 * 1024, "200 MiB, not {?d}", .{config.upload_size});

    try d.step("an upload, its download by the other user, and the cache's copy after");
    var png: Io.Writer.Allocating = .init(arena);
    try writePng(&png.writer, 320, 240);
    const image = png.written();
    var reader: Io.Reader = .fixed(image);
    const uri = try d.dupe(try a.upload(&reader, image.len, .{ .content_type = "image/png", .filename = "gradient.png" }));
    var got: Io.Writer.Allocating = .init(arena);
    const plain = try b.download(uri, &got.writer);
    try d.want(std.mem.eql(u8, got.written(), image), "the same {d} bytes, not {d}", .{ image.len, got.written().len });
    try d.want(std.mem.eql(u8, plain.content_type, "image/png") and !plain.is_cached, "an image/png from the server, not {s}", .{plain.content_type});
    got.clearRetainingCapacity();
    const cached = try b.download(uri, &got.writer);
    try d.want(cached.is_cached and std.mem.eql(u8, got.written(), image), "the same bytes from the cache", .{});

    try d.step("the thumbnails Synapse makes");
    for ([_]Client.ThumbnailOptions{
        .{ .width = 32, .height = 32, .method = .crop },
        .{ .width = 96, .height = 96, .method = .crop },
        .{ .width = 160, .height = 120, .method = .scale },
    }) |options| {
        got.clearRetainingCapacity();
        const thumbnail = try b.downloadThumbnail(uri, options, &got.writer);
        const bytes = got.written();
        const is_png = std.mem.startsWith(u8, bytes, "\x89PNG");
        const is_jpeg = std.mem.startsWith(u8, bytes, "\xff\xd8");
        try d.want((is_png and std.mem.eql(u8, thumbnail.content_type, "image/png")) or (is_jpeg and std.mem.eql(u8, thumbnail.content_type, "image/jpeg")), "a PNG or JPEG of its type, not {s} of {d} bytes", .{ thumbnail.content_type, bytes.len });
        if (is_png) {
            const width = std.mem.readInt(u32, bytes[16..20], .big);
            const height = std.mem.readInt(u32, bytes[20..24], .big);
            try d.want(width <= 320 and height <= 240 and width >= options.width / 2, "a thumbnail near {d}x{d}, not {d}x{d}", .{ options.width, options.height, width, height });
        }
    }

    try d.step("an encrypted attachment in an encrypted room");
    const vault_id = try roomWith(d, a, b, .{ .name = "sdk media", .invite = &.{d.bob}, .is_encrypted = true });
    try sendAndFetch(d, a, b, vault_id, .{ .kind = .image, .body = "gradient.png", .content_type = "image/png", .reader = undefined, .size = image.len, .width = 320, .height = 240 }, image);

    try d.step("a video of four megabytes, in the clear and encrypted, whose uploads tell how far they went");
    const video = try arena.alloc(u8, 4 * 1024 * 1024);
    d.io.random(video);
    const room_id = try roomWith(d, a, b, .{ .name = "sdk films", .invite = &.{d.bob}, .is_encrypted = false });
    const attachment: Client.Attachment = .{ .kind = .video, .body = "film.mp4", .content_type = "video/mp4", .reader = undefined, .size = video.len, .width = 640, .height = 360, .duration_ms = 10_000 };
    try sendAndFetch(d, a, b, room_id, attachment, video);
    try sendAndFetch(d, a, b, vault_id, attachment, video);
}

/// What an upload told of how far it went, as `Client.sendMediaContext`
/// tells its context.
const Heard = struct {
    calls: usize = 0,
    sent: u64 = 0,
    total: u64 = 0,
    is_rising: bool = true,

    pub fn progress(heard: *Heard, sent: u64, total: u64) void {
        if (heard.calls > 0 and (sent <= heard.sent or total != heard.total)) heard.is_rising = false;
        heard.calls += 1;
        heard.sent = sent;
        heard.total = total;
    }
};

/// Sends `bytes` as `attachment` from `a` to the room `room_id`, read in
/// pieces as a file is, and checks that the upload tells how far it went,
/// and that `b` gets the message and downloads the same bytes.
fn sendAndFetch(d: *Driver, a: *Client, b: *Client, room_id: []const u8, attachment: Client.Attachment, bytes: []const u8) !void {
    const pieces = [_]std.testing.Reader.Call{.{ .buffer = bytes }};
    var no_buffer: [0]u8 = undefined;
    var reader: std.testing.Reader = .init(&no_buffer, &pieces);
    reader.artificial_limit = .limited(64 * 1024);
    var with_reader = attachment;
    with_reader.reader = &reader.interface;
    var heard: Heard = .{};
    const sent = try d.dupe(try a.sendMediaContext(a.getRoom(room_id).?, with_reader, .{}, &heard));
    try d.want(heard.calls >= 2 and heard.is_rising and heard.sent == bytes.len and heard.total == bytes.len, "the upload to tell of more each time, up to {d}, not {d} times up to {d} of {d}{s}", .{ bytes.len, heard.calls, heard.sent, heard.total, if (heard.is_rising) "" else ", not rising" });
    try d.syncUntil(b, HasEvent{ .room_id = room_id, .event_id = sent });
    const br = b.getRoom(room_id).?;
    const i = findEvent(br, sent).?;
    try d.want(br.timeline.get(i).encryption == (if (br.isEncrypted()) Timeline.Encryption.decrypted else .none), "the message to come {s}", .{if (br.isEncrypted()) "decrypted" else "in the clear"});
    var got: Io.Writer.Allocating = .init(d.gpa);
    defer got.deinit();
    const m = try b.downloadEventMedia(br, i, null, &got.writer);
    try d.want(std.mem.eql(u8, got.written(), bytes), "the same {d} bytes, not {d}", .{ bytes.len, got.written().len });
    try d.want(std.mem.eql(u8, m.content_type, attachment.content_type), "the type {s}, not {s}", .{ attachment.content_type, m.content_type });
}

/// Writes a PNG of `width` by `height` pixels of a gradient, its image
/// data stored without compression, as `std.compress.flate.Compress.Raw`
/// writes a zlib stream.
fn writePng(w: *Io.Writer, width: u32, height: u32) !void {
    try w.writeAll("\x89PNG\r\n\x1a\n");
    var ihdr: [13]u8 = undefined;
    std.mem.writeInt(u32, ihdr[0..4], width, .big);
    std.mem.writeInt(u32, ihdr[4..8], height, .big);
    ihdr[8..13].* = .{ 8, 2, 0, 0, 0 };
    try writeChunk(w, "IHDR", &ihdr);
    var data: Io.Writer.Allocating = .init(std.heap.page_allocator);
    defer data.deinit();
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var raw: std.compress.flate.Compress.Raw = try .init(&data.writer, &window, .zlib);
    for (0..height) |y| {
        try raw.writer.writeByte(0);
        for (0..width) |x| {
            try raw.writer.writeAll(&.{ @truncate(x * 255 / width), @truncate(y * 255 / height), 128 });
        }
    }
    try raw.finish();
    try writeChunk(w, "IDAT", data.written());
    try writeChunk(w, "IEND", "");
}

fn writeChunk(w: *Io.Writer, kind: *const [4]u8, data: []const u8) !void {
    try w.writeInt(u32, @intCast(data.len), .big);
    try w.writeAll(kind);
    try w.writeAll(data);
    var crc: std.hash.Crc32 = .init();
    crc.update(kind);
    crc.update(data);
    try w.writeInt(u32, crc.final(), .big);
}
