//! A user's push rules, read from the content of `m.push_rules`, with the
//! server's default rules of the client-server API v1.11 for any it lacks,
//! in the order the specification evaluates them: override, content,
//! room, sender and underride. The first rule that applies decides, and an
//! event that the user sent, or that no rule applies to, does nothing.
//!
//! Every string of the rules is copied into the ruleset's arena, so the
//! ruleset outlives the content it was read from, as `std.json.Parsed`
//! keeps a parse in an arena that `deinit` frees. Each condition's key is
//! read once, into a field the event view holds when the default rules ask
//! for it, or into the steps of a path through the event's JSON.

const Ruleset = @This();

const std = @import("std");
const Allocator = std.mem.Allocator;
const json = @import("../json.zig");
const push = @import("root.zig");
const glob = push.glob;
const Actions = push.Actions;
const Event = push.Event;

arena: std.heap.ArenaAllocator,
override: []const Rule = &.{},
content: []const Rule = &.{},
room: []const Rule = &.{},
sender: []const Rule = &.{},
underride: []const Rule = &.{},
/// For each event type met, the override and underride rules that may
/// apply to it, with the conditions on its type decided, so that an event
/// is checked against only those, and a timeline of thousands of
/// messages pays for the conditions on `type` once.
by_type: [max_types]ByType = undefined,
by_type_len: usize = 0,

/// How many event types `by_type` keeps. An event of a type past them is
/// checked against every rule.
const max_types = 16;

const ByType = struct {
    type: []const u8,
    override: []const Candidate,
    underride: []const Candidate,
};

/// A rule that may apply to events of one type, and its conditions that
/// do not ask for the type.
const Candidate = struct {
    rule: *const Rule,
    conditions: []const Condition,
};

/// The kinds of rule, in the order they are evaluated.
pub const Kind = enum {
    override,
    content,
    room,
    sender,
    underride,

    pub fn parse(text: []const u8) ?Kind {
        return std.meta.stringToEnum(Kind, text);
    }
};

pub const Rule = struct {
    id: []const u8,
    kind: Kind,
    is_enabled: bool = true,
    is_default: bool = false,
    actions: Actions = .{},
    /// What an override or underride rule asks, all of which must hold.
    conditions: []const Condition = &.{},
    /// What a content rule looks for in `content.body`.
    pattern: []const u8 = "",
    /// Whether the pattern of a content rule, or the id of a room or
    /// sender rule, has no `*` or `?`, so that it matches as it is.
    is_literal: bool = true,
    /// Which rule of the specification's deprecated mention rules this
    /// is, which an event that has `m.mentions` turns off.
    legacy: Legacy = .none,
};

pub const Legacy = enum { none, contains_display_name, roomnotif, contains_user_name };

pub const Condition = union(enum) {
    event_match: struct { key: Key, pattern: []const u8, is_literal: bool },
    event_property_is: struct { key: Key, value: Scalar },
    event_property_contains: struct { key: Key, value: Scalar },
    contains_display_name,
    room_member_count: struct { op: Op, count: u64 },
    sender_notification_permission: []const u8,
    /// A kind this library does not know, which never holds.
    unknown,
};

/// A comparison of `room_member_count`, from the prefix of its `is`.
pub const Op = enum { eq, lt, gt, le, ge };

/// The scalar a property condition compares with.
pub const Scalar = union(enum) {
    null,
    boolean: bool,
    integer: i64,
    string: []const u8,
};

/// Where a condition's key leads: a field `Event` holds, or the steps of
/// a path, its dots unescaped.
pub const Key = union(enum) {
    type,
    sender,
    state_key,
    /// The room's id, which only `event_match` reads from the context.
    room_id,
    body,
    msgtype,
    membership,
    rel_type,
    mentions_room,
    mentioned_user_ids,
    path: []const []const u8,
};

pub const ParseError = Allocator.Error;

/// Reads the rules in `content`, the content of `m.push_rules`, or none
/// when it is null, and adds the default rules it lacks for `user_id`:
/// `.m.rule.master` first, and the others after the user's rules of their
/// kind. A rule that cannot be read is left out, as is content that
/// cannot be read at all.
pub fn parse(gpa: Allocator, content: ?[]const u8, user_id: []const u8) ParseError!Ruleset {
    var rules: Ruleset = .{ .arena = .init(gpa) };
    errdefer rules.arena.deinit();
    const arena = rules.arena.allocator();
    var lists: Lists = .{};
    if (content) |c| readContent(arena, c, &lists) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => lists = .{},
    };
    var defaults: Lists = .{};
    const default_json = try writeDefaults(arena, user_id);
    readContent(arena, default_json, &defaults) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => unreachable, // The defaults are this file's own JSON.
    };
    inline for (@typeInfo(Kind).@"enum".field_names) |name| {
        const kind = @field(Kind, name);
        const user = &@field(lists, name);
        var merged: std.ArrayList(Rule) = .empty;
        for (@field(defaults, name).items) |d| {
            if (findIn(user.items, d.id) != null) continue;
            if (kind == .override and std.mem.eql(u8, d.id, ".m.rule.master")) try merged.append(arena, d);
        }
        try merged.appendSlice(arena, user.items);
        for (@field(defaults, name).items) |d| {
            if (findIn(user.items, d.id) != null) continue;
            if (kind == .override and std.mem.eql(u8, d.id, ".m.rule.master")) continue;
            try merged.append(arena, d);
        }
        @field(rules, name) = merged.items;
    }
    return rules;
}

pub fn deinit(rules: *Ruleset) void {
    rules.arena.deinit();
    rules.* = undefined;
}

/// Whether `a` and `b` decide every event alike: the same rules of each
/// kind in the same order, with the same conditions and actions.
pub fn eql(a: *const Ruleset, b: *const Ruleset) bool {
    inline for (@typeInfo(Kind).@"enum".field_names) |name| {
        if (!deepEql(@field(a, name), @field(b, name))) return false;
    }
    return true;
}

/// `std.meta.eql`, except that a slice is compared by its elements, as a
/// rule's strings and lists must be, where `std.meta.eql` compares where
/// it lies.
fn deepEql(a: anytype, b: @TypeOf(a)) bool {
    const T = @TypeOf(a);
    switch (@typeInfo(T)) {
        .@"struct" => |info| {
            inline for (info.field_names) |field_name| {
                if (!deepEql(@field(a, field_name), @field(b, field_name))) return false;
            }
            return true;
        },
        .@"union" => |info| {
            const Tag = info.tag_type orelse @compileError("cannot compare untagged union type " ++ @typeName(T));
            if (@as(Tag, a) != @as(Tag, b)) return false;
            return switch (a) {
                inline else => |value, tag| deepEql(value, @field(b, @tagName(tag))),
            };
        },
        .pointer => |info| switch (info.size) {
            .slice => {
                if (info.child == u8) return std.mem.eql(u8, a, b);
                if (a.len != b.len) return false;
                for (a, b) |x, y| if (!deepEql(x, y)) return false;
                return true;
            },
            .one, .many, .c => return a == b,
        },
        .optional => {
            const some_a = a orelse return b == null;
            const some_b = b orelse return false;
            return deepEql(some_a, some_b);
        },
        .void => return true,
        else => return a == b,
    }
}

/// The rule of `kind` with `id`, or null.
pub fn find(rules: *const Ruleset, kind: Kind, id: []const u8) ?*const Rule {
    const list = rules.listOf(kind);
    const i = findIn(list, id) orelse return null;
    return &list[i];
}

pub fn listOf(rules: *const Ruleset, kind: Kind) []const Rule {
    return switch (kind) {
        inline else => |k| @field(rules, @tagName(k)),
    };
}

fn findIn(list: []const Rule, id: []const u8) ?usize {
    for (list, 0..) |rule, i| if (std.mem.eql(u8, rule.id, id)) return i;
    return null;
}

/// What the first rule that applies to `e` decides, or nothing for an
/// event the user sent or one no rule applies to. `context` is a pointer
/// to a `push.Context`, or to any type with its fields and its
/// `allowsNotification`, as `std.sort` takes a context of any type with
/// the function it calls.
pub fn evaluate(rules: *Ruleset, e: *const Event, context: anytype) Actions {
    const rule = rules.match(e, context) orelse return .{};
    return rule.actions;
}

/// The first rule that applies to `e`, or null.
pub fn match(rules: *Ruleset, e: *const Event, context: anytype) ?*const Rule {
    if (std.mem.eql(u8, e.sender, context.user_id)) return null;
    var memo: Memo = .{};
    const by_type = rules.forType(e.type);
    if (by_type) |t| {
        for (t.override) |c| if (appliesAll(c.rule, c.conditions, e, context, &memo)) return c.rule;
    } else for (rules.override) |*rule| {
        if (rule.is_enabled and appliesAll(rule, rule.conditions, e, context, &memo)) return rule;
    }
    if (e.content.body) |body| for (rules.content) |*rule| {
        if (!rule.is_enabled) continue;
        if (rule.legacy != .none and e.content.has_mentions) continue;
        if (memo.matchesWords(rule.pattern, rule.is_literal, body)) return rule;
    };
    for (rules.room) |*rule| if (rule.is_enabled and matchesId(rule, context.room_id)) return rule;
    for (rules.sender) |*rule| if (rule.is_enabled and matchesId(rule, e.sender)) return rule;
    if (by_type) |t| {
        for (t.underride) |c| if (appliesAll(c.rule, c.conditions, e, context, &memo)) return c.rule;
    } else for (rules.underride) |*rule| {
        if (rule.is_enabled and appliesAll(rule, rule.conditions, e, context, &memo)) return rule;
    }
    return null;
}

/// The rules that may apply to events of `event_type`, worked out the
/// first time an event of it comes, or null past `max_types` types or
/// when memory runs out.
fn forType(rules: *Ruleset, event_type: []const u8) ?*const ByType {
    for (rules.by_type[0..rules.by_type_len]) |*t| {
        if (std.mem.eql(u8, t.type, event_type)) return t;
    }
    if (rules.by_type_len == max_types) return null;
    const arena = rules.arena.allocator();
    const t: ByType = .{
        .type = arena.dupe(u8, event_type) catch return null,
        .override = candidatesFor(arena, rules.override, event_type) catch return null,
        .underride = candidatesFor(arena, rules.underride, event_type) catch return null,
    };
    rules.by_type[rules.by_type_len] = t;
    rules.by_type_len += 1;
    return &rules.by_type[rules.by_type_len - 1];
}

fn candidatesFor(arena: Allocator, list: []const Rule, event_type: []const u8) Allocator.Error![]const Candidate {
    var candidates: std.ArrayList(Candidate) = .empty;
    rules: for (list) |*rule| {
        if (!rule.is_enabled) continue;
        var kept: std.ArrayList(Condition) = .empty;
        for (rule.conditions) |condition| {
            if (condition == .event_match and condition.event_match.key == .type) {
                const c = condition.event_match;
                const holds = if (c.is_literal) std.ascii.eqlIgnoreCase(c.pattern, event_type) else glob.matches(c.pattern, event_type);
                if (!holds) continue :rules;
            } else try kept.append(arena, condition);
        }
        try candidates.append(arena, .{ .rule = rule, .conditions = kept.items });
    }
    return candidates.items;
}

/// The last two word searches of one event's evaluation, which the
/// deprecated rules for the display name and the localpart often repeat,
/// as a display name is often the localpart, with `@room` between them.
const Memo = struct {
    patterns: [2]?[]const u8 = .{ null, null },
    results: [2]bool = .{ false, false },
    next: u1 = 0,

    fn matchesWords(memo: *Memo, pattern: []const u8, is_literal: bool, body: []const u8) bool {
        for (memo.patterns, memo.results) |p, result| {
            if (p) |seen| if (std.ascii.eqlIgnoreCase(seen, pattern)) return result;
        }
        const result = if (is_literal) glob.matchesLiteralWords(pattern, body) else glob.matchesWords(pattern, body);
        memo.patterns[memo.next] = pattern;
        memo.results[memo.next] = result;
        memo.next +%= 1;
        return result;
    }
};

/// Whether the id of a room or sender rule matches `value`, which ruma
/// matches as the pattern of `event_match`.
fn matchesId(rule: *const Rule, value: []const u8) bool {
    return if (rule.is_literal) std.ascii.eqlIgnoreCase(rule.id, value) else glob.matches(rule.id, value);
}

fn appliesAll(rule: *const Rule, conditions: []const Condition, e: *const Event, context: anytype, memo: *Memo) bool {
    if (rule.legacy != .none and e.content.has_mentions) return false;
    for (conditions) |*condition| {
        if (!applies(condition, e, context, memo)) return false;
    }
    return true;
}

fn applies(condition: *const Condition, e: *const Event, context: anytype, memo: *Memo) bool {
    return switch (condition.*) {
        .event_match => |c| {
            const value = switch (c.key) {
                .room_id => context.room_id,
                .body => return memo.matchesWords(c.pattern, c.is_literal, e.content.body orelse return false),
                else => stringAt(e, c.key) orelse return false,
            };
            // Most patterns are literal, and a length that differs rejects
            // them at once.
            return if (c.is_literal) std.ascii.eqlIgnoreCase(c.pattern, value) else glob.matches(c.pattern, value);
        },
        .event_property_is => |c| isProperty(e, c.key, c.value),
        .event_property_contains => |c| containsProperty(e, c.key, c.value),
        .contains_display_name => {
            const body = e.content.body orelse return false;
            const name = context.display_name;
            return memo.matchesWords(name, std.mem.findAny(u8, name, "*?") == null, body);
        },
        .room_member_count => |c| switch (c.op) {
            .eq => context.member_count == c.count,
            .lt => context.member_count < c.count,
            .gt => context.member_count > c.count,
            .le => context.member_count <= c.count,
            .ge => context.member_count >= c.count,
        },
        .sender_notification_permission => |key| context.allowsNotification(e.sender, key),
        .unknown => false,
    };
}

/// The string at `key`, from the fields `e` holds or else from its JSON.
fn stringAt(e: *const Event, key: Key) ?[]const u8 {
    return switch (key) {
        .type => e.type,
        .sender => e.sender,
        .state_key => e.state_key,
        .body => e.content.body,
        .msgtype => e.content.msgtype,
        .membership => e.content.membership,
        .rel_type => e.content.rel_type,
        .room_id, .mentions_room, .mentioned_user_ids => switch (lookup(e, pathOf(key))) {
            .string => |s| s,
            else => null,
        },
        .path => |steps| switch (lookup(e, steps)) {
            .string => |s| s,
            else => null,
        },
    };
}

fn isProperty(e: *const Event, key: Key, want: Scalar) bool {
    // A field the view holds answers for a string; JSON's null and other
    // types are told apart only by the JSON.
    switch (want) {
        .string => |s| if (fieldString(e, key)) |have| return if (have) |h| std.mem.eql(u8, h, s) else false,
        .boolean => |b| if (key == .mentions_room) return e.content.mentions_room == b,
        else => {},
    }
    return switch (lookup(e, pathOf(key))) {
        .string => |s| want == .string and std.mem.eql(u8, s, want.string),
        .integer => |n| want == .integer and want.integer == n,
        .boolean => |b| want == .boolean and want.boolean == b,
        .null => want == .null,
        else => false,
    };
}

/// The string field the view holds for `key`, which is null inside when
/// the event has no string there, or null when the view holds none.
fn fieldString(e: *const Event, key: Key) ??[]const u8 {
    return switch (key) {
        .type => e.type,
        .sender => e.sender,
        .state_key => e.state_key,
        .body => e.content.body,
        .msgtype => e.content.msgtype,
        .membership => e.content.membership,
        .rel_type => e.content.rel_type,
        else => null,
    };
}

fn containsProperty(e: *const Event, key: Key, want: Scalar) bool {
    const array = if (key == .mentioned_user_ids)
        e.content.mentioned_user_ids orelse return false
    else switch (lookup(e, pathOf(key))) {
        .array => |a| a,
        else => return false,
    };
    var buffer: [256]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&buffer);
    var nesting: json.Nesting = .{};
    var r = nesting.reader(array, fba.allocator());
    return arrayContains(&r, want) catch false;
}

fn arrayContains(r: *json.Reader, want: Scalar) json.Error!bool {
    try r.beginArray();
    while (try r.nextItem()) |item| {
        const v = try readScalar(r, item);
        if (v) |have| if (scalarEql(have, want)) return true;
    }
    return false;
}

fn scalarEql(a: Scalar, b: Scalar) bool {
    return switch (a) {
        .null => b == .null,
        .boolean => |x| b == .boolean and b.boolean == x,
        .integer => |x| b == .integer and b.integer == x,
        .string => |x| b == .string and std.mem.eql(u8, b.string, x),
    };
}

/// Reads a scalar whose type is `token`, or skips anything else.
fn readScalar(r: *json.Reader, token: std.json.TokenType) json.Error!?Scalar {
    switch (token) {
        .string => return .{ .string = try r.string() },
        .true, .false => return .{ .boolean = try r.boolean() },
        .null => {
            try r.skip();
            return .null;
        },
        .number => {
            // A number that is no integer, such as 1.5, is no scalar here,
            // as in ruma.
            const n = try r.optionalInt(i64);
            return if (n) |i| .{ .integer = i } else null;
        },
        else => {
            try r.skip();
            return null;
        },
    }
}

/// The steps of the path that a field of the view stands for.
fn pathOf(key: Key) []const []const u8 {
    return switch (key) {
        .type => &.{"type"},
        .sender => &.{"sender"},
        .state_key => &.{"state_key"},
        .room_id => &.{"room_id"},
        .body => &.{ "content", "body" },
        .msgtype => &.{ "content", "msgtype" },
        .membership => &.{ "content", "membership" },
        .rel_type => &.{ "content", "m.relates_to", "rel_type" },
        .mentions_room => &.{ "content", "m.mentions", "room" },
        .mentioned_user_ids => &.{ "content", "m.mentions", "user_ids" },
        .path => |steps| steps,
    };
}

/// A value at the end of a path, as ruma flattens an event: scalars, an
/// array, and an empty object; anything else is `none`.
const Value = union(enum) {
    none,
    null,
    boolean: bool,
    integer: i64,
    string: []const u8,
    array: []const u8,
};

/// The value at `steps` in `e`: in its content for a path that starts
/// with "content", which for an event that decrypted is what it
/// decrypted to, and in its JSON for any other. A string with escapes is
/// decoded into a buffer on the stack, and one too long for it matches
/// nothing.
fn lookup(e: *const Event, steps: []const []const u8) Value {
    if (steps.len == 0) return .none;
    const doc, const rest = if (std.mem.eql(u8, steps[0], "content")) .{ e.content.raw, steps[1..] } else .{ e.raw, steps };
    if (rest.len == 0) return .none;
    var buffer: [1024]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&buffer);
    var nesting: json.Nesting = .{};
    var r = nesting.reader(doc, fba.allocator());
    return lookupIn(&r, rest) catch .none;
}

fn lookupIn(r: *json.Reader, steps: []const []const u8) json.Error!Value {
    for (steps) |step| {
        if (try r.peek() != .object_begin) return .none;
        try r.beginObject();
        while (try r.nextKey()) |k| {
            if (std.mem.eql(u8, k, step)) break;
            try r.skip();
        } else return .none;
    }
    const token = try r.peek();
    return switch (token) {
        .array_begin => .{ .array = try r.raw() },
        else => if (try readScalar(r, token)) |s| switch (s) {
            .null => .null,
            .boolean => |b| .{ .boolean = b },
            .integer => |n| .{ .integer = n },
            .string => |str| .{ .string = str },
        } else .none,
    };
}

// Reading the rules.

const Lists = struct {
    override: std.ArrayList(Rule) = .empty,
    content: std.ArrayList(Rule) = .empty,
    room: std.ArrayList(Rule) = .empty,
    sender: std.ArrayList(Rule) = .empty,
    underride: std.ArrayList(Rule) = .empty,
};

fn readContent(arena: Allocator, content: []const u8, lists: *Lists) json.Error!void {
    var nesting: json.Nesting = .{};
    var r = nesting.reader(content, arena);
    if (try r.peek() != .object_begin) return;
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (!std.mem.eql(u8, key, "global") or try r.peek() != .object_begin) {
            try r.skip();
            continue;
        }
        try r.beginObject();
        while (try r.nextKey()) |kind_name| {
            const kind = Kind.parse(kind_name) orelse {
                try r.skip();
                continue;
            };
            if (try r.peek() != .array_begin) {
                try r.skip();
                continue;
            }
            const list = switch (kind) {
                inline else => |k| &@field(lists, @tagName(k)),
            };
            try r.beginArray();
            while (try r.nextItem()) |item| {
                if (item != .object_begin) {
                    try r.skip();
                    continue;
                }
                if (try readRule(arena, &r, kind)) |rule| {
                    // A rule id given twice keeps its first rule.
                    if (findIn(list.items, rule.id) == null) try list.append(arena, rule);
                }
            }
        }
    }
}

/// Reads one rule of `kind`, or null for one without an id or a pattern
/// that its kind needs.
pub fn readRule(arena: Allocator, r: *json.Reader, kind: Kind) json.Error!?Rule {
    var rule: Rule = .{ .id = "", .kind = kind };
    var has_pattern = false;
    var conditions: std.ArrayList(Condition) = .empty;
    try r.beginObject();
    while (try r.nextKey()) |key| {
        if (std.mem.eql(u8, key, "rule_id")) {
            rule.id = try arena.dupe(u8, (try r.optionalString()) orelse "");
        } else if (std.mem.eql(u8, key, "enabled")) {
            rule.is_enabled = try r.boolean();
        } else if (std.mem.eql(u8, key, "default")) {
            rule.is_default = try r.boolean();
        } else if (std.mem.eql(u8, key, "pattern")) {
            if (try r.optionalString()) |p| {
                rule.pattern = try arena.dupe(u8, p);
                has_pattern = true;
            }
        } else if (std.mem.eql(u8, key, "actions")) {
            rule.actions = try readActions(arena, r);
        } else if (std.mem.eql(u8, key, "conditions")) {
            if (try r.peek() != .array_begin) {
                try r.skip();
                continue;
            }
            try r.beginArray();
            while (try r.nextItem()) |item| {
                if (item != .object_begin) {
                    try r.skip();
                    continue;
                }
                try conditions.append(arena, try readCondition(arena, r));
            }
        } else try r.skip();
    }
    if (rule.id.len == 0) return null;
    if (kind == .content and !has_pattern) return null;
    rule.conditions = conditions.items;
    rule.is_literal = isLiteral(if (kind == .content) rule.pattern else rule.id);
    rule.legacy = if (std.mem.eql(u8, rule.id, ".m.rule.contains_display_name"))
        .contains_display_name
    else if (std.mem.eql(u8, rule.id, ".m.rule.roomnotif"))
        .roomnotif
    else if (std.mem.eql(u8, rule.id, ".m.rule.contains_user_name"))
        .contains_user_name
    else
        .none;
    return rule;
}

fn isLiteral(pattern: []const u8) bool {
    return std.mem.findAny(u8, pattern, "*?") == null;
}

/// Reads a rule's actions: `notify`, and the tweaks `sound` and
/// `highlight`. The legacy `dont_notify` and `coalesce` do nothing, and
/// neither does an action this library does not know.
pub fn readActions(arena: Allocator, r: *json.Reader) json.Error!Actions {
    var actions: Actions = .{};
    if (try r.peek() != .array_begin) {
        try r.skip();
        return actions;
    }
    try r.beginArray();
    while (try r.nextItem()) |item| switch (item) {
        .string => {
            if (std.mem.eql(u8, try r.string(), "notify")) actions.notify = true;
        },
        .object_begin => {
            var tweak: ?[]const u8 = null;
            var value: ?Scalar = null;
            try r.beginObject();
            while (try r.nextKey()) |key| {
                if (std.mem.eql(u8, key, "set_tweak")) {
                    tweak = try r.optionalString();
                } else if (std.mem.eql(u8, key, "value")) {
                    value = try readScalar(r, try r.peek());
                } else try r.skip();
            }
            const name = tweak orelse continue;
            if (std.mem.eql(u8, name, "highlight")) {
                actions.highlight = if (value) |v| v == .boolean and v.boolean else true;
            } else if (std.mem.eql(u8, name, "sound")) {
                if (value) |v| if (v == .string) {
                    actions.sound = try arena.dupe(u8, v.string);
                };
            }
        },
        else => try r.skip(),
    };
    return actions;
}

fn readCondition(arena: Allocator, r: *json.Reader) json.Error!Condition {
    var kind: []const u8 = "";
    var key: ?[]const u8 = null;
    var pattern: ?[]const u8 = null;
    var is: ?[]const u8 = null;
    var value: ?Scalar = null;
    try r.beginObject();
    while (try r.nextKey()) |k| {
        if (std.mem.eql(u8, k, "kind")) {
            kind = (try r.optionalString()) orelse "";
        } else if (std.mem.eql(u8, k, "key")) {
            key = try r.optionalString();
        } else if (std.mem.eql(u8, k, "pattern")) {
            pattern = try r.optionalString();
        } else if (std.mem.eql(u8, k, "is")) {
            is = try r.optionalString();
        } else if (std.mem.eql(u8, k, "value")) {
            value = try readScalar(r, try r.peek());
        } else try r.skip();
    }
    if (std.mem.eql(u8, kind, "event_match")) {
        const k = key orelse return .unknown;
        const p = pattern orelse return .unknown;
        return .{ .event_match = .{ .key = try parseKey(arena, k, true), .pattern = try arena.dupe(u8, p), .is_literal = isLiteral(p) } };
    }
    if (std.mem.eql(u8, kind, "event_property_is") or std.mem.eql(u8, kind, "event_property_contains")) {
        const k = key orelse return .unknown;
        var v = value orelse return .unknown;
        if (v == .string) v = .{ .string = try arena.dupe(u8, v.string) };
        const parsed = try parseKey(arena, k, false);
        return if (kind.len == "event_property_is".len)
            .{ .event_property_is = .{ .key = parsed, .value = v } }
        else
            .{ .event_property_contains = .{ .key = parsed, .value = v } };
    }
    if (std.mem.eql(u8, kind, "contains_display_name")) return .contains_display_name;
    if (std.mem.eql(u8, kind, "room_member_count")) {
        return if (parseCount(is orelse return .unknown)) |c| .{ .room_member_count = c } else .unknown;
    }
    if (std.mem.eql(u8, kind, "sender_notification_permission")) {
        return .{ .sender_notification_permission = try arena.dupe(u8, key orelse return .unknown) };
    }
    return .unknown;
}

/// Reads `is` of `room_member_count`: a count, with `==`, `<`, `>`, `<=`
/// or `>=` before it, as ruma reads it.
fn parseCount(is: []const u8) ?@FieldType(Condition, "room_member_count") {
    const prefixes = [_]struct { []const u8, Op }{ .{ "<=", .le }, .{ "<", .lt }, .{ ">=", .ge }, .{ ">", .gt }, .{ "==", .eq } };
    var op: Op = .eq;
    var digits = is;
    for (prefixes) |p| if (std.mem.startsWith(u8, is, p[0])) {
        op = p[1];
        digits = is[p[0].len..];
        break;
    };
    const count = std.fmt.parseInt(u64, digits, 10) catch return null;
    return .{ .op = op, .count = count };
}

/// Reads a dot-separated key into the field of the view it names, or into
/// its steps, with `\.` and `\\` unescaped. Only `event_match` reads
/// `room_id` from the context.
fn parseKey(arena: Allocator, key: []const u8, is_match: bool) Allocator.Error!Key {
    const fields = [_]struct { []const u8, Key }{
        .{ "type", .type },
        .{ "sender", .sender },
        .{ "state_key", .state_key },
        .{ "content.body", .body },
        .{ "content.msgtype", .msgtype },
        .{ "content.membership", .membership },
        .{ "content.m\\.relates_to.rel_type", .rel_type },
        .{ "content.m\\.mentions.room", .mentions_room },
        .{ "content.m\\.mentions.user_ids", .mentioned_user_ids },
    };
    for (fields) |f| if (std.mem.eql(u8, key, f[0])) return f[1];
    if (is_match and std.mem.eql(u8, key, "room_id")) return .room_id;
    var steps: std.ArrayList([]const u8) = .empty;
    var step: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < key.len) : (i += 1) {
        const c = key[i];
        if (c == '\\' and i + 1 < key.len and (key[i + 1] == '.' or key[i + 1] == '\\')) {
            try step.append(arena, key[i + 1]);
            i += 1;
        } else if (c == '.') {
            try steps.append(arena, step.items);
            step = .empty;
        } else try step.append(arena, c);
    }
    try steps.append(arena, step.items);
    return .{ .path = steps.items };
}

/// The default rules of the client-server API v1.11 for `user_id`, as
/// the content of `m.push_rules`, which a server that sends every rule,
/// as Synapse does, sends for a user who changed none.
pub fn writeDefaults(arena: Allocator, user_id: []const u8) Allocator.Error![]const u8 {
    var w: std.Io.Writer.Allocating = .init(arena);
    const out = &w.writer;
    var id: std.Io.Writer.Allocating = .init(arena);
    json.writeString(&id.writer, user_id) catch return error.OutOfMemory;
    var local: std.Io.Writer.Allocating = .init(arena);
    json.writeString(&local.writer, push.localpart(user_id)) catch return error.OutOfMemory;
    var it = std.mem.splitSequence(u8, default_rules, "$");
    var is_first = true;
    while (it.next()) |part| {
        if (!is_first) {
            // A part after a `$` starts with the name of what goes there.
            if (std.mem.startsWith(u8, part, "user_id")) {
                out.writeAll(id.written()) catch return error.OutOfMemory;
                out.writeAll(part["user_id".len..]) catch return error.OutOfMemory;
            } else if (std.mem.startsWith(u8, part, "localpart")) {
                out.writeAll(local.written()) catch return error.OutOfMemory;
                out.writeAll(part["localpart".len..]) catch return error.OutOfMemory;
            } else unreachable;
        } else out.writeAll(part) catch return error.OutOfMemory;
        is_first = false;
    }
    return w.written();
}

/// The default rules of the client-server API v1.11, with `$user_id` and
/// `$localpart` where the user's id and its localpart go, as JSON strings.
pub const default_rules =
    \\{"global":{"override":[
    \\{"rule_id":".m.rule.master","default":true,"enabled":false,"conditions":[],"actions":[]},
    \\{"rule_id":".m.rule.suppress_notices","default":true,"enabled":true,"conditions":[{"kind":"event_match","key":"content.msgtype","pattern":"m.notice"}],"actions":[]},
    \\{"rule_id":".m.rule.invite_for_me","default":true,"enabled":true,"conditions":[{"kind":"event_match","key":"type","pattern":"m.room.member"},{"kind":"event_match","key":"content.membership","pattern":"invite"},{"kind":"event_match","key":"state_key","pattern":$user_id}],"actions":["notify",{"set_tweak":"sound","value":"default"},{"set_tweak":"highlight","value":false}]},
    \\{"rule_id":".m.rule.member_event","default":true,"enabled":true,"conditions":[{"kind":"event_match","key":"type","pattern":"m.room.member"}],"actions":[]},
    \\{"rule_id":".m.rule.is_user_mention","default":true,"enabled":true,"conditions":[{"kind":"event_property_contains","key":"content.m\\.mentions.user_ids","value":$user_id}],"actions":["notify",{"set_tweak":"sound","value":"default"},{"set_tweak":"highlight"}]},
    \\{"rule_id":".m.rule.contains_display_name","default":true,"enabled":true,"conditions":[{"kind":"contains_display_name"}],"actions":["notify",{"set_tweak":"sound","value":"default"},{"set_tweak":"highlight"}]},
    \\{"rule_id":".m.rule.is_room_mention","default":true,"enabled":true,"conditions":[{"kind":"event_property_is","key":"content.m\\.mentions.room","value":true},{"kind":"sender_notification_permission","key":"room"}],"actions":["notify",{"set_tweak":"highlight"}]},
    \\{"rule_id":".m.rule.roomnotif","default":true,"enabled":true,"conditions":[{"kind":"event_match","key":"content.body","pattern":"@room"},{"kind":"sender_notification_permission","key":"room"}],"actions":["notify",{"set_tweak":"highlight"}]},
    \\{"rule_id":".m.rule.tombstone","default":true,"enabled":true,"conditions":[{"kind":"event_match","key":"type","pattern":"m.room.tombstone"},{"kind":"event_match","key":"state_key","pattern":""}],"actions":["notify",{"set_tweak":"highlight"}]},
    \\{"rule_id":".m.rule.reaction","default":true,"enabled":true,"conditions":[{"kind":"event_match","key":"type","pattern":"m.reaction"}],"actions":[]},
    \\{"rule_id":".m.rule.server_acl","default":true,"enabled":true,"conditions":[{"kind":"event_match","key":"type","pattern":"m.room.server_acl"},{"kind":"event_match","key":"state_key","pattern":""}],"actions":[]},
    \\{"rule_id":".m.rule.suppress_edits","default":true,"enabled":true,"conditions":[{"kind":"event_property_is","key":"content.m\\.relates_to.rel_type","value":"m.replace"}],"actions":[]}
    \\],"content":[
    \\{"rule_id":".m.rule.contains_user_name","default":true,"enabled":true,"pattern":$localpart,"actions":["notify",{"set_tweak":"sound","value":"default"},{"set_tweak":"highlight"}]}
    \\],"underride":[
    \\{"rule_id":".m.rule.call","default":true,"enabled":true,"conditions":[{"kind":"event_match","key":"type","pattern":"m.call.invite"}],"actions":["notify",{"set_tweak":"sound","value":"ring"},{"set_tweak":"highlight","value":false}]},
    \\{"rule_id":".m.rule.encrypted_room_one_to_one","default":true,"enabled":true,"conditions":[{"kind":"room_member_count","is":"2"},{"kind":"event_match","key":"type","pattern":"m.room.encrypted"}],"actions":["notify",{"set_tweak":"sound","value":"default"},{"set_tweak":"highlight","value":false}]},
    \\{"rule_id":".m.rule.room_one_to_one","default":true,"enabled":true,"conditions":[{"kind":"room_member_count","is":"2"},{"kind":"event_match","key":"type","pattern":"m.room.message"}],"actions":["notify",{"set_tweak":"sound","value":"default"},{"set_tweak":"highlight","value":false}]},
    \\{"rule_id":".m.rule.message","default":true,"enabled":true,"conditions":[{"kind":"event_match","key":"type","pattern":"m.room.message"}],"actions":["notify",{"set_tweak":"highlight","value":false}]},
    \\{"rule_id":".m.rule.encrypted","default":true,"enabled":true,"conditions":[{"kind":"event_match","key":"type","pattern":"m.room.encrypted"}],"actions":["notify",{"set_tweak":"highlight","value":false}]}
    \\]}}
;

// Tests: each default rule, and the order of evaluation.

const testing = std.testing;
const me = "@alice:example.org";

fn testContext(member_count: u64) push.Context {
    return .{
        .room_id = "!room:example.org",
        .user_id = me,
        .display_name = "Alice Liddell",
        .member_count = member_count,
        .power_levels = &test_levels,
    };
}

const test_levels: push.PowerLevels = .{ .users = &.{.{ .name = "@mod:example.org", .level = 50 }}, .has_event = true };

fn testEvent(arena: Allocator, event_type: []const u8, sender: []const u8, state_key: ?[]const u8, content: []const u8) Event {
    return .{ .type = event_type, .sender = sender, .state_key = state_key, .content = .readFrom(content, arena), .raw = "{}" };
}

fn expectRule(rules: *Ruleset, expected: ?[]const u8, e: Event, context: *const push.Context) !void {
    const rule = rules.match(&e, context);
    if (expected) |id| {
        try testing.expect(rule != null);
        try testing.expectEqualStrings(id, rule.?.id);
    } else try testing.expectEqual(null, rule);
}

test "each default rule decides the events it is for" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var rules = try parse(testing.allocator, null, me);
    defer rules.deinit();
    const group = testContext(5);
    const pair = testContext(2);
    const bob = "@bob:example.org";
    try expectRule(&rules, ".m.rule.suppress_notices", testEvent(a, "m.room.message", bob, null, "{\"msgtype\":\"m.notice\",\"body\":\"alice\"}"), &group);
    try expectRule(&rules, ".m.rule.invite_for_me", testEvent(a, "m.room.member", bob, me, "{\"membership\":\"invite\"}"), &group);
    try expectRule(&rules, ".m.rule.member_event", testEvent(a, "m.room.member", bob, bob, "{\"membership\":\"join\"}"), &group);
    try expectRule(&rules, ".m.rule.is_user_mention", testEvent(a, "m.room.message", bob, null, "{\"body\":\"hey\",\"m.mentions\":{\"user_ids\":[\"@alice:example.org\"]}}"), &group);
    try expectRule(&rules, ".m.rule.contains_display_name", testEvent(a, "m.room.message", bob, null, "{\"body\":\"ask alice liddell\"}"), &group);
    try expectRule(&rules, ".m.rule.is_room_mention", testEvent(a, "m.room.message", "@mod:example.org", null, "{\"body\":\"all\",\"m.mentions\":{\"room\":true}}"), &group);
    try expectRule(&rules, ".m.rule.roomnotif", testEvent(a, "m.room.message", "@mod:example.org", null, "{\"body\":\"@room look\"}"), &group);
    try expectRule(&rules, ".m.rule.tombstone", testEvent(a, "m.room.tombstone", bob, "", "{}"), &group);
    try expectRule(&rules, ".m.rule.reaction", testEvent(a, "m.reaction", bob, null, "{}"), &group);
    try expectRule(&rules, ".m.rule.server_acl", testEvent(a, "m.room.server_acl", bob, "", "{}"), &group);
    try expectRule(&rules, ".m.rule.suppress_edits", testEvent(a, "m.room.message", bob, null, "{\"body\":\"* fix\",\"m.relates_to\":{\"rel_type\":\"m.replace\"}}"), &group);
    try expectRule(&rules, ".m.rule.contains_user_name", testEvent(a, "m.room.message", bob, null, "{\"body\":\"hi ALICE!\"}"), &group);
    try expectRule(&rules, ".m.rule.call", testEvent(a, "m.call.invite", bob, null, "{}"), &group);
    try expectRule(&rules, ".m.rule.encrypted_room_one_to_one", testEvent(a, "m.room.encrypted", bob, null, "{}"), &pair);
    try expectRule(&rules, ".m.rule.room_one_to_one", testEvent(a, "m.room.message", bob, null, "{\"body\":\"hi\"}"), &pair);
    try expectRule(&rules, ".m.rule.message", testEvent(a, "m.room.message", bob, null, "{\"body\":\"hi\"}"), &group);
    try expectRule(&rules, ".m.rule.encrypted", testEvent(a, "m.room.encrypted", bob, null, "{}"), &group);
    // `@room` needs the power to notify the room, and the user's own
    // events never notify.
    try expectRule(&rules, ".m.rule.message", testEvent(a, "m.room.message", bob, null, "{\"body\":\"@room look\"}"), &group);
    try expectRule(&rules, null, testEvent(a, "m.room.message", me, null, "{\"body\":\"alice\"}"), &group);
    // `m.mentions` turns off the deprecated rules that read the body.
    try expectRule(&rules, ".m.rule.message", testEvent(a, "m.room.message", bob, null, "{\"body\":\"alice\",\"m.mentions\":{}}"), &group);
    try expectRule(&rules, null, testEvent(a, "m.room.create", bob, "", "{}"), &group);

    const call = rules.evaluate(&testEvent(a, "m.call.invite", bob, null, "{}"), &group);
    try testing.expect(call.notify and !call.highlight);
    try testing.expectEqualStrings("ring", call.sound.?);
    const mention = rules.evaluate(&testEvent(a, "m.room.message", bob, null, "{\"body\":\"alice?\"}"), &group);
    try testing.expect(mention.notify and mention.highlight);
    try testing.expectEqualStrings("default", mention.sound.?);
}

test "the user's rules come between the master rule and the defaults" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const content =
        \\{"global":{
        \\"override":[{"rule_id":"quiet-bots","enabled":true,"conditions":[{"kind":"event_match","key":"sender","pattern":"@*bot:example.org"}],"actions":[]},
        \\  {"rule_id":".m.rule.suppress_notices","default":true,"enabled":false,"conditions":[{"kind":"event_match","key":"content.msgtype","pattern":"m.notice"}],"actions":[]}],
        \\"content":[{"rule_id":"cats","enabled":true,"pattern":"cat*","actions":["notify",{"set_tweak":"highlight"}]}],
        \\"room":[{"rule_id":"!room:example.org","enabled":true,"actions":["notify",{"set_tweak":"sound","value":"chime"}]}],
        \\"sender":[{"rule_id":"@carol:example.org","enabled":true,"actions":[]}],
        \\"underride":[{"rule_id":"custom","enabled":true,"conditions":[{"kind":"event_property_is","key":"content.custom\\.flag","value":7}],"actions":["notify"]}]
        \\}}
    ;
    var rules = try parse(testing.allocator, content, me);
    defer rules.deinit();
    try testing.expectEqualStrings(".m.rule.master", rules.override[0].id);
    try testing.expectEqualStrings("quiet-bots", rules.override[1].id);
    try testing.expectEqualStrings(".m.rule.invite_for_me", rules.override[3].id);
    try testing.expectEqualStrings(".m.rule.contains_user_name", rules.content[1].id);
    const group = testContext(5);
    try expectRule(&rules, "quiet-bots", testEvent(a, "m.room.message", "@newsbot:example.org", null, "{\"body\":\"alice\"}"), &group);
    // A default rule the user turned off stays off.
    try expectRule(&rules, "!room:example.org", testEvent(a, "m.room.message", "@bob:example.org", null, "{\"msgtype\":\"m.notice\",\"body\":\"x\"}"), &group);
    try expectRule(&rules, "cats", testEvent(a, "m.room.message", "@bob:example.org", null, "{\"body\":\"Catalogue\"}"), &group);
    const room = rules.evaluate(&testEvent(a, "m.room.message", "@carol:example.org", null, "{\"body\":\"x\"}"), &group);
    try testing.expectEqualStrings("chime", room.sound.?);
    var other = testContext(5);
    other.room_id = "!other:example.org";
    try expectRule(&rules, "@carol:example.org", testEvent(a, "m.room.message", "@carol:example.org", null, "{\"body\":\"x\"}"), &other);
    try expectRule(&rules, "custom", testEvent(a, "m.custom", "@bob:example.org", null, "{\"custom.flag\":7}"), &other);
    try expectRule(&rules, null, testEvent(a, "m.custom", "@bob:example.org", null, "{\"custom.flag\":\"7\"}"), &other);
}

test eql {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    // No rules, none of the kinds, and every default rule written out, as
    // Synapse sends them, all decide as the defaults do.
    var none = try parse(testing.allocator, null, me);
    defer none.deinit();
    var empty = try parse(testing.allocator, "{\"global\":{}}", me);
    defer empty.deinit();
    var all = try parse(testing.allocator, try writeDefaults(arena.allocator(), me), me);
    defer all.deinit();
    try testing.expect(none.eql(&empty));
    try testing.expect(none.eql(&all));
    // A rule of the user's, a default turned off, and other actions do not.
    const changes = [_][]const u8{
        "{\"global\":{\"content\":[{\"rule_id\":\"cats\",\"enabled\":true,\"pattern\":\"cat*\",\"actions\":[\"notify\"]}]}}",
        "{\"global\":{\"override\":[{\"rule_id\":\".m.rule.suppress_notices\",\"default\":true,\"enabled\":false,\"conditions\":[{\"kind\":\"event_match\",\"key\":\"content.msgtype\",\"pattern\":\"m.notice\"}],\"actions\":[]}]}}",
        "{\"global\":{\"underride\":[{\"rule_id\":\".m.rule.message\",\"default\":true,\"enabled\":true,\"conditions\":[{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.message\"}],\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"ding\"}]}]}}",
    };
    for (changes) |content| {
        var changed = try parse(testing.allocator, content, me);
        defer changed.deinit();
        try testing.expect(!none.eql(&changed));
    }
    // Another user's defaults name another user.
    var bob = try parse(testing.allocator, null, "@bob:example.org");
    defer bob.deinit();
    try testing.expect(!none.eql(&bob));
}

test "a member count compares by its prefix" {
    try testing.expectEqual(Op.ge, parseCount(">=10").?.op);
    try testing.expectEqual(@as(u64, 10), parseCount(">=10").?.count);
    try testing.expectEqual(Op.eq, parseCount("2").?.op);
    try testing.expectEqual(Op.lt, parseCount("<3").?.op);
    try testing.expectEqual(null, parseCount("x"));
}

test "a key's escaped dots stay in its steps" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const key = try parseKey(arena.allocator(), "content.a\\.b.c\\\\d", false);
    try testing.expectEqual(@as(usize, 3), key.path.len);
    try testing.expectEqualStrings("a.b", key.path[1]);
    try testing.expectEqualStrings("c\\d", key.path[2]);
}
