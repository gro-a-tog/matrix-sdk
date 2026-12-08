//! A fake Matrix homeserver, which the tests, the command-line program's
//! transcript and the benchmark talk to instead of a real one, as zui's
//! `portal-fake` stands in for the desktop portal. No proof logs in to a
//! real account.

pub const World = @import("World.zig");
pub const Homeserver = @import("Homeserver.zig");
pub const Bots = @import("Bots.zig");
pub const trust = @import("trust.zig");

test {
    _ = World;
    _ = Homeserver;
    _ = Bots;
    _ = trust;
}
