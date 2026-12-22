//! A fake Matrix homeserver for the tests, the command-line program's
//! transcript and the benchmark.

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
