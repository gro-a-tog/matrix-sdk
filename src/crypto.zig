//! End-to-end encryption on the owner's Olm library: the device's keys,
//! Olm sessions with other devices over to-device messages, and Megolm
//! sessions that encrypt and decrypt each room's events. `Client` drives
//! it; `Machine` holds its state and keeps it in the store.

pub const Machine = @import("crypto/Machine.zig");
pub const canonical_json = @import("crypto/canonical_json.zig");
pub const RoomSettings = Machine.RoomSettings;

test {
    _ = Machine;
    _ = canonical_json;
}
