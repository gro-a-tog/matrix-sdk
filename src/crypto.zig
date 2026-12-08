//! End-to-end encryption on the owner's Olm library: the device's keys,
//! Olm sessions with other devices over to-device messages, and Megolm
//! sessions that encrypt and decrypt each room's events. `Client` drives
//! it; `Machine` holds its state and keeps it in the store.
//!
//! On them rests trust: cross-signing (`cross_signing`), secret storage
//! behind a recovery key (`secret_storage`), whose recovery key is base58
//! (`base58`), server-side key backup (`backup`), and verification by
//! emoji (`Verification`); `Trust` keeps what the device knows of them
//! and decides whom it trusts.

pub const Machine = @import("crypto/Machine.zig");
pub const canonical_json = @import("crypto/canonical_json.zig");
pub const base58 = @import("crypto/base58.zig");
pub const secret_storage = @import("crypto/secret_storage.zig");
pub const cross_signing = @import("crypto/cross_signing.zig");
pub const backup = @import("crypto/backup.zig");
pub const Verification = @import("crypto/Verification.zig");
pub const Trust = @import("crypto/Trust.zig");
pub const RoomSettings = Machine.RoomSettings;

test {
    _ = Machine;
    _ = canonical_json;
    _ = base58;
    _ = secret_storage;
    _ = cross_signing;
    _ = backup;
    _ = Verification;
    _ = Trust;
}
