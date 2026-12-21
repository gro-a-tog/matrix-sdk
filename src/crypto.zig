//! End-to-end encryption on Olm: the device's keys, Olm sessions over
//! to-device messages, and Megolm sessions for room events. `Client` drives
//! it and `Machine` keeps its state in the store. Cross-signing, secret
//! storage, key backup and emoji verification build trust on top, and
//! `Trust` decides whom the device trusts.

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
