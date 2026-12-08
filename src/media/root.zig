//! Media: the files of the media repository as the client downloads,
//! caches and uploads them, and the encryption of an attachment in an
//! encrypted room.
//!
//! `Client.download`, `Client.downloadThumbnail`, `Client.downloadEncrypted`
//! and `Client.sendMedia` make the requests; this namespace holds what they
//! use that needs no client.

pub const Cache = @import("Cache.zig");
pub const attachment = @import("attachment.zig");
pub const EncryptedFile = attachment.EncryptedFile;

test {
    _ = Cache;
    _ = attachment;
}
