//! Media: downloading, caching and uploading the files of the media
//! repository, and encrypting attachments for encrypted rooms. The requests
//! are methods of `Client`; this namespace holds what needs no client.

pub const Cache = @import("Cache.zig");
pub const attachment = @import("attachment.zig");
pub const EncryptedFile = attachment.EncryptedFile;

test {
    _ = Cache;
    _ = attachment;
}
