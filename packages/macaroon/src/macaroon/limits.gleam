//// The limits on a macaroon, each with its reason.
////
//// They apply to a macaroon that is made here as well as to one that is
//// decoded, so nothing can be made that could not be read back.

/// The most bytes in an encoded macaroon. In base64 that is 5464
/// characters, so an L402 header with one, its scheme and a preimage is
/// below 8 KiB, which is the most that many HTTP servers accept. A macaroon
/// from Aperture is usually a few hundred bytes.
pub const max_bytes = 4096

/// The most bytes in an identifier, a location or one caveat. An L402
/// identifier is 66 bytes, and a caveat is a short `name=value`. With this
/// limit, the version 2 format never needs more than two bytes for a
/// length.
pub const max_field_bytes = 1024

/// The most caveats. Each holder of a token can add some, and each one
/// costs the server an HMAC and a check.
pub const max_caveats = 64

/// The fewest bytes in a root key. It is the size of the keys that
/// Aperture uses, and of an HMAC-SHA256 output. A shorter key is easier to
/// guess. An empty one, as from a setting that was left out, would let
/// anyone make a valid macaroon.
pub const min_root_key_bytes = 32
