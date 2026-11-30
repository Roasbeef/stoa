//// The limits of this package, each with its reason. `macaroon/limits` and
//// `bolt11/limits` have the limits on tokens and invoices.

/// The most `WWW-Authenticate` values in one response. A server sends one
/// or two for each scheme.
pub const max_challenge_values = 16

/// The most bytes in all of those values together. The longest value that
/// this package writes is 18,068 bytes: a 4 KiB macaroon in both spellings
/// and the longest invoice. Two of them, for `LSAT` and `L402`, fit here,
/// and there is space for another scheme.
pub const max_challenge_bytes = 40_960

/// The most challenges in those values together, for any scheme. This
/// bounds the list that is searched for L402.
pub const max_challenges = 16

/// The most parameters in one challenge. Each is compared with the ones
/// before it to find a duplicate, so this bounds that work. L402 uses four
/// names, and the rest are for unknown ones.
pub const max_parameters = 16

/// The most bytes in a token's base64 text. A macaroon of 4096 bytes, its
/// limit, needs exactly this many.
pub const max_token_text_bytes = 5464

/// The most header fields in one request. HTTP servers already limit this,
/// and often to fewer. This also limits callers that do not use one.
pub const max_request_fields = 256

/// The most bytes in an `Authorization` value: a scheme and a space, the
/// longest token text, a colon, and 64 digits of preimage.
pub const max_credential_bytes = 5534

/// The most bytes in the name of a service, capability or constraint. All
/// of a token's names must fit in a macaroon. Aperture sometimes puts a
/// request's path in a service's name, so this is longer than most names.
pub const max_name_bytes = 128

/// The most bytes in a resource. It is a name that the service chooses, and
/// can have a method and a path in it. It is stored, and is not in a token.
pub const max_resource_bytes = 512

/// The most bytes in a constraint's exact value. This has space for a
/// fingerprint, an address or an origin, with its name in the same caveat.
pub const max_value_bytes = 256

/// The most services in one list. Names are compared with each other and
/// with an earlier list, so this bounds that work.
pub const max_services = 16

/// The most capabilities in one list, for the same reason.
pub const max_capabilities = 32

/// The most constraints that a server can declare, or one grant can have.
/// Each caveat's name is compared with each declared one. A macaroon has at
/// most this many caveats.
pub const max_constraints = 64

/// The highest tier. Aperture stores it in one byte, and drops the rest.
pub const max_tier = 255

/// The latest time, in seconds since 1970: the end of the year 9999. It
/// has 12 digits, so text cannot become a huge integer.
pub const max_time = 253_402_300_799

/// The highest bound in a constraint, 2^63 - 1. It fits in the signed
/// 64-bit number that other languages use for counts and amounts.
pub const max_bound = 9_223_372_036_854_775_807

/// The fewest uses in `FixedUses`. One use has its own policy, so each
/// policy has one form.
pub const min_fixed_uses = 2

/// The most uses in `FixedUses`. The database stores an attempt for each
/// one, so this bounds the space that one token can take.
pub const max_fixed_uses = 1_000_000

/// The most bytes in a host name, from RFC 1035.
pub const max_host_bytes = 253

/// The most bytes in a stored record or challenge. A challenge with the
/// longest host, token and invoice needs less than 13 KiB. So does a record
/// with 16 grants and the longest resources.
pub const max_stored_bytes = 16_384
