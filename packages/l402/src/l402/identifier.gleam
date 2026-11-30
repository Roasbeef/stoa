//// A version 0 identifier: what it is, and its exact bytes.
////
//// ```text
//// version      2 bytes, big-endian, always 0
//// payment hash 32 bytes
//// token id     32 random bytes
//// ```
////
//// An identifier must have exactly 66 bytes. Aperture ignores extra bytes,
//// and fills in a token id that was cut short. Then two identifiers could
//// mean the same thing. An identifier in a request is not verified, and
//// the sender can choose it. It is signed only once `redeem.verify`
//// succeeds.

import bolt11/payment_hash.{type PaymentHash}
import gleam/bit_array
import gleam/result
import l402.{type Sha256}

/// 32 random bytes that the caller draws for one token. They are not
/// secret. They let an operator tell tokens apart, and they stop anyone
/// from guessing the key of a stored record.
pub opaque type TokenId {
  TokenId(bytes: BitArray)
}

/// A payment hash and a token id.
pub opaque type Identifier {
  Identifier(payment_hash: PaymentHash, token_id: TokenId)
}

/// Why bytes are not a version 0 identifier. Neither variant holds any of
/// them.
pub type IdentifierError {
  /// It has another version. Its contents cannot be read.
  UnknownVersion

  /// It has no complete version, or it is version 0 with the wrong size.
  Malformed
}

/// A token id, if there are exactly 32 bytes.
///
/// ## Examples
///
/// ```gleam
/// identifier.token_id(<<1, 2>>)
/// // -> Error(Nil)
/// ```
pub fn token_id(bytes: BitArray) -> Result(TokenId, Nil) {
  case bytes {
    <<_:bytes-size(32)>> -> Ok(TokenId(bytes))
    _ -> Error(Nil)
  }
}

/// The 32 bytes of a token id.
///
/// ## Examples
///
/// ```gleam
/// identifier.token_id_bytes(token_id)
/// // -> <<0, 1, 2, ..>>
/// ```
pub fn token_id_bytes(token_id: TokenId) -> BitArray {
  token_id.bytes
}

/// An identifier for a token, from its payment hash and token id.
@internal
pub fn new(payment_hash: PaymentHash, token_id: TokenId) -> Identifier {
  Identifier(payment_hash:, token_id:)
}

/// The payment hash in an identifier.
@internal
pub fn payment_hash(identifier: Identifier) -> PaymentHash {
  identifier.payment_hash
}

/// The token id in an identifier.
@internal
pub fn id(identifier: Identifier) -> TokenId {
  identifier.token_id
}

/// The 66 bytes of an identifier.
@internal
pub fn encode(identifier: Identifier) -> BitArray {
  <<
    0:size(16),
    { payment_hash.to_bytes(identifier.payment_hash) }:bits,
    { identifier.token_id.bytes }:bits,
  >>
}

/// Reads an identifier, which must have exactly 66 bytes.
@internal
pub fn decode(bytes: BitArray) -> Result(Identifier, IdentifierError) {
  // Version 0 must have its exact size. Another version cannot be read, so
  // its size does not matter.
  case bytes {
    <<0:size(16), hash:bytes-size(32), id:bytes-size(32)>> -> {
      use payment_hash <- result.map(
        payment_hash.from_bytes(hash) |> result.replace_error(Malformed),
      )
      Identifier(payment_hash:, token_id: TokenId(id))
    }
    <<0:size(16), _:bits>> -> Error(Malformed)
    <<_:size(16), _:bits>> -> Error(UnknownVersion)
    _ -> Error(Malformed)
  }
}

/// The key of a token's stored record: the SHA-256 of its whole identifier,
/// as bLIP-26 says. The database sees only this hash.
@internal
pub fn lookup_key(
  identifier: Identifier,
  sha256: Sha256,
) -> Result(BitArray, Nil) {
  use digest <- result.try(sha256(encode(identifier)))

  // A broken function must not give two tokens the same key.
  case bit_array.bit_size(digest) {
    256 -> Ok(digest)
    _ -> Error(Nil)
  }
}
