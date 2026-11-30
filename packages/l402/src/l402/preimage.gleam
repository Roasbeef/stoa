//// The preimage of a payment hash, which is exactly 32 bytes.
////
//// Lightning reveals it when an invoice is paid, so it shows that the
//// invoice was paid, but not who paid it. Anyone who learns it can send it,
//// so it is always a `Secret`.

import bolt11/payment_hash.{type PaymentHash}
import gleam/bit_array
import gleam/bool
import gleam/result
import gleam/string
import l402.{type Equal, type Sha256}
import l402/internal/text
import stoa_secret.{type Secret}

/// Exactly 32 secret bytes. It is not known to match any payment hash.
pub opaque type Preimage {
  Preimage(bytes: Secret(BitArray))
}

/// Why a preimage is refused.
pub type PreimageError {
  /// It is not exactly 32 bytes.
  WrongLength

  /// Its SHA-256 is not the payment hash.
  DoesNotMatch

  /// The hash function failed, or did not return 32 bytes.
  HashFailed
}

/// A preimage, if there are exactly 32 bytes.
///
/// ## Examples
///
/// ```gleam
/// preimage.from_bytes(stoa_secret.new(<<1, 2>>))
/// // -> Error(WrongLength)
/// ```
pub fn from_bytes(bytes: Secret(BitArray)) -> Result(Preimage, PreimageError) {
  // The bytes are exposed only to measure them.
  case bit_array.bit_size(stoa_secret.expose(bytes)) {
    256 -> Ok(Preimage(bytes))
    _ -> Error(WrongLength)
  }
}

/// Checks that a preimage's SHA-256 is a payment hash, in constant time.
/// This takes the place of any claim that a wallet makes about a payment.
///
/// ## Examples
///
/// ```gleam
/// preimage.check(preimage, hash, sha256:, equal:)
/// // -> Error(DoesNotMatch)
/// ```
pub fn check(
  preimage: Preimage,
  hash: PaymentHash,
  sha256 sha256: Sha256,
  equal equal: Equal,
) -> Result(Nil, PreimageError) {
  // It is exposed only to the hash function.
  use digest <- result.try(
    sha256(stoa_secret.expose(preimage.bytes))
    |> result.replace_error(HashFailed),
  )
  use <- bool.guard(bit_array.bit_size(digest) != 256, Error(HashFailed))
  let expected = stoa_secret.new(payment_hash.to_bytes(hash))

  // Nothing else counts as proof that the invoice was paid.
  case equal(stoa_secret.new(digest), expected) {
    True -> Ok(Nil)
    False -> Error(DoesNotMatch)
  }
}

/// Whether two preimages are equal, in constant time.
@internal
pub fn same(a: Preimage, b: Preimage, equal: Equal) -> Bool {
  equal(a.bytes, b.bytes)
}

/// Reads a preimage from the one form that Stoa accepts in a message.
@internal
pub fn from_hex(digits: String) -> Result(Preimage, Nil) {
  use bytes <- result.map(text.hex32(digits))
  Preimage(stoa_secret.new(bytes))
}

/// The preimage in the form that a credential has.
@internal
pub fn to_hex(preimage: Preimage) -> Secret(String) {
  // It is exposed to write it, and is then secret again.
  stoa_secret.expose(preimage.bytes)
  |> bit_array.base16_encode
  |> string.lowercase
  |> stoa_secret.new
}
