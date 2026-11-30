//// The hash that a Lightning payment is made to.
////
//// The payee reveals its preimage when it is paid, and Stoa takes that
//// preimage as the proof of payment. An invoice also has a hash of its
//// description, of the same size, so a payment hash has a type of its own.
//// It is not a secret: everyone on the payment's route sees it.

/// A SHA-256 digest of 32 bytes.
pub opaque type PaymentHash {
  PaymentHash(bytes: BitArray)
}

/// A payment hash, if there are exactly 32 bytes.
///
/// ## Examples
///
/// ```gleam
/// payment_hash.from_bytes(<<1, 2>>)
/// // -> Error(Nil)
/// ```
pub fn from_bytes(bytes: BitArray) -> Result(PaymentHash, Nil) {
  case bytes {
    <<_:bytes-size(32)>> -> Ok(PaymentHash(bytes))
    _ -> Error(Nil)
  }
}

/// The 32 bytes.
///
/// ## Examples
///
/// ```gleam
/// payment_hash.to_bytes(hash)
/// // -> <<0, 1, 2, ..>>
/// ```
pub fn to_bytes(hash: PaymentHash) -> BitArray {
  hash.bytes
}
