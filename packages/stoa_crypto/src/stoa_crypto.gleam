//// The cryptographic functions that Stoa's protocol packages take as
//// arguments, built on OTP's `crypto`.
////
//// The protocol packages are pure, so they do not call these functions
//// themselves. An application passes them in. Each one here has the type
//// that `bolt11.verify` or `macaroon.verify` expects, and there are no
//// others, because unused cryptography is code that nobody tests.
////
//// **No function here raises an exception.** OTP's `crypto` raises one for
//// an input it cannot use, such as a public key that is not on the curve
//// or data that is not a whole number of bytes. The exception's stack trace
//// holds the arguments. For an HMAC, that includes the key. The shim
//// refuses every bad input it can before it calls OTP, and catches any
//// exception that is left. A bad input is then an error or a `False`, and
//// never a success.
////
//// The signature check needs an OpenSSL with the curve secp256k1. Some
//// Linux distributions leave it out. There, every signature check is
//// `False`, so no invoice can be verified.

import gleam/bit_array
import stoa_crypto/internal/ffi_crypto
import stoa_secret.{type Secret}

/// The SHA-256 digest of some bytes, 32 bytes long. The only error is an
/// input that is not a whole number of bytes.
///
/// ## Examples
///
/// ```gleam
/// stoa_crypto.sha256(<<>>)
/// // -> Ok(<<0xe3, 0xb0, 0xc4, 0x42, ..>>)
/// ```
pub fn sha256(data: BitArray) -> Result(BitArray, Nil) {
  ffi_crypto.sha256(data)
}

/// The HMAC-SHA256 of some data under a key, 32 bytes long. The data is
/// secret too, because the first step of a macaroon is an HMAC whose key
/// is public and whose data is the server's root key. The only error is a
/// key or data that is not a whole number of bytes.
///
/// ## Examples
///
/// ```gleam
/// stoa_crypto.hmac_sha256(stoa_secret.new(<<"k":utf8>>), message)
/// // -> Ok(Secret(..))
/// ```
pub fn hmac_sha256(
  key key: Secret(BitArray),
  data data: Secret(BitArray),
) -> Result(Secret(BitArray), Nil) {
  // Both are exposed only to call OTP, and the shim never lets either one
  // into an exception.
  case
    ffi_crypto.hmac_sha256(stoa_secret.expose(key), stoa_secret.expose(data))
  {
    Ok(mac) -> Ok(stoa_secret.new(mac))
    Error(Nil) -> Error(Nil)
  }
}

/// Whether two secrets hold the same bytes. The time it takes does not
/// depend on where two secrets of the same length differ, but a difference
/// in length is found at once. Bytes that are not whole are never equal.
///
/// ## Examples
///
/// ```gleam
/// stoa_crypto.constant_time_equal(secret, secret)
/// // -> True
/// ```
pub fn constant_time_equal(a: Secret(BitArray), b: Secret(BitArray)) -> Bool {
  // Both are exposed only to call OTP, as in `hmac_sha256`.
  ffi_crypto.equal(stoa_secret.expose(a), stoa_secret.expose(b))
}

/// Whether an ECDSA signature over secp256k1 is valid for a digest.
///
/// The key is a compressed point of 33 bytes, the digest is 32 bytes, and
/// the signature is `r` and then `s`, 32 bytes each. Any other length, a
/// key that is not a point on the curve, and an `r` or `s` out of range
/// all give `False`. It accepts both the low and the high `s`, so a caller
/// that needs the low one must check it, as `bolt11` does.
///
/// ## Examples
///
/// ```gleam
/// stoa_crypto.verify_secp256k1(key, digest, <<0:512>>)
/// // -> False
/// ```
pub fn verify_secp256k1(
  public_key: BitArray,
  digest: BitArray,
  signature: BitArray,
) -> Bool {
  // Every other form of a key that OpenSSL accepts has another length, so
  // the lengths are enough to refuse them. OpenSSL refuses a first byte
  // that is not 2 or 3.
  case public_key, digest, signature {
    <<_:bytes-size(33)>>,
      <<_:bytes-size(32)>>,
      <<r:bytes-size(32), s:bytes-size(32)>>
    -> ffi_crypto.verify_secp256k1(public_key, digest, to_der(r, s))
    _, _, _ -> False
  }
}

/// The DER form of a signature, which is the form that OpenSSL reads.
fn to_der(r: BitArray, s: BitArray) -> BitArray {
  let body = <<der_integer(r):bits, der_integer(s):bits>>
  <<0x30, bit_array.byte_size(body), body:bits>>
}

/// A DER integer: no unneeded zero bytes at the start, and one zero byte
/// if the number would otherwise look negative. At most 33 bytes of value,
/// so a one-byte length is always enough.
fn der_integer(bytes: BitArray) -> BitArray {
  case bytes {
    <<0, next:8, rest:bytes>> -> der_integer(<<next, rest:bits>>)
    <<first:8, _:bytes>> if first >= 0x80 -> <<
      0x02,
      { bit_array.byte_size(bytes) + 1 },
      0,
      bytes:bits,
    >>
    _ -> <<0x02, bit_array.byte_size(bytes), bytes:bits>>
  }
}
