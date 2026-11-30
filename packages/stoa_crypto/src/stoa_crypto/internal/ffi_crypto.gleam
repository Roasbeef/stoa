//// The bindings to OTP's `crypto`, and the only foreign code in a released
//// Stoa package.
////
//// Gleam has no cryptography of its own. A hash or a signature check
//// written in Gleam would be much slower than OpenSSL's. A constant-time
//// comparison cannot be written in Gleam at all, because neither the
//// compiler nor the BEAM promises how long an operation takes.
////
//// Each function calls the shim `stoa_crypto_ffi.erl`, not `crypto`. The
//// shim catches OTP's exceptions, which Gleam cannot do, and those hold
//// the arguments, including keys.

/// `crypto:hash/2` with SHA-256. Gleam has no SHA-256.
///
/// ## Examples
///
/// ```gleam
/// ffi_crypto.sha256(<<1:size(3)>>)
/// // -> Error(Nil)
/// ```
@external(erlang, "stoa_crypto_ffi", "sha256")
pub fn sha256(data: BitArray) -> Result(BitArray, Nil)

/// `crypto:mac/4` with HMAC-SHA256. Gleam has no HMAC, and the shim keeps
/// the key out of the exception that OTP raises for bad data.
///
/// ## Examples
///
/// ```gleam
/// ffi_crypto.hmac_sha256(<<"key":utf8>>, <<1:size(3)>>)
/// // -> Error(Nil)
/// ```
@external(erlang, "stoa_crypto_ffi", "hmac_sha256")
pub fn hmac_sha256(key: BitArray, data: BitArray) -> Result(BitArray, Nil)

/// `crypto:hash_equals/2`. Gleam cannot promise a constant time.
///
/// ## Examples
///
/// ```gleam
/// ffi_crypto.equal(<<1>>, <<1, 2>>)
/// // -> False
/// ```
@external(erlang, "stoa_crypto_ffi", "equal")
pub fn equal(a: BitArray, b: BitArray) -> Bool

/// `crypto:verify/5` with ECDSA over secp256k1, for a digest and a DER
/// signature. OpenSSL also checks the results of Stoa's own arithmetic in
/// `bolt11`, so this must not be written in Gleam.
///
/// ## Examples
///
/// ```gleam
/// ffi_crypto.verify_secp256k1(<<>>, <<>>, <<>>)
/// // -> False
/// ```
@external(erlang, "stoa_crypto_ffi", "verify_secp256k1")
pub fn verify_secp256k1(
  public_key: BitArray,
  digest: BitArray,
  signature: BitArray,
) -> Bool
