//// The macaroons that L402 uses: making one, adding a caveat to it, and
//// checking its HMAC chain and its caveats.
////
//// A macaroon is a token whose holder can restrict it. The server makes one
//// with a root key that only it knows. Anyone who holds the token can add
//// a caveat, such as a deadline. Each caveat is put into an HMAC with the
//// current signature as its key. The result is the new signature. So a
//// holder can add caveats, but cannot remove, change or reorder them.
//// Whoever has the token can use it, so this module keeps all of it
//// secret.
////
//// ## The chain
////
//// ```text
//// derived   = HMAC("macaroons-key-generator", root key)
//// signature = HMAC(derived, identifier)
//// signature = HMAC(signature, caveat)       once for each caveat
//// ```
////
//// The first step has the constant as its key and the root key as its
//// data. This is how libmacaroons and macaroon.v2 derive a key. The
//// location is only a hint. It is not in the chain, so anyone can change
//// it, and no function here returns it.
////
//// ## A caveat cannot be ignored
////
//// macaroon.v2's `VerifySignature` returns the caveats as text, and its
//// caller must check them. Aperture skips the ones it does not know, so a
//// token works as if those restrictions were not there. Here, a caller
//// sees a caveat only after every one of them has been checked:
////
//// 1. `verify` checks the whole chain before it looks at a caveat, so text
////    from someone without a valid token never reaches the caller's code.
//// 2. `read` turns each caveat's bytes into a value of the caller's own
////    type. A caveat that it cannot read is unknown, and `verify` refuses
////    the macaroon. There is no value for "unknown", so nothing can treat
////    it as satisfied.
//// 3. `judge` says whether each value is satisfied, and every one must be.
////    If a token has two caveats of the same kind, both must hold, so an
////    added one can only restrict it further.
//// 4. Only a `Verified` macaroon has `caveats`. It has all of them, in
////    order, for a later step that needs their values.
////
//// This cannot stop a caller from writing a `read` that accepts every
//// caveat, or a `judge` that says `Satisfied` to everything. A caller that
//// writes either one removes the restrictions from tokens that are
//// otherwise valid. It still cannot accept a token without a valid
//// signature, and `caveats` still returns everything it accepted. Give
//// `read` a closed type with a constructor for each caveat that you
//// support, and no constructor for the rest. The compiler then shows you
//// each place to change when you add one.
////
//// ## Encodings
////
//// Aperture sends macaroons in base64 with the standard alphabet and
//// padding. lnget also accepts the URL alphabet without padding. macaroon.v2
//// chooses between four variants by looking at the text, and ignores
//// newlines and leftover bits. Here the caller names one variant, and the
//// text must be exactly what that variant writes. `l402` decides which
//// ones a header may have. macaroon.v2's other format is JSON, and no L402
//// software uses it.

import gleam/bit_array
import gleam/bool
import gleam/list
import gleam/result
import gleam/string
import macaroon/error.{type DecodeError}
import macaroon/internal/wire.{type Contents, Contents}
import macaroon/limits
import stoa_secret.{type Secret}

/// The constant that turns a root key into the first key of the chain.
const key_generator = "macaroons-key-generator"

/// A macaroon whose signature has not been checked. It may come from a
/// message or have been made here. Only its identifier can be read from
/// it, to find the root key. It prints without its contents.
pub opaque type Macaroon {
  Macaroon(contents: Secret(Contents))
}

/// A macaroon with a valid signature, whose caveats were all read and
/// satisfied. Only `verify` can make one. It prints without its caveats,
/// because a caveat can hold a preimage.
pub opaque type Verified(caveat) {
  Verified(identifier: BitArray, caveats: Secret(List(caveat)))
}

/// A server's secret key. It has at least `limits.min_root_key_bytes`
/// bytes, and prints without them.
pub opaque type RootKey {
  RootKey(bytes: Secret(BitArray))
}

/// The base64 variants that L402 software sends.
pub type Base64 {
  /// The alphabet with `+` and `/`, and padding. Aperture uses this one.
  Standard

  /// The alphabet with `-` and `_`, and no padding. lnget also reads it.
  UrlSafe
}

/// What the caller decides about one caveat.
pub type Judgement {
  /// The caveat's condition holds for this request.
  Satisfied

  /// It does not hold, so the macaroon is refused.
  NotSatisfied
}

/// Why a root key is refused.
pub type RootKeyError {
  /// It is shorter than `limits.min_root_key_bytes`, or it is not a whole
  /// number of bytes.
  KeyTooShort
}

/// Why a macaroon could not be made or have a caveat added. The limits are
/// the same as `decode`'s, so whatever is made can be read back.
pub type BuildError {
  /// The identifier, location or caveat is longer than
  /// `limits.max_field_bytes`, or is not a whole number of bytes.
  InvalidField

  /// It already has `limits.max_caveats` caveats.
  CaveatLimit

  /// The result would be longer than `limits.max_bytes`.
  SizeLimit

  /// The HMAC function failed or did not return 32 bytes.
  CannotSign
}

/// Why a macaroon is refused. The positions count from zero, and no
/// variant holds a caveat's text or any part of the signature.
pub type VerifyError {
  /// The HMAC function failed or did not return 32 bytes.
  HmacFailed

  /// The signature is wrong. Either the root key is not this macaroon's, or
  /// its identifier, caveats or signature were changed. No caveat was
  /// looked at.
  InvalidSignature

  /// `read` could not read this caveat, so nobody checked its condition.
  UnknownCaveat(position: Int)

  /// `judge` said that this caveat's condition does not hold.
  CaveatNotSatisfied(position: Int)
}

/// The HMAC-SHA256 of some data under a key. In production this is
/// `stoa_crypto.hmac_sha256`. The key comes first, then the data.
pub type Hmac =
  fn(Secret(BitArray), Secret(BitArray)) -> Result(Secret(BitArray), Nil)

/// A root key, if it is long enough.
///
/// ## Examples
///
/// ```gleam
/// macaroon.root_key(stoa_secret.new(<<>>))
/// // -> Error(KeyTooShort)
/// ```
pub fn root_key(bytes: Secret(BitArray)) -> Result(RootKey, RootKeyError) {
  // The bytes are exposed only to measure them.
  let exposed = stoa_secret.expose(bytes)
  let size = bit_array.bit_size(exposed)

  // The size is in bits, so a key that is not whole bytes is refused too.
  case size >= limits.min_root_key_bytes * 8 && size % 8 == 0 {
    True -> Ok(RootKey(bytes))
    False -> Error(KeyTooShort)
  }
}

/// Makes a macaroon with no caveats, in the version 2 format that Aperture
/// makes. The location is a hint for people. It is not signed, and can be
/// empty.
///
/// ## Examples
///
/// ```gleam
/// macaroon.mint(key, identifier, location: "lsat", hmac: hmac)
/// // -> Ok(Macaroon(..))
/// ```
pub fn mint(
  key: RootKey,
  identifier: BitArray,
  location location: String,
  hmac hmac: Hmac,
) -> Result(Macaroon, BuildError) {
  let location = bit_array.from_string(location)
  use <- bool.guard(
    !is_field(identifier) || !is_field(location),
    Error(InvalidField),
  )
  use signature <- result.try(
    start_chain(key, identifier, hmac) |> result.replace_error(CannotSign),
  )

  // The signature is exposed only to put it in `Contents`, which stays
  // inside the macaroon's secret.
  build(Contents(
    format: wire.Version2,
    location:,
    identifier:,
    caveats: [],
    signature: stoa_secret.expose(signature),
  ))
}

/// Adds a first-party caveat, which only restricts the macaroon further.
/// It needs no root key, so anyone who holds the macaroon can do this. The
/// result keeps the macaroon's format.
///
/// macaroon.v2 2.1.0 silently drops a caveat that is not UTF-8 from a
/// version 1 macaroon, and reports no error. This function always adds the
/// caveat or returns an error.
///
/// ## Examples
///
/// ```gleam
/// macaroon.add_caveat(token, <<"services=search:0":utf8>>, hmac:)
/// // -> Ok(Macaroon(..))
/// ```
pub fn add_caveat(
  macaroon: Macaroon,
  caveat: BitArray,
  hmac hmac: Hmac,
) -> Result(Macaroon, BuildError) {
  let contents = stoa_secret.expose(macaroon.contents)
  use <- bool.guard(!is_field(caveat), Error(InvalidField))
  use <- bool.guard(
    list.drop(contents.caveats, limits.max_caveats - 1) != [],
    Error(CaveatLimit),
  )
  use signature <- result.try(
    link(stoa_secret.new(contents.signature), caveat, hmac)
    |> result.replace_error(CannotSign),
  )

  // As in `mint`, the new signature stays inside a secret.
  build(
    Contents(
      ..contents,
      caveats: list.append(contents.caveats, [caveat]),
      signature: stoa_secret.expose(signature),
    ),
  )
}

/// Reads a macaroon from bytes, in version 1 or version 2. There must be
/// exactly one macaroon, and nothing after it.
///
/// ## Examples
///
/// ```gleam
/// macaroon.decode(<<>>)
/// // -> Error(UnknownFormat)
/// ```
pub fn decode(bytes: BitArray) -> Result(Macaroon, DecodeError) {
  use contents <- result.map(wire.decode(bytes))
  Macaroon(stoa_secret.new(contents))
}

/// Reads a macaroon from base64 text in the variant that the caller names.
/// The text must be exactly what that variant writes.
///
/// ## Examples
///
/// ```gleam
/// macaroon.decode_base64("AgEE", macaroon.Standard)
/// // -> Error(Malformed)
/// ```
pub fn decode_base64(
  text: String,
  variant: Base64,
) -> Result(Macaroon, DecodeError) {
  // Four characters hold three bytes, so a longer text is too large even
  // before it is decoded.
  use <- bool.guard(
    string.byte_size(text) > { limits.max_bytes + 2 } / 3 * 4,
    Error(error.TooLarge),
  )

  // Only the variant that the caller named is tried.
  let decoded = case variant {
    Standard -> bit_array.base64_decode(text)
    UrlSafe -> bit_array.base64_url_decode(text)
  }

  // The library's decoder accepts some whitespace, missing padding and
  // leftover bits. Encoding the result again must give the same text.
  case decoded {
    Ok(bytes) ->
      case to_base64(bytes, variant) == text {
        True -> decode(bytes)
        False -> Error(error.NotBase64)
      }
    Error(Nil) -> Error(error.NotBase64)
  }
}

/// The macaroon's bytes, in its own format. They are secret because they
/// are the whole token. If the macaroon was decoded and not changed, these
/// are the same bytes.
///
/// ## Examples
///
/// ```gleam
/// macaroon.encode(token)
/// // -> Secret(..)
/// ```
pub fn encode(macaroon: Macaroon) -> Secret(BitArray) {
  // Exposed to write it, and then made secret again.
  stoa_secret.new(wire.encode(stoa_secret.expose(macaroon.contents)))
}

/// The macaroon as base64 text, which is as secret as its bytes.
///
/// ## Examples
///
/// ```gleam
/// macaroon.encode_base64(token, macaroon.Standard)
/// // -> Secret(..)
/// ```
pub fn encode_base64(macaroon: Macaroon, variant: Base64) -> Secret(String) {
  // Exposed to encode it, and then made secret again.
  let bytes = wire.encode(stoa_secret.expose(macaroon.contents))
  stoa_secret.new(to_base64(bytes, variant))
}

/// The identifier that the macaroon claims to have. Nothing has checked
/// it, and the sender may have chosen it. A server uses it to find the root
/// key. A client, which has no root key, can only compare it with the
/// invoice that it was given. After `verify`, use `identifier` instead.
///
/// ## Examples
///
/// ```gleam
/// macaroon.claimed_identifier(token)
/// // -> <<0, 0, ..>>
/// ```
pub fn claimed_identifier(macaroon: Macaroon) -> BitArray {
  // The identifier alone gives no authority, so it is not secret.
  stoa_secret.expose(macaroon.contents).identifier
}

/// Checks a macaroon's signature, then reads and judges each caveat in
/// order. The module's documentation says why each of these steps is
/// needed.
///
/// `equal` must compare in constant time. If it did not, a sender could
/// find a valid signature one byte at a time. In production, pass
/// `stoa_crypto.hmac_sha256` and `stoa_crypto.constant_time_equal`. All
/// the caveats go through the chain before the one comparison, so the time
/// taken before it shows only how many caveats there are and how long they
/// are, which the sender already knows.
///
/// ## Examples
///
/// ```gleam
/// macaroon.verify(token, key, hmac:, equal:, read: parse, judge: check)
/// // -> Error(UnknownCaveat(2))
/// ```
pub fn verify(
  macaroon: Macaroon,
  key: RootKey,
  hmac hmac: Hmac,
  equal equal: fn(Secret(BitArray), Secret(BitArray)) -> Bool,
  read read: fn(BitArray) -> Result(caveat, Nil),
  judge judge: fn(caveat) -> Judgement,
) -> Result(Verified(caveat), VerifyError) {
  let contents = stoa_secret.expose(macaroon.contents)
  use start <- result.try(
    start_chain(key, contents.identifier, hmac)
    |> result.replace_error(HmacFailed),
  )
  use expected <- result.try(
    list.try_fold(contents.caveats, start, fn(signature, caveat) {
      link(signature, caveat, hmac)
    })
    |> result.replace_error(HmacFailed),
  )

  // Nothing looks at a caveat unless this comparison succeeds.
  use <- bool.guard(
    !equal(expected, stoa_secret.new(contents.signature)),
    Error(InvalidSignature),
  )
  use caveats <- result.map(check_caveats(contents.caveats, read, judge, 0, []))
  Verified(identifier: contents.identifier, caveats: stoa_secret.new(caveats))
}

/// The verified identifier. The server that has the root key wrote it.
///
/// ## Examples
///
/// ```gleam
/// macaroon.identifier(verified)
/// // -> <<0, 0, ..>>
/// ```
pub fn identifier(verified: Verified(caveat)) -> BitArray {
  verified.identifier
}

/// Every caveat, in the order they were added. Each one was read and
/// satisfied. A value can hold a preimage, so do not print it.
///
/// ## Examples
///
/// ```gleam
/// macaroon.caveats(verified)
/// // -> [Services(["search"]), ExpiresAt(1_700_000_000)]
/// ```
pub fn caveats(verified: Verified(caveat)) -> List(caveat) {
  // Only a verified macaroon reaches this function.
  stoa_secret.expose(verified.caveats)
}

/// Reads and judges each caveat, and stops at the first that is unknown or
/// not satisfied.
fn check_caveats(
  caveats: List(BitArray),
  read: fn(BitArray) -> Result(caveat, Nil),
  judge: fn(caveat) -> Judgement,
  position: Int,
  checked: List(caveat),
) -> Result(List(caveat), VerifyError) {
  // Every caveat must reach `judge` and be satisfied before the list that
  // `Verified` holds is returned.
  case caveats {
    [] -> Ok(list.reverse(checked))
    [bytes, ..rest] -> {
      use caveat <- result.try(
        read(bytes) |> result.replace_error(UnknownCaveat(position)),
      )

      // Both variants are named, so adding a third one to `Judgement` would
      // stop this from compiling until it is handled here.
      case judge(caveat) {
        Satisfied ->
          check_caveats(rest, read, judge, position + 1, [caveat, ..checked])
        NotSatisfied -> Error(CaveatNotSatisfied(position))
      }
    }
  }
}

/// The signature over the identifier, which is where the chain starts. The
/// root key is the data of the first HMAC, not its key.
fn start_chain(
  key: RootKey,
  identifier: BitArray,
  hmac: Hmac,
) -> Result(Secret(BitArray), Nil) {
  let generator = stoa_secret.new(bit_array.from_string(key_generator))
  use derived <- result.try(checked_hmac(generator, key.bytes, hmac))
  link(derived, identifier, hmac)
}

/// The next signature: the HMAC of some data under the current one.
fn link(
  key: Secret(BitArray),
  data: BitArray,
  hmac: Hmac,
) -> Result(Secret(BitArray), Nil) {
  checked_hmac(key, stoa_secret.new(data), hmac)
}

/// Calls the HMAC function and checks that the result is 32 bytes. If a
/// broken function always returned the same short value, every macaroon
/// made with it would have the same signature.
fn checked_hmac(
  key: Secret(BitArray),
  data: Secret(BitArray),
  hmac: Hmac,
) -> Result(Secret(BitArray), Nil) {
  use output <- result.try(hmac(key, data))

  // The output is exposed only to measure it.
  case bit_array.bit_size(stoa_secret.expose(output)) {
    256 -> Ok(output)
    _ -> Error(Nil)
  }
}

/// A macaroon with these contents, if it can be encoded within the limit.
fn build(contents: Contents) -> Result(Macaroon, BuildError) {
  case bit_array.byte_size(wire.encode(contents)) > limits.max_bytes {
    True -> Error(SizeLimit)
    False -> Ok(Macaroon(stoa_secret.new(contents)))
  }
}

/// Whether bytes are a whole number of bytes and within the limit.
fn is_field(bytes: BitArray) -> Bool {
  bit_array.bit_size(bytes) % 8 == 0
  && bit_array.byte_size(bytes) <= limits.max_field_bytes
}

/// Writes base64 in a variant, with that variant's padding.
fn to_base64(bytes: BitArray, variant: Base64) -> String {
  case variant {
    Standard -> bit_array.base64_encode(bytes, True)
    UrlSafe -> bit_array.base64_url_encode(bytes, False)
  }
}
