//// Reads a BOLT11 Lightning invoice and checks its signature.
////
//// This follows BOLT 11 at commit `1914628` of lightning/bolts (19 October
//// 2026). An invoice comes from whoever sent the payment challenge, so all
//// of it is untrusted until its signature is checked. The checksum proves
//// nothing about who wrote it.
////
//// **An invoice has two types.** `parse` gives an `Invoice`, and `verify`
//// gives a `VerifiedInvoice`. Every function that reads an invoice's
//// amount, hash or anything else takes a `VerifiedInvoice`. Nothing can be
//// read from an `Invoice`, so no decision can be made from one. The
//// spending policy decides whether to pay a `VerifiedInvoice`, and it is
//// not in this package.
////
//// **A verified invoice was not necessarily written by anyone you know.**
//// The signature shows only that everything in the invoice belongs with
//// its `payee`. Anyone can change an invoice and compute a new checksum.
//// Recovery then finds another key, and almost any change is still
//// accepted. An `n` field does not prevent this: changing its tag makes it
//// another field, and the key is recovered. A change never keeps the same
//// payee, so a caller that knows whose invoice it should be must compare
//// `payee` with that key. Without that check, only the channel that the
//// invoice came over shows who sent it.
////
//// ## Flow
////
//// `parse` → `read_prefix` → `read_signed` → `read_fields` → `read_field` →
//// `finish` → `destination_of`, then `verify` → `payee_of`
////
//// 1. `parse` limits the text's size, checks the bech32 form and splits the
////    data into the signed part and the signature. It keeps the exact bytes
////    that were signed, which are never encoded again.
//// 2. `read_prefix` reads the network and the amount. `read_amount` applies
////    the multiplier, and the pico-bitcoin rule, and nothing is rounded.
//// 3. `read_fields` walks the tagged fields with `read_field` until nothing
////    is left. Unknown fields are skipped.
//// 4. `finish` requires the payment hash and one description, and fills in
////    the defaults. `destination_of` decides whether the payment goes to a
////    node, with a payment secret, or into a blinded path.
//// 5. `verify` hashes the kept bytes. `payee_of` takes the key that the
////    invoice names, or recovers it. The signature is then checked under that key
////    with the function that the caller passed in.
////
//// ## Blinded invoices
////
//// This also reads the `b` field of bLIP-39, a draft that lnd implements.
//// Such an invoice has blinded paths in place of a payment secret, and its
//// payee is usually a key made for that one invoice, which names no node.
//// `destination` gives one or the other, so no caller can use a value that
//// means nothing for the invoice it has. The bLIP forbids an `s` or `r`
//// field beside a `b` field, and this reader refuses both. It allows an `n`
//// field, which the bLIP advises against, because a payee that names itself
//// harms only its own privacy. A `c` field means nothing here, and lnd still
//// writes one, so it is read and then dropped. See `bolt11/blinded_path`.
////
//// ## What is refused and what is ignored
////
//// BOLT 11 says to ignore an unknown field and a fallback address with an
//// unknown version, and this reader does. It says to fail an invoice with
//// the wrong length in a `p`, `s`, `h` or `n` field, or with more than one
//// `p` or `s`. Older versions of the text said to skip those fields, and
//// lnd still skips some of them.
////
//// Stoa is stricter than the text in these cases:
////
//// - **A second `d`, `h`, `m`, `n`, `x`, `c` or `9` field.** The text does
////   not say which one to use, and two readers could choose different ones.
////   A wallet could then pay a different payee, or use a different expiry,
////   from the ones that the policy approved. `f`, `r` and `b` can be
////   repeated, because their texts allow that.
//// - **Padding that is not zero, or that fills a whole group**, and a
////   field, data or signature that ends early. One set of fields then has
////   only one encoding.
//// - **An amount of zero, or one with a leading zero.** The text says that
////   a writer must not make either one.
//// - **An `x`, `c` or `9` field that starts with a zero group.** The text
////   says that a reader should refuse it.
//// - **An `n` field that is not a point on the curve.** The text says to
////   recover the key when there is no valid `n`. A sender could then make
////   some readers check the named payee and others recover another one.
//// - **A recovery id above 3**, even when an `n` field means that it is not
////   used.
////
//// A testnet invoice does not say which testnet it is for, and a signet
//// invoice does not say which signet, because their prefixes are the same.

import bolt11/blinded_path.{type BlindedPath}
import bolt11/features.{type Features}
import bolt11/internal/bech32
import bolt11/internal/secp256k1
import bolt11/internal/text
import bolt11/limits
import bolt11/msat.{type Msat}
import bolt11/payment_hash.{type PaymentHash}
import gleam/bit_array
import gleam/bool
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import stoa_secret.{type Secret}

/// A parsed invoice whose signature has not been checked. Nothing can be
/// read from it. It prints without its contents, which include the payment
/// secret.
pub opaque type Invoice {
  Invoice(contents: Secret(Contents))
}

/// An invoice whose signature is valid for its payee's key. Only `verify`
/// can make one. The payee can be a key that was recovered and that nobody
/// has: see the module's documentation. Like `Invoice`, it prints without
/// its contents.
pub opaque type VerifiedInvoice {
  VerifiedInvoice(contents: Secret(Contents), payee: BitArray)
}

/// The network that an invoice is for.
pub type Network {
  /// Bitcoin, `lnbc`.
  Mainnet

  /// Testnet3 or testnet4, `lntb`. The invoice does not say which.
  Testnet

  /// Signet, `lntbs`. A custom signet uses the same prefix.
  Signet

  /// A local regtest network, `lnbcrt`.
  Regtest
}

/// What an invoice asks for. A signature does not make a description
/// trustworthy: the payee chose it.
pub type Description {
  /// A description in the invoice.
  Inline(text: UntrustedText)

  /// The SHA-256 of a description that the payee gives in another way. A
  /// reader must check the full text against it before using the text.
  Hashed(sha256: BitArray)
}

/// Text that the payee chose. It must never be used as an instruction, in a
/// payment decision, or as HTML or SQL. It is opaque so that no one uses it
/// as an ordinary string by accident.
pub opaque type UntrustedText {
  UntrustedText(text: Secret(String))
}

/// An on-chain address that the payee would also accept. A payment to it
/// reveals no preimage, so it can never prove that the invoice was paid.
pub type Fallback {
  /// A witness program of this version, from 0 to 16.
  Witness(version: Int, program: BitArray)

  /// A public key hash of 20 bytes.
  PublicKeyHash(hash: BitArray)

  /// A script hash of 20 bytes.
  ScriptHash(hash: BitArray)
}

/// Where a payment goes, and how the payee knows which invoice it is for. An
/// invoice has one of these and never parts of both.
pub type Destination {
  /// To the node that `payee` gives.
  Direct(
    /// The secret of 32 bytes that lets the payee know that a payment is
    /// for this invoice. It is not the preimage.
    payment_secret: Secret(BitArray),
    /// The smallest delay the payee accepts on the last hop, in blocks, or
    /// 18 if the invoice does not give one. The payee chooses it, and a
    /// failed payment can stay locked for that long. It can be in the
    /// billions, so a policy must limit it.
    final_cltv_delta: Int,
    /// The routes to a payee whose channels are not public, in order of
    /// preference. Each lists its hops from first to last, and has at least
    /// one. Most invoices have no routes.
    routes: List(List(Hop)),
  )

  /// Into one of these blinded paths, in the order the invoice has them.
  /// `payee` is then only the key that signed the invoice. It is usually
  /// not a node, and a payment must not be sent to it. The path's own delay
  /// takes the place of a final delay, and a policy must limit it too.
  Blinded(first: BlindedPath, others: List(BlindedPath))
}

/// One channel on the way to a payee whose channels are not public. The
/// signature covers it, but only the payee says it is true.
pub type Hop {
  Hop(
    /// The node at the start of the channel, a key of 33 bytes. It is not
    /// checked to be a point on the curve, so the wallet must check it.
    node: BitArray,
    /// The channel's short id as one 64-bit number.
    short_channel_id: Int,
    /// The fixed part of the fee, in millisatoshis.
    fee_base_msat: Int,
    /// The part of the fee that depends on the amount, in millionths.
    fee_proportional_millionths: Int,
    /// The delay that the hop adds, in blocks.
    cltv_expiry_delta: Int,
  )
}

/// A tagged field, as an error names it.
pub type Field {
  /// `p`, the payment hash.
  PaymentHashField

  /// `s`, the payment secret.
  PaymentSecretField

  /// `d`, the description.
  DescriptionField

  /// `h`, the hash of a description.
  DescriptionHashField

  /// `m`, the payment metadata.
  MetadataField

  /// `n`, the payee's key.
  PayeeField

  /// `x`, the expiry.
  ExpiryField

  /// `c`, the final CLTV delta.
  FinalCltvField

  /// `9`, the features.
  FeaturesField

  /// `f`, an on-chain fallback address.
  FallbackField

  /// `r`, a route.
  RouteField

  /// `b`, one or more blinded paths.
  BlindedPathField
}

/// Why text is not an invoice that Stoa accepts. No variant holds any of
/// the text, which can contain a payment secret.
pub type ParseError {
  /// It is longer than `limits.max_text_bytes`.
  TextTooLong

  /// It has both upper-case and lower-case letters.
  MixedCase

  /// It has no separator, too few groups for a checksum, or a character
  /// that bech32 does not allow. That includes any space around the text.
  NotBech32

  /// The bech32 checksum does not match.
  BadChecksum

  /// It is bech32, but not a Lightning invoice.
  NotAnInvoice

  /// It is for a network that Stoa does not support.
  UnsupportedNetwork

  /// The amount is zero, starts with a zero, or has an unknown multiplier.
  MalformedAmount

  /// The amount is not a whole number of millisatoshis.
  FractionOfMillisatoshi

  /// The amount, or a limit in a blinded path, is more than `msat.max`.
  AmountTooLarge

  /// It is too short to hold a timestamp and a signature.
  TooShort

  /// A field, or the space after the last one, ends before it should.
  TruncatedField

  /// A field of fixed length, a route, an address or a blinded path has the
  /// wrong length.
  WrongFieldLength(field: Field)

  /// A field's padding is not zero, or is a whole group or more.
  BadPadding(field: Field)

  /// A field that can appear only once appears again.
  RepeatedField(field: Field)

  /// A field that the invoice must have is missing. Without a blinded path,
  /// that includes the payment secret.
  MissingField(field: Field)

  /// It has both a description and a description hash, or neither.
  NotOneDescription

  /// A number or the features start with a zero group. In a blinded path,
  /// the features start with a zero byte or a length could be shorter.
  NotMinimal(field: Field)

  /// A number has more than `limits.max_number_groups` groups.
  NumberTooLarge(field: Field)

  /// The description is not UTF-8, or has a character that BOLT 1 forbids.
  InvalidDescription

  /// The payee's key is not a point on the curve.
  InvalidPayeeKey

  /// It has this field, a payment secret or a route, beside a blinded path.
  NotWithBlindedPath(field: Field)

  /// A blinded path has no hops, so it has no introduction node.
  EmptyBlindedPath

  /// A key in a blinded path is not a point on the curve.
  InvalidBlindedPathKey

  /// The recovery id is not 0 to 3.
  InvalidRecoveryId
}

/// Why a parsed invoice is not verified. None of these is a reason to use
/// the invoice anyway.
pub type VerifyError {
  /// The hash function failed or did not return 32 bytes.
  HashFailed

  /// The signature is not valid for the payee's key. `r` or `s` can also be
  /// out of range.
  InvalidSignature

  /// The invoice names its payee, and its signature has the high `s`. BOLT
  /// 11 allows that only when the key is recovered.
  HighS

  /// The invoice does not name its payee, and no key can be recovered from
  /// the signature.
  NotRecoverable
}

/// Everything that an invoice says.
type Contents {
  Contents(
    /// The text exactly as it was given.
    text: String,
    network: Network,
    amount: Option(Msat),
    timestamp: Int,
    details: Details,
    /// The exact bytes that the payee signed.
    signed: BitArray,
    signature: BitArray,
    recovery_id: Int,
  )
}

/// What the tagged fields say, after the rules for missing fields and with
/// the defaults filled in.
type Details {
  Details(
    payment_hash: PaymentHash,
    destination: Destination,
    description: Description,
    metadata: Option(BitArray),
    named_payee: Option(BitArray),
    expiry: Int,
    features: Features,
    fallbacks: List(Fallback),
  )
}

/// The fields read so far. A field is `None` until it appears, and that is
/// how a repeated one is found.
type Fields {
  Fields(
    payment_hash: Option(PaymentHash),
    payment_secret: Option(BitArray),
    description: Option(UntrustedText),
    description_hash: Option(BitArray),
    metadata: Option(BitArray),
    payee: Option(BitArray),
    expiry: Option(Int),
    final_cltv_delta: Option(Int),
    features: Option(Features),
    fallbacks: List(Fallback),
    routes: List(List(Hop)),
    blinded_paths: List(BlindedPath),
  )
}

/// Reads an invoice, without a `lightning:` prefix or any space around it.
///
/// ## Examples
///
/// ```gleam
/// bolt11.parse("lnbc1")
/// // -> Error(NotBech32)
/// ```
pub fn parse(text: String) -> Result(Invoice, ParseError) {
  use <- bool.guard(
    string.byte_size(text) > limits.max_text_bytes,
    Error(TextTooLong),
  )
  use decoded <- result.try(
    bech32.decode(text) |> result.map_error(bech32_error),
  )
  use #(network, amount) <- result.try(read_prefix(decoded.prefix))

  // The last 520 bits are the signature. The signed data comes before
  // them, and its first 35 bits are the timestamp.
  let signed_bits = bit_array.bit_size(decoded.data) - 520
  use <- bool.guard(signed_bits < 35, Error(TooShort))
  use #(signed, signature, recovery_id) <- result.try(split_signature(
    decoded.data,
    signed_bits,
  ))
  use #(timestamp, details) <- result.map(read_signed(signed))

  Invoice(
    stoa_secret.new(Contents(
      text:,
      network:,
      amount:,
      timestamp:,
      details:,
      signed: signed_bytes(decoded.prefix, signed),
      signature:,
      recovery_id:,
    )),
  )
}

/// Checks an invoice's signature.
///
/// If the invoice names its payee, the signature must be valid for that
/// key and have the low `s`. If it does not, the key is recovered from the
/// signature, and either `s` is accepted. In both cases the signature must
/// also pass `ecdsa_verify`, so a key is never trusted only because it was
/// recovered.
///
/// `sha256` returns a digest of 32 bytes. `ecdsa_verify` takes a compressed
/// key of 33 bytes, a digest of 32 bytes, and `r` and `s` as 64 bytes. It
/// must accept the high `s`, and must return `False` for anything invalid.
/// In production, pass `stoa_crypto.sha256` and
/// `stoa_crypto.verify_secp256k1`. These two functions are trusted. If
/// `ecdsa_verify` always returned `True`, an invoice that names its payee
/// would not need a real signature.
///
/// ## Examples
///
/// ```gleam
/// bolt11.verify(
///   invoice,
///   sha256: stoa_crypto.sha256,
///   ecdsa_verify: stoa_crypto.verify_secp256k1,
/// )
/// // -> Ok(VerifiedInvoice(..))
/// ```
pub fn verify(
  invoice: Invoice,
  sha256 sha256: fn(BitArray) -> Result(BitArray, Nil),
  ecdsa_verify ecdsa_verify: fn(BitArray, BitArray, BitArray) -> Bool,
) -> Result(VerifiedInvoice, VerifyError) {
  let contents = stoa_secret.expose(invoice.contents)

  use digest <- result.try(
    sha256(contents.signed) |> result.replace_error(HashFailed),
  )
  use <- bool.guard(bit_array.bit_size(digest) != 256, Error(HashFailed))
  use payee <- result.try(payee_of(contents, digest))

  // This is the only place that makes a `VerifiedInvoice`.
  case ecdsa_verify(payee, digest, contents.signature) {
    True -> Ok(VerifiedInvoice(contents: invoice.contents, payee:))
    False -> Error(InvalidSignature)
  }
}

/// The exact text that was parsed, to give to the wallet. It is secret
/// because it contains the payment secret.
///
/// The same invoice can have other valid texts, such as its upper-case
/// form. If its payee's key is recovered, it can also have one with the
/// other `s`. So never use the text to tell whether two invoices are the
/// same. Use the payment hash.
///
/// ## Examples
///
/// ```gleam
/// stoa_secret.expose(bolt11.text(invoice))
/// // -> "lnbc2500u1..."
/// ```
pub fn text(invoice: VerifiedInvoice) -> Secret(String) {
  stoa_secret.new(contents(invoice).text)
}

/// The network the invoice is for.
///
/// ## Examples
///
/// ```gleam
/// bolt11.network(invoice)
/// // -> Mainnet
/// ```
pub fn network(invoice: VerifiedInvoice) -> Network {
  contents(invoice).network
}

/// The amount that the invoice asks for, if it gives one. It is never zero.
/// If it gives none, the payer would choose the amount, so ADR-001 does not
/// allow the invoice to be paid.
///
/// ## Examples
///
/// ```gleam
/// bolt11.amount(invoice)
/// // -> Some(Msat(250_000_000))
/// ```
pub fn amount(invoice: VerifiedInvoice) -> Option(Msat) {
  contents(invoice).amount
}

/// The hash that the payment is made to.
///
/// ## Examples
///
/// ```gleam
/// bolt11.payment_hash(invoice)
/// // -> PaymentHash(<<0, 1, 2, ..>>)
/// ```
pub fn payment_hash(invoice: VerifiedInvoice) -> PaymentHash {
  contents(invoice).details.payment_hash
}

/// Where the payment goes: to the payee's node, or into a blinded path.
///
/// ## Examples
///
/// ```gleam
/// case bolt11.destination(invoice) {
///   Direct(payment_secret:, final_cltv_delta:, routes:) -> todo
///   Blinded(first:, others:) -> todo
/// }
/// ```
pub fn destination(invoice: VerifiedInvoice) -> Destination {
  contents(invoice).details.destination
}

/// The key that the signature is valid for, as a compressed point of 33
/// bytes. The invoice names it, or it was recovered. If the invoice was
/// changed, this is always a different key, so compare it with the key you
/// expect whenever you know that key.
///
/// With a `Blinded` destination, the key is usually made for this invoice
/// alone. It then names no node, and there is no key to compare it with.
///
/// ## Examples
///
/// ```gleam
/// bolt11.payee(invoice)
/// // -> <<3, 0xe7, 0x15, ..>>
/// ```
pub fn payee(invoice: VerifiedInvoice) -> BitArray {
  invoice.payee
}

/// When the payee made the invoice, in seconds since 1970. The payee chose
/// it, and it can be in the future.
///
/// ## Examples
///
/// ```gleam
/// bolt11.timestamp(invoice)
/// // -> 1_496_314_658
/// ```
pub fn timestamp(invoice: VerifiedInvoice) -> Int {
  contents(invoice).timestamp
}

/// When the invoice expires, in seconds since 1970. This is its timestamp
/// plus its expiry, or plus an hour if it gives no expiry.
///
/// ## Examples
///
/// ```gleam
/// bolt11.expires_at(invoice)
/// // -> 1_496_314_718
/// ```
pub fn expires_at(invoice: VerifiedInvoice) -> Int {
  let contents = contents(invoice)
  contents.timestamp + contents.details.expiry
}

/// The invoice's feature bits. A payer must not pay unless it supports
/// every even one: see `features.unsupported`.
///
/// ## Examples
///
/// ```gleam
/// features.bits(bolt11.features(invoice))
/// // -> [8, 14]
/// ```
pub fn features(invoice: VerifiedInvoice) -> Features {
  contents(invoice).details.features
}

/// What the payee says the payment is for.
///
/// ## Examples
///
/// ```gleam
/// bolt11.description(invoice)
/// // -> Inline(UntrustedText(..))
/// ```
pub fn description(invoice: VerifiedInvoice) -> Description {
  contents(invoice).details.description
}

/// The text itself. The caller must treat it as untrusted. It has no
/// control or direction-changing characters, but otherwise the payee can
/// write anything in it.
///
/// ## Examples
///
/// ```gleam
/// bolt11.expose_untrusted(text)
/// // -> "1 cup coffee"
/// ```
pub fn expose_untrusted(text: UntrustedText) -> String {
  stoa_secret.expose(text.text)
}

/// The data that the payment must carry back to the payee, if there is any.
/// It can hold anything, so it is kept as a secret.
///
/// ## Examples
///
/// ```gleam
/// bolt11.metadata(invoice)
/// // -> None
/// ```
pub fn metadata(invoice: VerifiedInvoice) -> Option(Secret(BitArray)) {
  option.map(contents(invoice).details.metadata, stoa_secret.new)
}

/// The on-chain addresses with a known version, in order of preference. A
/// payment to one gives no preimage, so Stoa must never use one to pay.
///
/// ## Examples
///
/// ```gleam
/// bolt11.fallbacks(invoice)
/// // -> [PublicKeyHash(<<..>>)]
/// ```
pub fn fallbacks(invoice: VerifiedInvoice) -> List(Fallback) {
  contents(invoice).details.fallbacks
}

/// A verified invoice's contents. They are exposed only inside this module,
/// and each function above returns one part of them.
fn contents(invoice: VerifiedInvoice) -> Contents {
  stoa_secret.expose(invoice.contents)
}

/// The same error in this module's type.
fn bech32_error(error: bech32.Bech32Error) -> ParseError {
  case error {
    bech32.MixedCase -> MixedCase
    bech32.InvalidCharacter | bech32.Incomplete -> NotBech32
    bech32.BadChecksum -> BadChecksum
  }
}

/// The same error in this module's type.
fn blinded_path_error(error: blinded_path.ReadError) -> ParseError {
  case error {
    blinded_path.WrongLength -> WrongFieldLength(BlindedPathField)
    blinded_path.NoHops -> EmptyBlindedPath
    blinded_path.NotShortest -> NotMinimal(BlindedPathField)
    blinded_path.InvalidKey -> InvalidBlindedPathKey
    blinded_path.TooLarge -> AmountTooLarge
  }
}

/// The network and the amount, from the text before the separator. The
/// network is every character up to the first digit, so `lntbs` can never
/// be read as `lntb` with something after it.
fn read_prefix(prefix: String) -> Result(#(Network, Option(Msat)), ParseError) {
  let #(letters, amount) = split_at_digit(prefix, "")

  // `lnbcx` is an unknown network, not mainnet with a malformed amount.
  use network <- result.try(case letters {
    "lnbc" -> Ok(Mainnet)
    "lntb" -> Ok(Testnet)
    "lntbs" -> Ok(Signet)
    "lnbcrt" -> Ok(Regtest)
    "ln" <> _ -> Error(UnsupportedNetwork)
    _ -> Error(NotAnInvoice)
  })

  // No digits means that the invoice has no amount.
  case amount {
    "" -> Ok(#(network, None))
    _ -> {
      use amount <- result.map(read_amount(amount, 0, 0))
      #(network, Some(amount))
    }
  }
}

/// Splits text before its first digit.
fn split_at_digit(text: String, before: String) -> #(String, String) {
  case text {
    "0" <> _
    | "1" <> _
    | "2" <> _
    | "3" <> _
    | "4" <> _
    | "5" <> _
    | "6" <> _
    | "7" <> _
    | "8" <> _
    | "9" <> _ -> #(before, text)
    _ ->
      case string.pop_grapheme(text) {
        Ok(#(first, rest)) -> split_at_digit(rest, before <> first)
        Error(Nil) -> #(before, "")
      }
  }
}

/// Reads an amount one digit at a time. `int.parse` is not used because it
/// also accepts a sign. `count` is how many digits have been read, and it
/// is checked before `total` can become large.
fn read_amount(
  text: String,
  total: Int,
  count: Int,
) -> Result(Msat, ParseError) {
  case bit_array.from_string(text) {
    // A first digit of zero is either a leading zero or a zero amount.
    <<0x30, _:bytes>> if count == 0 -> Error(MalformedAmount)
    <<digit, rest:bytes>> if digit >= 0x30 && digit <= 0x39 -> {
      use <- bool.guard(
        count >= limits.max_amount_digits,
        Error(AmountTooLarge),
      )
      use rest <- result.try(
        bit_array.to_string(rest) |> result.replace_error(MalformedAmount),
      )
      read_amount(rest, total * 10 + digit - 0x30, count + 1)
    }

    _ -> scale(total, text)
  }
}

/// Multiplies an amount by its unit and gives millisatoshis. A bitcoin is
/// 10^11 of them. A pico-bitcoin is a tenth of one, so its last digit must
/// be zero.
fn scale(total: Int, multiplier: String) -> Result(Msat, ParseError) {
  // The `p` row with a guard comes first, so the other `p` row has only
  // amounts with a last digit that is not zero.
  use value <- result.try(case multiplier {
    "" -> Ok(total * 100_000_000_000)
    "m" -> Ok(total * 100_000_000)
    "u" -> Ok(total * 100_000)
    "n" -> Ok(total * 100)
    "p" if total % 10 == 0 -> Ok(total / 10)
    "p" -> Error(FractionOfMillisatoshi)
    _ -> Error(MalformedAmount)
  })

  // `value` is never negative, so the only error is one that is too large.
  msat.from_int(value) |> result.replace_error(AmountTooLarge)
}

/// The bytes that are hashed and signed: the prefix in lower case, then the
/// data before the signature, with zero bits added to complete the last
/// byte.
fn signed_bytes(prefix: String, signed: BitArray) -> BitArray {
  let padding = { 8 - bit_array.bit_size(signed) % 8 } % 8
  <<prefix:utf8, signed:bits, 0:size(padding)>>
}

/// Splits the data into the signed part, the 64 bytes of `r` and `s`, and
/// the recovery id, which must be 0 to 3.
fn split_signature(
  data: BitArray,
  signed_bits: Int,
) -> Result(#(BitArray, BitArray, Int), ParseError) {
  case data {
    <<_:bits-size(signed_bits), _:bytes-size(64), id:size(8)>> if id > 3 ->
      Error(InvalidRecoveryId)
    <<signed:bits-size(signed_bits), signature:bytes-size(64), id:size(8)>> ->
      Ok(#(signed, signature, id))
    _ -> Error(TooShort)
  }
}

/// The timestamp and what the tagged fields say.
fn read_signed(signed: BitArray) -> Result(#(Int, Details), ParseError) {
  let empty =
    Fields(
      payment_hash: None,
      payment_secret: None,
      description: None,
      description_hash: None,
      metadata: None,
      payee: None,
      expiry: None,
      final_cltv_delta: None,
      features: None,
      fallbacks: [],
      routes: [],
      blinded_paths: [],
    )

  // `parse` already checked that there are enough bits for a timestamp.
  case signed {
    <<timestamp:size(35), rest:bits>> -> {
      use fields <- result.try(read_fields(rest, empty))
      use details <- result.map(finish(fields))
      #(timestamp, details)
    }
    _ -> Error(TooShort)
  }
}

/// Reads tagged fields until nothing is left. Each one starts with a type
/// (one group) and a length (two groups). Leftover bits that cannot be a
/// whole field are refused. If they were ignored, they would be signed data
/// that this reader had never read.
fn read_fields(bits: BitArray, fields: Fields) -> Result(Fields, ParseError) {
  // The end is checked first. After it, a whole field's type and length
  // must be there.
  case bits {
    <<>> -> Ok(fields)
    <<tag:size(5), length:size(10), rest:bits>> -> {
      let size = length * 5

      // A length that goes past the end means that the field was cut
      // short. The signature is not part of `bits`, so it cannot be read
      // as field data.
      case rest {
        <<data:bits-size(size), rest:bits>> -> {
          use fields <- result.try(read_field(tag, data, fields))
          read_fields(rest, fields)
        }
        _ -> Error(TruncatedField)
      }
    }
    _ -> Error(TruncatedField)
  }
}

/// Reads one tagged field. The tag is a bech32 character's number, shown
/// beside each one. An unknown tag is skipped, as BOLT 11 says.
fn read_field(
  tag: Int,
  data: BitArray,
  fields: Fields,
) -> Result(Fields, ParseError) {
  case tag {
    // p
    1 -> {
      use <- once(fields.payment_hash, PaymentHashField)
      use bytes <- result.try(fixed(data, 52, PaymentHashField))
      use hash <- result.map(
        payment_hash.from_bytes(bytes)
        |> result.replace_error(WrongFieldLength(PaymentHashField)),
      )
      Fields(..fields, payment_hash: Some(hash))
    }

    // s
    16 -> {
      use <- once(fields.payment_secret, PaymentSecretField)
      use bytes <- result.map(fixed(data, 52, PaymentSecretField))
      Fields(..fields, payment_secret: Some(bytes))
    }

    // d
    13 -> {
      use <- once(fields.description, DescriptionField)
      use bytes <- result.try(whole_bytes(data, DescriptionField))
      use text <- result.map(
        text.read(bytes) |> result.replace_error(InvalidDescription),
      )
      let description = UntrustedText(stoa_secret.new(text))
      Fields(..fields, description: Some(description))
    }

    // h
    23 -> {
      use <- once(fields.description_hash, DescriptionHashField)
      use bytes <- result.map(fixed(data, 52, DescriptionHashField))
      Fields(..fields, description_hash: Some(bytes))
    }

    // m
    27 -> {
      use <- once(fields.metadata, MetadataField)
      use bytes <- result.map(whole_bytes(data, MetadataField))
      Fields(..fields, metadata: Some(bytes))
    }

    // n
    19 -> {
      use <- once(fields.payee, PayeeField)
      use bytes <- result.try(fixed(data, 53, PayeeField))
      use <- bool.guard(!secp256k1.is_public_key(bytes), Error(InvalidPayeeKey))
      Ok(Fields(..fields, payee: Some(bytes)))
    }

    // x
    6 -> {
      use <- once(fields.expiry, ExpiryField)
      use value <- result.map(number(data, ExpiryField))
      Fields(..fields, expiry: Some(value))
    }

    // c
    24 -> {
      use <- once(fields.final_cltv_delta, FinalCltvField)
      use value <- result.map(number(data, FinalCltvField))
      Fields(..fields, final_cltv_delta: Some(value))
    }

    // 9
    5 -> {
      use <- once(fields.features, FeaturesField)
      use Nil <- result.map(minimal(data, FeaturesField))
      Fields(..fields, features: Some(features.from_field(data)))
    }

    // f
    9 -> {
      use found <- result.map(fallback(data))
      Fields(..fields, fallbacks: list.append(fields.fallbacks, found))
    }

    // r
    3 -> {
      use bytes <- result.try(whole_bytes(data, RouteField))
      use route <- result.map(hops(bytes, []))
      Fields(..fields, routes: list.append(fields.routes, [route]))
    }

    // b
    20 -> {
      use bytes <- result.try(whole_bytes(data, BlindedPathField))
      use paths <- result.map(
        blinded_path.read(bytes) |> result.map_error(blinded_path_error),
      )
      let blinded_paths = list.append(fields.blinded_paths, paths)
      Fields(..fields, blinded_paths:)
    }

    _ -> Ok(fields)
  }
}

/// Refuses a field that has already been read.
fn once(
  existing: Option(a),
  field: Field,
  next: fn() -> Result(Fields, ParseError),
) -> Result(Fields, ParseError) {
  case existing {
    None -> next()
    Some(_) -> Error(RepeatedField(field))
  }
}

/// The bytes of a field that must have this many groups.
fn fixed(
  data: BitArray,
  groups: Int,
  field: Field,
) -> Result(BitArray, ParseError) {
  case bit_array.bit_size(data) == groups * 5 {
    True -> whole_bytes(data, field)
    False -> Error(WrongFieldLength(field))
  }
}

/// A field's bytes without its padding. The padding must be zero and
/// shorter than a group, so the bytes have only one encoding.
fn whole_bytes(data: BitArray, field: Field) -> Result(BitArray, ParseError) {
  let size = bit_array.bit_size(data)
  let padding = size % 8
  let whole = size - padding

  // Five or more bits of padding would be a whole group that was not
  // needed.
  case data {
    <<bytes:bits-size(whole), 0:size(padding)>> if padding < 5 -> Ok(bytes)
    _ -> Error(BadPadding(field))
  }
}

/// A number, most significant group first. No groups means zero, which is
/// its shortest form.
fn number(data: BitArray, field: Field) -> Result(Int, ParseError) {
  use Nil <- result.try(minimal(data, field))

  let size = bit_array.bit_size(data)

  // The size is checked before the bits become an integer.
  case data {
    _ if size > limits.max_number_groups * 5 -> Error(NumberTooLarge(field))
    <<value:size(size)>> -> Ok(value)
    _ -> Error(NumberTooLarge(field))
  }
}

/// Refuses a first group of zero, which gives one value another encoding.
fn minimal(data: BitArray, field: Field) -> Result(Nil, ParseError) {
  case data {
    <<0:size(5), _:bits>> -> Error(NotMinimal(field))
    _ -> Ok(Nil)
  }
}

/// An on-chain address, or nothing if its version is unknown. BOLT 11 says
/// to skip those. BIP 141 gives the sizes of a witness program, and for
/// version 0 only 20 and 32 bytes.
fn fallback(data: BitArray) -> Result(List(Fallback), ParseError) {
  // An unknown version is skipped before its program is read, so nothing
  // about the program can cause a refusal.
  case data {
    <<version:size(5), _:bits>> if version > 18 -> Ok([])
    <<version:size(5), rest:bits>> -> {
      use program <- result.try(whole_bytes(rest, FallbackField))
      let size = bit_array.byte_size(program)

      // Each known version allows only certain sizes.
      case version {
        17 if size == 20 -> Ok([PublicKeyHash(program)])
        18 if size == 20 -> Ok([ScriptHash(program)])
        0 if size == 20 || size == 32 -> Ok([Witness(version, program)])
        _ if version >= 1 && version <= 16 && size >= 2 && size <= 40 ->
          Ok([Witness(version, program)])
        _ -> Error(WrongFieldLength(FallbackField))
      }
    }
    _ -> Error(WrongFieldLength(FallbackField))
  }
}

/// The hops of a route, 51 bytes each. A route needs at least one.
fn hops(bytes: BitArray, found: List(Hop)) -> Result(List(Hop), ParseError) {
  // The end is only valid after at least one hop. Part of a hop matches
  // neither row and is refused.
  case bytes, found {
    <<>>, [_, ..] -> Ok(list.reverse(found))
    <<
      node:bytes-size(33),
      short_channel_id:size(64),
      fee_base_msat:size(32),
      fee_proportional_millionths:size(32),
      cltv_expiry_delta:size(16),
      rest:bytes,
    >>,
      _
    -> {
      let hop =
        Hop(
          node:,
          short_channel_id:,
          fee_base_msat:,
          fee_proportional_millionths:,
          cltv_expiry_delta:,
        )
      hops(rest, [hop, ..found])
    }
    _, _ -> Error(WrongFieldLength(RouteField))
  }
}

/// Requires the fields that every invoice has, and fills in the defaults.
fn finish(fields: Fields) -> Result(Details, ParseError) {
  use payment_hash <- result.try(required(fields.payment_hash, PaymentHashField))
  use destination <- result.try(destination_of(fields))
  use description <- result.map(one_description(fields))

  Details(
    payment_hash:,
    destination:,
    description:,
    metadata: fields.metadata,
    named_payee: fields.payee,
    expiry: option.unwrap(fields.expiry, limits.default_expiry_seconds),
    features: option.lazy_unwrap(fields.features, features.none),
    fallbacks: fields.fallbacks,
  )
}

/// Where the payment goes. Without a blinded path, the payment secret is
/// required. With one, a payment secret or a route is refused: a wallet
/// that used either would go around the path, and show who the payee is.
fn destination_of(fields: Fields) -> Result(Destination, ParseError) {
  case fields.blinded_paths, fields.payment_secret, fields.routes {
    [], secret, routes -> {
      use secret <- result.map(required(secret, PaymentSecretField))
      Direct(
        payment_secret: stoa_secret.new(secret),
        final_cltv_delta: option.unwrap(
          fields.final_cltv_delta,
          limits.default_final_cltv_delta,
        ),
        routes:,
      )
    }

    // The final delay is dropped here. Each path's delay includes it.
    [first, ..others], None, [] -> Ok(Blinded(first:, others:))
    [_, ..], Some(_), _ -> Error(NotWithBlindedPath(PaymentSecretField))
    [_, ..], None, [_, ..] -> Error(NotWithBlindedPath(RouteField))
  }
}

/// The description or its hash. There must be exactly one of them, so two
/// readers never show different ones.
fn one_description(fields: Fields) -> Result(Description, ParseError) {
  case fields.description, fields.description_hash {
    Some(text), None -> Ok(Inline(text))
    None, Some(hash) -> Ok(Hashed(hash))
    None, None | Some(_), Some(_) -> Error(NotOneDescription)
  }
}

/// A field that must be there.
fn required(field: Option(a), name: Field) -> Result(a, ParseError) {
  option.to_result(field, MissingField(name))
}

/// The key that the signature must be valid for: the one in the `n` field,
/// or the one recovered from the signature. The low `s` is required only
/// with an `n` field. `r` and `s` must be in range in both cases, so this
/// does not depend on what the caller's signature check does.
fn payee_of(
  contents: Contents,
  digest: BitArray,
) -> Result(BitArray, VerifyError) {
  // The signature is always 64 bytes, so the last row is never reached. It
  // would refuse the invoice.
  case contents.signature, contents.details.named_payee {
    <<r:size(256), s:size(256)>>, named -> {
      let in_range = secp256k1.in_range(r) && secp256k1.in_range(s)

      // With a named payee, the key is never recovered.
      case named, in_range, secp256k1.is_low_s(s) {
        _, False, _ -> Error(InvalidSignature)
        Some(_), True, False -> Error(HighS)
        Some(key), True, True -> Ok(key)
        None, True, _ ->
          secp256k1.recover(digest, r, s, contents.recovery_id)
          |> result.replace_error(NotRecoverable)
      }
    }
    _, _ -> Error(InvalidSignature)
  }
}
