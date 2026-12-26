//// Shared helpers for the tests: an invoice encoder, a small model of the
//// bech32 checksum, and functions that read the vector files.
////
//// The encoder is only for tests. It does not use the decoder, so a
//// mistake in one is not repeated in the other. It can also build the
//// wrong invoices that the tests need.

import bolt11.{type VerifiedInvoice}
import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/list
import gleam/string
import simplifile
import stoa_crypto
import stoa_secret

const alphabet: String = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

/// The x coordinate of the generator. As an `r`, it recovers a key for
/// every digest, so an invoice with no `n` field can have any contents.
const generator_x: Int =
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798

/// Parses and verifies with the production functions.
pub fn read(text: String) -> Result(VerifiedInvoice, String) {
  case bolt11.parse(text) {
    Error(error) -> Error(string.inspect(error))
    Ok(invoice) ->
      case
        bolt11.verify(
          invoice,
          sha256: stoa_crypto.sha256,
          ecdsa_verify: stoa_crypto.verify_secp256k1,
        )
      {
        Ok(verified) -> Ok(verified)
        Error(error) -> Error(string.inspect(error))
      }
  }
}

/// The payment secret, the final CLTV delta and the routes of an invoice
/// that must not be blinded.
pub fn direct(
  invoice: VerifiedInvoice,
) -> #(BitArray, Int, List(List(bolt11.Hop))) {
  let assert bolt11.Direct(payment_secret:, final_cltv_delta:, routes:) =
    bolt11.destination(invoice)
  #(stoa_secret.expose(payment_secret), final_cltv_delta, routes)
}

/// One tagged field, with a length that matches its data.
pub fn field(tag: Int, data: BitArray) -> BitArray {
  let groups = bit_array.bit_size(data) / 5
  <<tag:size(5), groups:size(10), data:bits>>
}

/// Bytes as a field's data, with zero padding to a whole group.
pub fn padded(bytes: BitArray) -> BitArray {
  let padding = { 5 - bit_array.bit_size(bytes) % 5 } % 5
  <<bytes:bits, 0:size(padding)>>
}

/// The payment hash field that the tests use.
pub fn hash_field() -> BitArray {
  field(1, padded(<<7:size(256)>>))
}

/// The payment secret field that the tests use.
pub fn secret_field() -> BitArray {
  field(16, padded(<<"a payment secret of thirty-two b":utf8>>))
}

/// The description field that the tests use.
pub fn description_field() -> BitArray {
  field(13, padded(<<"tea":utf8>>))
}

/// An invoice with no `n` field, with these fields after the three that
/// every invoice needs. Its signature recovers a key that nobody holds.
pub fn with_fields(extra: List(BitArray)) -> String {
  invoice("lnbc", [hash_field(), secret_field(), description_field(), ..extra])
}

/// An invoice with no `n` field, with this prefix and exactly these fields.
pub fn invoice(prefix: String, fields: List(BitArray)) -> String {
  let signed = <<
    1_700_000_000:size(35),
    { bit_array.concat(fields) }:bits,
  >>
  signed_invoice(prefix, signed, generator_x, 1, 0)
}

/// An invoice with this signed data and signature.
pub fn signed_invoice(
  prefix: String,
  signed: BitArray,
  r: Int,
  s: Int,
  recovery_id: Int,
) -> String {
  encode(prefix, <<
    signed:bits,
    r:size(256),
    s:size(256),
    recovery_id:size(8),
  >>)
}

/// Bech32 text with a correct checksum, whatever the data.
pub fn encode(prefix: String, data: BitArray) -> String {
  let groups = to_groups(data)
  let checksum = checksum(prefix, groups)
  let symbols = list.append(groups, checksum)
  prefix <> "1" <> string.concat(list.map(symbols, symbol))
}

/// The prefix and the data of bech32 text, without its checksum. It does
/// not check anything.
pub fn raw(text: String) -> #(String, BitArray) {
  let assert [data, first, ..rest] = list.reverse(string.split(text, "1"))
  let prefix = string.join(list.reverse([first, ..rest]), "1")
  let groups =
    string.to_graphemes(string.drop_end(data, 6))
    |> list.map(fn(letter) {
      let assert Ok(#(before, _)) = string.split_once(alphabet, letter)
      <<string.length(before):size(5)>>
    })
  #(prefix, bit_array.concat(groups))
}

/// Flips one bit, counting from zero at the start.
pub fn flip(bits: BitArray, index: Int) -> BitArray {
  let assert <<before:bits-size(index), bit:size(1), rest:bits>> = bits
  <<before:bits, { 1 - bit }:size(1), rest:bits>>
}

/// BIP 173's checksum, from its definition: the remainder of a polynomial,
/// and not the table that `bolt11/internal/bech32` uses. Multiplication in
/// GF(32) is computed from its modulus, and each step divides by the BIP's
/// generator polynomial.
fn checksum(prefix: String, data: List(Int)) -> List(Int) {
  let codes =
    string.to_utf_codepoints(prefix) |> list.map(string.utf_codepoint_to_int)
  let values =
    list.flatten([
      [1],
      list.map(codes, fn(code) { code / 32 }),
      [0],
      list.map(codes, fn(code) { code % 32 }),
      data,
      [0, 0, 0, 0, 0, 0],
    ])
  let assert [a, b, c, d, e, last] = divide(values)
  [a, b, c, d, e, int.bitwise_exclusive_or(last, 1)]
}

/// The remainder after division by BIP 173's generator polynomial:
/// x^6 + 29x^5 + 22x^4 + 20x^3 + 21x^2 + 29x + 18.
fn divide(values: List(Int)) -> List(Int) {
  case values {
    [lead, a, b, c, d, e, f, ..rest] -> {
      let reduce = fn(value, term) {
        int.bitwise_exclusive_or(value, multiply(lead, term))
      }
      divide([
        reduce(a, 29),
        reduce(b, 22),
        reduce(c, 20),
        reduce(d, 21),
        reduce(e, 29),
        reduce(f, 18),
        ..rest
      ])
    }
    remainder -> remainder
  }
}

/// Multiplication in GF(32) with the modulus x^5 + x^3 + 1.
fn multiply(left: Int, right: Int) -> Int {
  case right {
    0 -> 0
    _ -> {
      let rest = multiply(left, right / 2)
      let doubled = case rest * 2 {
        value if value >= 32 -> int.bitwise_exclusive_or(value, 41)
        value -> value
      }
      case right % 2 {
        1 -> int.bitwise_exclusive_or(doubled, left)
        _ -> doubled
      }
    }
  }
}

/// The groups of some bits, whose count must be a multiple of five.
fn to_groups(bits: BitArray) -> List(Int) {
  case bits {
    <<group:size(5), rest:bits>> -> [group, ..to_groups(rest)]
    _ -> []
  }
}

fn symbol(group: Int) -> String {
  string.slice(alphabet, group, 1)
}

/// Reads a vector file. The tests run from the package's directory.
pub fn vectors(path: String, decoder: decode.Decoder(a)) -> a {
  let assert Ok(text) = simplifile.read(path) as path
  let assert Ok(value) = json.parse(text, decoder) as path
  value
}

/// The text of every crafted invoice. The first one names its payee and is
/// valid.
pub fn crafted_texts() -> List(String) {
  vectors(
    "test/vectors/crafted_invoices.json",
    decode.list(decode.at(["invoice"], decode.string)),
  )
}

/// A field of hexadecimal bytes in a vector file.
pub fn hex() -> decode.Decoder(BitArray) {
  use text <- decode.then(decode.string)
  case bit_array.base16_decode(text) {
    Ok(bytes) -> decode.success(bytes)
    Error(Nil) -> decode.failure(<<>>, "hexadecimal")
  }
}

/// Bytes from hexadecimal that a test wrote itself.
pub fn bytes(text: String) -> BitArray {
  let assert Ok(bytes) = bit_array.base16_decode(text)
  bytes
}
