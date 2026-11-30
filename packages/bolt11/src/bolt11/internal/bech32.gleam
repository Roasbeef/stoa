//// Bech32 text (BIP 173), without its 90-character limit, as BOLT 11
//// requires.
////
//// This code decides nothing about an invoice. It checks the characters,
//// the case and the checksum, and then returns the text before the
//// separator and the 5-bit groups after it, without the checksum. Each
//// group is five bits of one bit array. So a caller can take fields of any
//// size from it and keep the exact bits that were signed.
////
//// The checksum only catches mistakes. Anyone can compute a valid one for
//// a changed invoice, so only the signature shows who wrote it. Only
//// bech32's own checksum is accepted, and not bech32m's.

import gleam/bit_array
import gleam/bool
import gleam/int
import gleam/list
import gleam/result
import gleam/string

/// Why text is not bech32. No variant holds any of the text.
pub type Bech32Error {
  /// It has both upper-case and lower-case letters, which BIP 173 forbids.
  MixedCase

  /// It has a character outside printable ASCII, or one after the separator
  /// that is not in the alphabet.
  InvalidCharacter

  /// It has no separator (the last `1`), nothing before the separator, or
  /// too little after it for a checksum.
  Incomplete

  /// The checksum does not match.
  BadChecksum
}

/// Checked bech32 text.
pub type Decoded {
  Decoded(
    /// The text before the separator, in lower case. The checksum and an
    /// invoice's signature are over the lower-case form, even when the text
    /// itself is in upper case.
    prefix: String,
    /// The groups after the separator, five bits each, without the checksum.
    data: BitArray,
  )
}

/// Which cases the letters so far have used.
type Case {
  NoLetters
  Lower
  Upper
}

/// Reads bech32 text. A caller must limit its length first.
///
/// ## Examples
///
/// ```gleam
/// bech32.decode("A12uel5l")
/// // -> Error(MixedCase)
/// ```
pub fn decode(text: String) -> Result(Decoded, Bech32Error) {
  use Nil <- result.try(check_characters(bit_array.from_string(text), NoLetters))

  // Every character is ASCII and all the letters have one case, so this
  // changes nothing but that case.
  let lower = string.lowercase(text)

  // The prefix can contain a `1` and the data cannot, so the last one is
  // the separator.
  use #(prefix, data) <- result.try(
    case list.reverse(string.split(lower, "1")) {
      [data, first, ..rest] ->
        Ok(#(string.join(list.reverse([first, ..rest]), "1"), data))
      [_] | [] -> Error(Incomplete)
    },
  )

  use <- bool.guard(prefix == "", Error(Incomplete))

  use #(groups, residue) <- result.try(read_groups(
    bit_array.from_string(data),
    <<>>,
    expand(prefix),
  ))

  // The last six groups are the checksum, which is 30 bits.
  let size = bit_array.bit_size(groups) - 30

  // A valid codeword, with its checksum, leaves a residue of one.
  case groups {
    <<data:bits-size(size), _:bits-size(30)>> if size >= 0 && residue == 1 ->
      Ok(Decoded(prefix:, data:))
    _ if size < 0 -> Error(Incomplete)
    _ -> Error(BadChecksum)
  }
}

/// Checks that every byte is printable ASCII and that the letters have one
/// case.
fn check_characters(bytes: BitArray, seen: Case) -> Result(Nil, Bech32Error) {
  case bytes, seen {
    <<>>, _ -> Ok(Nil)
    <<byte, _:bytes>>, Lower if byte >= 0x41 && byte <= 0x5a -> Error(MixedCase)
    <<byte, _:bytes>>, Upper if byte >= 0x61 && byte <= 0x7a -> Error(MixedCase)
    <<byte, rest:bytes>>, _ if byte >= 0x41 && byte <= 0x5a ->
      check_characters(rest, Upper)
    <<byte, rest:bytes>>, _ if byte >= 0x61 && byte <= 0x7a ->
      check_characters(rest, Lower)
    <<byte, rest:bytes>>, _ if byte >= 33 && byte <= 126 ->
      check_characters(rest, seen)
    _, _ -> Error(InvalidCharacter)
  }
}

/// Reads the groups and adds each one to the checksum.
fn read_groups(
  bytes: BitArray,
  groups: BitArray,
  residue: Int,
) -> Result(#(BitArray, Int), Bech32Error) {
  // Each character gives a group, which is kept and added to the checksum.
  case bytes {
    <<>> -> Ok(#(groups, residue))
    <<byte, rest:bytes>> -> {
      use group <- result.try(group_of(byte))
      let groups = <<groups:bits, group:size(5)>>
      read_groups(rest, groups, polymod(residue, group))
    }
    _ -> Error(InvalidCharacter)
  }
}

/// The checksum after the prefix: the high bits of each character, a zero,
/// and then the low bits of each.
fn expand(prefix: String) -> Int {
  let codes =
    string.to_utf_codepoints(prefix)
    |> list.map(string.utf_codepoint_to_int)
  let high = list.map(codes, int.bitwise_shift_right(_, 5))
  let low = list.map(codes, int.bitwise_and(_, 31))

  list.flatten([high, [0], low])
  |> list.fold(1, polymod)
}

/// Adds one group to BIP 173's checksum.
@internal
pub fn polymod(residue: Int, group: Int) -> Int {
  let top = int.bitwise_shift_right(residue, 25)
  let shifted =
    int.bitwise_and(residue, 0x1ffffff)
    |> int.bitwise_shift_left(5)
    |> int.bitwise_exclusive_or(group)

  // Each of the five top bits selects one term of the generator.
  [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
  |> list.index_fold(shifted, fn(sum, term, bit) {
    case int.bitwise_and(int.bitwise_shift_right(top, bit), 1) {
      1 -> int.bitwise_exclusive_or(sum, term)
      _ -> sum
    }
  })
}

/// The group for a lower-case character: its place in the alphabet
/// `qpzry9x8gf2tvdw0s3jn54khce6mua7l`.
fn group_of(byte: Int) -> Result(Int, Bech32Error) {
  case byte {
    0x71 -> Ok(0)
    0x70 -> Ok(1)
    0x7a -> Ok(2)
    0x72 -> Ok(3)
    0x79 -> Ok(4)
    0x39 -> Ok(5)
    0x78 -> Ok(6)
    0x38 -> Ok(7)
    0x67 -> Ok(8)
    0x66 -> Ok(9)
    0x32 -> Ok(10)
    0x74 -> Ok(11)
    0x76 -> Ok(12)
    0x64 -> Ok(13)
    0x77 -> Ok(14)
    0x30 -> Ok(15)
    0x73 -> Ok(16)
    0x33 -> Ok(17)
    0x6a -> Ok(18)
    0x6e -> Ok(19)
    0x35 -> Ok(20)
    0x34 -> Ok(21)
    0x6b -> Ok(22)
    0x68 -> Ok(23)
    0x63 -> Ok(24)
    0x65 -> Ok(25)
    0x36 -> Ok(26)
    0x6d -> Ok(27)
    0x75 -> Ok(28)
    0x61 -> Ok(29)
    0x37 -> Ok(30)
    0x6c -> Ok(31)
    _ -> Error(InvalidCharacter)
  }
}
