//// Small readers that accept only one form of each value. They check the
//// size first, and make one pass over the bytes. There are no regular
//// expressions.

import gleam/bit_array
import gleam/bool
import gleam/int
import gleam/result
import gleam/string
import l402/limits

/// Whether every byte passes a check. Empty text passes, so a caller that
/// needs a value must check its size too.
pub fn every_byte(text: String, check: fn(Int) -> Bool) -> Bool {
  every_byte_loop(bit_array.from_string(text), check)
}

/// Checks the bytes one at a time, and stops at the first that fails.
fn every_byte_loop(bytes: BitArray, check: fn(Int) -> Bool) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bytes>> ->
      case check(byte) {
        True -> every_byte_loop(rest, check)
        False -> False
      }
    _ -> False
  }
}

/// Whether a byte is a decimal digit.
pub fn is_digit(byte: Int) -> Bool {
  byte >= 0x30 && byte <= 0x39
}

/// Whether a byte is a lower-case letter.
pub fn is_lower(byte: Int) -> Bool {
  byte >= 0x61 && byte <= 0x7a
}

/// Whether text is a name: visible ASCII, without the characters that
/// separate the parts of a caveat, or a quotation mark or backslash.
pub fn is_name(name: String) -> Bool {
  name != ""
  && string.byte_size(name) <= limits.max_name_bytes
  && every_byte(name, is_name_byte)
}

/// Whether a byte can be in a name.
fn is_name_byte(byte: Int) -> Bool {
  case byte {
    // A quotation mark, a comma, a colon, an equals sign and a backslash.
    0x22 | 0x2c | 0x3a | 0x3d | 0x5c -> False
    _ -> byte > 0x20 && byte < 0x7f
  }
}

/// Whether text is visible ASCII, with no spaces, and within a limit.
pub fn is_visible(value: String, max_bytes: Int) -> Bool {
  value != ""
  && string.byte_size(value) <= max_bytes
  && every_byte(value, fn(byte) { byte > 0x20 && byte < 0x7f })
}

/// Reads an integer from zero to a limit. It has only digits, and no
/// leading zeros. The limit must have at most 19 digits. Longer text is
/// refused before it can become a large integer.
pub fn decimal(digits: String, limit: Int) -> Result(Int, Nil) {
  let size = string.byte_size(digits)
  use <- bool.guard(size == 0 || size > 19, Error(Nil))
  use <- bool.guard(!every_byte(digits, is_digit), Error(Nil))
  use <- bool.guard(size > 1 && string.starts_with(digits, "0"), Error(Nil))
  use value <- result.try(int.parse(digits))

  // The digits were checked, so the value cannot be negative.
  case value <= limit {
    True -> Ok(value)
    False -> Error(Nil)
  }
}

/// Reads exactly 32 bytes from 64 lower-case hexadecimal digits.
pub fn hex32(digits: String) -> Result(BitArray, Nil) {
  let is_hex = fn(byte) { is_digit(byte) || byte >= 0x61 && byte <= 0x66 }

  // The library's decoder also accepts upper case.
  case string.byte_size(digits) == 64 && every_byte(digits, is_hex) {
    True -> bit_array.base16_decode(digits)
    False -> Error(Nil)
  }
}
