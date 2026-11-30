//// The Unicode rule for an invoice's description (BOLT 1, "Unicode
//// characters validation").
////
//// A reader must refuse text with a character in the general categories
//// Cc, Cf, Cs, Co, Zl or Zp. Those are control, format, surrogate,
//// private-use, line and paragraph separator characters. Some of them can
//// hide text, reverse its direction or add lines to a log. The rule also
//// refuses a newline, and it refuses an emoji made by joining others,
//// because U+200D, which joins them, is a format character.
////
//// The table is from Unicode 17.0.0, and two sources agree on it: Go's
//// `unicode` tables, and Python's `unicodedata` (Unicode 15.1.0). BOLT 1
//// lets a reader also refuse unassigned characters. This one does not,
//// because a newer Unicode version would change which ones they are.
////
//// Text that passes is still untrusted. The rule says nothing about what
//// it says.

import gleam/bit_array
import gleam/list
import gleam/result
import gleam/string

/// Every range of refused characters, with both ends included. UTF-8 has
/// no surrogates, so the range that contains them also covers the
/// private-use characters after them.
const refused: List(#(Int, Int)) = [
  #(0x0, 0x1f),
  #(0x7f, 0x9f),
  #(0xad, 0xad),
  #(0x600, 0x605),
  #(0x61c, 0x61c),
  #(0x6dd, 0x6dd),
  #(0x70f, 0x70f),
  #(0x890, 0x891),
  #(0x8e2, 0x8e2),
  #(0x180e, 0x180e),
  #(0x200b, 0x200f),
  #(0x2028, 0x202e),
  #(0x2060, 0x2064),
  #(0x2066, 0x206f),
  #(0xd800, 0xf8ff),
  #(0xfeff, 0xfeff),
  #(0xfff9, 0xfffb),
  #(0x110bd, 0x110bd),
  #(0x110cd, 0x110cd),
  #(0x13430, 0x1343f),
  #(0x1bca0, 0x1bca3),
  #(0x1d173, 0x1d17a),
  #(0xe0001, 0xe0001),
  #(0xe0020, 0xe007f),
  #(0xf0000, 0xffffd),
  #(0x100000, 0x10fffd),
]

/// The text in some bytes, if they are UTF-8 and BOLT 1 allows every
/// character.
///
/// ## Examples
///
/// ```gleam
/// text.read(<<"a\nb":utf8>>)
/// // -> Error(Nil)
/// ```
pub fn read(bytes: BitArray) -> Result(String, Nil) {
  use text <- result.try(bit_array.to_string(bytes))

  // Codepoints are checked, not graphemes, because one grapheme can contain
  // a refused character beside an allowed one.
  let is_allowed =
    string.to_utf_codepoints(text)
    |> list.map(string.utf_codepoint_to_int)
    |> list.all(is_allowed)

  // One refused character refuses the whole text, and none is removed.
  case is_allowed {
    True -> Ok(text)
    False -> Error(Nil)
  }
}

/// Whether a codepoint is outside every refused range.
fn is_allowed(codepoint: Int) -> Bool {
  !list.any(refused, fn(range) { codepoint >= range.0 && codepoint <= range.1 })
}
