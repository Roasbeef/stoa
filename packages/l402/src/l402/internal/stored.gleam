//// The fields of a stored value: each one's size in two bytes, and then its
//// bytes. A size of two bytes is more than enough for
//// `limits.max_stored_bytes`.

import gleam/bit_array
import gleam/result

/// Writes one field. It must be a whole number of bytes, and shorter than
/// `limits.max_stored_bytes`. Every value here is.
pub fn field(bytes: BitArray) -> BitArray {
  let size = bit_array.byte_size(bytes)
  <<size:size(16), bytes:bits>>
}

/// Reads the next field and what is after it.
pub fn take(bytes: BitArray) -> Result(#(BitArray, BitArray), Nil) {
  case bytes {
    <<size:size(16), field:bytes-size(size), rest:bytes>> -> Ok(#(field, rest))
    _ -> Error(Nil)
  }
}

/// Reads the next field as text.
pub fn take_text(bytes: BitArray) -> Result(#(String, BitArray), Nil) {
  use #(field, rest) <- result.try(take(bytes))
  use text <- result.map(bit_array.to_string(field))
  #(text, rest)
}
