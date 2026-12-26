//// An invoice's feature bits (BOLT 9).
////
//// Features come in pairs. The even bit of a pair means that the payer
//// must support the feature, and the odd bit means that it may. BOLT 11
//// says to ignore an unknown odd bit, and not to pay an invoice that has
//// an unknown even one.
////
//// Stoa makes no payments, so only the wallet knows which bits are known.
//// The spending policy must call `unsupported` with the wallet's list, and
//// must not pay if the result is not empty. Nothing here does that for it.
////
//// BOLT 11 also says not to pay if a known feature's dependencies are
//// missing. Today the only dependency of a feature that invoices use is
//// `payment_secret`, for `basic_mpp`. BOLT 9 now assumes that feature, and
//// `bolt11.parse` already requires the payment secret itself, or a blinded
//// path in its place.

import gleam/list

/// The feature bits that are set, in an invoice or in a blinded path.
pub opaque type Features {
  Features(bits: List(Int))
}

/// No features, which is what an invoice without the field has.
///
/// ## Examples
///
/// ```gleam
/// features.bits(features.none())
/// // -> []
/// ```
pub fn none() -> Features {
  Features([])
}

/// The features in a field's bits. The last bit is number zero.
///
/// ## Examples
///
/// ```gleam
/// features.bits(features.from_field(<<0b01010:5>>))
/// // -> [1, 3]
/// ```
@internal
pub fn from_field(field: BitArray) -> Features {
  Features(set_bits(field, []) |> number)
}

/// Every bit that is set, lowest first.
///
/// ## Examples
///
/// ```gleam
/// features.bits(features)
/// // -> [8, 14, 99]
/// ```
pub fn bits(features: Features) -> List(Int) {
  features.bits
}

/// The bits that the payer must support but does not. `supported` lists
/// both bits of each feature that the wallet supports. A payer must not
/// pay unless the result is empty.
///
/// ## Examples
///
/// ```gleam
/// features.unsupported(features, [8, 9, 14, 15])
/// // -> [100]
/// ```
pub fn unsupported(features: Features, supported: List(Int)) -> List(Int) {
  list.filter(features.bits, fn(bit) {
    bit % 2 == 0 && !list.contains(supported, bit)
  })
}

/// Reads a field's bits from the first to the last. The last one read is
/// at the front, so the list starts with bit zero.
fn set_bits(field: BitArray, read: List(Int)) -> List(Int) {
  case field {
    <<bit:1, rest:bits>> -> set_bits(rest, [bit, ..read])
    _ -> read
  }
}

/// The positions of the ones in a list of bits.
fn number(bits: List(Int)) -> List(Int) {
  list.index_fold(bits, [], fn(found, bit, index) {
    case bit {
      1 -> [index, ..found]
      _ -> found
    }
  })
  |> list.reverse
}
