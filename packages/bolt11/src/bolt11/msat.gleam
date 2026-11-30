//// An amount of money, in millisatoshis.
////
//// Money is never a bare integer in Stoa (ADR-001). An `Msat` is never
//// negative and never more than `max`. Every conversion is exact or
//// returns an error, so nothing is ever rounded and nothing can overflow.
//// There are no floats.
////
//// This module is in `bolt11` and not in a package of its own. Every
//// package that handles an amount also compares it with an invoice's
//// amount, so it needs `bolt11` anyway.

import gleam/bool
import gleam/int
import gleam/order.{type Order}

/// The largest amount: all 21 million bitcoin, in millisatoshis.
///
/// No real payment can be larger. The bound is also below 2^63, so a
/// database's signed 64-bit integer can hold every amount. It is above
/// 2^53, so a JSON number in JavaScript cannot hold them all. Write an
/// amount as a string in JSON.
pub const max = 2_100_000_000_000_000_000

/// Millisatoshis in one satoshi.
const per_satoshi = 1000

/// An amount from zero to `max`.
pub opaque type Msat {
  Msat(value: Int)
}

/// Why there is no such amount.
pub type AmountError {
  /// It would be less than zero.
  Negative

  /// It would be more than `max`.
  TooLarge

  /// It is not a whole number of satoshis.
  NotWholeSatoshis
}

/// No money.
///
/// ## Examples
///
/// ```gleam
/// msat.to_int(msat.zero())
/// // -> 0
/// ```
pub fn zero() -> Msat {
  Msat(0)
}

/// An amount from a number of millisatoshis.
///
/// ## Examples
///
/// ```gleam
/// msat.from_int(-1)
/// // -> Error(Negative)
/// ```
pub fn from_int(value: Int) -> Result(Msat, AmountError) {
  use <- bool.guard(value < 0, Error(Negative))
  use <- bool.guard(value > max, Error(TooLarge))
  Ok(Msat(value))
}

/// The number of millisatoshis.
///
/// ## Examples
///
/// ```gleam
/// msat.to_int(amount)
/// // -> 1500
/// ```
pub fn to_int(amount: Msat) -> Int {
  amount.value
}

/// An amount from a number of satoshis.
///
/// ## Examples
///
/// ```gleam
/// msat.from_satoshis(1)
/// // -> Ok(Msat(1000))
/// ```
pub fn from_satoshis(satoshis: Int) -> Result(Msat, AmountError) {
  from_int(satoshis * per_satoshi)
}

/// The number of satoshis. An amount that includes part of a satoshi gives
/// an error, because rounding it either way would change what was asked
/// for.
///
/// ## Examples
///
/// ```gleam
/// msat.to_satoshis(amount_of_1500_msat)
/// // -> Error(NotWholeSatoshis)
/// ```
pub fn to_satoshis(amount: Msat) -> Result(Int, AmountError) {
  case amount.value % per_satoshi {
    0 -> Ok(amount.value / per_satoshi)
    _ -> Error(NotWholeSatoshis)
  }
}

/// The sum of two amounts.
///
/// ## Examples
///
/// ```gleam
/// msat.add(largest, one)
/// // -> Error(TooLarge)
/// ```
pub fn add(left: Msat, right: Msat) -> Result(Msat, AmountError) {
  from_int(left.value + right.value)
}

/// The first amount less the second.
///
/// ## Examples
///
/// ```gleam
/// msat.subtract(msat.zero(), one)
/// // -> Error(Negative)
/// ```
pub fn subtract(left: Msat, right: Msat) -> Result(Msat, AmountError) {
  from_int(left.value - right.value)
}

/// The order of two amounts.
///
/// ## Examples
///
/// ```gleam
/// msat.compare(msat.zero(), one)
/// // -> Lt
/// ```
pub fn compare(left: Msat, right: Msat) -> Order {
  int.compare(left.value, right.value)
}
