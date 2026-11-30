//// `Msat`: its bounds, its exact conversions, and arithmetic compared with
//// plain integers, which is the simplest model there is.

import bolt11/msat.{Negative, NotWholeSatoshis, TooLarge}
import gleam/int
import gleam/list
import gleam/result
import qcheck

/// The seed of the property tests here.
const seed = 2099

pub fn the_bounds_are_exact_test() {
  assert msat.from_int(-1) == Error(Negative)
  assert msat.from_int(0) == Ok(msat.zero())
  assert msat.from_int(msat.max + 1) == Error(TooLarge)
  let assert Ok(largest) = msat.from_int(msat.max)
  assert msat.to_int(largest) == msat.max
  assert msat.max == 21_000_000 * 100_000_000 * 1000
}

pub fn satoshis_convert_exactly_or_not_at_all_test() {
  let assert Ok(three) = msat.from_satoshis(3)
  assert msat.to_int(three) == 3000
  assert msat.to_satoshis(three) == Ok(3)
  assert msat.from_satoshis(-1) == Error(Negative)
  assert msat.from_satoshis(msat.max / 1000 + 1) == Error(TooLarge)
  assert result.is_ok(msat.from_satoshis(msat.max / 1000))

  [1, 999, 1001, 1999]
  |> list.each(fn(value) {
    let assert Ok(amount) = msat.from_int(value)
    assert msat.to_satoshis(amount) == Error(NotWholeSatoshis)
  })
}

pub fn arithmetic_never_leaves_the_range_test() {
  let assert Ok(one) = msat.from_int(1)
  let assert Ok(largest) = msat.from_int(msat.max)
  assert msat.add(largest, one) == Error(TooLarge)
  assert msat.add(largest, msat.zero()) == Ok(largest)
  assert msat.subtract(msat.zero(), one) == Error(Negative)
  assert msat.subtract(largest, largest) == Ok(msat.zero())
}

/// Each result is what plain integers give, or an error exactly when that
/// is out of range. The generator is weighted towards both ends.
pub fn msat_agrees_with_plain_integers_test() {
  let near_the_top =
    qcheck.map(qcheck.bounded_int(0, 2000), int.subtract(msat.max, _))
  let amount =
    qcheck.from_generators(qcheck.bounded_int(0, 2000), [
      near_the_top,
      qcheck.bounded_int(0, msat.max),
    ])
  use #(a, b) <- qcheck.run(
    qcheck.default_config()
      |> qcheck.with_test_count(2000)
      |> qcheck.with_seed(qcheck.seed(seed)),
    qcheck.tuple2(amount, amount),
  )
  let assert Ok(left) = msat.from_int(a)
  let assert Ok(right) = msat.from_int(b)
  let model = fn(value) {
    case value < 0, value > 2_100_000_000_000_000_000 {
      True, _ -> Error(Negative)
      False, True -> Error(TooLarge)
      False, False -> Ok(value)
    }
  }

  assert result.map(msat.add(left, right), msat.to_int) == model(a + b)
  assert result.map(msat.subtract(left, right), msat.to_int) == model(a - b)
  assert msat.compare(left, right) == int.compare(a, b)
  assert result.is_ok(msat.to_satoshis(left)) == { a % 1000 == 0 }
  case msat.to_satoshis(left) {
    Ok(satoshis) -> {
      assert msat.from_satoshis(satoshis) == Ok(left)
    }
    Error(_) -> Nil
  }
}
