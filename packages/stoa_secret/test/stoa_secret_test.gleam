//// Tests that a `Secret` returns its value and never prints it.
////
//// A crash report is also a kind of output, but only a package that may
//// hold foreign code can catch one, so `stoa_crypto` tests that.

import gleam/string
import gleeunit
import stoa_secret

pub fn main() -> Nil {
  gleeunit.main()
}

/// A record that holds a secret, as the ones in other packages do.
type Holder {
  Holder(name: String, secret: stoa_secret.Secret(BitArray))
}

const key: BitArray = <<"correct horse battery":utf8>>

pub fn expose_returns_the_value_test() {
  assert stoa_secret.expose(stoa_secret.new(key)) == key
  assert stoa_secret.expose(stoa_secret.new(["a", "b"])) == ["a", "b"]
}

/// `string.inspect` prints bytes either as text or as numbers, so both
/// forms are checked. The first assertion shows that the same check does
/// find bytes that are not wrapped.
pub fn a_secret_is_not_printed_test() {
  assert string.contains(string.inspect(key), "battery")

  let printed = string.inspect(Holder("k", stoa_secret.new(key)))
  assert string.contains(printed, "Holder(\"k\"")
  assert !string.contains(printed, "battery")
  assert !string.contains(printed, "99, 111")

  let text = string.inspect(stoa_secret.new("correct horse battery"))
  assert !string.contains(text, "battery")
}
