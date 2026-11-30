//// The secp256k1 arithmetic that BOLT11 needs: finding the public key that
//// made a signature, and checking that bytes are a point on the curve.
////
//// Most invoices do not include the payee's key. A reader must find it from
//// the signature, with public-key recovery (SEC 1 version 2, section
//// 4.1.6). OTP's `crypto` can check an ECDSA signature but cannot do this.
////
//// **Every value here is public.** The signature, the digest and the key
//// found from them all come from an invoice that its payee handed out, so
//// the time that this code takes reveals nothing secret. It does not run
//// in constant time, and must never be given a private key or a nonce.
////
//// **Nothing here is trusted alone.** `bolt11.verify` also has the
//// signature checked under the recovered key by the function it was given,
//// which is OpenSSL's in production. A mistake in this arithmetic can
//// refuse a good invoice, but the key it returns must still pass OpenSSL.
////
//// Points use Jacobian coordinates: `(x, y, z)` is the point
//// `(x / z^2, y / z^3)`. This needs one slow modular inverse at the end of
//// a multiplication instead of one at every step. `add` handles infinity,
//// equal points and opposite points explicitly, because the formulas for
//// the general case are wrong for them and the sender chooses the inputs.

import gleam/bool
import gleam/result

/// The prime of the field: 2^256 - 2^32 - 977.
pub const field_prime =
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f

/// The number of points on the curve, which is prime. So every point
/// except infinity has this order.
pub const group_order =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

/// The x coordinate of the generator.
const generator_x =
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798

/// The y coordinate of the generator.
const generator_y =
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8

/// A point in Jacobian coordinates.
type Point {
  /// The identity, which has no coordinates.
  Infinity

  /// Any other point. Its `z` is not zero.
  Jacobian(x: Int, y: Int, z: Int)
}

/// The compressed public key (33 bytes) that made a signature over a
/// digest of 32 bytes.
///
/// The recovery id's low bit says whether the nonce point's `y` is odd. Its
/// other bit says that the point's `x` was at least `group_order`, so `r`
/// had the order subtracted from it. It is an error if `r` or `s` is zero
/// or not below the order, if the recovery id is not 0 to 3, if no such
/// point exists, or if the key would be infinity.
///
/// ## Examples
///
/// ```gleam
/// secp256k1.recover(<<0:256>>, 0, 1, 0)
/// // -> Error(Nil)
/// ```
pub fn recover(
  digest: BitArray,
  r: Int,
  s: Int,
  recovery_id: Int,
) -> Result(BitArray, Nil) {
  use e <- result.try(scalar(digest))
  use <- bool.guard(!in_range(r) || !in_range(s), Error(Nil))
  use <- bool.guard(recovery_id < 0 || recovery_id > 3, Error(Nil))

  // Restore the x coordinate, which must still be in the field, and then
  // the point whose y has the stated parity.
  let x = r + { recovery_id / 2 } * group_order
  use y <- result.try(lift_x(x, recovery_id % 2))

  // The key is (s * R - e * G) / r. Both products are done in one pass.
  let inverse = invert(r, group_order)
  let of_generator = modulo(0 - e * inverse, group_order)
  let of_nonce = s * inverse % group_order
  double_multiply(of_generator, of_nonce, Jacobian(x:, y:, z: 1))
  |> compress
}

/// Whether some bytes are a compressed public key: a first byte of 2 or 3,
/// and an `x` below `field_prime` that is on the curve.
///
/// ## Examples
///
/// ```gleam
/// secp256k1.is_public_key(<<2, 0:256>>)
/// // -> False
/// ```
pub fn is_public_key(bytes: BitArray) -> Bool {
  case bytes {
    <<sign:8, x:size(256)>> if sign == 2 || sign == 3 ->
      result.is_ok(lift_x(x, sign - 2))
    _ -> False
  }
}

/// Whether a number can be the `r` or `s` of a signature: at least one and
/// below the group's order.
///
/// ## Examples
///
/// ```gleam
/// secp256k1.in_range(0)
/// // -> False
/// ```
pub fn in_range(value: Int) -> Bool {
  value > 0 && value < group_order
}

/// Whether `s` is in the lower half of its range. For every signature
/// `(r, s)`, `(r, group_order - s)` is valid too, so a rule that allows only
/// the low `s` stops anyone from changing one into the other.
///
/// ## Examples
///
/// ```gleam
/// secp256k1.is_low_s(1)
/// // -> True
/// ```
pub fn is_low_s(s: Int) -> Bool {
  s <= group_order / 2
}

/// A digest as a number modulo the group's order. Only a digest of 32
/// bytes is accepted, so a longer one is never cut short. Its value can
/// still be more than the order.
fn scalar(digest: BitArray) -> Result(Int, Nil) {
  case digest {
    <<value:size(256)>> -> Ok(value % group_order)
    _ -> Error(Nil)
  }
}

/// The `y` with this parity (0 is even) for an `x`, or an error if no point
/// on the curve has that `x`. `x` must be below the prime, or one point
/// would have two encodings.
fn lift_x(x: Int, parity: Int) -> Result(Int, Nil) {
  use <- bool.guard(x < 0 || x >= field_prime, Error(Nil))
  let square = { x * x % field_prime * x + 7 } % field_prime

  // The prime is 3 modulo 4, so this power is a square root if there is
  // one. If there is none, squaring the result gives another number.
  let root = power(square, { field_prime + 1 } / 4, field_prime, 1)
  use <- bool.guard(root * root % field_prime != square, Error(Nil))

  // No point has a `y` of zero, because the group's order is odd, so the
  // two roots always have different parities.
  case root % 2 == parity {
    True -> Ok(root)
    False -> Ok(field_prime - root)
  }
}

/// The compressed form of a point, or an error for infinity, which has none
/// and is not a public key.
fn compress(point: Point) -> Result(BitArray, Nil) {
  // Every point except infinity has a `z` that can be inverted.
  case point {
    Infinity -> Error(Nil)
    Jacobian(x:, y:, z:) -> {
      let inverse = invert(z, field_prime)
      let square = inverse * inverse % field_prime
      let x = x * square % field_prime
      let y = y * square % field_prime * inverse % field_prime
      Ok(<<{ 2 + y % 2 }:size(8), x:size(256)>>)
    }
  }
}

/// `a * G + b * point`, for scalars below the group's order. It reads one
/// bit of each scalar at a time, from the top, and adds one of three points
/// computed in advance. So both products share the same 256 doublings.
fn double_multiply(a: Int, b: Int, point: Point) -> Point {
  let generator = Jacobian(x: generator_x, y: generator_y, z: 1)
  let both = add(generator, point)
  double_multiply_loop(
    <<a:size(256)>>,
    <<b:size(256)>>,
    generator,
    point,
    both,
    Infinity,
  )
}

/// Doubles the sum once for each pair of bits, then adds the point that the
/// pair selects.
fn double_multiply_loop(
  a: BitArray,
  b: BitArray,
  generator: Point,
  point: Point,
  both: Point,
  sum: Point,
) -> Point {
  // Both scalars have 256 bits, so they run out together.
  case a, b {
    <<a_bit:1, a_rest:bits>>, <<b_bit:1, b_rest:bits>> -> {
      let doubled = double(sum)

      // Each pair of bits selects zero, one or both of the points.
      let next = case a_bit, b_bit {
        0, 0 -> doubled
        1, 0 -> add(doubled, generator)
        0, _ -> add(doubled, point)
        _, _ -> add(doubled, both)
      }

      double_multiply_loop(a_rest, b_rest, generator, point, both, next)
    }
    _, _ -> sum
  }
}

/// Twice a point, with the dbl-2009-l formulas for a curve with `a = 0`.
/// No point has order two, so twice a point is infinity only for infinity.
fn double(point: Point) -> Point {
  // Infinity has no coordinates to put into the formulas.
  case point {
    Infinity -> Infinity
    Jacobian(x:, y:, z:) -> {
      let a = x * x % field_prime
      let b = y * y % field_prime
      let c = b * b % field_prime
      let d = 4 * x * b % field_prime
      let e = 3 * a

      let x3 = modulo(e * e - 2 * d, field_prime)
      let y3 = modulo(e * { d - x3 } - 8 * c, field_prime)
      Jacobian(x: x3, y: y3, z: 2 * y * z % field_prime)
    }
  }
}

/// The sum of two points. If their `x` coordinates are equal, the points
/// are equal and the sum is a doubling, or they are opposite and the sum is
/// infinity. The general formulas would give `z = 0` for both.
fn add(left: Point, right: Point) -> Point {
  // Adding infinity changes nothing, whichever side it is on.
  case left, right {
    Infinity, other | other, Infinity -> other
    Jacobian(x: x1, y: y1, z: z1), Jacobian(x: x2, y: y2, z: z2) -> {
      let z1z1 = z1 * z1 % field_prime
      let z2z2 = z2 * z2 % field_prime
      let u1 = x1 * z2z2 % field_prime
      let u2 = x2 * z1z1 % field_prime
      let s1 = y1 * z2 % field_prime * z2z2 % field_prime
      let s2 = y2 * z1 % field_prime * z1z1 % field_prime

      // With the same denominators, the numerators compare the points.
      case u1 == u2, s1 == s2 {
        True, True -> double(left)
        True, False -> Infinity
        False, _ -> add_distinct(u1, s1, u2 - u1, s2 - s1, z1 * z2)
      }
    }
  }
}

/// The general sum, with the add-1998-cmo-2 formulas. `h` is the difference
/// of the `x` numerators and is not zero. `slope` is the difference of the
/// `y` numerators, and `z` is the product of the two `z`s.
fn add_distinct(u1: Int, s1: Int, h: Int, slope: Int, z: Int) -> Point {
  let hh = h * h % field_prime
  let hhh = h * hh % field_prime
  let v = u1 * hh % field_prime

  let x = modulo(slope * slope - hhh - 2 * v, field_prime)
  let y = modulo(slope * { v - x } - s1 * hhh, field_prime)
  Jacobian(x:, y:, z: modulo(z * h, field_prime))
}

/// `base ^ exponent` modulo `modulus`, by repeated squaring.
fn power(base: Int, exponent: Int, modulus: Int, result: Int) -> Int {
  case exponent, exponent % 2 {
    0, _ -> result
    _, 0 -> power(base * base % modulus, exponent / 2, modulus, result)
    _, _ ->
      power(
        base * base % modulus,
        exponent / 2,
        modulus,
        result * base % modulus,
      )
  }
}

/// The inverse of a number modulo a prime, with the extended Euclidean
/// algorithm. The number must not be a multiple of the prime. Every caller
/// passes an `r` that is in range, or the `z` of a point that is not
/// infinity.
fn invert(value: Int, modulus: Int) -> Int {
  invert_loop(modulus, modulo(value, modulus), 0, 1) |> modulo(modulus)
}

/// Euclid's algorithm. It also tracks which multiple of the value each
/// remainder is.
fn invert_loop(r0: Int, r1: Int, t0: Int, t1: Int) -> Int {
  // When the remainder is zero, `r0` is the greatest common divisor, which
  // is one, and `t0` is the inverse.
  case r1 {
    0 -> t0
    _ -> {
      let quotient = r0 / r1
      invert_loop(r1, r0 - quotient * r1, t1, t0 - quotient * t1)
    }
  }
}

/// The remainder from 0 up to the modulus. `%` keeps the sign of its left
/// side, and a negative result would be a wrong coordinate.
fn modulo(value: Int, modulus: Int) -> Int {
  case value % modulus {
    remainder if remainder < 0 -> remainder + modulus
    remainder -> remainder
  }
}
