//// Public-key recovery, checked against two sources that Stoa did not
//// write: decred's secp256k1, and Wycheproof (see vectors/SOURCES.txt).
////
//// Wycheproof has no recovery tests, but its ECDSA tests can check
//// recovery. A signature is valid for a key exactly when one of the four
//// recovery ids recovers that key from it. So each test says which keys
//// must be found, and which must not.

import bolt11/internal/secp256k1
import bolt11_support as support
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/result
import qcheck
import stoa_crypto

const prime = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f

const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

const generator_x =
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798

/// The seed of the property tests here.
const seed = 1103

pub fn decred_recovers_the_same_keys_test() {
  let vector = {
    use name <- decode.field("name", decode.string)
    use digest <- decode.field("digest", support.hex())
    use r <- decode.field("r", support.hex())
    use s <- decode.field("s", support.hex())
    use id <- decode.field("id", decode.int)
    use key <- decode.field("key", support.hex())
    decode.success(#(name, digest, to_int(r), to_int(s), id, key))
  }
  let vectors =
    support.vectors("test/vectors/recovery.json", decode.list(vector))
  assert list.length(vectors) == 186

  list.each(vectors, fn(vector) {
    let #(name, digest, r, s, id, key) = vector
    let expected = case key {
      <<>> -> Error(Nil)
      key -> Ok(key)
    }
    assert secp256k1.recover(digest, r, s, id) == expected
      as { name <> " " <> int.to_string(id) }
  })

  // Each kind of input must be in the file, or its checks would not run.
  let found = fn(name, with_key) {
    list.any(vectors, fn(vector) {
      vector.0 == name && { vector.5 != <<>> } == with_key
    })
  }
  assert found("high r", True) && found("no such point", False)
  assert found("the key is infinity", False) && found("the other point", True)
  assert found("r is zero", False) && found("s is zero", False)
  assert found("r is the order", False) && found("s is the order", False)
  assert found("x is the prime", False) && found("x is the prime", True)
  assert found("digest is the largest", True)
  assert list.any(vectors, fn(v) { v.4 == 2 && v.5 != <<>> })
  assert list.any(vectors, fn(v) { v.4 == 3 && v.5 != <<>> })
}

fn to_int(bytes: BitArray) -> Int {
  let assert <<value:size(256)>> = bytes
  value
}

/// One key and its tests: the id, comment, message, signature and result.
type Group {
  Group(key: BitArray, tests: List(#(Int, String, BitArray, BitArray, String)))
}

/// The Wycheproof tests, which the crypto package owns.
fn wycheproof() -> List(Group) {
  let case_ = {
    use id <- decode.field("id", decode.int)
    use comment <- decode.field("comment", decode.string)
    use message <- decode.field("msg", support.hex())
    use signature <- decode.field("sig", support.hex())
    use result <- decode.field("result", decode.string)
    decode.success(#(id, comment, message, signature, result))
  }
  let group = {
    use key <- decode.field("key", support.hex())
    use tests <- decode.field("tests", decode.list(case_))
    let assert <<4, x:size(256), y:size(256)>> = key
    decode.success(Group(<<{ 2 + y % 2 }:size(8), x:size(256)>>, tests))
  }
  support.vectors(
    "../stoa_crypto/test/vectors/wycheproof_secp256k1.json",
    decode.at(["groups"], decode.list(group)),
  )
}

pub fn recovery_finds_the_key_exactly_when_wycheproof_says_valid_test() {
  let results = {
    use group <- list.flat_map(wycheproof())
    use #(id, comment, message, signature, expected) <- list.map(group.tests)
    let assert Ok(digest) = stoa_crypto.sha256(message)

    // A signature of any other length is invalid, and has no r and s.
    let found = case signature {
      <<r:size(256), s:size(256)>> ->
        list.filter([0, 1, 2, 3], fn(recovery_id) {
          secp256k1.recover(digest, r, s, recovery_id) == Ok(group.key)
        })
      _ -> []
    }
    let valid = case expected {
      "valid" -> True
      "invalid" -> False
      _ -> panic as expected
    }
    assert { found != [] } == valid as { int.to_string(id) <> " " <> comment }
    #(valid, found)
  }
  assert list.length(results) == 252
  assert list.length(list.filter(results, fn(r) { r.0 })) == 167

  // At least one valid signature needs a high recovery id.
  assert list.any(results, fn(r) { list.any(r.1, fn(id) { id >= 2 }) })
}

pub fn every_wycheproof_key_is_a_point_test() {
  list.each(wycheproof(), fn(group) {
    assert secp256k1.is_public_key(group.key)
  })
}

// --- inputs that must be refused ------------------------------------------------

pub fn a_digest_that_is_not_32_bytes_is_refused_test() {
  // A digest of one would give the point at infinity here, so it is two.
  let recover = fn(digest) { secp256k1.recover(digest, generator_x, 1, 0) }
  assert recover(<<1:size(256)>>) == Error(Nil)
  assert result.is_ok(recover(<<2:size(256)>>))
  [<<>>, <<2:size(248)>>, <<2:size(255)>>, <<2:size(257)>>, <<2:size(264)>>]
  |> list.each(fn(digest) {
    assert recover(digest) == Error(Nil)
  })
}

/// A digest above the order is the same as its remainder.
pub fn a_digest_is_reduced_by_the_order_test() {
  let recover = fn(value: Int) {
    secp256k1.recover(<<value:size(256)>>, generator_x, 5, 1)
  }
  assert recover(order) == recover(0)
  assert recover(order + 9) == recover(9)
  assert recover(order - 1) != recover(order)
}

pub fn values_out_of_range_are_refused_test() {
  let recover = fn(r, s, id) { secp256k1.recover(<<1:size(256)>>, r, s, id) }
  [-1, 0, order, order + 1]
  |> list.each(fn(value) {
    assert !secp256k1.in_range(value)
    assert recover(value, 1, 0) == Error(Nil)
    assert recover(generator_x, value, 0) == Error(Nil)
  })
  [-1, 4, 5, 255]
  |> list.each(fn(id) {
    assert recover(generator_x, 1, id) == Error(Nil)
  })
  assert secp256k1.in_range(1) && secp256k1.in_range(order - 1)
}

/// With the high recovery ids, the x coordinate is `r` plus the order. It
/// must still be below the prime, not reduced by it.
pub fn an_x_past_the_field_is_refused_test() {
  let recover = fn(r, id) { secp256k1.recover(<<1:size(256)>>, r, 1, id) }
  list.each([2, 3], fn(id) {
    assert recover(prime - order, id) == Error(Nil)
    assert recover(prime - order + 1, id) == Error(Nil)
    assert recover(generator_x, id) == Error(Nil)
  })
}

pub fn the_low_half_ends_at_half_the_order_test() {
  assert secp256k1.is_low_s(order / 2)
  assert !secp256k1.is_low_s(order / 2 + 1)
}

pub fn only_a_compressed_point_is_a_public_key_test() {
  assert secp256k1.is_public_key(<<2, generator_x:size(256)>>)
  assert secp256k1.is_public_key(<<3, generator_x:size(256)>>)
  [
    <<>>,
    <<0>>,
    <<4, generator_x:size(256)>>,
    <<2, 0:size(256)>>,
    <<2, prime:size(256)>>,
    <<2, { prime + 1 }:size(256)>>,
    <<2, generator_x:size(256), 0>>,
    <<2, generator_x:size(248)>>,
  ]
  |> list.each(fn(bytes) {
    assert !secp256k1.is_public_key(bytes)
  })
}

// --- properties -------------------------------------------------------------------

/// OpenSSL accepts each key that is recovered, refuses the key with the
/// other sign, and refuses the key for another digest. OpenSSL was written
/// separately, so it is the judge here. A half of the generated values
/// have a point, and the test checks that enough of them do.
pub fn openssl_agrees_with_every_recovered_key_test() {
  let word = qcheck.map(qcheck.fixed_size_bit_array(256), to_int_bits)
  let checked =
    list.map(generated(word, 60), fn(values) {
      let #(digest, r, s) = values
      use id <- list.map([0, 1])
      case secp256k1.recover(digest, r, s, id) {
        Error(Nil) -> 0
        Ok(key) -> {
          let verify = fn(key, digest) {
            stoa_crypto.verify_secp256k1(key, digest, <<
              r:size(256),
              s:size(256),
            >>)
          }
          let assert <<sign:size(8), x:size(256)>> = key
          let assert <<value:size(256)>> = digest
          let other = int.bitwise_exclusive_or(value, 1)

          assert verify(key, digest)
          assert secp256k1.is_public_key(key)
          assert !verify(<<{ 5 - sign }:size(8), x:size(256)>>, digest)
          assert !verify(key, <<other:size(256)>>)
          1
        }
      }
    })
    |> list.flatten
    |> int.sum
  assert checked > 40
}

fn to_int_bits(bits: BitArray) -> Int {
  let assert <<value:size(256)>> = bits
  value
}

/// Digests with an `r` and an `s` in range, from the fixed seed.
fn generated(
  word: qcheck.Generator(Int),
  count: Int,
) -> List(#(BitArray, Int, Int)) {
  let in_range = qcheck.map(word, fn(value) { value % { order - 1 } + 1 })
  let digest = qcheck.map(word, fn(value) { <<value:size(256)>> })
  let triple =
    qcheck.map2(digest, qcheck.tuple2(in_range, in_range), fn(digest, pair) {
      #(digest, pair.0, pair.1)
    })
  let #(values, _) = qcheck.generate(triple, count, qcheck.seed(seed))
  values
}
