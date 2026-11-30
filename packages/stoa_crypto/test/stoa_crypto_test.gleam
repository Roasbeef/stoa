//// The production functions, checked against published values and against
//// Wycheproof (see vectors/SOURCES.txt), and with inputs that make OTP
//// raise.

import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/list
import gleeunit
import simplifile
import stoa_crypto
import stoa_crypto/internal/ffi_crypto
import stoa_secret

pub fn main() -> Nil {
  gleeunit.main()
}

fn bytes(text: String) -> BitArray {
  let assert Ok(bytes) = bit_array.base16_decode(text)
  bytes
}

/// Values whose size is not a whole number of bytes. OTP raises for each.
const partial: List(BitArray) = [<<1:size(1)>>, <<1:size(3)>>, <<1:size(255)>>]

// --- SHA-256 and HMAC-SHA256 -----------------------------------------------------

pub fn sha256_matches_the_published_examples_test() {
  [
    #(<<>>, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    #(
      <<"abc":utf8>>,
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ),
    #(
      <<"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq":utf8>>,
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
  ]
  |> list.each(fn(example) {
    assert stoa_crypto.sha256(example.0) == Ok(bytes(example.1))
  })
}

/// RFC 4231's test cases 1 to 4, 6 and 7. Its fifth is for a shortened
/// output, which Stoa does not use. The key in cases 6 and 7 is longer than
/// SHA-256's block, so it is hashed first.
pub fn hmac_matches_rfc_4231_test() {
  let repeated = fn(byte, count) {
    bit_array.concat(list.repeat(<<byte:size(8)>>, count))
  }
  [
    #(
      repeated(0x0b, 20),
      <<"Hi There":utf8>>,
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    ),
    #(
      <<"Jefe":utf8>>,
      <<"what do ya want for nothing?":utf8>>,
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    ),
    #(
      repeated(0xaa, 20),
      repeated(0xdd, 50),
      "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    ),
    #(
      bytes("0102030405060708090a0b0c0d0e0f10111213141516171819"),
      repeated(0xcd, 50),
      "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    ),
    #(
      repeated(0xaa, 131),
      <<"Test Using Larger Than Block-Size Key - Hash Key First":utf8>>,
      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    ),
    #(
      repeated(0xaa, 131),
      <<
        "This is a test using a larger than block-size key and a larger ":utf8,
        "than block-size data. The key needs to be hashed before being ":utf8,
        "used by the HMAC algorithm.":utf8,
      >>,
      "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    ),
  ]
  |> list.each(fn(example) {
    let assert Ok(mac) =
      stoa_crypto.hmac_sha256(
        key: stoa_secret.new(example.0),
        data: stoa_secret.new(example.1),
      )
    assert stoa_secret.expose(mac) == bytes(example.2)
  })
}

pub fn input_that_is_not_whole_bytes_is_an_error_test() {
  use bits <- list.each(partial)
  let secret = stoa_secret.new
  let whole = secret(<<1, 2, 3>>)
  assert stoa_crypto.sha256(bits) == Error(Nil)
  assert stoa_crypto.hmac_sha256(key: secret(bits), data: whole) == Error(Nil)
  assert stoa_crypto.hmac_sha256(key: whole, data: secret(bits)) == Error(Nil)
}

// --- comparison ---------------------------------------------------------------------

pub fn only_the_same_bytes_are_equal_test() {
  let equal = fn(a, b) {
    stoa_crypto.constant_time_equal(stoa_secret.new(a), stoa_secret.new(b))
  }
  assert equal(<<>>, <<>>)
  assert equal(<<1, 2, 3>>, <<1, 2, 3>>)
  assert !equal(<<1, 2, 3>>, <<1, 2, 4>>)
  assert !equal(<<9, 2, 3>>, <<1, 2, 3>>)
  assert !equal(<<1, 2, 3>>, <<1, 2>>)
  assert !equal(<<>>, <<0>>)

  // The first two here have the same size in bytes when rounded up.
  list.each(partial, fn(bits) {
    assert !equal(bits, bits)
    assert !equal(bits, <<1>>)
    assert !equal(<<1>>, bits)
  })
}

// --- signatures -----------------------------------------------------------------------

/// A key that Wycheproof's file has, and its tests: the id and comment,
/// the message, the signature, and whether it is valid.
fn groups() -> List(#(BitArray, List(#(String, BitArray, BitArray, Bool)))) {
  let hex = {
    use text <- decode.then(decode.string)
    case bit_array.base16_decode(text) {
      Ok(bytes) -> decode.success(bytes)
      Error(Nil) -> decode.failure(<<>>, "hexadecimal")
    }
  }
  let one = {
    use id <- decode.field("id", decode.int)
    use comment <- decode.field("comment", decode.string)
    use message <- decode.field("msg", hex)
    use signature <- decode.field("sig", hex)
    use result <- decode.field("result", decode.string)
    case result {
      "valid" | "invalid" -> {
        let name = int.to_string(id) <> " " <> comment
        decode.success(#(name, message, signature, result == "valid"))
      }
      _ -> decode.failure(#("", <<>>, <<>>, False), "valid or invalid")
    }
  }
  let group = {
    use key <- decode.field("key", hex)
    use tests <- decode.field("tests", decode.list(one))
    let assert <<4, x:size(256), y:size(256)>> = key
    decode.success(#(<<{ 2 + y % 2 }:size(8), x:size(256)>>, tests))
  }
  let path = "test/vectors/wycheproof_secp256k1.json"
  let assert Ok(text) = simplifile.read(path) as path
  let assert Ok(groups) =
    json.parse(text, decode.at(["groups"], decode.list(group)))
  groups
}

pub fn every_wycheproof_test_has_its_result_test() {
  let results = {
    use #(key, tests) <- list.flat_map(groups())
    use #(name, message, signature, valid) <- list.map(tests)
    let assert Ok(digest) = stoa_crypto.sha256(message)
    assert stoa_crypto.verify_secp256k1(key, digest, signature) == valid as name
    valid
  }
  assert list.length(results) == 252
  assert list.length(list.filter(results, fn(valid) { valid })) == 167
}

/// One valid signature. Each change to its inputs must give `False`. Some
/// of them would otherwise make OTP raise.
pub fn bad_input_is_never_a_valid_signature_test() {
  let assert [#(key, tests), ..] = groups()
  let assert Ok(#(_, message, signature, _)) =
    list.find(tests, fn(one) { one.3 })
  let assert Ok(digest) = stoa_crypto.sha256(message)
  let verify = stoa_crypto.verify_secp256k1
  assert verify(key, digest, signature)

  let assert <<sign, x:bytes-size(32)>> = key
  let field_prime =
    0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f
  [
    <<>>,
    <<0>>,
    x,
    <<4, x:bits>>,
    <<4, x:bits, x:bits>>,
    <<{ sign + 4 }, x:bits>>,
    <<{ 5 - sign }, x:bits>>,
    <<key:bits, 0>>,
    <<key:bits, 0:size(1)>>,
    // Not on the curve, so OTP raises for this one, and for the next, whose
    // x is not in the field.
    <<2, 5:size(256)>>,
    <<2, field_prime:size(256)>>,
  ]
  |> list.each(fn(bad) {
    assert !verify(bad, digest, signature)
  })

  // Only the key's own first byte is accepted, of all 256.
  let accepted =
    list.repeat(Nil, 256)
    |> list.index_map(fn(_, first) { first })
    |> list.filter(fn(first) { verify(<<first, x:bits>>, digest, signature) })
  assert accepted == [sign]

  let assert <<start:bytes-size(31), _>> = digest
  [<<>>, start, <<digest:bits, 0>>, <<digest:bits, 0:size(3)>>, <<1:size(3)>>]
  |> list.each(fn(bad) {
    assert !verify(key, bad, signature)
  })

  let assert <<r:bytes-size(32), s:bytes-size(32)>> = signature
  let order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
  [
    <<>>,
    r,
    <<0:size(512)>>,
    <<0:size(256), s:bits>>,
    <<r:bits, 0:size(256)>>,
    <<order:size(256), s:bits>>,
    <<r:bits, order:size(256)>>,
    <<s:bits, r:bits>>,
    <<signature:bits, 0>>,
    <<signature:bits, 0:size(2)>>,
    <<-1:size(512)>>,
  ]
  |> list.each(fn(bad) {
    assert !verify(key, digest, bad)
  })
}

/// The same key in two longer forms. OpenSSL accepts both, as the shim
/// shows, but Stoa accepts only the compressed form, so each key has one
/// encoding.
pub fn a_valid_key_in_a_longer_form_is_refused_test() {
  // The secp256k1 generator is the public key of the private key one.
  let x = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
  let y = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8
  let key = <<2, x:size(256)>>

  // With a nonce of one, `r` is the generator's x. For a digest of zero,
  // `s` is the same as `r`, because the private key is one.
  let digest = <<0:size(256)>>
  let signature = <<x:size(256), x:size(256)>>
  assert stoa_crypto.verify_secp256k1(key, digest, signature)

  let der = <<0x30, 68, 0x02, 32, x:size(256), 0x02, 32, x:size(256)>>
  [<<4, x:size(256), y:size(256)>>, <<6, x:size(256), y:size(256)>>]
  |> list.each(fn(longer) {
    assert ffi_crypto.verify_secp256k1(longer, digest, der)
    assert !stoa_crypto.verify_secp256k1(longer, digest, signature)
  })
}

/// The shim itself refuses bad input, even if it skips the checks that the
/// public function makes first.
pub fn the_shim_never_raises_test() {
  let verify = ffi_crypto.verify_secp256k1
  assert !verify(<<>>, <<>>, <<>>)
  assert !verify(<<4, 5:size(512)>>, <<0:size(256)>>, <<0x30, 0>>)
  assert !verify(<<2, 5:size(256)>>, <<0:size(256)>>, <<0x30, 0>>)
  list.each(partial, fn(bits) {
    assert !verify(bits, bits, bits)
    assert ffi_crypto.sha256(bits) == Error(Nil)
    assert ffi_crypto.hmac_sha256(bits, bits) == Error(Nil)
    assert !ffi_crypto.equal(bits, bits)
  })
}

/// Stoa's order of `r` and `s` gives OpenSSL the DER it expects, for each
/// shape that an integer can have: a high first bit, and bytes of zero at
/// the start. Wycheproof has a valid signature with each one.
pub fn the_vectors_have_every_der_shape_test() {
  let valid =
    list.flat_map(groups(), fn(group) { group.1 })
    |> list.filter(fn(one) { one.3 })
    |> list.map(fn(one) { one.2 })
  let any = fn(shape) { list.any(valid, shape) }
  assert any(fn(signature) {
    case signature {
      <<1:size(1), _:bits>> -> True
      _ -> False
    }
  })
  assert any(fn(signature) {
    case signature {
      <<0, 1:size(1), _:bits>> | <<0, 0, _:bits>> -> True
      _ -> False
    }
  })
  assert any(fn(signature) {
    case signature {
      <<_:bytes-size(32), 1:size(1), _:bits>> -> True
      _ -> False
    }
  })
}
