//// The HMAC chain, the caveats and what a caller can do with them.
////
//// The vectors come from macaroon.v2 (see vectors/SOURCES.txt). The model
//// in `macaroon_support` builds its HMAC from SHA-256, so it checks the
//// chain separately from both macaroon.v2 and the library's HMAC function.

import gleam/bit_array
import gleam/dict
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import gleeunit
import macaroon.{
  CaveatLimit, CaveatNotSatisfied, InvalidSignature, NotSatisfied, Satisfied,
  UnknownCaveat,
}
import macaroon/limits
import macaroon_support as support
import qcheck
import stoa_crypto
import stoa_secret

/// The seed of the property tests here.
const seed = 4001

pub fn main() -> Nil {
  gleeunit.main()
}

/// The macaroon.v2 vectors that Stoa accepts.
fn usable() -> List(support.Vector) {
  list.filter(support.vectors(), fn(vector) {
    !vector.third_party && bit_array.byte_size(vector.key) >= 32
  })
}

// --- the chain -----------------------------------------------------------------

pub fn every_vector_verifies_and_has_its_caveats_test() {
  assert list.length(usable()) == 13
  use vector <- list.each(usable())
  let assert Ok(token) = macaroon.decode(vector.binary) as vector.name
  assert macaroon.claimed_identifier(token) == vector.identifier as vector.name
  assert support.accept_all(token, vector.key) == Ok(vector.caveats)
    as vector.name
}

/// Every HMAC that the library calculates, with its key and its data, and
/// in order. Each result is the one that the vector file has for that step,
/// so a chain that ended correctly by another route would still fail.
pub fn every_step_of_the_chain_is_exact_test() {
  use vector <- list.each(usable())
  let assert Ok(token) = macaroon.decode(vector.binary)
  let assert [derived, ..signatures] = vector.steps
  let keys = [<<"macaroons-key-generator":utf8>>, derived, ..signatures]
  let data = [vector.key, vector.identifier, ..vector.caveats]
  let expected =
    list.map2(list.zip(keys, data), vector.steps, fn(pair, output) {
      #(pair, output)
    })
  assert list.length(expected) == list.length(vector.caveats) + 2

  // A call with any other key or data is not in the table, and fails. Each
  // one that is in it gives the next value that the chain must use.
  let table = dict.from_list(expected)
  let hmac = fn(key, data) {
    let call = #(stoa_secret.expose(key), stoa_secret.expose(data))
    let assert Ok(output) = dict.get(table, call) as vector.name
    let assert Ok(real) = stoa_crypto.hmac_sha256(key, data)
    assert stoa_secret.expose(real) == output as vector.name
    Ok(stoa_secret.new(output))
  }
  let assert Ok(_) =
    macaroon.verify(
      token,
      support.key(vector.key),
      hmac:,
      equal: stoa_crypto.constant_time_equal,
      read: Ok,
      judge: fn(_) { Satisfied },
    )
    as vector.name
}

pub fn minting_gives_the_bytes_that_macaroon_v2_gives_test() {
  let v2 = list.filter(usable(), fn(vector) { vector.version == 2 })
  assert list.length(v2) == 8
  use vector <- list.each(v2)
  let hmac = stoa_crypto.hmac_sha256
  let assert Ok(token) =
    macaroon.mint(
      support.key(vector.key),
      vector.identifier,
      location: vector.location,
      hmac:,
    )
  let assert Ok(token) =
    list.try_fold(vector.caveats, token, fn(token, caveat) {
      macaroon.add_caveat(token, caveat, hmac:)
    })
  assert stoa_secret.expose(macaroon.encode(token)) == vector.binary
    as vector.name
}

/// A caveat that is added to a version 1 macaroon keeps the version 1
/// format, and gives the bytes that macaroon.v2 gives.
pub fn adding_a_caveat_to_version_one_keeps_its_format_test() {
  let without = support.vector("v1")
  let with = support.vector("v1 with caveats")
  let assert Ok(token) = macaroon.decode(without.binary)
  let assert Ok(token) =
    list.try_fold(with.caveats, token, fn(token, caveat) {
      macaroon.add_caveat(token, caveat, hmac: stoa_crypto.hmac_sha256)
    })
  assert stoa_secret.expose(macaroon.encode(token)) == with.binary
}

/// macaroon.v2 2.1.0 drops this caveat and reports no error, so whoever
/// added it would believe the token was restricted when it was not.
pub fn a_caveat_that_is_not_utf8_is_added_to_version_one_test() {
  let vector = support.vector("v1")
  let assert Ok(token) = macaroon.decode(vector.binary)
  let assert Ok(restricted) =
    macaroon.add_caveat(token, <<0xff, 0xfe>>, hmac: stoa_crypto.hmac_sha256)
  let encoded = stoa_secret.expose(macaroon.encode(restricted))
  let assert Ok(decoded) = macaroon.decode(encoded)
  assert support.accept_all(decoded, vector.key) == Ok([<<0xff, 0xfe>>])
}

/// Any macaroon, with up to as many caveats as are allowed, compared with
/// the model after each caveat is added. It must verify, with exactly its
/// caveats in order, and have the model's bytes.
pub fn a_sequence_of_caveats_agrees_with_the_model_test() {
  let bytes = qcheck.byte_aligned_bit_array()
  let sequence =
    qcheck.tuple2(
      bytes,
      qcheck.generic_list(bytes, qcheck.bounded_int(0, limits.max_caveats)),
    )
  use #(identifier, caveats) <- run(sequence, 25)
  list.fold(caveats, #(support.mint(identifier, []), []), fn(state, caveat) {
    let #(token, added) = state
    let assert Ok(token) =
      macaroon.add_caveat(token, caveat, hmac: stoa_crypto.hmac_sha256)
    let added = list.append(added, [caveat])

    let signature =
      support.model_signature(support.key_bytes, identifier, added)
    let encoded = stoa_secret.expose(macaroon.encode(token))
    assert encoded
      == support.model_v2(<<"lsat":utf8>>, identifier, added, signature)
    assert support.accept_all(token, support.key_bytes) == Ok(added)
    #(token, added)
  })
  Nil
}

fn run(generator: qcheck.Generator(a), count: Int, check: fn(a) -> Nil) -> Nil {
  qcheck.default_config()
  |> qcheck.with_test_count(count)
  |> qcheck.with_seed(qcheck.seed(seed))
  |> qcheck.run(generator, check)
}

// --- changes -----------------------------------------------------------------------

/// Each byte of each vector, changed to three other values. The only
/// changes that are accepted are in the location, which is not signed. Any
/// other change either does not decode or has the wrong signature.
pub fn no_changed_byte_is_accepted_outside_the_location_test() {
  let vectors =
    ["aperture", "v1 with caveats", "v2 with binary caveats"]
    |> list.map(support.vector)
  use vector <- list.each(vectors)
  let size = bit_array.byte_size(vector.binary)
  let accepted =
    list.repeat(Nil, size)
    |> list.index_map(fn(_, index) {
      let assert <<before:bytes-size(index), byte, after:bytes>> = vector.binary
      list.map([1, 0x20, 0x80], fn(change) {
        let byte = int.bitwise_exclusive_or(byte, change)
        case macaroon.decode(<<before:bits, byte, after:bits>>) {
          Ok(token) -> #(index, support.accept_all(token, vector.key))
          Error(_) -> #(index, Error(InvalidSignature))
        }
      })
    })
    |> list.flatten
    |> list.filter(fn(entry) { entry.1 != Error(InvalidSignature) })

  // The location starts after its type and length, or its packet's start.
  let start = case vector.version {
    1 -> 13
    _ -> 3
  }
  let end = start + string.byte_size(vector.location)
  assert accepted != []
  list.each(accepted, fn(entry) {
    assert entry.0 >= start && entry.0 < end as vector.name
    assert entry.1 == Ok(vector.caveats)
  })
}

/// Each way of changing the list of caveats. The token keeps its own
/// signature and changes nothing else.
pub fn reordered_removed_and_added_caveats_are_refused_test() {
  let identifier = <<"id":utf8>>
  let caveats = [<<"a":utf8>>, <<"b":utf8>>, <<"c":utf8>>]
  let signature =
    support.model_signature(support.key_bytes, identifier, caveats)
  let verify = fn(changed) {
    [
      support.model_v2(<<>>, identifier, changed, signature),
      support.model_v1(<<>>, identifier, changed, signature),
    ]
    |> list.map(fn(bytes) {
      let assert Ok(token) = macaroon.decode(bytes)
      support.accept_all(token, support.key_bytes)
    })
  }
  assert verify(caveats) == [Ok(caveats), Ok(caveats)]

  let refused = [Error(InvalidSignature), Error(InvalidSignature)]
  [
    [],
    [<<"a":utf8>>],
    [<<"a":utf8>>, <<"b":utf8>>],
    [<<"b":utf8>>, <<"c":utf8>>],
    [<<"a":utf8>>, <<"c":utf8>>],
    [<<"b":utf8>>, <<"a":utf8>>, <<"c":utf8>>],
    [<<"a":utf8>>, <<"c":utf8>>, <<"b":utf8>>],
    [<<"a":utf8>>, <<"b":utf8>>, <<"c":utf8>>, <<"d":utf8>>],
    [<<"a":utf8>>, <<"a":utf8>>, <<"b":utf8>>, <<"c":utf8>>],
    [<<"ab":utf8>>, <<"c":utf8>>],
    [<<"a":utf8>>, <<>>, <<"b":utf8>>, <<"c":utf8>>],
  ]
  |> list.each(fn(changed) {
    assert verify(changed) == refused as string.inspect(changed)
  })
}

/// The signature from before the last caveat is not valid with that
/// caveat, and the signature with the caveat is not valid without it.
/// Without this, a holder could remove a caveat that someone else added.
pub fn a_signature_is_for_exactly_its_caveats_test() {
  let identifier = <<"id":utf8>>
  let sign = support.model_signature(support.key_bytes, identifier, _)
  let verify = fn(caveats, signature) {
    let bytes = support.model_v2(<<>>, identifier, caveats, signature)
    let assert Ok(token) = macaroon.decode(bytes)
    support.accept_all(token, support.key_bytes)
  }
  let one = [<<"a":utf8>>]
  assert verify(one, sign([])) == Error(InvalidSignature)
  assert verify([], sign(one)) == Error(InvalidSignature)
  assert verify(one, sign(one)) == Ok(one)
}

pub fn the_wrong_key_is_refused_test() {
  let vector = support.vector("aperture")
  let assert Ok(token) = macaroon.decode(vector.binary)
  let assert <<first, rest:bytes>> = vector.key
  [
    support.key_bytes,
    <<{ int.bitwise_exclusive_or(first, 1) }, rest:bits>>,
    <<{ vector.key }:bits, 0>>,
    support.model_hmac(<<"macaroons-key-generator":utf8>>, vector.key),
  ]
  |> list.each(fn(key) {
    assert support.accept_all(token, key) == Error(InvalidSignature)
  })
}

/// Without the derivation, the root key would be the first key of the
/// chain. A chain like that must not verify.
pub fn a_chain_without_the_derived_key_is_refused_test() {
  let identifier = <<"id":utf8>>
  let signature = support.model_hmac(support.key_bytes, identifier)
  let bytes = support.model_v2(<<>>, identifier, [], signature)
  let assert Ok(token) = macaroon.decode(bytes)
  assert support.accept_all(token, support.key_bytes) == Error(InvalidSignature)
}

pub fn the_location_is_not_signed_test() {
  let identifier = <<"id":utf8>>
  let signature = support.model_signature(support.key_bytes, identifier, [])
  ["", "lsat", "elsewhere"]
  |> list.each(fn(location) {
    let location = bit_array.from_string(location)
    let bytes = support.model_v2(location, identifier, [], signature)
    let assert Ok(token) = macaroon.decode(bytes)
    assert support.accept_all(token, support.key_bytes) == Ok([])
  })
}

// --- caveats ----------------------------------------------------------------------------

/// The caveats that these tests support, as a closed type. A server would
/// do the same.
type Known {
  Service(name: String)
  ExpiresAt(seconds: Int)
}

fn read(caveat: BitArray) -> Result(Known, Nil) {
  case caveat {
    <<"service=":utf8, name:bytes>> ->
      bit_array.to_string(name) |> result.map(Service)
    <<"expires=":utf8, seconds:bytes>> ->
      bit_array.to_string(seconds)
      |> result.try(int.parse)
      |> result.map(ExpiresAt)
    _ -> Error(Nil)
  }
}

/// A request for the service `search`, at time 100.
fn judge(caveat: Known) -> macaroon.Judgement {
  case caveat {
    Service("search") -> Satisfied
    Service(_) -> NotSatisfied
    ExpiresAt(seconds) if seconds > 100 -> Satisfied
    ExpiresAt(_) -> NotSatisfied
  }
}

fn check(caveats: List(String)) -> Result(List(Known), macaroon.VerifyError) {
  let token =
    support.mint(<<"id":utf8>>, list.map(caveats, bit_array.from_string))
  macaroon.verify(
    token,
    support.key(support.key_bytes),
    hmac: stoa_crypto.hmac_sha256,
    equal: stoa_crypto.constant_time_equal,
    read:,
    judge:,
  )
  |> result.map(macaroon.caveats)
}

pub fn every_caveat_is_returned_in_order_test() {
  assert check([]) == Ok([])
  assert check(["service=search", "expires=200", "expires=150"])
    == Ok([Service("search"), ExpiresAt(200), ExpiresAt(150)])
}

pub fn an_unknown_caveat_is_refused_wherever_it_is_test() {
  assert check(["color=red"]) == Error(UnknownCaveat(0))
  assert check(["service=search", "", "expires=200"]) == Error(UnknownCaveat(1))
  assert check(["service=search", "expires=200", "Service=search"])
    == Error(UnknownCaveat(2))
  assert check(["service=search", "expires=soon"]) == Error(UnknownCaveat(1))
}

/// Each caveat must hold, so a second one of the same kind can only
/// restrict the token. It does not replace the first one, in either order.
pub fn an_added_caveat_can_only_restrict_test() {
  assert check(["service=mail"]) == Error(CaveatNotSatisfied(0))
  assert check(["service=mail", "service=search"])
    == Error(CaveatNotSatisfied(0))
  assert check(["service=search", "service=mail"])
    == Error(CaveatNotSatisfied(1))
  assert check(["expires=50", "expires=999"]) == Error(CaveatNotSatisfied(0))
  assert check(["expires=999", "expires=50"]) == Error(CaveatNotSatisfied(1))
}

/// The caller's functions never see a caveat unless the signature is
/// valid. Otherwise, anyone could send them any text.
pub fn no_caveat_is_read_before_the_signature_is_checked_test() {
  let vector = support.vector("aperture")
  let assert Ok(token) = macaroon.decode(vector.binary)
  let verify = fn(equal) {
    macaroon.verify(
      token,
      support.key(support.key_bytes),
      hmac: stoa_crypto.hmac_sha256,
      equal:,
      read: fn(_) { panic as "a caveat was read" },
      judge: fn(_: Nil) { panic as "a caveat was judged" },
    )
    |> result.replace(Nil)
  }
  assert verify(stoa_crypto.constant_time_equal) == Error(InvalidSignature)
  assert verify(fn(_, _) { False }) == Error(InvalidSignature)
}

/// Caveats are compared with the function that the caller passes in, and
/// with nothing else. So the library never compares signatures in a way
/// that takes longer when more of their bytes match.
pub fn the_signature_is_compared_once_with_the_given_function_test() {
  let vector = support.vector("aperture")
  let assert Ok(token) = macaroon.decode(vector.binary)
  let assert Ok(last) = list.last(vector.steps)
  let equal = fn(expected, given) {
    assert stoa_secret.expose(expected) == last
    assert stoa_secret.expose(given) == last
    False
  }
  let result =
    macaroon.verify(
      token,
      support.key(vector.key),
      hmac: stoa_crypto.hmac_sha256,
      equal:,
      read: Ok,
      judge: fn(_) { Satisfied },
    )
  assert result.replace(result, Nil) == Error(InvalidSignature)
}

/// The attack that the API limits but cannot prevent. This caller reads
/// every caveat and calls every one satisfied, so a token that should be
/// refused is accepted.
///
/// Three limits still hold. The caller had to write a constructor for "any
/// other caveat", because the library has none. The token must still have
/// a valid signature. And the unknown caveat is in the result, where a
/// later step can still find it.
pub fn a_reader_that_accepts_everything_still_needs_a_valid_signature_test() {
  let caveats = [<<"service=mail":utf8>>, <<"refused=always":utf8>>]
  let token = support.mint(<<"id":utf8>>, caveats)
  let verify = fn(token) {
    macaroon.verify(
      token,
      support.key(support.key_bytes),
      hmac: stoa_crypto.hmac_sha256,
      equal: stoa_crypto.constant_time_equal,
      read: fn(bytes) { Ok(AnyOther(bytes)) },
      judge: fn(_) { Satisfied },
    )
  }
  let assert Ok(verified) = verify(token)
  assert macaroon.caveats(verified) == list.map(caveats, AnyOther)

  // It makes no difference to a token whose signature is not valid.
  let encoded = stoa_secret.expose(macaroon.encode(token))
  let size = bit_array.byte_size(encoded) - 1
  let assert <<start:bytes-size(size), last>> = encoded
  let changed = int.bitwise_exclusive_or(last, 1)
  let assert Ok(forged) = macaroon.decode(<<start:bits, changed>>)
  assert result.replace(verify(forged), Nil) == Error(InvalidSignature)

  // The same token is refused by a caller with a closed type.
  let refused =
    macaroon.verify(
      token,
      support.key(support.key_bytes),
      hmac: stoa_crypto.hmac_sha256,
      equal: stoa_crypto.constant_time_equal,
      read:,
      judge: fn(_) { Satisfied },
    )
  assert result.replace(refused, Nil) == Error(UnknownCaveat(1))
}

/// The careless caller's type, with the catch-all that `Known` does not
/// have.
type Careless {
  AnyOther(bytes: BitArray)
}

pub fn a_verified_macaroon_has_its_identifier_test() {
  let assert Ok(verified) =
    macaroon.verify(
      support.mint(<<"the id":utf8>>, []),
      support.key(support.key_bytes),
      hmac: stoa_crypto.hmac_sha256,
      equal: stoa_crypto.constant_time_equal,
      read:,
      judge:,
    )
  assert macaroon.identifier(verified) == <<"the id":utf8>>
}

// --- the limits on making a macaroon -------------------------------------------------------

pub fn a_short_root_key_is_refused_test() {
  let of_size = fn(bits: Int) {
    macaroon.root_key(stoa_secret.new(<<1:size(bits)>>))
    |> result.is_ok
  }
  assert limits.min_root_key_bytes == 32
  assert of_size(256)
  assert of_size(2560)
  list.each([0, 8, 248, 255, 257], fn(bits) {
    assert !of_size(bits)
  })
  ["v2 with an empty key", "v2 with a key of 31 bytes"]
  |> list.each(fn(name) {
    let key = support.vector(name).key
    assert macaroon.root_key(stoa_secret.new(key))
      == Error(macaroon.KeyTooShort)
  })
}

fn mint(
  identifier: BitArray,
  location: String,
) -> Result(Nil, macaroon.BuildError) {
  macaroon.mint(
    support.key(support.key_bytes),
    identifier,
    location:,
    hmac: stoa_crypto.hmac_sha256,
  )
  |> result.replace(Nil)
}

fn bytes(count: Int) -> BitArray {
  <<0:size({ count * 8 })>>
}

pub fn the_field_limit_is_exact_when_making_one_test() {
  assert mint(bytes(1024), "") == Ok(Nil)
  assert mint(bytes(1025), "") == Error(macaroon.InvalidField)
  assert mint(<<1:size(7)>>, "") == Error(macaroon.InvalidField)
  assert mint(<<>>, string.repeat("a", 1024)) == Ok(Nil)
  assert mint(<<>>, string.repeat("a", 1025)) == Error(macaroon.InvalidField)

  let add = fn(caveat) {
    support.mint(<<>>, [])
    |> macaroon.add_caveat(caveat, hmac: stoa_crypto.hmac_sha256)
    |> result.replace(Nil)
  }
  assert add(bytes(1024)) == Ok(Nil)
  assert add(bytes(1025)) == Error(macaroon.InvalidField)
  assert add(<<1:size(9)>>) == Error(macaroon.InvalidField)
}

pub fn the_caveat_limit_is_exact_when_making_one_test() {
  let full = support.mint(<<>>, list.repeat(<<>>, 64))
  let assert Ok(decoded) =
    macaroon.decode(stoa_secret.expose(macaroon.encode(full)))
  assert support.accept_all(decoded, support.key_bytes)
    == Ok(list.repeat(<<>>, 64))
  assert macaroon.add_caveat(full, <<>>, hmac: stoa_crypto.hmac_sha256)
    |> result.replace(Nil)
    == Error(CaveatLimit)
}

/// The longest caveat that still fits gives exactly 4096 bytes, and one
/// more byte is refused.
pub fn the_size_limit_is_exact_when_making_one_test() {
  let start = support.mint(<<>>, [bytes(1024), bytes(1024), bytes(1024)])
  let used = bit_array.byte_size(stoa_secret.expose(macaroon.encode(start)))

  // A field of this size has a type, two length bytes and a section end.
  let left = limits.max_bytes - used - 4
  let add = fn(size) {
    macaroon.add_caveat(start, bytes(size), hmac: stoa_crypto.hmac_sha256)
  }
  let assert Ok(longest) = add(left)
  let encoded = stoa_secret.expose(macaroon.encode(longest))
  assert bit_array.byte_size(encoded) == 4096
  assert result.is_ok(macaroon.decode(encoded))
  assert result.replace(add(left + 1), Nil) == Error(macaroon.SizeLimit)
}

/// A broken HMAC function never makes or accepts a macaroon. One that
/// always returned the same value of the wrong size would otherwise make
/// every token valid.
pub fn a_broken_hmac_function_is_refused_test() {
  let key = support.key(support.key_bytes)
  let token = support.mint(<<>>, [<<>>])
  [
    fn(_, _) { Error(Nil) },
    fn(_, _) { Ok(stoa_secret.new(<<>>)) },
    fn(_, _) { Ok(stoa_secret.new(<<0:size(248)>>)) },
    fn(_, _) { Ok(stoa_secret.new(<<0:size(257)>>)) },
  ]
  |> list.each(fn(hmac) {
    assert macaroon.mint(key, <<>>, location: "", hmac:) |> result.replace(Nil)
      == Error(macaroon.CannotSign)
    assert macaroon.add_caveat(token, <<>>, hmac:) |> result.replace(Nil)
      == Error(macaroon.CannotSign)
    assert macaroon.verify(
        token,
        key,
        hmac:,
        equal: fn(_, _) { True },
        read: Ok,
        judge: fn(_) { Satisfied },
      )
      |> result.replace(Nil)
      == Error(macaroon.HmacFailed)
  })
}

// --- printing --------------------------------------------------------------------------------

/// Nothing that holds a secret prints it. A caveat counts as a secret,
/// because a caveat can be `preimage=...`.
pub fn nothing_secret_is_printed_test() {
  let preimage = "preimage=0011223344556677"
  let token = support.mint(<<"id":utf8>>, [bit_array.from_string(preimage)])
  let key = support.key(support.key_bytes)
  let assert Ok(verified) =
    macaroon.verify(
      token,
      key,
      hmac: stoa_crypto.hmac_sha256,
      equal: stoa_crypto.constant_time_equal,
      read: bit_array.to_string,
      judge: fn(_) { Satisfied },
    )
  assert macaroon.caveats(verified) == [preimage]

  let encoded = macaroon.encode(token)
  let text = macaroon.encode_base64(token, macaroon.Standard)
  let printed = string.inspect(#(token, key, verified, encoded, text))
  let start = string.slice(stoa_secret.expose(text), 0, 12)
  ["preimage", "0011223", "root key", "112, 114, 101", "lsat", start]
  |> list.each(fn(part) {
    assert !string.contains(printed, part) as part
  })
  assert string.contains(printed, "Macaroon(")

  // The check would find the same values if they were not wrapped.
  let exposed = stoa_secret.expose(text)
  assert string.contains(string.inspect(exposed), start)
}

pub fn an_error_holds_none_of_the_text_test() {
  let printed =
    string.inspect([
      string.inspect(check(["secret-condition"])),
      string.inspect(check(["service=secret-service"])),
      string.inspect(macaroon.decode_base64("secret*", macaroon.Standard)),
      string.inspect(macaroon.decode(<<"secret":utf8>>)),
    ])
  assert !string.contains(printed, "secret")
}
