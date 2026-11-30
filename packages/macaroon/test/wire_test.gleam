//// The two formats and the base64 variants: what each accepts, each limit
//// at its exact edge, and what each refuses.

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import macaroon.{Standard, UrlSafe}
import macaroon/error.{
  type DecodeError, FieldTooLarge, Malformed, NotBase64, ThirdPartyCaveat,
  TooLarge, TooManyCaveats, TrailingBytes, UnknownFormat, WrongSignatureLength,
}
import macaroon_support as support
import qcheck
import stoa_secret

/// The seeds of the property tests here, one for each.
const bytes_seed = 5001

const text_seed = 5002

const model_seed = 5003

const signature: BitArray = <<"a signature that is 32 bytes lon":utf8>>

/// Decodes and encodes again, or gives the error.
fn round(bytes: BitArray) -> Result(BitArray, DecodeError) {
  use token <- result.map(macaroon.decode(bytes))
  stoa_secret.expose(macaroon.encode(token))
}

fn run(generator: qcheck.Generator(a), seed: Int, check: fn(a) -> Nil) -> Nil {
  qcheck.default_config()
  |> qcheck.with_test_count(1000)
  |> qcheck.with_seed(qcheck.seed(seed))
  |> qcheck.run(generator, check)
}

// --- vectors -----------------------------------------------------------------------

pub fn every_vector_encodes_to_the_same_bytes_test() {
  let first_party =
    list.filter(support.vectors(), fn(vector) { !vector.third_party })
  assert list.length(first_party) == 15
  use vector <- list.each(first_party)
  assert round(vector.binary) == Ok(vector.binary) as vector.name
}

pub fn every_vector_has_both_base64_variants_test() {
  use vector <- list.each(support.vectors())
  use <- when(!vector.third_party)
  [#(Standard, vector.base64), #(UrlSafe, vector.base64_url)]
  |> list.each(fn(entry) {
    let #(variant, text) = entry
    let assert Ok(token) = macaroon.decode_base64(text, variant) as vector.name
    assert stoa_secret.expose(macaroon.encode(token)) == vector.binary
    assert stoa_secret.expose(macaroon.encode_base64(token, variant)) == text
  })
}

fn when(condition: Bool, then: fn() -> Nil) -> Nil {
  case condition {
    True -> then()
    False -> Nil
  }
}

pub fn a_third_party_caveat_is_refused_in_both_formats_test() {
  let names = ["v1 with a third-party caveat", "v2 with a third-party caveat"]
  use name <- list.each(names)
  let vector = support.vector(name)
  assert round(vector.binary) == Error(ThirdPartyCaveat)
  assert macaroon.decode_base64(vector.base64, Standard)
    |> result.replace(Nil)
    == Error(ThirdPartyCaveat)
}

// --- every input -------------------------------------------------------------------------

/// Any bytes give a result, and any that are accepted are encoded again as
/// exactly the same bytes. Each byte array is also given a valid start, so
/// that it reaches each format's reader.
pub fn any_bytes_give_a_result_test() {
  use bytes <- run(qcheck.bit_array(), bytes_seed)
  [
    bytes,
    <<2, bytes:bits>>,
    <<2, 2, 0, 0, bytes:bits>>,
    <<{ support.v1_packet("location", <<>>) }:bits, bytes:bits>>,
    <<2, 2, 0, 0, 0, 6, 32, signature:bits, bytes:bits>>,
  ]
  |> list.each(fn(candidate) {
    case round(candidate) {
      Ok(again) -> {
        assert again == candidate
      }
      Error(_) -> Nil
    }
  })
}

pub fn any_text_gives_a_result_test() {
  use text <- run(qcheck.string(), text_seed)
  list.each([Standard, UrlSafe], fn(variant) {
    case macaroon.decode_base64(text, variant) {
      Ok(token) -> {
        let encoded = macaroon.encode_base64(token, variant)
        assert stoa_secret.expose(encoded) == text
      }
      Error(_) -> Nil
    }
  })
}

/// Any fields within the limits give the bytes of a separately written
/// model, in both formats, and are read back as the same fields.
pub fn both_formats_agree_with_the_model_test() {
  let bytes = qcheck.byte_aligned_bit_array()
  let fields =
    qcheck.tuple3(
      bytes,
      bytes,
      qcheck.generic_list(bytes, qcheck.bounded_int(0, 8)),
    )
  use #(location, identifier, caveats) <- run(fields, model_seed)
  [support.model_v1, support.model_v2]
  |> list.each(fn(model) {
    let encoded = model(location, identifier, caveats, signature)
    let assert Ok(token) = macaroon.decode(encoded)
    assert macaroon.claimed_identifier(token) == identifier
    assert stoa_secret.expose(macaroon.encode(token)) == encoded
  })
}

/// Every start of a valid macaroon is incomplete, so each is refused.
pub fn every_cut_is_refused_test() {
  use name <- list.each(["aperture", "v1 with caveats"])
  let bytes = support.vector(name).binary
  list.repeat(Nil, bit_array.byte_size(bytes))
  |> list.index_map(fn(_, size) { size })
  |> list.each(fn(size) {
    let assert <<start:bytes-size(size), _:bytes>> = bytes
    assert result.is_error(macaroon.decode(start)) as int.to_string(size)
  })
}

pub fn bits_that_are_not_whole_bytes_are_refused_test() {
  use name <- list.each(["aperture", "v1"])
  let bytes = support.vector(name).binary
  assert result.is_error(macaroon.decode(<<bytes:bits, 0:size(1)>>))
  assert result.is_error(macaroon.decode(<<bytes:bits, 0:size(7)>>))
}

// --- what is refused -----------------------------------------------------------------------

pub fn an_unknown_first_byte_is_refused_test() {
  ["", "{", "A", "G", "g", "F", "\u{0000}", "\u{0001}", "\u{0003}"]
  |> list.each(fn(text) {
    assert round(bit_array.from_string(text)) == Error(UnknownFormat)
  })
}

pub fn bytes_after_the_signature_are_refused_test() {
  use name <- list.each(["aperture", "v1 with caveats"])
  let bytes = support.vector(name).binary
  assert round(<<bytes:bits, 0>>) == Error(TrailingBytes)
  assert round(<<bytes:bits, "\n":utf8>>) == Error(TrailingBytes)
  assert round(<<bytes:bits, bytes:bits>>) == Error(TrailingBytes)
}

pub fn a_signature_of_another_length_is_refused_test() {
  [0, 31, 33, 64]
  |> list.each(fn(size) {
    let wrong = <<0:size({ size * 8 })>>
    assert round(support.model_v1(<<>>, <<>>, [], wrong))
      == Error(WrongSignatureLength)
    assert round(support.model_v2(<<>>, <<>>, [], wrong))
      == Error(WrongSignatureLength)
  })
}

/// Version 2 with fields that macaroon.v2 would not write. Each list of
/// fields follows the version byte.
pub fn version_two_is_read_in_only_one_form_test() {
  let decode = fn(fields) { round(<<2, { support.v2_fields(fields) }:bits>>) }
  let sign = #(6, signature)
  let end = #(0, <<>>)
  assert result.is_ok(decode([#(2, <<>>), end, end, sign]))

  // An empty location, no identifier, a repeated field, fields in another
  // order, and an unknown field.
  assert decode([#(1, <<>>), #(2, <<>>), end, end, sign]) == Error(Malformed)
  assert decode([#(1, <<"a":utf8>>), end, end, sign]) == Error(Malformed)
  assert decode([#(2, <<>>), #(2, <<>>), end, end, sign]) == Error(Malformed)
  assert decode([#(2, <<>>), #(1, <<"a":utf8>>), end, end, sign])
    == Error(Malformed)
  assert decode([#(3, <<>>), #(2, <<>>), end, end, sign]) == Error(Malformed)

  // The same problems inside a caveat, and a caveat with no text.
  let caveat = fn(fields) {
    decode(list.flatten([[#(2, <<>>), end], fields, [end, end, sign]]))
  }
  assert result.is_ok(caveat([#(2, <<"a":utf8>>)]))
  assert caveat([#(2, <<>>), #(2, <<>>)]) == Error(Malformed)
  assert caveat([#(6, signature)]) == Error(Malformed)
  assert caveat([#(1, <<"a":utf8>>), #(2, <<>>)]) == Error(ThirdPartyCaveat)
  assert caveat([#(2, <<>>), #(4, <<"a":utf8>>)]) == Error(ThirdPartyCaveat)

  // macaroon.v2 reads an empty verification id as a first-party caveat.
  assert caveat([#(2, <<"a":utf8>>), #(4, <<>>)]) == Error(ThirdPartyCaveat)

  // Something other than the signature at the end.
  assert decode([#(2, <<>>), end, end, #(5, signature)]) == Error(Malformed)
  assert decode([#(2, <<>>), end, end]) == Error(Malformed)
}

/// A length in more bytes than it needs. macaroon.v2 accepts it.
pub fn a_length_that_is_not_the_shortest_is_refused_test() {
  let decode = fn(length: BitArray, data: BitArray) {
    round(<<2, 2, length:bits, data:bits, 0, 0, 6, 32, signature:bits>>)
  }
  assert result.is_ok(decode(<<2>>, <<"id":utf8>>))
  assert decode(<<0x82, 0x00>>, <<"id":utf8>>) == Error(Malformed)
  assert result.is_ok(decode(<<0x80, 0x01>>, <<0:size(1024)>>))
  assert decode(<<0x82, 0x80, 0x00>>, <<"id":utf8>>) == Error(FieldTooLarge)
  assert decode(<<0xff, 0xff, 0xff, 0xff, 0x0f>>, <<>>) == Error(FieldTooLarge)
}

/// Version 1 with packets that macaroon.v2 would not write.
pub fn version_one_is_read_in_only_one_form_test() {
  let packets = fn(all) {
    round(
      list.map(all, fn(entry: #(String, BitArray)) {
        support.v1_packet(entry.0, entry.1)
      })
      |> bit_array.concat,
    )
  }
  let location = #("location", <<>>)
  let identifier = #("identifier", <<>>)
  let sign = #("signature", signature)
  assert result.is_ok(packets([location, identifier, sign]))

  [
    [identifier, sign],
    [location, sign],
    [identifier, location, sign],
    [location, location, identifier, sign],
    [location, identifier, identifier, sign],
    [location, identifier, #("cidx", <<>>), sign],
    [location, identifier, #("CID", <<>>), sign],
    [location, identifier],
  ]
  |> list.each(fn(all) {
    assert packets(all) == Error(Malformed)
  })
  ["vid", "cl"]
  |> list.each(fn(name) {
    assert packets([
        location,
        identifier,
        #("cid", <<"a":utf8>>),
        #(name, <<>>),
        sign,
      ])
      == Error(ThirdPartyCaveat)
  })
}

pub fn a_version_one_length_must_be_exact_test() {
  let rest =
    bit_array.concat([
      support.v1_packet("identifier", <<>>),
      support.v1_packet("signature", signature),
    ])
  let with = fn(text: String) { round(<<text:utf8, rest:bits>>) }
  assert result.is_ok(with("000elocation \n"))
  [
    "000fLocation \n", "000dlocation \n", "000flocation \n", "000Elocation \n",
    "0000location \n", "0004location \n", "0005location \n", "ffffocation \n",
    "00 elocation \n", "+00elocation \n", "000elocation\n\n", "000elocation  ",
  ]
  |> list.each(fn(text) {
    assert with(text) == Error(Malformed) || with(text) == Error(UnknownFormat)
      as text
  })
}

// --- the limits -------------------------------------------------------------------------------

fn bytes(count: Int) -> BitArray {
  <<0:size({ count * 8 })>>
}

pub fn the_field_limit_is_exact_in_both_formats_test() {
  use model <- list.each([support.model_v1, support.model_v2])
  let accepted = fn(location, identifier, caveats) {
    round(model(location, identifier, caveats, signature))
  }
  assert result.is_ok(accepted(bytes(1024), <<>>, []))
  assert result.is_ok(accepted(<<>>, bytes(1024), []))
  assert result.is_ok(accepted(<<>>, <<>>, [bytes(1024)]))
  assert accepted(bytes(1025), <<>>, []) == Error(FieldTooLarge)
  assert accepted(<<>>, bytes(1025), []) == Error(FieldTooLarge)
  assert accepted(<<>>, <<>>, [bytes(1025)]) == Error(FieldTooLarge)
}

pub fn the_caveat_limit_is_exact_in_both_formats_test() {
  use model <- list.each([support.model_v1, support.model_v2])
  let with = fn(count) {
    round(model(<<>>, <<>>, list.repeat(<<"a":utf8>>, count), signature))
  }
  assert result.is_ok(with(64))
  assert with(65) == Error(TooManyCaveats)
  assert with(200) == Error(TooManyCaveats)
}

/// Each macaroon has three long fields and one that makes it exactly the
/// right size. The size is checked first, so a macaroon that is one byte
/// too long gives that error even if its bytes are otherwise wrong.
pub fn the_size_limit_is_exact_in_both_formats_test() {
  use model <- list.each([support.model_v1, support.model_v2])
  let of_size = fn(size) {
    let long = list.repeat(bytes(1010), 3)
    let build = fn(extra) {
      model(<<>>, <<>>, [bytes(extra), ..long], signature)
    }
    let base = bit_array.byte_size(build(500)) - 500
    build(size - base)
  }
  let longest = of_size(4096)
  assert bit_array.byte_size(longest) == 4096
  assert round(longest) == Ok(longest)

  let too_long = of_size(4097)
  assert bit_array.byte_size(too_long) == 4097
  assert round(too_long) == Error(TooLarge)
  assert round(bytes(4097)) == Error(TooLarge)

  // The same edge in base64, where the longest has 5464 characters.
  let text = bit_array.base64_encode(longest, True)
  assert string.byte_size(text) == 5464
  assert result.is_ok(macaroon.decode_base64(text, Standard))
  let text = bit_array.base64_encode(bytes(4099), True)
  assert macaroon.decode_base64(text, Standard) |> result.replace(Nil)
    == Error(TooLarge)
  let text = string.repeat("*", 100_000)
  assert macaroon.decode_base64(text, UrlSafe) |> result.replace(Nil)
    == Error(TooLarge)
}

// --- base64 --------------------------------------------------------------------------------------

/// Each variant accepts only its own alphabet and padding. The bytes have
/// characters that differ between the two, so neither passes by accident.
pub fn each_base64_variant_accepts_only_its_own_form_test() {
  let tokens =
    list.map([1, 2, 3], fn(size) {
      support.model_v2(<<>>, <<0xfb, 0xff, 0xbf, 0:size({ size * 8 })>>, [], <<
        -1:size(256),
      >>)
    })
  let paddings = {
    use bytes <- list.map(tokens)
    let standard = bit_array.base64_encode(bytes, True)
    let url = bit_array.base64_url_encode(bytes, False)
    assert string.contains(standard, "/") && string.contains(url, "_")

    let decode = fn(text, variant) {
      macaroon.decode_base64(text, variant) |> result.replace(Nil)
    }
    assert decode(standard, Standard) == Ok(Nil)
    assert decode(url, UrlSafe) == Ok(Nil)
    assert decode(standard, UrlSafe) == Error(NotBase64)
    assert decode(url, Standard) == Error(NotBase64)

    let padding = string.byte_size(standard) - string.byte_size(url)
    let unpadded = string.drop_end(standard, padding)
    let equals = string.repeat("=", padding)
    [
      standard <> "=",
      standard <> "\n",
      " " <> standard,
      standard <> " ",
      string.slice(standard, 0, 4) <> "\n" <> string.drop_start(standard, 4),
      standard <> "A",
    ]
    |> list.each(fn(text) {
      assert decode(text, Standard) == Error(NotBase64) as text
    })

    // The wrong padding is refused in each variant that could have it.
    case padding {
      0 -> Nil
      _ -> {
        assert decode(unpadded, Standard) == Error(NotBase64)
        assert decode(url <> equals, UrlSafe) == Error(NotBase64)
        Nil
      }
    }
    padding
  }
  assert list.sort(paddings, int.compare) == [0, 1, 2]
}

/// The last character has bits that no byte uses. If they are not zero,
/// the text is a second way to write the same token. Go's decoder, and
/// so Aperture, accepts it.
pub fn leftover_base64_bits_must_be_zero_test() {
  let bytes = support.vector("aperture").binary
  assert bit_array.byte_size(bytes) % 3 == 2
  let text = bit_array.base64_encode(bytes, True)
  let assert Ok(bytes) = bit_array.base64_decode(text)
  let start = string.drop_end(text, 2)
  let last = string.slice(text, -2, 1)
  let alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  let assert Ok(#(before, _)) = string.split_once(alphabet, last)
  let next = string.slice(alphabet, string.length(before) + 1, 1)

  let changed = start <> next <> "="
  assert bit_array.base64_decode(changed) == Ok(bytes)
  assert macaroon.decode_base64(changed, Standard) |> result.replace(Nil)
    == Error(NotBase64)
}
