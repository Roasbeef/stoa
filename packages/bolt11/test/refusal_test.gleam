//// Each rule for refusing an invoice, and each limit at its exact edge.
////
//// Every invoice here has a correct checksum, so each one reaches the rule
//// it is for. Most have no `n` field. Their signature recovers a key for
//// any contents, so they would be accepted without that rule. Where it
//// fits, a test also has an accepted invoice that differs only in what the
//// rule checks.

import bolt11.{
  AmountTooLarge, BadChecksum, BadPadding, DescriptionField,
  DescriptionHashField, ExpiryField, FallbackField, FeaturesField,
  FinalCltvField, FractionOfMillisatoshi, InvalidDescription, InvalidPayeeKey,
  InvalidRecoveryId, MalformedAmount, MetadataField, MissingField, MixedCase,
  NotAnInvoice, NotBech32, NotMinimal, NotOneDescription, NumberTooLarge,
  PayeeField, PaymentHashField, PaymentSecretField, RepeatedField, RouteField,
  TextTooLong, TooShort, TruncatedField, UnsupportedNetwork, WrongFieldLength,
}
import bolt11/features
import bolt11/limits
import bolt11/msat
import bolt11_support as support
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import stoa_crypto

/// Why an invoice does not parse. It must not parse.
fn refusal(text: String) -> bolt11.ParseError {
  let assert Error(error) = bolt11.parse(text) as text
  error
}

/// Why an invoice with these extra fields does not parse.
fn refused(fields: List(BitArray)) -> bolt11.ParseError {
  refusal(support.with_fields(fields))
}

/// The amount of a mainnet invoice with this amount text.
fn amount(text: String) -> Result(Int, bolt11.ParseError) {
  let fields = [
    support.hash_field(),
    support.secret_field(),
    support.description_field(),
  ]
  let invoice = support.invoice("lnbc" <> text, fields)
  use _ <- result.map(bolt11.parse(invoice))
  let assert Ok(verified) = support.read(invoice)
  let assert Some(amount) = bolt11.amount(verified)
  msat.to_int(amount)
}

// --- the text ---------------------------------------------------------------

pub fn the_usual_invoice_is_accepted_test() {
  let assert Ok(invoice) = support.read(support.with_fields([]))
  assert bolt11.amount(invoice) == None
  assert bolt11.expires_at(invoice) == 1_700_000_000 + 3600
  assert bolt11.final_cltv_delta(invoice) == 18
  assert features.bits(bolt11.features(invoice)) == []
}

/// Both invoices have skipped fields of the largest size, and then one that
/// makes the text exactly the right length.
pub fn the_text_limit_is_exact_test() {
  let of_size = fn(size) {
    let empty = string.byte_size(support.with_fields([]))
    let filler = support.field(2, <<0:size(5115)>>)
    let count = { size - empty - 3 } / 1026
    let rest = size - empty - count * 1026 - 3
    let last = support.field(2, <<0:size({ rest * 5 })>>)
    support.with_fields(list.append(list.repeat(filler, count), [last]))
  }

  let longest = of_size(limits.max_text_bytes)
  assert string.byte_size(longest) == 7089
  assert result.is_ok(support.read(longest))

  let too_long = of_size(limits.max_text_bytes + 1)
  assert string.byte_size(too_long) == 7090
  assert refusal(too_long) == TextTooLong
}

pub fn one_case_is_accepted_and_two_are_not_test() {
  let text = support.with_fields([])
  assert result.is_ok(support.read(string.uppercase(text)))

  // One letter changes case, first in the prefix and then in the data.
  assert refusal("L" <> string.drop_start(text, 1)) == MixedCase
  assert refusal("lnbc1" <> string.uppercase(text)) == MixedCase
  assert refusal(string.drop_end(text, 1) <> "Q") == MixedCase
}

pub fn the_signature_of_upper_case_text_is_over_lower_case_test() {
  let text = support.with_fields([])
  let assert Ok(lower) = support.read(text)
  let assert Ok(upper) = support.read(string.uppercase(text))
  assert bolt11.payee(lower) == bolt11.payee(upper)
}

pub fn text_that_is_not_bech32_is_refused_test() {
  let text = support.with_fields([])
  [
    "",
    "1",
    "lnbc",
    "lnbc1",
    "1" <> text,
    " " <> text,
    text <> " ",
    text <> "\n",
    "lightning:" <> text <> " ",
    text <> "b",
    text <> "é",
    text <> "\u{0000}",
    "lnbc1qqqqq",
    "lnbc 1qqqqqq",
  ]
  |> list.each(fn(bad) {
    let error = refusal(bad)
    assert list.contains([NotBech32, BadChecksum, NotAnInvoice], error) as bad
  })
  assert refusal(text <> " ") == NotBech32
  assert refusal(text <> "b") == NotBech32
  assert refusal("lnbc1qqqqq") == NotBech32
}

pub fn a_wrong_checksum_is_refused_test() {
  let text = support.with_fields([])
  assert refusal(text <> "q") == BadChecksum
  let without_last = string.drop_end(text, 1)
  let changed =
    ["q", "p", "z", "r"]
    |> list.map(fn(letter) { without_last <> letter })
    |> list.filter(fn(candidate) { candidate != text })
  list.each(changed, fn(text) {
    assert refusal(text) == BadChecksum
  })
}

/// Bech32m uses another final constant. A reader that accepted both would
/// give one invoice two texts.
pub fn a_bech32m_checksum_is_refused_test() {
  assert refusal("a1lqfn3a") == BadChecksum
  assert refusal("a12uel5l") == NotAnInvoice
}

// --- the network and the amount ------------------------------------------------

pub fn each_prefix_is_one_network_test() {
  let fields = [
    support.hash_field(),
    support.secret_field(),
    support.description_field(),
  ]
  let network = fn(prefix) {
    let assert Ok(invoice) = support.read(support.invoice(prefix, fields))
    bolt11.network(invoice)
  }
  assert network("lnbc") == bolt11.Mainnet
  assert network("lntb") == bolt11.Testnet
  assert network("lntbs") == bolt11.Signet
  assert network("lnbcrt") == bolt11.Regtest
  assert network("lntbs1m") == bolt11.Signet
  assert network("lnbcrt1m") == bolt11.Regtest

  [
    "ln",
    "lnsb",
    "lnltc",
    "lnbcr",
    "lnbcrtx",
    "lntbss",
    "lnb",
    "lnbcm",
    "lntb4x",
  ]
  |> list.each(fn(prefix) {
    let error = refusal(support.invoice(prefix, fields))
    assert list.contains([UnsupportedNetwork, MalformedAmount], error) as prefix
  })
  assert refusal(support.invoice("lnltc1m", fields)) == UnsupportedNetwork
  assert refusal(support.invoice("bc", fields)) == NotAnInvoice
}

pub fn each_multiplier_is_exact_test() {
  assert amount("1") == Ok(100_000_000_000)
  assert amount("1m") == Ok(100_000_000)
  assert amount("1u") == Ok(100_000)
  assert amount("1n") == Ok(100)
  assert amount("10p") == Ok(1)
  assert amount("25m") == amount("25000u")
  assert amount("1230p") == Ok(123)
}

pub fn a_malformed_amount_is_refused_test() {
  ["0", "0m", "01", "01m", "00", "0p", "1x", "1mm", "1m1", "1.5", "1-", "1+1"]
  |> list.each(fn(text) {
    assert amount(text) == Error(MalformedAmount) as text
  })
}

pub fn a_fraction_of_a_millisatoshi_is_refused_test() {
  ["1p", "9p", "11p", "2500000001p"]
  |> list.each(fn(text) {
    assert amount(text) == Error(FractionOfMillisatoshi) as text
  })
}

pub fn the_amount_limit_is_exact_in_every_unit_test() {
  assert msat.max == 2_100_000_000_000_000_000
  [
    #("21000000", "21000001"),
    #("21000000000m", "21000000001m"),
    #("21000000000000u", "21000000000001u"),
    #("21000000000000000n", "21000000000000001n"),
    #("21000000000000000000p", "21000000000000000010p"),
  ]
  |> list.each(fn(pair) {
    assert amount(pair.0) == Ok(msat.max) as pair.0
    assert amount(pair.1) == Error(AmountTooLarge) as pair.1
  })
}

/// The largest amount has 20 digits in pico-bitcoin. With 21, no amount
/// fits, so the reader stops before it builds a huge number.
pub fn a_long_amount_is_refused_by_its_digits_test() {
  assert limits.max_amount_digits == 20
  let digits = fn(count) { "1" <> string.repeat("0", count - 1) }
  assert amount(digits(20) <> "p") == Ok(1_000_000_000_000_000_000)
  assert amount(digits(21) <> "p") == Error(AmountTooLarge)
  assert amount(digits(21) <> "x") == Error(AmountTooLarge)
  assert amount(digits(5000)) == Error(AmountTooLarge)
}

// --- the data and the signature ---------------------------------------------------

pub fn data_too_short_for_a_signature_is_refused_test() {
  assert refusal(support.encode("lnbc", <<>>)) == TooShort
  assert refusal(support.encode("lnbc", <<0:size(550)>>)) == TooShort
  assert refusal(support.encode("lnbc", <<0:size(555)>>))
    == MissingField(PaymentHashField)
}

pub fn a_recovery_id_above_three_is_refused_test() {
  let with_id = fn(id) {
    support.signed_invoice("lnbc", <<0:size(35)>>, 1, 1, id)
  }
  assert refusal(with_id(3)) == MissingField(PaymentHashField)
  [4, 5, 27, 31, 255]
  |> list.each(fn(id) {
    assert refusal(with_id(id)) == InvalidRecoveryId
  })
}

/// One or two groups after the last field cannot be another field. A reader
/// that ignored them would accept signed data that it had not read.
pub fn data_after_the_last_field_is_refused_test() {
  assert refused([<<0:size(5)>>]) == TruncatedField
  assert refused([<<0:size(10)>>]) == TruncatedField
  assert refused([<<31:size(5), 31:size(5)>>]) == TruncatedField

  // Three groups are an unknown field with no data.
  assert result.is_ok(bolt11.parse(support.with_fields([<<0:size(15)>>])))
}

/// The length goes past the signed data and into the signature.
pub fn a_field_that_ends_early_is_refused_test() {
  assert refused([<<2:size(5), 1:size(10)>>]) == TruncatedField
  assert refused([<<2:size(5), 1023:size(10), 0:size(5)>>]) == TruncatedField
}

// --- fields with a fixed length ------------------------------------------------------

/// The fields that every invoice needs, without the one with this tag.
fn without(tag: Int) -> List(BitArray) {
  [
    #(1, support.hash_field()),
    #(16, support.secret_field()),
    #(13, support.description_field()),
  ]
  |> list.filter(fn(entry) { entry.0 != tag })
  |> list.map(fn(entry) { entry.1 })
}

pub fn a_field_of_the_wrong_length_is_refused_test() {
  [
    #(1, 52, PaymentHashField),
    #(16, 52, PaymentSecretField),
    #(23, 52, DescriptionHashField),
    #(19, 53, PayeeField),
  ]
  |> list.each(fn(entry) {
    let #(tag, groups, name) = entry
    [0, 1, groups - 1, groups + 1, 1023]
    |> list.each(fn(count) {
      let fields = [
        support.field(tag, <<0:size({ count * 5 })>>),
        ..without(tag)
      ]
      assert refusal(support.invoice("lnbc", fields)) == WrongFieldLength(name)
    })
  })
}

/// A wrong length must not be read as a missing field, and a correct field
/// with the same tag must not hide it.
pub fn a_wrong_length_beside_a_right_one_is_refused_test() {
  let short = support.field(1, <<0:size(255)>>)
  assert refusal(
      support.invoice("lnbc", [
        short,
        support.hash_field(),
        support.secret_field(),
        support.description_field(),
      ]),
    )
    == WrongFieldLength(PaymentHashField)
}

pub fn a_missing_field_is_refused_test() {
  let only = fn(tag) { refusal(support.invoice("lnbc", without(tag))) }
  assert only(1) == MissingField(PaymentHashField)
  assert only(16) == MissingField(PaymentSecretField)
  assert only(13) == NotOneDescription
}

pub fn both_descriptions_are_refused_test() {
  let hash = support.field(23, support.padded(<<5:size(256)>>))
  assert refused([hash]) == NotOneDescription
  let assert Ok(_) =
    support.read(support.invoice("lnbc", [hash, ..without(13)]))
}

pub fn a_key_that_is_not_a_point_is_refused_test() {
  let key = fn(sign: Int, x: Int) {
    support.field(19, support.padded(<<sign:size(8), x:size(256)>>))
  }
  // There is no point with x = 0 or x = 5, and x = p is not in the field.
  assert refused([key(2, 0)]) == InvalidPayeeKey
  assert refused([key(3, 5)]) == InvalidPayeeKey
  assert refused([
      key(2, 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f),
    ])
    == InvalidPayeeKey

  // The generator's x is on the curve, so only its first byte is wrong.
  let x = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
  [0, 1, 4, 5, 6, 7, 255]
  |> list.each(fn(sign) {
    assert refused([key(sign, x)]) == InvalidPayeeKey
  })
  assert result.is_ok(bolt11.parse(support.with_fields([key(2, x)])))
}

// --- padding -------------------------------------------------------------------------------

pub fn padding_that_is_not_zero_is_refused_test() {
  let with_padding = fn(bits) {
    support.field(1, <<7:size(256), bits:size(4)>>)
  }
  let parse = fn(bits) {
    bolt11.parse(support.invoice("lnbc", [with_padding(bits), ..without(1)]))
  }
  assert result.is_ok(parse(0))
  [1, 2, 4, 8, 15]
  |> list.each(fn(bits) {
    assert parse(bits) == Error(BadPadding(PaymentHashField))
  })
}

pub fn padding_of_a_whole_group_is_refused_test() {
  [#(13, DescriptionField), #(27, MetadataField), #(3, RouteField)]
  |> list.each(fn(entry) {
    let fields = [support.field(entry.0, <<0:size(5)>>), ..without(entry.0)]
    assert refusal(support.invoice("lnbc", fields)) == BadPadding(entry.1)
  })
  assert refused([support.field(9, <<17:size(5), 0:size(160), 0:size(5)>>)])
    == BadPadding(FallbackField)
}

// --- repeated fields -----------------------------------------------------------------------

/// Every field that can appear only once, with a second one that is the
/// same as the first. A repeat is refused even when the two agree.
pub fn a_repeated_field_is_refused_test() {
  let x = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
  let hash = support.field(23, support.padded(<<5:size(256)>>))
  [
    #(support.hash_field(), PaymentHashField),
    #(support.secret_field(), PaymentSecretField),
    #(support.description_field(), DescriptionField),
  ]
  |> list.each(fn(entry) {
    assert refused([entry.0]) == RepeatedField(entry.1)
  })

  [
    #(support.field(27, support.padded(<<1>>)), MetadataField),
    #(support.field(19, support.padded(<<2, x:size(256)>>)), PayeeField),
    #(support.field(6, <<1:size(5)>>), ExpiryField),
    #(support.field(24, <<1:size(5)>>), FinalCltvField),
    #(support.field(5, <<1:size(5)>>), FeaturesField),
  ]
  |> list.each(fn(entry) {
    assert result.is_ok(bolt11.parse(support.with_fields([entry.0])))
    assert refused([entry.0, entry.0]) == RepeatedField(entry.1)
  })

  assert refusal(support.invoice("lnbc", [hash, hash, ..without(13)]))
    == RepeatedField(DescriptionHashField)
}

pub fn addresses_and_routes_may_repeat_test() {
  let address = fn(version: Int) {
    support.field(9, <<version:size(5), 0:size(160)>>)
  }
  let route = support.field(3, support.padded(<<2, 1:size(400)>>))
  let assert Ok(invoice) =
    support.read(support.with_fields([address(17), route, address(18), route]))
  assert list.length(bolt11.fallbacks(invoice)) == 2
  assert list.length(bolt11.routes(invoice)) == 2
  assert list.first(bolt11.fallbacks(invoice))
    == Ok(bolt11.PublicKeyHash(<<0:size(160)>>))
}

// --- numbers and features ---------------------------------------------------------------------

pub fn the_defaults_are_used_only_for_a_missing_field_test() {
  let read = fn(fields) {
    let assert Ok(invoice) = support.read(support.with_fields(fields))
    #(
      bolt11.expires_at(invoice) - bolt11.timestamp(invoice),
      bolt11.final_cltv_delta(invoice),
    )
  }
  assert read([]) == #(3600, 18)
  assert read([support.field(6, <<>>), support.field(24, <<>>)]) == #(0, 0)
  assert read([support.field(6, <<1:size(5)>>)]) == #(1, 18)
  assert read([support.field(24, <<1:size(5), 0:size(5)>>)]) == #(3600, 32)
}

pub fn a_number_that_starts_with_zero_is_refused_test() {
  [#(6, ExpiryField), #(24, FinalCltvField), #(5, FeaturesField)]
  |> list.each(fn(entry) {
    assert refused([support.field(entry.0, <<0:size(5)>>)])
      == NotMinimal(entry.1)
    assert refused([support.field(entry.0, <<0:size(5), 1:size(5)>>)])
      == NotMinimal(entry.1)
  })
}

pub fn the_size_limit_of_a_number_is_exact_test() {
  let largest = 34_359_738_367
  let assert Ok(invoice) =
    support.read(
      support.with_fields([
        support.field(6, <<largest:size(35)>>),
        support.field(24, <<largest:size(35)>>),
      ]),
    )
  assert bolt11.expires_at(invoice) == 1_700_000_000 + largest
  assert bolt11.final_cltv_delta(invoice) == largest

  [#(6, ExpiryField), #(24, FinalCltvField)]
  |> list.each(fn(entry) {
    assert refused([support.field(entry.0, <<1:size(5), 0:size(35)>>)])
      == NumberTooLarge(entry.1)
    assert refused([support.field(entry.0, <<1:size(5), 0:size(5110)>>)])
      == NumberTooLarge(entry.1)
  })
}

pub fn every_feature_bit_is_numbered_from_the_end_test() {
  let bits = fn(data) {
    let assert Ok(invoice) =
      support.read(support.with_fields([support.field(5, data)]))
    features.bits(bolt11.features(invoice))
  }
  assert bits(<<0b00001:size(5)>>) == [0]
  assert bits(<<0b10000:size(5)>>) == [4]
  assert bits(<<0b00001:size(5), 0b10010:size(5)>>) == [1, 4, 5]
  assert bits(<<0b10000:size(5), 0:size(5110)>>) == [5114]
}

pub fn only_unsupported_even_features_are_reported_test() {
  let assert Ok(invoice) =
    support.read(
      support.with_fields([support.field(5, <<0b1101101:size(10)>>)]),
    )
  let features = bolt11.features(invoice)
  assert features.bits(features) == [0, 2, 3, 5, 6]
  assert features.unsupported(features, []) == [0, 2, 6]
  assert features.unsupported(features, [0, 1, 6, 7]) == [2]
  assert features.unsupported(features, [0, 2, 6]) == []
  assert features.unsupported(features.none(), []) == []
}

// --- addresses and routes -----------------------------------------------------------------------

pub fn each_address_version_has_its_own_sizes_test() {
  let address = fn(version: Int, size: Int) {
    let program = support.padded(<<0:size({ size * 8 })>>)
    let field = support.field(9, <<version:size(5), program:bits>>)
    case support.read(support.with_fields([field])) {
      Ok(invoice) -> Ok(list.length(bolt11.fallbacks(invoice)))
      Error(error) -> Error(error)
    }
  }
  let wrong = Error(string.inspect(WrongFieldLength(FallbackField)))

  [#(17, 20), #(18, 20), #(0, 20), #(0, 32), #(1, 32), #(1, 2), #(16, 40)]
  |> list.each(fn(entry) {
    assert address(entry.0, entry.1) == Ok(1)
  })
  [
    #(17, 19),
    #(17, 21),
    #(18, 32),
    #(0, 19),
    #(0, 21),
    #(0, 40),
    #(1, 1),
    #(1, 41),
    #(16, 0),
  ]
  |> list.each(fn(entry) {
    assert address(entry.0, entry.1) == wrong
  })

  // An unknown version is skipped, whatever comes after it.
  [19, 25, 31]
  |> list.each(fn(version) {
    assert address(version, 20) == Ok(0)
    assert address(version, 1) == Ok(0)
  })
  assert refused([support.field(9, <<>>)]) == WrongFieldLength(FallbackField)
}

pub fn a_route_is_whole_hops_and_at_least_one_test() {
  let route = fn(size: Int) {
    support.field(3, support.padded(<<0:size({ size * 8 })>>))
  }
  assert refused([route(0)]) == WrongFieldLength(RouteField)
  assert refused([route(50)]) == WrongFieldLength(RouteField)
  assert refused([route(52)]) == WrongFieldLength(RouteField)
  let assert Ok(invoice) = support.read(support.with_fields([route(102)]))
  let assert [[_, _]] = bolt11.routes(invoice)
}

// --- unknown fields -------------------------------------------------------------------------------

/// A field with an unknown tag is skipped, even when it is repeated, and
/// even when its data would be a bad value for a known field.
pub fn unknown_fields_are_skipped_test() {
  let known = [1, 3, 5, 6, 9, 13, 16, 19, 23, 24, 27]
  let unknown =
    list.repeat(Nil, 32)
    |> list.index_map(fn(_, tag) { tag })
    |> list.filter(fn(tag) { !list.contains(known, tag) })
  assert list.length(unknown) == 21

  list.each(unknown, fn(tag) {
    let field = support.field(tag, <<0:size(255)>>)
    let assert Ok(_) = support.read(support.with_fields([field, field]))
      as int.to_string(tag)
  })
}

// --- descriptions -----------------------------------------------------------------------------------

/// The result of an invoice whose description is these bytes.
fn described(bytes: BitArray) -> Result(String, bolt11.ParseError) {
  let field = support.field(13, support.padded(bytes))
  let text = support.invoice("lnbc", [field, ..without(13)])
  use _ <- result.map(bolt11.parse(text))
  let assert Ok(invoice) = support.read(text)
  let assert bolt11.Inline(description) = bolt11.description(invoice)
  bolt11.expose_untrusted(description)
}

pub fn a_description_that_is_not_utf8_is_refused_test() {
  [<<0xff>>, <<0xc3>>, <<0xc0, 0x80>>, <<0xed, 0xa0, 0x80>>, <<"a":utf8, 0x80>>]
  |> list.each(fn(bytes) {
    assert described(bytes) == Error(InvalidDescription)
  })
}

/// Both ends of every range that BOLT 1 forbids, and the characters just
/// outside it. Surrogates cannot be written in UTF-8, so their range is
/// checked from the private-use characters above them.
pub fn the_unicode_rule_is_exact_test() {
  [
    #(0x0, 0x1f),
    #(0x7f, 0x9f),
    #(0xad, 0xad),
    #(0x600, 0x605),
    #(0x61c, 0x61c),
    #(0x6dd, 0x6dd),
    #(0x70f, 0x70f),
    #(0x890, 0x891),
    #(0x8e2, 0x8e2),
    #(0x180e, 0x180e),
    #(0x200b, 0x200f),
    #(0x2028, 0x202e),
    #(0x2060, 0x2064),
    #(0x2066, 0x206f),
    #(0xe000, 0xf8ff),
    #(0xfeff, 0xfeff),
    #(0xfff9, 0xfffb),
    #(0x110bd, 0x110bd),
    #(0x110cd, 0x110cd),
    #(0x13430, 0x1343f),
    #(0x1bca0, 0x1bca3),
    #(0x1d173, 0x1d17a),
    #(0xe0001, 0xe0001),
    #(0xe0020, 0xe007f),
    #(0xf0000, 0xffffd),
    #(0x100000, 0x10fffd),
  ]
  |> list.each(fn(range) {
    let #(first, last) = range
    assert described(codepoint(first)) == Error(InvalidDescription)
    assert described(codepoint(last)) == Error(InvalidDescription)

    // The characters beside the range are allowed if they can be encoded.
    [first - 1, last + 1]
    |> list.filter(fn(code) { code >= 0 && code != 0xdfff })
    |> list.each(fn(code) {
      assert result.is_ok(described(codepoint(code))) as int.to_string(code)
    })
  })
}

/// One character as UTF-8.
fn codepoint(code: Int) -> BitArray {
  let assert Ok(character) = string.utf_codepoint(code) as int.to_string(code)
  bit_array.from_string(string.from_utf_codepoints([character]))
}

/// The rule applies to each codepoint. Two of these are graphemes that hide
/// a forbidden character beside an allowed one.
pub fn a_forbidden_character_inside_a_grapheme_is_refused_test() {
  ["a\r\nb", "x\u{200D}y", "👩\u{200D}💻", "safe\u{202E}txt", "a\nb"]
  |> list.each(fn(text) {
    assert described(bit_array.from_string(text)) == Error(InvalidDescription)
      as string.inspect(text)
  })
  assert described(<<"é 日本 🦀 <script>":utf8>>) == Ok("é 日本 🦀 <script>")
  assert described(<<>>) == Ok("")
}

// --- verification -------------------------------------------------------------------------------------

/// With these functions, only the signature check can refuse an invoice.
fn verify_with(
  text: String,
  ecdsa: fn(BitArray, BitArray, BitArray) -> Bool,
) -> Result(Nil, bolt11.VerifyError) {
  let assert Ok(invoice) = bolt11.parse(text)
  bolt11.verify(invoice, sha256: stoa_crypto.sha256, ecdsa_verify: ecdsa)
  |> result.replace(Nil)
}

/// A crafted invoice with an `n` field, from the vectors.
fn named() -> String {
  let assert [first, ..] = support.crafted_texts()
  first
}

/// If the signature check says no, neither kind of invoice is verified.
/// That includes one whose key was recovered, and recovery alone would
/// have accepted it.
pub fn a_false_signature_check_always_refuses_test() {
  let no = fn(_, _, _) { False }
  assert verify_with(named(), no) == Error(bolt11.InvalidSignature)
  assert verify_with(support.with_fields([]), no)
    == Error(bolt11.InvalidSignature)
  assert verify_with(support.with_fields([]), stoa_crypto.verify_secp256k1)
    == Ok(Nil)
}

/// The check must get the payee's key, the digest of the signed bytes and
/// the invoice's own signature, so that OpenSSL checks exactly those.
pub fn the_signature_check_gets_the_exact_values_test() {
  let text = named()
  let #(prefix, data) = support.raw(text)
  let size = bit_array.bit_size(data) - 520
  let assert <<signed:bits-size(size), signature:bytes-size(64), _:size(8)>> =
    data
  let padding = { 8 - size % 8 } % 8
  let assert Ok(digest) =
    stoa_crypto.sha256(<<prefix:utf8, signed:bits, 0:size(padding)>>)

  let check = fn(key, given, signed_by) {
    let assert Ok(invoice) = support.read(text)
    key == bolt11.payee(invoice) && given == digest && signed_by == signature
  }
  assert verify_with(text, check) == Ok(Nil)
  assert padding > 0
}

/// `r` and `s` must be in range even if the signature check accepts
/// everything, and also in an invoice that names its payee.
pub fn r_and_s_are_checked_without_the_signature_check_test() {
  let order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
  let yes = fn(_, _, _) { True }
  let #(prefix, data) = support.raw(named())
  let size = bit_array.bit_size(data) - 520
  let assert <<signed:bits-size(size), _:bits>> = data

  [#(0, 1), #(1, 0), #(order, 1), #(1, order), #(order + 1, 1)]
  |> list.each(fn(pair) {
    let text = support.signed_invoice(prefix, signed, pair.0, pair.1, 0)
    assert verify_with(text, yes) == Error(bolt11.InvalidSignature)
  })

  // The same data is accepted with values in range, so the range was the
  // reason. The last `s` that is low is half the order.
  let low = order / 2
  let in_range = support.signed_invoice(prefix, signed, 1, low, 0)
  assert verify_with(in_range, yes) == Ok(Nil)
  let high = support.signed_invoice(prefix, signed, 1, low + 1, 0)
  assert verify_with(high, yes) == Error(bolt11.HighS)
}

pub fn a_bad_hash_function_is_refused_test() {
  let assert Ok(invoice) = bolt11.parse(support.with_fields([]))
  let verify = fn(sha256) {
    bolt11.verify(invoice, sha256:, ecdsa_verify: fn(_, _, _) { True })
    |> result.replace(Nil)
  }
  assert verify(fn(_) { Error(Nil) }) == Error(bolt11.HashFailed)
  assert verify(fn(_) { Ok(<<0:size(248)>>) }) == Error(bolt11.HashFailed)
  assert verify(fn(_) { Ok(<<0:size(264)>>) }) == Error(bolt11.HashFailed)
  assert verify(fn(_) { Ok(<<0:size(255)>>) }) == Error(bolt11.HashFailed)
}

// --- printing -------------------------------------------------------------------------------------------

/// Neither type prints its payment secret, its text or its description.
pub fn an_invoice_prints_nothing_that_it_holds_test() {
  let text = support.with_fields([])
  let assert Ok(invoice) = bolt11.parse(text)
  let assert Ok(verified) = support.read(text)
  let printed =
    string.inspect(#(
      invoice,
      verified,
      bolt11.payment_secret(verified),
      bolt11.text(verified),
      bolt11.description(verified),
    ))
  ["a payment secret", "97, 32, 112", "lnbc", "tea", "\\u{"]
  |> list.each(fn(part) {
    assert !string.contains(printed, part) as part
  })
  assert string.contains(printed, "Invoice(")
}

/// No error from a bad invoice holds any of its text.
pub fn an_error_holds_none_of_the_text_test() {
  let text = support.with_fields([])
  [
    text <> " ",
    text <> "q",
    "x" <> text,
    support.with_fields([support.secret_field()]),
    support.with_fields([<<0:size(5)>>]),
  ]
  |> list.each(fn(bad) {
    let printed = string.inspect(bolt11.parse(bad))
    assert string.byte_size(printed) < 60 as printed
  })
}
