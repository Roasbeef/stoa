//// Blinded invoices (bLIP-39): the bLIP's own example, invoices from lnd's
//// encoder, every refusal, and a comparison with a model.
////
//// `differential_test` has the blinded invoices that lnd will not make,
//// with what lnd says about each one.

import bolt11.{
  AmountTooLarge, BadPadding, Blinded, BlindedPathField, EmptyBlindedPath,
  InvalidBlindedPathKey, MissingField, NotMinimal, NotWithBlindedPath,
  PaymentSecretField, RouteField, WrongFieldLength,
}
import bolt11/blinded_path.{type BlindedPath, BlindedHop}
import bolt11/features
import bolt11/msat
import bolt11_support as support
import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{Some}
import gleam/result
import gleam/string
import qcheck
import stoa_secret

/// The example in bLIP-39 (see vectors/SOURCES.txt).
const example: String =
  "lnbc20m1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4js5fdqqqqq2qqqqqpgqyzqqqqqqqqqqqqyqqqqqqqqqqqvsqqqqlnxy0ffrlt2y2jgtzw89kgr3zg4dlwtlfycn3yuek8x5eucnuchqps82xf0m2u6sx5wnjw7xxgnxz5kf09quqsv5zvkgj7d5kpzttp4qz7q5qsyqcyq5pzq2feycsemrh7wvendc4kw3tsmkt25a36ev6kfehrv7ecfkrp5zs9q5zqxqspqtr4avek5quzjn427asptzews5wrczfhychr2sq6ue9phmn35tjqcrspqgpsgpgxquyqjzstpsxsu59zqqqqqpqqqqqqyqq2qqqqqqqqqqqqqqqqqqqqqqqqpgqqqqk8t6endgpc99824amqzk9japgu8synwf3wx4qp4ej2r0h8rghypsqsygpf8ynzr8vwleenxdhzke69wrwed2nk8t9n2e8xudnm8pxcvxs2q5qsyqcyq5y4rdlhtf84f8rgdj34275juwls2ftxtcfh035863q3p9k6s94hpxhdmzfn5gxpsazdznxs56j4vt3fdhe00g9v2l3szher50hp4xlggqkxf77f"

/// The public key of the private key that the bLIP gives. BOLT 11 signs its
/// own examples with the same one.
const signer: String =
  "03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad"

/// The x of the generator, for keys that must be on the curve.
const on_curve: Int =
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798

const model_seed = 3005

/// One path as plain values, to compare with vectors and models. The first
/// hop is the introduction node, as it is on the wire.
type Plain {
  Plain(
    base: Int,
    rate: Int,
    cltv: Int,
    min: Int,
    max: Int,
    features: List(Int),
    point: BitArray,
    hops: List(#(BitArray, BitArray)),
  )
}

fn plain(path: BlindedPath) -> Plain {
  let hops =
    list.map(path.hops, fn(hop) {
      #(hop.blinded_node, stoa_secret.expose(hop.encrypted_data))
    })
  let introduction = #(
    path.introduction_node,
    stoa_secret.expose(path.introduction_data),
  )
  Plain(
    base: msat.to_int(path.fee_base),
    rate: path.fee_proportional_millionths,
    cltv: path.cltv_expiry_delta,
    min: msat.to_int(path.htlc_minimum),
    max: msat.to_int(path.htlc_maximum),
    features: features.bits(path.features),
    point: path.blinding_point,
    hops: [introduction, ..hops],
  )
}

/// The paths of an invoice that must be blinded.
fn paths(text: String) -> List(Plain) {
  let assert Ok(invoice) = support.read(text) as text
  let assert Blinded(first:, others:) = bolt11.destination(invoice) as text
  list.map([first, ..others], plain)
}

// --- vectors ----------------------------------------------------------------

pub fn the_example_in_the_blip_has_every_field_test() {
  let assert Ok(invoice) = support.read(example)
  assert bolt11.network(invoice) == bolt11.Mainnet
  assert option.map(bolt11.amount(invoice), msat.to_int) == Some(2_000_000_000)
  assert bolt11.timestamp(invoice) == 1_496_314_658
  assert bolt11.payee(invoice) == support.bytes(signer)
  assert features.bits(bolt11.features(invoice)) == []
  let assert bolt11.Inline(text) = bolt11.description(invoice)
  assert bolt11.expose_untrusted(text) == "1 cup coffee"

  // The breakdown in the bLIP gives each of these.
  let second_node =
    "0220293926219d8efe733336e2b674570dd96aa763acb3564e6e367b384d861a0a"
  let third_node =
    "02c75eb336a038294eaaf760158b2e851c3c0937262e35401ae64a1bee71a2e40c"
  let first_path =
    Plain(
      base: 40,
      rate: 20,
      cltv: 130,
      min: 2,
      max: 100,
      features: [],
      point: support.bytes(
        "03f3311e948feb5115242c4e396c81c448ab7ee5fd24c4e24e66c73533cc4f98b8",
      ),
      hops: [
        #(
          support.bytes(
            "03a8c97ed5cd40d474e4ef18c899854b25e5070106504cb225e6d2c112d61a805e",
          ),
          <<1, 2, 3, 4, 5>>,
        ),
        #(support.bytes(second_node), <<5, 4, 3, 2, 1>>),
        #(support.bytes(third_node), <<
          1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
        >>),
      ],
    )
  let second_path =
    Plain(
      base: 4,
      rate: 2,
      cltv: 10,
      min: 0,
      max: 10,
      features: [],
      point: support.bytes(third_node),
      hops: [#(support.bytes(second_node), <<1, 2, 3, 4, 5>>)],
    )
  assert paths(example) == [first_path, second_path]
}

pub fn every_blinded_lnd_invoice_has_the_fields_it_was_made_from_test() {
  let number = {
    use text <- decode.then(decode.string)
    case int.parse(text) {
      Ok(value) -> decode.success(value)
      Error(Nil) -> decode.failure(0, "a number")
    }
  }
  let hop = {
    use node <- decode.field("node", support.hex())
    use data <- decode.field("data", support.hex())
    decode.success(#(node, data))
  }
  let path = {
    use base <- decode.field("base", decode.int)
    use rate <- decode.field("rate", decode.int)
    use cltv <- decode.field("cltv", decode.int)
    use min <- decode.field("min", number)
    use max <- decode.field("max", number)
    use features <- decode.field("features", decode.list(decode.int))
    use point <- decode.field("point", support.hex())
    use hops <- decode.field("hops", decode.list(hop))
    decode.success(Plain(
      base:,
      rate:,
      cltv:,
      min:,
      max:,
      features:,
      point:,
      hops:,
    ))
  }
  let one = {
    use invoice <- decode.field("invoice", decode.string)
    use payee <- decode.field("payee", support.hex())
    use features <- decode.field("features", decode.list(decode.int))
    use paths <- decode.field("paths", decode.list(path))
    decode.success(#(invoice, payee, features, paths))
  }
  let all =
    support.vectors("test/vectors/lnd_blinded_invoices.json", decode.list(one))
  assert list.length(all) == 7

  use #(text, payee, bits, want) <- list.each(all)
  let assert Ok(invoice) = support.read(text) as text
  assert bolt11.payee(invoice) == payee as text
  assert features.bits(bolt11.features(invoice)) == bits as text
  assert paths(text) == want as text
}

// --- building one path ------------------------------------------------------

/// A key that is on the curve, unless `x` was changed.
fn key(x: Int) -> BitArray {
  <<2, x:size(256)>>
}

/// Everything in a path before its hop count, with these features and
/// limits.
fn payinfo(features: BitArray, minimum: Int, maximum: Int) -> BitArray {
  let size = bit_array.byte_size(features)
  <<
    1:size(32),
    2:size(32),
    3:size(16),
    minimum:size(64),
    maximum:size(64),
    size:size(16),
    features:bits,
    { key(on_curve) }:bits,
  >>
}

/// A hop whose data has this many bytes, with the length in one byte.
fn short_hop(size: Int) -> BitArray {
  <<{ key(on_curve) }:bits, size:size(8), 0:size({ size * 8 })>>
}

/// A path with one hop and nothing unusual.
fn usual() -> BitArray {
  <<{ payinfo(<<>>, 0, 1) }:bits, 1, { short_hop(2) }:bits>>
}

fn blinded_field(bytes: BitArray) -> BitArray {
  support.field(20, support.padded(bytes))
}

/// An invoice with these fields and no payment secret.
fn without_secret(fields: List(BitArray)) -> String {
  support.invoice("lnbc", [
    support.hash_field(),
    support.description_field(),
    ..fields
  ])
}

/// Why an invoice with one `b` field of these bytes does not parse.
fn refused(bytes: BitArray) -> bolt11.ParseError {
  let assert Error(error) = bolt11.parse(without_secret([blinded_field(bytes)]))
    as bit_array.base16_encode(bytes)
  error
}

fn accepted(bytes: BitArray) -> List(Plain) {
  paths(without_secret([blinded_field(bytes)]))
}

// --- what goes with a blinded path ------------------------------------------

/// Without a path the payment secret is still required, so a blinded path
/// is the only thing that can take its place.
pub fn a_path_takes_the_place_of_a_payment_secret_test() {
  assert list.length(accepted(usual())) == 1
  assert bolt11.parse(without_secret([]))
    == Error(MissingField(PaymentSecretField))
}

/// In both orders, because a reader could decide when it reads one of them.
pub fn a_payment_secret_or_a_route_beside_a_path_is_refused_test() {
  let path = blinded_field(usual())
  let secret = support.secret_field()
  let route = support.field(3, support.padded(<<2, 1:size(400)>>))
  let refusal = fn(fields) { bolt11.parse(without_secret(fields)) }

  let with_secret = Error(NotWithBlindedPath(PaymentSecretField))
  assert refusal([path, secret]) == with_secret
  assert refusal([secret, path]) == with_secret
  assert refusal([secret, route, path]) == with_secret

  let with_route = Error(NotWithBlindedPath(RouteField))
  assert refusal([path, route]) == with_route
  assert refusal([route, path]) == with_route
}

/// lnd writes a final CLTV delta beside a path, so it must not be refused.
/// `Blinded` has no place for it. A malformed one is still refused.
pub fn a_final_cltv_delta_beside_a_path_is_dropped_test() {
  let path = blinded_field(usual())
  let with = without_secret([path, support.field(24, <<9:size(5)>>)])
  assert paths(with) == paths(without_secret([path]))
  assert bolt11.parse(without_secret([path, support.field(24, <<0:size(5)>>)]))
    == Error(NotMinimal(bolt11.FinalCltvField))
}

/// Paths keep the invoice's order, across fields and inside one field.
pub fn paths_may_repeat_and_keep_their_order_test() {
  let path = fn(most) {
    <<{ payinfo(<<>>, 0, most) }:bits, 1, { short_hop(0) }:bits>>
  }
  let text =
    without_secret([
      blinded_field(path(1)),
      blinded_field(<<{ path(2) }:bits, { path(3) }:bits>>),
      blinded_field(path(4)),
    ])
  assert list.map(paths(text), fn(path) { path.max }) == [1, 2, 3, 4]
}

// --- refusals -----------------------------------------------------------------

/// Every prefix of a path with two hops, and one byte too many.
pub fn a_path_of_the_wrong_length_is_refused_test() {
  let whole = <<
    { payinfo(<<1>>, 0, 1) }:bits,
    2,
    { short_hop(2) }:bits,
    { short_hop(3) }:bits,
  >>
  assert list.length(accepted(whole)) == 1

  list.repeat(Nil, bit_array.byte_size(whole))
  |> list.index_map(fn(_, size) { size })
  |> list.each(fn(size) {
    let assert Ok(part) = bit_array.slice(whole, 0, size)
    assert refused(part) == WrongFieldLength(BlindedPathField)
      as int.to_string(size)
  })
  assert refused(<<whole:bits, 0>>) == WrongFieldLength(BlindedPathField)
}

/// The bytes after a path with no hops would be read as another path.
pub fn a_path_with_no_hops_is_refused_test() {
  assert refused(<<{ payinfo(<<>>, 0, 1) }:bits, 0>>) == EmptyBlindedPath
  assert refused(<<{ usual() }:bits, { payinfo(<<>>, 0, 1) }:bits, 0>>)
    == EmptyBlindedPath
}

pub fn every_key_in_a_path_must_be_a_point_test() {
  // There is no point with x = 5.
  let bad = key(5)
  let start = <<0:size(208), 0:size(16)>>
  let hop = <<{ short_hop(0) }:bits>>
  let bad_hop = <<bad:bits, 0>>
  let good = key(on_curve)

  assert list.length(accepted(<<start:bits, good:bits, 2, hop:bits, hop:bits>>))
    == 1
  assert refused(<<start:bits, bad:bits, 1, hop:bits>>) == InvalidBlindedPathKey
  assert refused(<<start:bits, good:bits, 2, bad_hop:bits, hop:bits>>)
    == InvalidBlindedPathKey
  assert refused(<<start:bits, good:bits, 2, hop:bits, bad_hop:bits>>)
    == InvalidBlindedPathKey
}

/// Each limit is exact on its own, at the most bitcoin there can be.
pub fn a_limit_above_every_bitcoin_is_refused_test() {
  let with = fn(minimum, maximum) {
    <<{ payinfo(<<>>, minimum, maximum) }:bits, 1, { short_hop(0) }:bits>>
  }
  let assert [path] = accepted(with(msat.max, msat.max))
  assert #(path.min, path.max) == #(msat.max, msat.max)
  assert refused(with(msat.max + 1, 0)) == AmountTooLarge
  assert refused(with(0, msat.max + 1)) == AmountTooLarge
}

/// A one-byte length ends at 252. 253 is the first that needs three bytes,
/// and the longer forms are for lengths that no field can hold.
pub fn a_length_has_only_its_shortest_form_test() {
  let with = fn(length: BitArray, size: Int) {
    <<
      { payinfo(<<>>, 0, 1) }:bits,
      1,
      { key(on_curve) }:bits,
      length:bits,
      0:size({ size * 8 }),
    >>
  }
  let size = fn(bytes) {
    let assert [Plain(hops: [#(_, data)], ..)] = accepted(bytes)
    bit_array.byte_size(data)
  }
  assert size(with(<<252>>, 252)) == 252
  assert size(with(<<0xfd, 253:size(16)>>, 253)) == 253
  assert size(with(<<0xfd, 256:size(16)>>, 256)) == 256

  let long = NotMinimal(BlindedPathField)
  assert refused(with(<<0xfd, 252:size(16)>>, 252)) == long
  assert refused(with(<<0xfd, 0:size(16)>>, 0)) == long
  assert refused(with(<<0xfe, 253:size(32)>>, 253))
    == WrongFieldLength(BlindedPathField)
  assert refused(with(<<0xff, 253:size(64)>>, 253))
    == WrongFieldLength(BlindedPathField)
}

pub fn features_that_start_with_a_zero_byte_are_refused_test() {
  let with = fn(bits) {
    <<{ payinfo(bits, 0, 1) }:bits, 1, { short_hop(0) }:bits>>
  }
  let assert [path] = accepted(with(<<1, 0>>))
  assert path.features == [8]
  assert refused(with(<<0>>)) == NotMinimal(BlindedPathField)
  assert refused(with(<<0, 1>>)) == NotMinimal(BlindedPathField)
}

pub fn the_padding_of_a_path_must_be_zero_and_short_test() {
  let bytes = usual()
  let size = bit_array.bit_size(bytes)
  let padding = { 5 - size % 5 } % 5
  assert padding > 0
  let with = fn(bits) {
    bolt11.parse(without_secret([support.field(20, bits)]))
  }

  assert result.is_ok(with(<<bytes:bits, 0:size(padding)>>))
  assert with(<<bytes:bits, 1:size(padding)>>)
    == Error(BadPadding(BlindedPathField))
  assert with(<<bytes:bits, 0:size({ padding + 5 })>>)
    == Error(BadPadding(BlindedPathField))
}

// --- secrets and work -----------------------------------------------------------

/// The encrypted data takes the place of the payment secret, so it must not
/// be printed either.
pub fn a_path_prints_none_of_its_data_test() {
  let data = <<"a hop's encrypted data":utf8>>
  let hop = <<
    { key(on_curve) }:bits,
    { bit_array.byte_size(data) }:size(8),
    data:bits,
  >>
  let bytes = <<{ payinfo(<<>>, 0, 1) }:bits, 2, hop:bits, hop:bits>>
  let assert Ok(invoice) = support.read(without_secret([blinded_field(bytes)]))
  let assert Blinded(first:, others: []) = bolt11.destination(invoice)
  let assert [BlindedHop(..)] = first.hops

  let printed = string.inspect(#(invoice, first))
  ["encrypted data\"", "97, 32, 104", "a hop"]
  |> list.each(fn(part) {
    assert !string.contains(printed, part) as part
  })
  assert string.contains(printed, "BlindedPath(")
}

/// The most keys that fit in one invoice. Each needs a square root, and
/// EUnit stops a test after five seconds.
pub fn an_invoice_with_the_most_keys_finishes_test() {
  let hops = list.repeat(<<{ key(on_curve) }:bits, 0>>, 16)
  let field =
    blinded_field(<<
      { payinfo(<<>>, 0, 1) }:bits,
      16,
      { bit_array.concat(hops) }:bits,
    >>)
  let text = without_secret(list.repeat(field, 7))
  assert string.byte_size(text) > 6500 && string.byte_size(text) <= 7089
  assert list.length(paths(text)) == 7
}

// --- a model --------------------------------------------------------------------

/// A path built from any values has those values. The writer here is
/// separate from the reader, and the keys are the only fixed part. The two
/// sizes together stay below the 639 bytes that a field can hold.
pub fn a_path_has_the_values_it_was_built_from_test() {
  let model =
    qcheck.map4(
      qcheck.tuple3(
        qcheck.bounded_int(0, 0xffffffff),
        qcheck.bounded_int(0, 0xffffffff),
        qcheck.bounded_int(0, 0xffff),
      ),
      qcheck.tuple2(
        qcheck.bounded_int(0, msat.max),
        qcheck.bounded_int(0, msat.max),
      ),
      qcheck.bounded_int(0, 39),
      qcheck.tuple2(qcheck.bounded_int(0, 260), qcheck.bounded_int(0, 200)),
      fn(fees, limits, bit, sizes) {
        Plain(
          base: fees.0,
          rate: fees.1,
          cltv: fees.2,
          min: limits.0,
          max: limits.1,
          features: [bit],
          point: key(on_curve),
          hops: [
            #(<<3, on_curve:size(256)>>, <<1:size({ sizes.0 * 8 })>>),
            #(key(on_curve), <<2:size({ sizes.1 * 8 })>>),
          ],
        )
      },
    )
  qcheck.default_config()
  |> qcheck.with_test_count(200)
  |> qcheck.with_seed(qcheck.seed(model_seed))
  |> qcheck.run(model, fn(model) {
    assert accepted(write(model)) == [model]
  })
}

/// The bytes of a path with one feature bit, from bLIP-39's own layout.
fn write(path: Plain) -> BitArray {
  let assert [bit] = path.features
  let width = bit / 8 + 1
  let hops =
    list.map(path.hops, fn(hop) {
      let size = bit_array.byte_size(hop.1)
      let length = case size >= 253 {
        True -> <<0xfd, size:size(16)>>
        False -> <<size:size(8)>>
      }
      <<{ hop.0 }:bits, length:bits, { hop.1 }:bits>>
    })
  <<
    path.base:size(32),
    path.rate:size(32),
    path.cltv:size(16),
    path.min:size(64),
    path.max:size(64),
    width:size(16),
    { int.bitwise_shift_left(1, bit) }:size({ width * 8 }),
    path.point:bits,
    { list.length(path.hops) }:size(8),
    { bit_array.concat(hops) }:bits,
  >>
}
