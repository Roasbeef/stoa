//// Properties of the reader, and what the signature protects.
////
//// Every changed invoice gets a new, correct checksum. So the checksum is
//// never the reason that a changed invoice is refused.
////
//// **The signature ties an invoice to its payee, and does nothing else.**
//// No change to an invoice keeps its payee, and these tests check exactly
//// that. Many changed invoices are still accepted, because recovery finds
//// a key for almost any signed data. Their payee is another key, and
//// nobody knows its private key. Naming the payee does not prevent this. A
//// change to the tag of the `n` field makes it another field, which a
//// reader skips or reads as something else, and then recovers a key. A
//// test that demanded a refusal in those cases would be wrong.

import bolt11
import bolt11/msat
import bolt11/payment_hash
import bolt11_support as support
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import qcheck
import stoa_crypto
import stoa_secret

/// The seeds of the property tests here, one for each.
const text_seed = 3001

const data_seed = 3002

const field_seed = 3003

const amount_seed = 3004

fn check(
  generator: qcheck.Generator(a),
  count: Int,
  seed: Int,
  property: fn(a) -> Nil,
) -> Nil {
  qcheck.default_config()
  |> qcheck.with_test_count(count)
  |> qcheck.with_seed(qcheck.seed(seed))
  |> qcheck.run(generator, property)
}

// --- what the signature protects ---------------------------------------------------

/// Every single-bit change to an invoice's signed data. Each result is an
/// error, or the payee that the changed invoice has.
fn flip_each_bit(text: String) -> List(Result(BitArray, String)) {
  let #(prefix, data) = support.raw(text)
  list.repeat(Nil, bit_array.bit_size(data) - 520)
  |> list.index_map(fn(_, index) {
    support.encode(prefix, support.flip(data, index))
    |> support.read
    |> result.map(bolt11.payee)
  })
}

fn crafted(index: Int) -> String {
  let assert [text, ..] = list.drop(support.crafted_texts(), index)
  text
}

/// With a named payee, the signature refuses every change that leaves the
/// `n` field as it is. The three that are accepted each change one bit of
/// its tag. It becomes tag 18 or 17, which are unknown, or tag 27, which is
/// metadata, and then the key is recovered.
pub fn no_changed_bit_keeps_a_payee_that_is_named_test() {
  let text = crafted(0)
  let assert Ok(original) = support.read(text)
  let results = flip_each_bit(text)
  assert !list.contains(results, Ok(bolt11.payee(original)))

  // The `n` field starts after the timestamp, two fields of 55 groups and
  // the description, which has three groups before its 12 groups of data.
  let tag = 35 + 5 * { 55 + 55 + 3 + 12 }
  let accepted =
    list.index_map(results, fn(result, index) { #(index, result) })
    |> list.filter(fn(entry) { result.is_ok(entry.1) })
    |> list.map(fn(entry) { entry.0 })
  assert accepted == [tag + 1, tag + 3, tag + 4]

  // The signature refused most of them. A test in which parsing refused
  // them all would say nothing about the signature.
  let by_signature =
    list.filter(results, fn(r) { r == Error("InvalidSignature") })
  assert list.length(by_signature) > 500
}

pub fn no_changed_bit_keeps_a_payee_that_is_recovered_test() {
  let text = crafted(1)
  let assert Ok(original) = support.read(text)
  let payee = bolt11.payee(original)
  let results = flip_each_bit(text)
  assert !list.contains(results, Ok(payee))

  // This is why a payee that was recovered cannot show that an invoice was
  // not changed: many changed invoices are accepted.
  let accepted = list.filter(results, result.is_ok)
  assert list.length(accepted) > 300
}

/// The prefix is signed too. A changed network or amount is refused, or it
/// changes the payee.
pub fn a_changed_prefix_is_refused_or_changes_the_payee_test() {
  let prefixes = [
    "lntb20m",
    "lnbc21m",
    "lnbc2m",
    "lnbc20u",
    "lnbc",
    "lnbcrt20m",
  ]
  let change = fn(text) {
    let #(_, data) = support.raw(text)
    use prefix <- list.map(prefixes)
    support.read(support.encode(prefix, data)) |> result.map(bolt11.payee)
  }
  assert list.all(change(crafted(0)), fn(r) { r == Error("InvalidSignature") })

  let assert Ok(original) = support.read(crafted(1))
  assert !list.contains(change(crafted(1)), Ok(bolt11.payee(original)))
}

/// Every change to one bit of the signature. For an invoice that names its
/// payee, only a recovery id from 0 to 3 is still accepted, because the key
/// does not come from it. For the other kind, no change keeps the payee.
pub fn a_changed_signature_does_not_keep_its_meaning_test() {
  let change = fn(text) {
    let #(prefix, data) = support.raw(text)
    let start = bit_array.bit_size(data) - 520
    list.repeat(Nil, 520)
    |> list.index_map(fn(_, index) {
      let changed = support.flip(data, start + index)
      #(index, support.read(support.encode(prefix, changed)))
    })
  }
  let accepted = fn(results) {
    list.filter_map(results, fn(entry: #(Int, _)) {
      result.replace(entry.1, entry.0)
    })
  }
  assert accepted(change(crafted(0))) == [518, 519]

  let assert Ok(original) = support.read(crafted(1))
  let kept =
    list.filter(change(crafted(1)), fn(entry) {
      result.map(entry.1, bolt11.payee) == Ok(bolt11.payee(original))
    })
  assert kept == []
}

/// The hash is over the bits exactly as they arrived, not over a value that
/// was decoded and encoded again. Bits in a skipped field are signed too.
pub fn skipped_fields_are_signed_test() {
  let read = fn(bits: Int) {
    let field = support.field(2, <<bits:size(50)>>)
    let assert Ok(invoice) = support.read(support.with_fields([field]))
    bolt11.payee(invoice)
  }
  let keys = list.map([0, 1, 2, 1023], read)
  assert list.length(list.unique(keys)) == 4
}

/// The signed bytes are the lower-case prefix, the data, and zero bits to
/// the next whole byte. Each of the eight possible amounts of padding is
/// used, and the model here is written separately from the reader.
pub fn the_signed_bytes_are_the_bits_that_arrived_test() {
  let paddings = {
    use _, groups <- list.index_map(list.repeat(Nil, 8))
    let field = support.field(2, <<0x5a5a5a5a5a:size({ groups * 5 })>>)
    let text = support.with_fields([field])
    let #(prefix, data) = support.raw(text)
    let size = bit_array.bit_size(data) - 520
    let padding = case size % 8 {
      0 -> 0
      extra -> 8 - extra
    }
    let assert <<signed:bits-size(size), _:bits>> = data
    let model = <<prefix:utf8, signed:bits, 0:size(padding)>>

    let assert Ok(invoice) = bolt11.parse(string.uppercase(text))
    let hash = fn(bytes) {
      assert bytes == model
      stoa_crypto.sha256(bytes)
    }
    let assert Ok(_) =
      bolt11.verify(
        invoice,
        sha256: hash,
        ecdsa_verify: stoa_crypto.verify_secp256k1,
      )
    padding
  }
  assert list.sort(paddings, int.compare) == [0, 1, 2, 3, 4, 5, 6, 7]
}

// --- every input gives an answer ------------------------------------------------------

/// Any text, short or long, gives a result.
pub fn any_text_gives_a_result_test() {
  use text <- check(qcheck.string(), 2000, text_seed)
  let _ = bolt11.parse(text)
  let _ = bolt11.parse("lnbc1" <> text)
  Nil
}

/// Any data behind a correct checksum gives a result. This reaches the
/// field parser, which random text almost never does. The kept text is
/// exactly the text that was given.
pub fn any_data_gives_a_result_test() {
  let bits =
    qcheck.generic_bit_array(
      values_from: qcheck.bounded_int(0, 255),
      bit_size_from: qcheck.bounded_int(0, 2000),
    )
  use data <- check(bits, 1000, data_seed)
  let usable = bit_array.bit_size(data) / 5 * 5
  let assert <<groups:bits-size(usable), _:bits>> = data

  // Put the data before and inside an ordinary invoice, so that it is read
  // both as a whole invoice and as more fields.
  let whole = support.encode("lnbc1u", groups)
  let extra = support.with_fields([groups])
  list.each([whole, extra], fn(text) {
    case support.read(text) {
      Ok(invoice) -> {
        assert stoa_secret.expose(bolt11.text(invoice)) == text
      }
      Error(_) -> Nil
    }
  })
}

/// The longest input has the most fields that a reader must walk. The work
/// grows with the length, and EUnit stops a test after five seconds, so a
/// reader whose work grew much faster would fail here.
pub fn the_largest_inputs_finish_test() {
  let fill = fn(field) {
    let count = { 7089 - 400 } * 5 / bit_array.bit_size(field)
    support.with_fields(list.repeat(field, count))
  }
  let hop = support.padded(<<2, 1:size(400)>>)
  [
    fill(support.field(2, <<>>)),
    fill(support.field(3, hop)),
    fill(support.field(9, <<17:size(5), 0:size(160)>>)),
  ]
  |> list.each(fn(text) {
    assert string.byte_size(text) > 6500 && string.byte_size(text) <= 7089
    assert result.is_ok(support.read(text))
  })
  let assert Error(_) = bolt11.parse("lnbc1" <> string.repeat("q", 1_000_000))
  let assert Error(_) =
    bolt11.parse("lnbc" <> string.repeat("9", 7000) <> "1qqqqqqq")
}

// --- fields, compared with a model --------------------------------------------------------

/// The optional fields that an invoice was built from.
type Model {
  Model(
    hash: Int,
    expiry: option.Option(Int),
    cltv: option.Option(Int),
    metadata: option.Option(BitArray),
    unknown: Int,
  )
}

/// An invoice built from a model has the model's values, and the order of
/// its fields does not matter. The model is what the generator chose, so it
/// uses none of the reader's code.
pub fn an_invoice_has_the_values_it_was_built_from_test() {
  let number = qcheck.option_from(qcheck.bounded_int(0, 34_359_738_367))
  let model =
    qcheck.map4(
      qcheck.bounded_int(0, 1_000_000_000_000),
      qcheck.tuple2(number, number),
      qcheck.option_from(qcheck.byte_aligned_bit_array()),
      qcheck.bounded_int(0, 23),
      fn(hash, numbers, metadata, rotation) {
        Model(hash, numbers.0, numbers.1, metadata, rotation)
      },
    )
  use model <- check(model, 150, field_seed)
  let fields =
    list.flatten([
      [support.field(1, support.padded(<<model.hash:size(256)>>))],
      [support.secret_field(), support.description_field()],
      optional(model.expiry, fn(v) { support.field(6, shortest(v)) }),
      optional(model.cltv, fn(v) { support.field(24, shortest(v)) }),
      optional(model.metadata, fn(v) { support.field(27, support.padded(v)) }),
      [support.field(2, <<model.unknown:size(25)>>)],
    ])
  let turn = model.unknown % list.length(fields)
  let fields = list.append(list.drop(fields, turn), list.take(fields, turn))

  let assert Ok(invoice) = support.read(support.invoice("lnbc", fields))
  assert payment_hash.to_bytes(bolt11.payment_hash(invoice))
    == <<model.hash:size(256)>>
  assert bolt11.expires_at(invoice) - bolt11.timestamp(invoice)
    == option.unwrap(model.expiry, 3600)
  assert bolt11.final_cltv_delta(invoice) == option.unwrap(model.cltv, 18)
  assert option.map(bolt11.metadata(invoice), stoa_secret.expose)
    == model.metadata
}

/// A field, if its value is given.
fn optional(
  value: option.Option(a),
  build: fn(a) -> BitArray,
) -> List(BitArray) {
  case value {
    None -> []
    Some(value) -> [build(value)]
  }
}

/// A number as groups, with no zero group at the start.
fn shortest(value: Int) -> BitArray {
  case value {
    0 -> <<>>
    _ -> <<{ shortest(value / 32) }:bits, value:size(5)>>
  }
}

/// Every amount that a prefix can write is read as the exact number of
/// millisatoshis. The model uses fractions, so it never divides: an amount
/// is a number of pico-bitcoin, and ten of those make a millisatoshi.
pub fn every_amount_is_exact_test() {
  let digits = qcheck.bounded_int(1, 100_000_000_000_000_000_000)
  let units = [
    #("", 1_000_000_000_000),
    #("m", 1_000_000_000),
    #("u", 1_000_000),
    #("n", 1000),
    #("p", 1),
  ]
  let fields = [
    support.hash_field(),
    support.secret_field(),
    support.description_field(),
  ]
  let size = qcheck.bounded_int(0, 19)
  use #(value, dropped) <- check(qcheck.tuple2(digits, size), 60, amount_seed)

  // Dropping digits makes every size of amount equally likely. Without
  // that, almost every amount would be too large.
  let text = string.drop_end(int.to_string(value), dropped)
  use number <- each_number(text)
  use #(letter, picos) <- list.each(units)
  let total = number * picos
  let read =
    support.invoice("lnbc" <> text <> letter, fields)
    |> support.read
    |> result.map(fn(invoice) {
      option.map(bolt11.amount(invoice), msat.to_int)
    })

  // Exactly one of these is the right answer.
  case total % 10, read {
    0, Ok(Some(amount)) -> {
      assert amount * 10 == total
      assert amount <= msat.max
    }
    0, Error("AmountTooLarge") -> {
      assert total > msat.max * 10
    }
    _, Error("FractionOfMillisatoshi") -> {
      assert total % 10 != 0
    }
    _, _ -> panic as { text <> letter }
  }
}

/// Runs `then` with a text's number, if it has one.
fn each_number(text: String, then: fn(Int) -> Nil) -> Nil {
  case int.parse(text) {
    Ok(number) -> then(number)
    Error(Nil) -> Nil
  }
}
