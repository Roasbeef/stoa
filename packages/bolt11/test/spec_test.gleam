//// Every example in BOLT 11, valid and invalid, from the specification's
//// own vector file (see vectors/SOURCES.txt).
////
//// Each valid example is checked field by field. The expected values are
//// from the text's breakdown of that example, and the fallback programs
//// were decoded from the addresses in the text by a separate program. Each
//// invalid example must fail with its own error, so that it cannot pass by
//// failing for another reason.

import bolt11.{
  type Description, type Fallback, type Network, Hashed, Hop, Inline, Mainnet,
  PublicKeyHash, ScriptHash, Testnet, Witness,
}
import bolt11/features
import bolt11/msat
import bolt11/payment_hash
import bolt11_support as support
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import stoa_secret

const node: String =
  "03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad"

/// The key that the last valid example's signature recovers. The example
/// changes `s` to the high one but keeps the recovery id, so the key is not
/// the one the other examples have. The text does not give it, and lnd
/// v0.21.8-beta's zpay32 recovers the same one.
const high_s_node: String =
  "02d0139ce7427d6dfffd26a326c18be754ef1e64672b42694ba5b23ef6e6e7803d"

const usual_hash: String =
  "0001020304050607080900010203040506070809000102030405060708090102"

const cake: String =
  "3925b6f67e2c340036ed12093dd44e0368df1b6ea26c53dbe4811f58fd5db8c1"

/// One example in the file.
type Example {
  Example(text: String, valid: Bool, invoice: String)
}

/// What the text says about a valid example. `usual` has the values that
/// most examples share.
type Expected {
  Expected(
    network: Network,
    amount: Option(Int),
    timestamp: Int,
    hash: String,
    description: String,
    expiry: Int,
    cltv: Int,
    features: List(Int),
    metadata: Option(String),
    fallbacks: List(Fallback),
    routes: List(List(bolt11.Hop)),
    payee: String,
  )
}

fn usual() -> Expected {
  Expected(
    network: Mainnet,
    amount: Some(2_000_000_000),
    timestamp: 1_496_314_658,
    hash: usual_hash,
    description: cake,
    expiry: 3600,
    cltv: 18,
    features: [8, 14],
    metadata: None,
    fallbacks: [],
    routes: [],
    payee: node,
  )
}

fn expected() -> List(Expected) {
  let supporting = "Please consider supporting this project"
  let beans =
    Expected(
      ..usual(),
      amount: Some(2_500_000_000),
      description: "coffee beans",
      features: [8, 14, 99],
    )
  let fallback = fn(found) { Expected(..usual(), fallbacks: [found]) }
  [
    Expected(..usual(), amount: None, description: supporting),
    Expected(
      ..usual(),
      amount: Some(250_000_000),
      description: "1 cup coffee",
      expiry: 60,
    ),
    Expected(
      ..usual(),
      amount: Some(250_000_000),
      description: "ナンセンス 1杯",
      expiry: 60,
    ),
    usual(),
    Expected(..usual(), network: Testnet, fallbacks: [
      PublicKeyHash(support.bytes("3172b5654f6683c8fb146959d347ce303cae4ca7")),
    ]),
    Expected(
      ..usual(),
      fallbacks: [
        PublicKeyHash(support.bytes("04b61f7dc1ea0dc99424464cc4064dc564d91e89")),
      ],
      routes: [
        [
          Hop(
            node: support.bytes(
              "029e03a901b85534ff1e92c43c74431f7ce72046060fcf7a95c37e148f78c77255",
            ),
            short_channel_id: 72_623_859_790_382_856,
            fee_base_msat: 1,
            fee_proportional_millionths: 20,
            cltv_expiry_delta: 3,
          ),
          Hop(
            node: support.bytes(
              "039e03a901b85534ff1e92c43c74431f7ce72046060fcf7a95c37e148f78c77255",
            ),
            short_channel_id: 217_304_205_466_536_202,
            fee_base_msat: 2,
            fee_proportional_millionths: 30,
            cltv_expiry_delta: 4,
          ),
        ],
      ],
    ),
    fallback(
      ScriptHash(support.bytes("8f55563b9a19f321c211e9b9f38cdf686ea07845")),
    ),
    fallback(Witness(
      0,
      support.bytes("751e76e8199196d454941c45d1b3a323f1433bd6"),
    )),
    fallback(Witness(
      0,
      support.bytes(
        "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
      ),
    )),
    fallback(Witness(
      1,
      support.bytes(
        "0adac43daa9c8a5a68e09ea10692b82226ee190e572db9b90e17a410484ab405",
      ),
    )),
    Expected(
      ..usual(),
      amount: Some(967_878_534),
      timestamp: 1_572_468_703,
      hash: "462264ede7e14047e9b249da94fefc47f41f7d02ee9b091815a5506bc8abf75f",
      description: "Blockstream Store: 88.85 USD for Blockstream Ledger Nano S"
        <> " x 1, \"Back In My Day\" Sticker x 2, \"I Got Lightning Working\""
        <> " Sticker x 2 and 1 more items",
      expiry: 604_800,
      cltv: 10,
      routes: [
        [
          Hop(
            node: support.bytes(
              "03d06758583bb5154774a6eb221b1276c9e82d65bbaceca806d90e20c108f4b1c7",
            ),
            short_channel_id: 648_041_158_511_951_873,
            fee_base_msat: 1000,
            fee_proportional_millionths: 2500,
            cltv_expiry_delta: 40,
          ),
        ],
      ],
    ),
    beans,
    beans,
    beans,
    Expected(
      ..usual(),
      amount: Some(1_000_000_000),
      description: "payment metadata inside",
      features: [8, 14, 48],
      metadata: Some("01fafaf0"),
    ),
    Expected(
      ..usual(),
      amount: None,
      description: supporting,
      payee: high_s_node,
    ),
  ]
}

fn examples() -> List(Example) {
  let example = {
    use text <- decode.field("description", decode.string)
    use valid <- decode.field("valid", decode.bool)
    use invoice <- decode.field("invoice", decode.string)
    decode.success(Example(text:, valid:, invoice:))
  }
  support.vectors("test/vectors/spec_invoices.json", decode.list(example))
}

pub fn the_file_has_every_example_test() {
  let #(valid, invalid) = list.partition(examples(), fn(e) { e.valid })
  assert list.length(valid) == 16
  assert list.length(invalid) == 15
  assert list.length(expected()) == 16
}

pub fn every_valid_example_has_every_field_test() {
  let valid = list.filter(examples(), fn(e) { e.valid })
  use #(example, want) <- list.each(list.zip(valid, expected()))

  let assert Ok(invoice) = support.read(example.invoice) as example.text
  let name = example.text
  assert bolt11.network(invoice) == want.network as name
  assert option.map(bolt11.amount(invoice), msat.to_int) == want.amount as name
  assert bolt11.timestamp(invoice) == want.timestamp as name
  assert payment_hash.to_bytes(bolt11.payment_hash(invoice))
    == support.bytes(want.hash)
    as name
  assert stoa_secret.expose(bolt11.payment_secret(invoice))
    == <<
      0x1111111111111111111111111111111111111111111111111111111111111111:256,
    >>
    as name
  assert describe(bolt11.description(invoice)) == want.description as name
  assert bolt11.expires_at(invoice) == want.timestamp + want.expiry as name
  assert bolt11.final_cltv_delta(invoice) == want.cltv as name
  assert features.bits(bolt11.features(invoice)) == want.features as name
  assert option.map(bolt11.metadata(invoice), stoa_secret.expose)
    == option.map(want.metadata, support.bytes)
    as name
  assert bolt11.fallbacks(invoice) == want.fallbacks as name
  assert bolt11.routes(invoice) == want.routes as name
  assert bolt11.payee(invoice) == support.bytes(want.payee) as name
  assert stoa_secret.expose(bolt11.text(invoice)) == example.invoice as name
}

/// A description's text, or its hash in lower-case hexadecimal.
fn describe(description: Description) -> String {
  case description {
    Inline(text) -> bolt11.expose_untrusted(text)
    Hashed(hash) -> {
      let assert True = hash == support.bytes(cake)
      cake
    }
  }
}

/// The unknown even feature is the one invalid example that parses and
/// verifies. Only the wallet knows which features it supports, so
/// `features.unsupported` reports it, and the spending policy refuses it.
///
/// The last example is meant to show a high `s` with an `n` field. It also
/// has two `s` fields, so a reader that follows the current text refuses it
/// before it looks at the signature. `crafted_invoices.json` has a high `s`
/// without that problem.
pub fn every_invalid_example_fails_for_its_own_reason_test() {
  let reasons = [
    "unsupported 100",
    "WrongFieldLength(PayeeField)",
    "MissingField(PaymentHashField)",
    "RepeatedField(PaymentHashField)",
    "RepeatedField(PaymentHashField)",
    "RepeatedField(PaymentSecretField)",
    "BadChecksum",
    "NotBech32",
    "MixedCase",
    "NotRecoverable",
    "TooShort",
    "MalformedAmount",
    "FractionOfMillisatoshi",
    "MissingField(PaymentSecretField)",
    "RepeatedField(PaymentSecretField)",
  ]
  let invalid = list.filter(examples(), fn(e) { !e.valid })
  assert list.length(reasons) == list.length(invalid)

  use #(example, reason) <- list.each(list.zip(invalid, reasons))
  let found = case support.read(example.invoice) {
    Error(error) -> error
    Ok(invoice) ->
      "unsupported "
      <> {
        bolt11.features(invoice)
        |> features.unsupported([8, 9, 14, 15, 98, 99])
        |> list.map(int.to_string)
        |> string.join(" ")
      }
  }
  assert found == reason as example.text
}
