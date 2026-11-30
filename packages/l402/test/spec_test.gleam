//// The examples in bLIP-26 at commit `697ae35`, and how Stoa's results
//// differ.
////
//// The example token and preimage are not valid. The token has 30
//// characters, and base64 with padding always has a multiple of four. The
//// preimage is 12 bytes. Where that would hide another part of an example,
//// that part is also tested with valid values.

import bolt11
import bolt11/msat
import gleam/bit_array
import gleam/list
import gleam/option.{Some}
import gleam/result
import gleam/string
import l402
import l402/access
import l402/caveat
import l402/challenge
import l402/identifier
import l402/issue
import l402/redeem
import l402_support as support
import stoa_crypto

const token = "AGIAJEemVQUTEyNCR0exk7ek90Cg=="

const invoice =
  "lnbc1500n1pw5kjhmpp5fu6xhthlt2vucmzkx6c7wtlh2r625r30cyjsfqhu8rsx4xpz5lwqdpa2fjkzep6yptksct5yp5hxgrrv96hx6twvusycn3qv9jx7ur5d9hkugr5dusx6cqzpgxqr23s79ruapxc4j5uskt4htly2salw4drq979d7rcela9wz02elhypmdzmzlnxuknpgfyfm86pntt8vvkvffma5qc9n50h4mvqhngadqy3ngqjcym5a"

fn parse(value: String) -> Result(challenge.Challenge, challenge.ParseError) {
  challenge.parse(
    [value],
    channel: support.to("api.example.com"),
    legacy: l402.RefuseLsat,
    equal: stoa_crypto.constant_time_equal,
  )
}

/// Stoa can read the header, but its token is not valid base64.
pub fn the_example_challenge_has_an_invalid_token_test() {
  let example =
    "L402 version=\"0\", token=\""
    <> token
    <> "\", invoice=\""
    <> invoice
    <> "\""
  assert string.length(token) % 4 == 2
  assert parse(example) |> result.replace(Nil) == Error(challenge.InvalidToken)

  // With a valid token, the rest of the example can be read too.
  let fixed = string.replace(example, token, "AGIAJA==")
  assert parse(fixed) |> result.replace(Nil)
    == Error(challenge.InvalidInvoice(example_invoice_error()))
}

/// The example invoice is from before BOLT 11 required a payment secret, so
/// it has none.
fn example_invoice_error() -> bolt11.ParseError {
  bolt11.MissingField(bolt11.PaymentSecretField)
}

pub fn the_example_invoice_test() {
  assert bolt11.parse(invoice) |> result.replace(Nil)
    == Error(example_invoice_error())
}

/// The example credential's preimage has 12 bytes. With a preimage of the
/// right size, its token is still not valid base64.
pub fn the_example_credential_is_invalid_test() {
  let value = "L402 " <> token <> ":1234abcd1234abcd1234abcd"
  assert support.present(value) |> result.replace(Nil)
    == Error(redeem.InvalidPreimage)

  let digits = string.repeat("1234abcd", 8)
  let assert Error(redeem.InvalidToken(_)) =
    support.present("L402 " <> token <> ":" <> digits)
  Nil
}

/// The form of the header, with valid values, in both directions.
pub fn the_example_flow_works_with_valid_values_test() {
  let sale = support.sell("spec flow", issue.SingleUse)
  let assert [value] = support.challenge_of(sale, issue.Blip26)
  assert string.starts_with(value, "L402 version=\"0\", token=\"")
  let assert Ok(_) = support.check_challenge([value], "api.example.com")
  let header = support.paid_header(sale)
  assert string.starts_with(header, "L402 ")
  let assert Ok(_) = support.verify_value(header, sale, support.search_target())
  Nil
}

/// "Clients MUST ignore unknown key=value parameters." The older spelling
/// has no version, and is read too.
pub fn unknown_parameters_and_the_older_spelling_test() {
  let sale = support.sell("spec forms", issue.SingleUse)
  let assert [legacy] = support.challenge_of(sale, issue.Legacy)
  let assert Ok(_) = support.check_challenge([legacy], "api.example.com")
  let assert Ok(_) =
    support.check_challenge(
      [legacy <> ", offer=\"lno1\", price=3"],
      "api.example.com",
    )
  let assert Ok(_) =
    support.check_challenge(
      ["lSaT " <> string.drop_start(legacy, 5)],
      "api.example.com",
    )
  Nil
}

/// The example identifier's two values, in the order that the text gives.
pub fn the_example_identifier_test() {
  let assert Ok(hash) =
    bit_array.base16_decode(
      "163102a9c88fa4ec9ac9937b6f070bc3e27249a81ad7a05f398ac5d7d16f7bea",
    )
  let assert Ok(user) =
    bit_array.base16_decode(
      "fed74b3ef24820f440601eff5bfb42bef4d615c4948cec8aca3cb15bd23f1013",
    )
  let bytes = <<0:size(16), hash:bits, user:bits>>
  let assert Ok(found) = identifier.decode(bytes)
  assert identifier.encode(found) == bytes
  assert identifier.token_id_bytes(identifier.id(found)) == user
}

// --- the Loop example -----------------------------------------------------------

fn loop_out_volume() -> access.Constraint {
  volume("loop_out")
}

fn volume(name: String) -> access.Constraint {
  let assert Ok(constraint) =
    access.constraint(
      support.service("lightning_loop"),
      support.capability(name),
      name <> "_monthly_volume_sats",
      access.UpperBound,
    )
  constraint
}

fn evaluate(
  texts: List(String),
  capability: String,
  volumes: List(#(String, Int)),
) -> Result(Nil, caveat.Refusal) {
  let assert Ok(words) =
    access.vocabulary([loop_out_volume(), volume("loop_in")])
  let assert Ok(caveats) =
    list.try_map(texts, fn(text: String) { caveat.read(<<text:utf8>>, words) })
  let assert Ok(target) =
    access.target(
      service: support.service("lightning_loop"),
      tier: support.tier(0),
      capability: support.capability(capability),
      resource: support.resource("swap"),
      minimum_price: support.money(1),
      observations: list.map(volumes, fn(entry: #(String, Int)) {
        access.Measured(volume(entry.0), entry.1)
      }),
    )
  caveat.evaluate(
    caveats,
    target,
    support.preimage_of("loop"),
    support.now,
    stoa_crypto.constant_time_equal,
  )
  |> result.replace(Nil)
}

/// The base tier of Lightning Loop, with 2 BTC of Loop Out each month and
/// any amount of Loop In. The text writes each caveat with spaces around
/// its `=`. The bLIP's format has none, so this has none. A token with the
/// spaces is refused.
pub fn the_example_loop_token_test() {
  let base = [
    "services=lightning_loop:0",
    "lightning_loop_capabilities=loop_out,loop_in",
    "loop_out_monthly_volume_sats=200000000",
  ]
  assert evaluate(base, "loop_out", [#("loop_out", 200_000_000)]) == Ok(Nil)
  assert evaluate(base, "loop_out", [#("loop_out", 200_000_001)])
    == Error(caveat.ConstraintNotSatisfied(2))
  assert evaluate(base, "loop_in", []) == Ok(Nil)

  let assert Ok(words) = access.vocabulary([loop_out_volume()])
  assert caveat.read(<<"services = lightning_loop:0":utf8>>, words)
    == Error(Nil)
  assert caveat.read(<<"loop_out_monthly_volume_sats = 200000000":utf8>>, words)
    == Error(Nil)
}

/// The holder's two caveats from the example. They remove Loop Out, and
/// limit Loop In to 1 BTC each month.
pub fn the_example_restricted_loop_token_test() {
  let restricted = [
    "services=lightning_loop:0",
    "lightning_loop_capabilities=loop_out,loop_in",
    "loop_out_monthly_volume_sats=200000000",
    "lightning_loop_capabilities=loop_in",
    "loop_in_monthly_volume_sats=100000000",
  ]
  assert evaluate(restricted, "loop_in", [#("loop_in", 100_000_000)]) == Ok(Nil)
  assert evaluate(restricted, "loop_in", [#("loop_in", 100_000_001)])
    == Error(caveat.ConstraintNotSatisfied(4))
  assert evaluate(restricted, "loop_out", [#("loop_out", 1)])
    == Error(caveat.CapabilityNotAllowed(3))
}

/// "If multiple services caveats exist, then verification should ensure
/// each occurrence of the caveat restricts more access than the previous."
/// The same list again restricts nothing, and is allowed.
pub fn repeated_caveats_only_restrict_test() {
  let one = "services=lightning_loop:0"
  let two = "services=lightning_loop:0,pool:0"
  assert evaluate([two, one], "loop_in", []) == Ok(Nil)
  assert evaluate([one, one], "loop_in", []) == Ok(Nil)
  assert evaluate([one, two], "loop_in", [])
    == Error(caveat.WidensEarlierCaveat(1))
}

/// bLIP-26 says to skip an unknown caveat. ADR-001 says to refuse it.
pub fn an_unknown_caveat_is_refused_test() {
  let sale = support.sell("spec unknown", issue.SingleUse)
  let value =
    support.attenuate(support.paid_header(sale), ["ip_address=192.0.2.1"])
  assert support.verify_value(value, sale, support.search_target())
    |> result.replace(Nil)
    == Error(redeem.UnknownCaveat(3))
}

/// The price can be any number of millisatoshis, as the text allows. Half a
/// satoshi has no exact price in satoshis.
pub fn a_price_in_millisatoshis_test() {
  let assert Ok(terms) =
    issue.terms(
      network: bolt11.Mainnet,
      price: support.money(500),
      invoice_lifetime: support.lifetime,
      expires_at: support.expires_at,
      uses: issue.SingleUse,
      grants: [support.search_grant()],
    )
  let text =
    support.invoice_text(
      "lnbc5n",
      support.hash_of("half"),
      support.now,
      support.lifetime,
    )
  let found = support.verified(text)
  assert bolt11.amount(found) == Some(support.money(500))
  assert msat.to_satoshis(support.money(500)) |> result.is_error
  let assert Ok(_) = support.mint(terms, found, "half")
  Nil
}
