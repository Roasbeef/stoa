//// Nothing that is secret appears when a value or an error is printed.
////
//// Only foreign code can catch a crash, and this package cannot have any.
//// `panic` and `let assert` print the values in a crash in the same way
//// as `string.inspect`, which is what these tests check. ADR-002 says that
//// the crash reports need a test in `stoa_crypto`, and why that is not
//// here yet.

import gleam/bit_array
import gleam/list
import gleam/string
import l402
import l402/caveat
import l402/challenge
import l402/channel
import l402/credential
import l402/identifier
import l402/issue
import l402/preimage
import l402/redeem
import l402_support as support
import stoa_crypto
import stoa_secret

/// Every form of some bytes that a printed value could have.
fn forms(bytes: BitArray) -> List(String) {
  let assert Ok(start) = bit_array.slice(bytes, 0, 6)
  let numbers =
    string.inspect(start)
    |> string.replace("<<", "")
    |> string.replace(">>", "")
  let digits = bit_array.base16_encode(start)
  [
    numbers,
    string.replace(numbers, ", ", ","),
    digits,
    string.lowercase(digits),
    string.slice(bit_array.base64_encode(bytes, True), 0, 8),
  ]
}

fn leaks(printed: String, secrets: List(String)) -> Bool {
  list.any(secrets, string.contains(printed, _))
}

/// The secrets of one sale: its root key, its preimage, its token's
/// signature and text, and its invoice's payment secret.
fn secrets_of(sale: support.Sale, label: String) -> List(String) {
  let assert [value] = support.challenge_of(sale, issue.Legacy)
  let assert [_, token, _, invoice, _] = string.split(value, "\"")
  let assert Ok(bytes) = bit_array.base64_decode(token)
  let assert Ok(signature) =
    bit_array.slice(bytes, bit_array.byte_size(bytes), -32)
  list.flatten([
    forms(support.seed("root key " <> label)),
    forms(support.seed("preimage " <> label)),
    forms(support.seed("payment secret")),
    forms(signature),
    [string.slice(token, 20, 30), string.slice(invoice, 60, 30)],
  ])
}

/// Fails unless a printed value has one of the secrets.
fn finds(secrets: List(String), value: a) -> Nil {
  assert leaks(string.inspect(value), secrets)
}

/// Fails if a printed value has any of the secrets.
fn clean(secrets: List(String), name: String, value: a) -> Nil {
  let printed = string.inspect(value)
  assert !leaks(printed, secrets) as { name <> ": " <> printed }
}

/// Part of every input to `clean_error`.
const marker_text = "MARKER"

/// Fails unless a result is an error that has nothing from its input.
fn clean_error(result: Result(a, e)) -> Nil {
  let assert Error(error) = result
  let printed = string.inspect(error)
  assert !string.contains(printed, marker_text)
    && !string.contains(printed, string.lowercase(marker_text))
    && !leaks(printed, forms(bit_array.from_string(marker_text)))
    as printed
}

/// The search must find each kind of secret when it does leak. Otherwise
/// the tests below would pass even if everything leaked.
pub fn the_search_finds_a_secret_that_leaks_test() {
  let sale = support.sell("control", issue.SingleUse)
  let secrets = secrets_of(sale, "control")
  finds(secrets, support.seed("root key control"))
  finds(secrets, #("preimage", support.seed("preimage control")))
  finds(secrets, bit_array.base16_encode(support.seed("preimage control")))
  finds(secrets, [stoa_secret.expose(sale.request.record)])
  finds(secrets, support.challenge_of(sale, issue.Legacy))
  finds(secrets, support.paid_header(sale))
}

pub fn no_value_prints_a_secret_test() {
  let label = "printed"
  let sale = support.sell(label, issue.FixedUses(2))
  let secrets = secrets_of(sale, label)

  // The server's values, from the draft to an accepted use.
  let assert Ok(draft) =
    support.mint(
      support.terms(issue.FixedUses(2), [support.search_grant()]),
      support.invoice_for(label),
      label,
    )
  clean(secrets, "draft", draft)
  clean(secrets, "store request", issue.store_request(draft))
  clean(secrets, "issued", sale.issued)
  clean(
    secrets,
    "headers",
    issue.challenge_headers(
      sale.issued,
      issue.BothSpellings,
      issue.LsatThenL402,
      support.from_client(),
    ),
  )
  let assert Ok(presented) = support.present(support.paid_header(sale))
  clean(secrets, "presented", presented)
  clean(secrets, "lookup", redeem.Found(sale.request.record))
  let assert Ok(verified) =
    support.verify(
      presented,
      redeem.Found(sale.request.record),
      support.search_target(),
    )
  clean(secrets, "verified", verified)
  let assert Ok(redeem.MustRecord(pending)) =
    redeem.begin(verified, support.attempt("printed"), now: support.now)
  clean(secrets, "pending", pending)
  let request = redeem.use_request(pending)
  clean(secrets, "use request", request)
  let assert Ok(resolution) =
    redeem.resolve(
      pending,
      redeem.UseAnswer(request.lookup_key, request.attempt, redeem.RecordedNow),
    )
  clean(secrets, "resolution", resolution)

  // The client's values, from the challenge to the header.
  let assert Ok(parsed) =
    challenge.parse(
      support.challenge_of(sale, issue.BothSpellings),
      channel: support.to("api.example.com"),
      legacy: l402.RefuseLsat,
      equal: stoa_crypto.constant_time_equal,
    )
  clean(secrets, "parsed", parsed)
  let assert Ok(checked) =
    support.check_parsed(parsed, challenge.RefuseUnreadable)
  clean(secrets, "checked", checked)
  clean(secrets, "storage", challenge.to_storage(checked))
  clean(
    secrets,
    "stored",
    challenge.from_storage(challenge.to_storage(checked)),
  )
  clean(secrets, "preimage", sale.preimage)
  clean(secrets, "preimage text", preimage.to_hex(sale.preimage))
  let assert Ok(made) = support.credential_for(checked, sale.preimage)
  clean(secrets, "credential", made)
  clean(
    secrets,
    "header",
    credential.header(made, support.to("api.example.com")),
  )
}

/// No error has any of the text that was refused. Each input here has a
/// marker, and all of it must be gone.
pub fn no_error_has_a_refused_value_test() {
  let marker = marker_text
  let parse_challenge = fn(values) {
    challenge.parse(
      values,
      channel: support.to("api.example.com"),
      legacy: l402.AcceptLsat,
      equal: stoa_crypto.constant_time_equal,
    )
  }
  let sale = support.sell("errors", issue.SingleUse)
  let assert [value] = support.challenge_of(sale, issue.Legacy)
  let assert [_, token, _, invoice, _] = string.split(value, "\"")
  let m = marker
  list.each(
    [
      m,
      "L402 " <> m,
      "L402 " <> m <> "=\"" <> m,
      "L402 token=" <> m,
      "L402 a=" <> m <> ",a=" <> m,
      "L402 version=" <> m <> ",token=x",
      "L402 token=\"" <> m <> "\", invoice=\"" <> m <> "\"",
      "L402 token=\"YWJj\", invoice=\"lnbc1" <> m <> "\"",
      "L402 token=\"YWJj\", invoice=\"" <> invoice <> m <> "\"",
      "L402 token=\"" <> token <> "\",macaroon=\"" <> m <> "\",invoice=x",
      "L402 token=\"\\" <> m <> "\"",
    ],
    fn(text) { clean_error(parse_challenge([text])) },
  )

  let present = support.present
  let digits = string.repeat("0", 64)
  list.each(
    [
      m,
      m <> " " <> m,
      "L402 " <> m,
      "L402 " <> m <> ":" <> m,
      "L402 " <> m <> ":" <> digits,
      "L402 " <> m <> "," <> m <> ":" <> m,
      "LSAT " <> m,
      "L402 " <> string.repeat(m, 1000),
    ],
    fn(text) { clean_error(present(text)) },
  )
  clean_error(redeem.parse(
    [#("Macaroon", m), #("Token", m)],
    channel: support.from_client(),
    legacy: l402.RefuseLsat,
  ))

  let refused = fn(caveat) {
    support.attenuate(support.paid_header(sale), [caveat])
    |> support.verify_value(sale, support.search_target())
    |> clean_error
  }
  refused(m)
  refused("services=" <> m <> ":0")
  refused(m <> "_valid_until=1")
  refused("search_capabilities=" <> m)
  refused("preimage=" <> m)
  clean_error(channel.origin(m, 443))
  clean_error(
    challenge.from_storage(
      stoa_secret.new(<<
        0,
        0,
        { bit_array.from_string(m) }:bits,
      >>),
    ),
  )
  clean_error(preimage.from_bytes(stoa_secret.new(<<marker:utf8>>)))
  let assert Error(Nil) = identifier.token_id(<<marker:utf8>>)
}

/// A comparison that says one value is never equal, even to itself.
fn equal_except(
  value: BitArray,
) -> fn(stoa_secret.Secret(BitArray), stoa_secret.Secret(BitArray)) -> Bool {
  fn(a, b) {
    stoa_secret.expose(a) != value && stoa_crypto.constant_time_equal(a, b)
  }
}

/// Every comparison of a secret uses the caller's constant-time function.
/// Each one here must refuse equal values, because the function says that
/// they are not equal. With `==` in its place, each would accept them.
pub fn every_secret_comparison_uses_the_callers_function_test() {
  let label = "compared"
  let sale = support.sell(label, issue.UntilExpiry)
  let preimage_bytes = support.seed("preimage " <> label)
  let hash = support.hash_of(label)
  let assert [value] = support.challenge_of(sale, issue.BothSpellings)
  let assert [_, token, ..] = string.split(value, "\"")

  // Both spellings of a token, and then the L402 and LSAT challenges.
  let parse = fn(values, refused: String) {
    let assert Error(error) =
      challenge.parse(
        values,
        channel: support.to("api.example.com"),
        legacy: l402.AcceptLsat,
        equal: equal_except(<<refused:utf8>>),
      )
    error
  }
  assert parse([value], token) == challenge.ConflictingTokens
  let assert [legacy] = support.challenge_of(sale, issue.Legacy)
  let assert [_, _, _, invoice, _] = string.split(legacy, "\"")
  let both = ["LSAT" <> string.drop_start(legacy, 4), legacy]
  assert parse(both, token) == challenge.AmbiguousChallenges
  assert parse(both, invoice) == challenge.AmbiguousChallenges

  // The payment hashes of the token and the invoice, and the hash of the
  // preimage.
  let assert Ok(parsed) =
    challenge.parse(
      [legacy],
      channel: support.to("api.example.com"),
      legacy: l402.RefuseLsat,
      equal: stoa_crypto.constant_time_equal,
    )
  let assert Error(challenge.PaymentHashMismatch) =
    challenge.check(
      parsed,
      challenge.RefuseUnreadable,
      sha256: stoa_crypto.sha256,
      ecdsa_verify: stoa_crypto.verify_secp256k1,
      equal: equal_except(hash),
    )
  assert preimage.check(
      sale.preimage,
      sale.request.payment_hash,
      sha256: stoa_crypto.sha256,
      equal: equal_except(hash),
    )
    == Error(preimage.DoesNotMatch)

  // The identifier in the record, and the preimage in a caveat. The
  // signature is compared in `macaroon`, with the same function.
  let digits = stoa_secret.expose(preimage.to_hex(sale.preimage))
  let value =
    support.attenuate(support.paid_header(sale), ["preimage=" <> digits])
  let assert Ok(presented) = support.present(value)
  let verify = fn(equal) {
    redeem.verify(
      presented,
      redeem.Found(sale.request.record),
      target: support.search_target(),
      vocabulary: support.no_constraints(),
      now: support.now,
      sha256: stoa_crypto.sha256,
      hmac: stoa_crypto.hmac_sha256,
      equal:,
    )
  }
  let token_id = support.seed("token id " <> label)
  let identifier = <<0:size(16), hash:bits, token_id:bits>>
  let assert Ok(_) = verify(stoa_crypto.constant_time_equal)
  let assert Error(redeem.WrongRecord) = verify(equal_except(identifier))
  let assert Error(redeem.CaveatRefused(caveat.PreimageConflict(3))) =
    verify(equal_except(preimage_bytes))
  let assert Error(redeem.PreimageMismatch) = verify(equal_except(hash))
}
