//// Attacks, with the result of each one.
////
//// `caveat_test` has the attacks with added caveats, and `use_test` has
//// replays with lost answers. `property_test` has every changed byte.

import bolt11
import gleam/bit_array
import gleam/list
import gleam/result
import gleam/string
import l402
import l402/caveat
import l402/challenge
import l402/channel
import l402/credential
import l402/identifier
import l402/internal/auth_params
import l402/issue
import l402/preimage
import l402/redeem
import l402_support as support
import macaroon
import stoa_crypto
import stoa_secret

fn legacy_parts(sale: support.Sale) -> #(String, String) {
  let assert [value] = support.challenge_of(sale, issue.Legacy)
  let assert [_, token, _, invoice, _] = string.split(value, "\"")
  #(token, invoice)
}

fn legacy(token: String, invoice: String) -> String {
  "L402 macaroon=\"" <> token <> "\", invoice=\"" <> invoice <> "\""
}

fn verify_error(
  value: String,
  sale: support.Sale,
) -> Result(Nil, redeem.VerifyError) {
  support.verify_value(value, sale, support.search_target())
  |> result.replace(Nil)
}

// --- attacks on a client -------------------------------------------------------

/// A server, or anyone who can change its answer, sends another invoice for
/// a real token. The client never learns an amount to pay.
pub fn a_swapped_invoice_or_token_is_refused_test() {
  let #(token, invoice) = legacy_parts(support.sell("swap a", issue.SingleUse))
  let #(other_token, other_invoice) =
    legacy_parts(support.sell("swap b", issue.SingleUse))
  let check = fn(values) {
    support.check_challenge(values, "api.example.com") |> result.replace(Nil)
  }
  assert check([legacy(token, invoice)]) == Ok(Nil)
  assert check([legacy(token, other_invoice)]) == Error("PaymentHashMismatch")
  assert check([legacy(other_token, invoice)]) == Error("PaymentHashMismatch")
}

/// Two payment hashes in one response. There is never a choice between
/// them, whether they are in two challenges or in one.
pub fn two_payment_hashes_are_never_a_choice_test() {
  let #(a_token, a_invoice) =
    legacy_parts(support.sell("two a", issue.SingleUse))
  let #(b_token, b_invoice) =
    legacy_parts(support.sell("two b", issue.SingleUse))
  let first = legacy(a_token, a_invoice)
  let second = legacy(b_token, b_invoice)
  let parse = fn(values) {
    challenge.parse(
      values,
      channel: support.to("api.example.com"),
      legacy: l402.AcceptLsat,
      equal: stoa_crypto.constant_time_equal,
    )
    |> result.replace(Nil)
  }
  let ambiguous = Error(challenge.AmbiguousChallenges)
  assert parse([first, second]) == ambiguous
  assert parse([first <> ", " <> second]) == ambiguous
  assert parse(["LSAT" <> string.drop_start(second, 4), first]) == ambiguous

  // Only the invoice is different, or only the token.
  let lsat = fn(token, invoice) {
    "LSAT" <> string.drop_start(legacy(token, invoice), 4)
  }
  assert parse([lsat(a_token, b_invoice), first]) == ambiguous
  assert parse([lsat(b_token, a_invoice), first]) == ambiguous
  assert parse([first <> ", token=\"" <> b_token <> "\""])
    == Error(challenge.ConflictingTokens)
  assert parse([first <> ", invoice=\"" <> b_invoice <> "\""])
    == Error(challenge.InvalidSyntax(challenge.DuplicateParameter))
}

/// A challenge inside another scheme's quoted text is never read, and only
/// the real one is. Text that breaks the grammar refuses every value.
pub fn a_hidden_challenge_is_not_read_test() {
  let #(token, invoice) = legacy_parts(support.sell("hidden", issue.SingleUse))
  let hidden =
    "Basic realm=\"" <> string.replace(legacy(token, invoice), "\"", "\\\"")
  let parse = fn(values) {
    challenge.parse(
      values,
      channel: support.to("api.example.com"),
      legacy: l402.AcceptLsat,
      equal: stoa_crypto.constant_time_equal,
    )
    |> result.replace(Nil)
  }
  assert parse([hidden <> "\""]) == Error(challenge.NoChallenge)
  assert parse([hidden <> "\"", legacy(token, invoice)]) == Ok(Nil)
  assert parse([hidden, legacy(token, invoice)])
    == Error(challenge.InvalidSyntax(challenge.Malformed))
}

/// After a redirect, or with a token stored under the wrong name, the
/// credential cannot be written for another origin. A different port, host
/// or subdomain is another origin.
pub fn a_credential_is_written_only_for_its_origin_test() {
  let sale = support.sell("origin", issue.SingleUse)
  let assert Ok(checked) =
    support.check_challenge(
      support.challenge_of(sale, issue.Legacy),
      "api.example.com",
    )
  let assert Ok(made) = support.credential_for(checked, sale.preimage)
  assert credential.origin(made) == support.origin("api.example.com")
  let header = fn(host, port) {
    let assert Ok(origin) = channel.origin(host, port)
    let assert Ok(channel) = channel.to_server(origin, channel.VerifiedTls)
    credential.header(made, channel) |> result.replace(Nil)
  }
  assert header("api.example.com", 443) == Ok(Nil)
  list.each(
    ["evil.example", "example.com", "api.example.com.evil.example"],
    fn(host) {
      assert header(host, 443) == Error(credential.WrongOrigin)
    },
  )
  assert header("api.example.com", 8443) == Error(credential.WrongOrigin)

  // The same is true after it is stored and read back.
  let assert Ok(stored) = challenge.from_storage(challenge.to_storage(checked))
  let assert Ok(restored) =
    support.check_parsed(stored, challenge.RefuseUnreadable)
  let assert Ok(made) = support.credential_for(restored, sale.preimage)
  assert credential.header(made, support.to("evil.example"))
    |> result.replace(Nil)
    == Error(credential.WrongOrigin)
}

/// The header has the scheme that the server used. `LSAT` is used only if
/// the server did not offer `L402`.
pub fn the_header_has_the_servers_scheme_test() {
  let sale = support.sell("scheme", issue.SingleUse)
  let header = fn(values) {
    let assert Ok(checked) = support.check_challenge(values, "api.example.com")
    let assert Ok(made) = support.credential_for(checked, sale.preimage)
    let assert Ok(value) =
      credential.header(made, support.to("api.example.com"))
    string.slice(stoa_secret.expose(value), 0, 5)
  }
  let assert [l402] = support.challenge_of(sale, issue.Legacy)
  let lsat = "LSAT" <> string.drop_start(l402, 4)
  assert header([l402]) == "L402 "
  assert header([lsat, l402]) == "L402 "
  assert header([lsat]) == "LSAT "
}

// --- attacks on minting ----------------------------------------------------------

/// An invoice for another amount, or on another network, cannot be used for
/// these terms. There is no function that mints from a hash alone.
pub fn an_invoice_for_another_amount_is_not_minted_test() {
  let terms = support.terms(issue.SingleUse, [support.search_grant()])
  let mint = fn(prefix) {
    let text =
      support.invoice_text(
        prefix,
        support.hash_of("amount"),
        support.now,
        support.lifetime,
      )
    support.mint(terms, support.verified(text), "amount")
    |> result.replace(Nil)
  }
  assert mint("lnbc210n") == Ok(Nil)
  assert mint("lnbc10n") == Error(issue.WrongAmount)
  assert mint("lnbc2100n") == Error(issue.WrongAmount)
  assert mint("lnbc") == Error(issue.WrongAmount)
  assert mint("lnbcrt210n") == Error(issue.WrongNetwork)
}

/// The token's identifier has the payment hash of the invoice that is sent
/// with it. This holds for many invoices, and the two never differ.
pub fn a_token_has_the_hash_of_the_invoice_it_is_sent_with_test() {
  list.each(["one", "two", "three", "four"], fn(label) {
    let sale = support.sell("bound " <> label, issue.SingleUse)
    list.each([issue.Blip26, issue.Legacy, issue.BothSpellings], fn(form) {
      let assert Ok(checked) =
        support.check_challenge(
          support.challenge_of(sale, form),
          "api.example.com",
        )
      assert challenge.commitment(checked) == challenge.CommitsToInvoice
      let invoice = challenge.invoice(checked)
      assert bolt11.payment_hash(invoice) == sale.request.payment_hash

      // It is also exactly the text that the token was minted from. Another
      // text can be the same invoice, such as one in upper case.
      let minted_from = support.invoice_for("bound " <> label)
      assert stoa_secret.expose(bolt11.text(invoice))
        == stoa_secret.expose(bolt11.text(minted_from))
      let #(_, _, token) = challenge.for_credential(checked)
      let assert Ok(token) =
        macaroon.decode_base64(stoa_secret.expose(token), macaroon.Standard)
      let assert Ok(id) = identifier.decode(macaroon.claimed_identifier(token))
      assert identifier.payment_hash(id) == sale.request.payment_hash
    })
  })
}

/// The same invoice for two tokens. The storage contract refuses the second
/// one, because it has the same payment hash, and so its challenge cannot
/// be written.
pub fn one_invoice_cannot_sell_two_tokens_test() {
  let terms = support.terms(issue.SingleUse, [support.search_grant()])
  let invoice = support.invoice_for("shared")
  let assert Ok(first) = support.mint(terms, invoice, "shared 1")
  let assert Ok(second) = support.mint(terms, invoice, "shared 2")
  let a = issue.store_request(first)
  let b = issue.store_request(second)
  assert a.lookup_key != b.lookup_key
  assert a.payment_hash == b.payment_hash
  assert issue.confirm(second, issue.Conflict(b.lookup_key))
    |> result.replace(Nil)
    == Error(issue.StoreConflict)

  // An answer for the first token does not confirm the second one.
  assert issue.confirm(second, issue.Stored(a.lookup_key))
    |> result.replace(Nil)
    == Error(issue.DifferentToken)
}

// --- attacks on a server ---------------------------------------------------------

/// A cheap token for an expensive resource, even when they have the same
/// service, tier and capability. Each binding has its own result.
pub fn a_cheap_token_cannot_buy_anything_else_test() {
  let assert Ok(grant) =
    issue.grant(
      service: support.service("search"),
      tier: support.tier(0),
      resource: support.resource("POST:/reports"),
      capabilities: issue.AnyCapability,
      constraints: [],
    )
  let sale =
    support.sell_terms("cheap", support.terms(issue.UntilExpiry, [grant]))
  let value = support.paid_header(sale)
  let verify = fn(service, tier, capability, resource, price) {
    support.verify_value(
      value,
      sale,
      support.target_with(service, tier, capability, resource, price),
    )
    |> result.replace(Nil)
  }
  let reports = "POST:/reports"
  assert verify("search", 0, "query", reports, 21_000) == Ok(Nil)
  assert verify("search", 0, "query", reports, 20_999) == Ok(Nil)
  assert verify("search", 0, "query", reports, 21_001)
    == Error(redeem.PriceTooLow)
  assert verify("search", 0, "query", "GET:/reports", 1)
    == Error(redeem.WrongResource)
  assert verify("search", 0, "query", "POST:/reports/", 1)
    == Error(redeem.WrongResource)
  let not_allowed = Error(redeem.CaveatRefused(caveat.ServiceNotAllowed(0)))
  assert verify("search", 1, "query", reports, 1) == not_allowed
  assert verify("other", 0, "query", reports, 1) == not_allowed

  // With a list of capabilities, the method is checked too.
  let sale = support.sell("cheap method", issue.UntilExpiry)
  assert support.verify_value(
      support.paid_header(sale),
      sale,
      support.target_with("search", 0, "delete", reports, 1),
    )
    |> result.replace(Nil)
    == Error(redeem.CaveatRefused(caveat.CapabilityNotAllowed(1)))
}

/// The record must also name the service. A signed list that has more is
/// not enough.
pub fn the_record_must_name_the_service_test() {
  let assert Ok(grant) =
    issue.grant(
      service: support.service("other"),
      tier: support.tier(0),
      resource: support.resource("POST:/reports"),
      capabilities: issue.AnyCapability,
      constraints: [],
    )
  let both =
    support.sell_terms(
      "record",
      support.terms(issue.UntilExpiry, [support.search_grant(), grant]),
    )
  let value = support.paid_header(both)

  // The same identifier and key, but the record has only the other service.
  let assert Ok(draft) =
    support.mint(
      support.terms(issue.UntilExpiry, [grant]),
      support.invoice_for("record"),
      "record",
    )
  let request = issue.store_request(draft)
  assert request.lookup_key == both.request.lookup_key
  let assert Ok(presented) = support.present(value)
  assert support.verify(
      presented,
      redeem.Found(request.record),
      support.search_target(),
    )
    |> result.replace(Nil)
    == Error(redeem.ServiceNotSold)
}

/// Someone who steals the token before it is paid for does not have its
/// preimage. They cannot cause a lookup, or make a credential.
pub fn a_stolen_unpaid_token_is_useless_test() {
  let sale = support.sell("stolen", issue.SingleUse)
  let #(token, _) = legacy_parts(sale)
  let guessed = string.repeat("0", 64)
  let assert Ok(presented) = support.present("L402 " <> token <> ":" <> guessed)
  assert support.lookup_key(presented) == Error(redeem.WrongPreimage)
  assert verify_error("L402 " <> token <> ":" <> guessed, sale)
    == Error(redeem.PreimageMismatch)
  let assert Ok(checked) =
    support.check_challenge(
      support.challenge_of(sale, issue.Legacy),
      "api.example.com",
    )
  assert support.credential_for(checked, support.preimage_of("guess"))
    |> result.replace(Nil)
    == Error(preimage.DoesNotMatch)
}

/// Adding the payment hash as a `preimage=` caveat, or the real preimage,
/// is not enough without a header. A caveat that conflicts is refused, in
/// any position, and even between two that agree.
pub fn a_preimage_caveat_proves_nothing_test() {
  let sale = support.sell("caveat", issue.UntilExpiry)
  let value = support.paid_header(sale)
  let digits = stoa_secret.expose(preimage.to_hex(sale.preimage))
  let wrong = "preimage=" <> string.repeat("0", 64)
  let right = "preimage=" <> digits
  let verify = fn(caveats) {
    verify_error(support.attenuate(value, caveats), sale)
  }
  assert verify([right]) == Ok(Nil)
  assert verify([right, right]) == Ok(Nil)
  let conflict = fn(position) {
    Error(redeem.CaveatRefused(caveat.PreimageConflict(position)))
  }
  assert verify([wrong]) == conflict(3)
  assert verify([right, wrong]) == conflict(4)
  assert verify([wrong, right]) == conflict(3)
  assert verify([right, wrong, right]) == conflict(4)

  // The right caveat does not help a wrong header, or take its place.
  let header = support.attenuate(value, [right])
  let assert Ok(#(before, _)) = string.split_once(header, ":")
  assert verify_error(before <> ":" <> string.repeat("0", 64), sale)
    == Error(redeem.PreimageMismatch)
  assert support.present(before) |> result.replace(Nil)
    == Error(redeem.MalformedCredential)
  assert support.present(before <> ":") |> result.replace(Nil)
    == Error(redeem.InvalidPreimage)
  let assert Ok(#(_, token)) = string.split_once(before, " ")
  let assert Ok(bytes) = bit_array.base64_decode(token)
  assert redeem.parse(
      [#("Macaroon", bit_array.base16_encode(bytes))],
      channel: support.from_client(),
      legacy: l402.AcceptLsat,
    )
    |> result.replace(Nil)
    == Error(redeem.UnsupportedMetadata)
}

/// An attacker makes its own preimage, hash and token. The preimage
/// matches, but the server finds no record. If it found the wrong one, or
/// the same identifier with another key, it would still refuse it.
pub fn a_forged_token_is_refused_test() {
  let sale = support.sell("real", issue.UntilExpiry)
  let forge = fn(identifier: BitArray, label) {
    let assert Ok(key) =
      macaroon.root_key(stoa_secret.new(support.seed("attacker key")))
    let assert Ok(token) =
      macaroon.mint(
        key,
        identifier,
        location: "",
        hmac: stoa_crypto.hmac_sha256,
      )
    let text =
      stoa_secret.expose(macaroon.encode_base64(token, macaroon.Standard))
    let digits = stoa_secret.expose(preimage.to_hex(support.preimage_of(label)))
    { "L402 " <> text <> ":" <> digits }
    |> support.attenuate(["services=search:0"])
  }
  let own = <<
    0:size(16),
    { support.hash_of("attacker") }:bits,
    { support.seed("attacker id") }:bits,
  >>
  let forged = forge(own, "attacker")
  let assert Ok(presented) = support.present(forged)
  let assert Ok(key) = support.lookup_key(presented)
  assert key != sale.request.lookup_key
  assert verify_error(forged, sale) == Error(redeem.WrongRecord)

  // The real identifier and preimage, signed by the attacker's key. Its
  // unknown caveat is never read.
  let #(token, _) = legacy_parts(sale)
  let assert Ok(token) = macaroon.decode_base64(token, macaroon.Standard)
  let forged =
    forge(macaroon.claimed_identifier(token), "real")
    |> support.attenuate(["unknown=1"])
  assert verify_error(forged, sale) == Error(redeem.WrongSignature)
}

/// The holder cannot add a service, or use a list that names one later, to
/// get access that it did not buy.
pub fn a_holder_cannot_add_a_service_test() {
  let sale = support.sell("holder", issue.UntilExpiry)
  let value = support.paid_header(sale)
  let target = support.target_with("other", 0, "query", "POST:/reports", 1)
  let refused = fn(caveats, reason) {
    assert support.verify_value(support.attenuate(value, caveats), sale, target)
      |> result.replace(Nil)
      == Error(redeem.CaveatRefused(reason))
  }

  // The service that was bought does not have it.
  refused(["services=other:0"], caveat.ServiceNotAllowed(0))
  refused(["services=search:0,other:0"], caveat.ServiceNotAllowed(0))
  let holder = fn(caveats, reason) {
    assert verify_error(support.attenuate(value, caveats), sale)
      == Error(redeem.CaveatRefused(reason))
  }

  // Even for its own service, it cannot list another one so that its
  // caveats can be skipped.
  holder(["services=search:0,other:0"], caveat.WidensEarlierCaveat(3))
  holder(["other_valid_until=1"], caveat.ServiceNotListed(3))
  holder(["services=search:1"], caveat.ServiceNotAllowed(3))
}

/// The most work that one request or response can cause. Each is the
/// largest input within its limits, and each has a typed result.
pub fn the_largest_hostile_inputs_have_a_result_test() {
  let size = 40_960
  let patterns = [
    ",", " ", "\\", "\"", "=", "a", "a=", "a=b,", "a ", "a,", "L402 ",
    "L402 a=\"", "\\\"", "x=\"\\", "é", "\t", "a/",
  ]
  list.each(patterns, fn(pattern) {
    let text = string.repeat(pattern, size / string.byte_size(pattern))
    let _ = auth_params.parse([text])
    let _ = auth_params.parse(["L402 " <> string.drop_start(text, 5)])
    let _ = auth_params.parse(["L402 a=\"" <> string.drop_start(text, 8)])
    Nil
  })

  // Nothing looks at any more of a value that is far over its limit.
  let huge = string.repeat("L402 a=\"", 1_000_000)
  assert auth_params.parse([huge]) == Error(auth_params.TooLarge)
  assert support.present(huge) |> result.replace(Nil)
    == Error(redeem.CredentialTooLarge)

  // A token with the most caveats that a macaroon can have.
  let sale = support.sell("largest", issue.UntilExpiry)
  let value =
    support.attenuate(
      support.paid_header(sale),
      list.repeat("search_valid_until=1700000100", 61),
    )
  assert verify_error(value, sale) == Ok(Nil)
}

/// A request with text that is not ASCII, in every part of it.
pub fn non_ascii_input_is_refused_test() {
  let sale = support.sell("ascii", issue.SingleUse)
  let value = support.paid_header(sale)
  let assert Ok(#(_, rest)) = string.split_once(value, " ")
  let refused = fn(value, reason) {
    assert support.present(value) |> result.replace(Nil) == Error(reason)
  }

  // The Kelvin sign becomes `k` in lower case, and a full-width digit is
  // also a digit. Neither may be read as the ASCII character.
  refused("Ｌ402 " <> rest, redeem.OtherScheme)
  refused("L402\u{a0}" <> rest, redeem.OtherScheme)
  refused(string.drop_end(value, 1) <> "０", redeem.InvalidPreimage)
  let #(token, invoice) = legacy_parts(sale)
  let parse = fn(value) {
    challenge.parse(
      [value],
      channel: support.to("api.example.com"),
      legacy: l402.AcceptLsat,
      equal: stoa_crypto.constant_time_equal,
    )
    |> result.replace(Nil)
  }
  assert parse("Ｌ402 " <> legacy(token, invoice))
    == Error(challenge.InvalidSyntax(challenge.Malformed))
  assert parse(legacy(token <> "é", invoice)) == Error(challenge.InvalidToken)

  // RFC 9110 allows other bytes in a quoted string, so an unknown
  // parameter can have them.
  assert parse(legacy(token, invoice) <> ", realm=\"é\"") == Ok(Nil)
}

/// Anyone with both halves of a credential can use it. A single use is
/// accepted once, whoever asks first, and the second attempt is refused.
pub fn a_stolen_credential_can_be_used_only_as_often_as_it_was_sold_test() {
  let sale = support.sell("replay", issue.SingleUse)
  let pending = fn(label) {
    let assert Ok(verified) =
      support.verify_value(
        support.paid_header(sale),
        sale,
        support.search_target(),
      )
    let assert Ok(redeem.MustRecord(pending)) =
      redeem.begin(verified, support.attempt(label), now: support.now)
    pending
  }
  let resolve = fn(pending, outcome) {
    let request = redeem.use_request(pending)
    assert request.max_uses == 1
    redeem.resolve(
      pending,
      redeem.UseAnswer(request.lookup_key, request.attempt, outcome),
    )
  }
  let assert Ok(redeem.UseAccepted(_)) =
    resolve(pending("first"), redeem.RecordedNow)
  assert resolve(pending("second"), redeem.AllUsesTaken)
    == Ok(redeem.UseRefused(redeem.NoUsesLeft))
}
