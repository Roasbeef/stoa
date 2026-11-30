//// Every refusal, and the exact edge of every limit.
////
//// `vector_test` and `caveat_test` also reach many of these. Here each
//// one has the smallest input that causes it.

import bolt11
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import l402
import l402/access
import l402/caveat
import l402/challenge
import l402/channel
import l402/identifier
import l402/internal/record
import l402/internal/text
import l402/issue
import l402/preimage
import l402/redeem
import l402_support as support
import macaroon
import macaroon/error
import stoa_crypto
import stoa_secret

fn error_of(result: Result(a, e)) -> Result(Nil, e) {
  result.replace(result, Nil)
}

// --- channels ------------------------------------------------------------------

pub fn an_unprotected_channel_cannot_be_made_test() {
  assert channel.to_server(support.origin("example.com"), channel.NotProtected)
    == Error(channel.ChannelNotProtected)
  assert channel.from_client(channel.NotProtected)
    == Error(channel.ChannelNotProtected)
}

pub fn a_host_has_one_form_test() {
  let refused = fn(host) {
    assert channel.origin(host, 443) == Error(channel.InvalidHost) as host
  }
  list.each(
    [
      "",
      ".",
      "example.com.",
      ".example.com",
      "a..b",
      "Example.com",
      "exa mple.com",
      "example.com/",
      "user@example.com",
      "example.com:443",
      "[::1]",
      "::1",
      "bücher.example",
      "a_b.example",
      "-a.example",
      "a-.example",
      "127.1",
      "2130706433",
      "0x7f.0.0.1",
      "127.0.0.0x1",
      "256.0.0.1",
      "01.2.3.4",
      "1.2.3.4.5",
      "a.1",
      "%65xample.com",
      string.repeat("a", 64) <> ".com",
    ],
    refused,
  )
  let label = string.repeat("a", 63)
  let assert Ok(_) = channel.origin(label <> ".com", 443)
  let longest = string.join([label, label, label, string.repeat("b", 61)], ".")
  assert string.length(longest) == 253
  let assert Ok(_) = channel.origin(longest, 443)
  refused(string.join([label, label, label, string.repeat("b", 62)], "."))
}

pub fn a_port_is_in_range_test() {
  let port = fn(number) { error_of(channel.origin("a.example", number)) }
  assert port(0) == Error(channel.InvalidPort)
  assert port(1) == Ok(Nil)
  assert port(65_535) == Ok(Nil)
  assert port(65_536) == Error(channel.InvalidPort)
}

// --- preimages and identifiers ---------------------------------------------------

pub fn a_preimage_is_exactly_32_bytes_test() {
  let of_size = fn(bits) {
    error_of(preimage.from_bytes(stoa_secret.new(<<0:size(bits)>>)))
  }
  assert of_size(248) == Error(preimage.WrongLength)
  assert of_size(255) == Error(preimage.WrongLength)
  assert of_size(256) == Ok(Nil)
  assert of_size(257) == Error(preimage.WrongLength)
  assert of_size(264) == Error(preimage.WrongLength)
  assert of_size(0) == Error(preimage.WrongLength)
}

/// A broken hash function is never a match, even if it always gives the
/// same short value.
pub fn a_broken_hash_never_matches_test() {
  let sale = support.sell("broken hash", issue.SingleUse)
  let hash = sale.request.payment_hash
  let check = fn(sha256) {
    preimage.check(
      sale.preimage,
      hash,
      sha256:,
      equal: stoa_crypto.constant_time_equal,
    )
  }
  assert check(stoa_crypto.sha256) == Ok(Nil)
  assert check(fn(_) { Error(Nil) }) == Error(preimage.HashFailed)
  assert check(fn(_) { Ok(<<>>) }) == Error(preimage.HashFailed)
  assert preimage.check(
      support.preimage_of("another"),
      hash,
      sha256: stoa_crypto.sha256,
      equal: stoa_crypto.constant_time_equal,
    )
    == Error(preimage.DoesNotMatch)

  // The other functions that use a hash check it too.
  let assert Ok(presented) = support.present(support.paid_header(sale))
  assert redeem.lookup_key(
      presented,
      sha256: fn(_) { Ok(<<>>) },
      equal: stoa_crypto.constant_time_equal,
    )
    == Error(redeem.CannotHash)
  assert redeem.verify(
      presented,
      redeem.Found(sale.request.record),
      target: support.search_target(),
      vocabulary: support.no_constraints(),
      now: support.now,
      sha256: fn(_) { Error(Nil) },
      hmac: stoa_crypto.hmac_sha256,
      equal: stoa_crypto.constant_time_equal,
    )
    |> error_of
    == Error(redeem.VerificationFailed)
  let assert Ok(id) = identifier.token_id(support.seed("id"))
  let assert Ok(found) =
    identifier.decode(<<
      0:size(16),
      { support.seed("hash") }:bits,
      { identifier.token_id_bytes(id) }:bits,
    >>)
  assert identifier.lookup_key(found, fn(_) { Ok(<<1>>) }) == Error(Nil)
  let assert Ok(checked) =
    support.check_challenge(
      support.challenge_of(sale, issue.Legacy),
      "api.example.com",
    )
  assert challenge.fingerprint(checked, sha256: fn(_) { Ok(<<>>) })
    == Error(Nil)
}

/// A broken HMAC function is an error, when checking and when minting.
pub fn a_broken_hmac_is_an_error_test() {
  let sale = support.sell("broken hmac", issue.SingleUse)
  let assert Ok(presented) = support.present(support.paid_header(sale))
  let broken = fn(_, _) { Error(Nil) }
  assert redeem.verify(
      presented,
      redeem.Found(sale.request.record),
      target: support.search_target(),
      vocabulary: support.no_constraints(),
      now: support.now,
      sha256: stoa_crypto.sha256,
      hmac: broken,
      equal: stoa_crypto.constant_time_equal,
    )
    |> error_of
    == Error(redeem.VerificationFailed)
  let assert Ok(token_id) = identifier.token_id(support.seed("id"))
  let mint = fn(sha256, hmac) {
    issue.mint(
      support.terms(issue.SingleUse, [support.search_grant()]),
      support.invoice_for("broken hmac"),
      root_key: stoa_secret.new(support.seed("key")),
      token_id:,
      now: support.now,
      sha256:,
      hmac:,
    )
    |> error_of
  }
  assert mint(stoa_crypto.sha256, broken)
    == Error(issue.CannotBuild(macaroon.CannotSign))
  assert mint(fn(_) { Error(Nil) }, stoa_crypto.hmac_sha256)
    == Error(issue.HashFailed)
}

pub fn token_and_attempt_ids_are_exactly_32_bytes_test() {
  list.each([0, 31, 33], fn(size) {
    assert error_of(identifier.token_id(<<0:size({ size * 8 })>>)) == Error(Nil)
    assert error_of(redeem.attempt_id(<<0:size({ size * 8 })>>)) == Error(Nil)
  })
  assert error_of(identifier.token_id(<<0:size(255)>>)) == Error(Nil)
  assert error_of(redeem.attempt_id(<<0:size(257)>>)) == Error(Nil)
}

// --- names, targets and constraints ------------------------------------------------

pub fn a_name_is_bounded_visible_ascii_test() {
  let all = fn(name) {
    let service = error_of(access.service(name))
    assert service == error_of(access.capability(name))
    service
  }
  list.each(
    ["", "a b", "a,b", "a:b", "a=b", "a\"b", "a\\b", "a\n", "é", "\u{7f}"],
    fn(name) {
      assert all(name) == Error(access.InvalidName) as string.inspect(name)
    },
  )
  assert all(string.repeat("a", 128)) == Ok(Nil)
  assert all(string.repeat("a", 129)) == Error(access.InvalidName)
  assert all("!/~;") == Ok(Nil)
}

pub fn a_resource_is_bounded_visible_ascii_test() {
  let resource = fn(name) { error_of(access.resource(name)) }
  list.each(["", "a b", "é", "a\t", "\u{7f}"], fn(name) {
    assert resource(name) == Error(access.InvalidName)
  })
  assert resource("GET:/a?b=c,d") == Ok(Nil)
  assert resource(string.repeat("a", 512)) == Ok(Nil)
  assert resource(string.repeat("a", 513)) == Error(access.InvalidName)
}

pub fn a_tier_is_in_range_test() {
  assert error_of(access.tier(-1)) == Error(access.InvalidTier)
  assert error_of(access.tier(0)) == Ok(Nil)
  assert error_of(access.tier(255)) == Ok(Nil)
  assert error_of(access.tier(256)) == Error(access.InvalidTier)
}

fn constraint(
  service: String,
  name: String,
  kind: access.Kind,
) -> Result(access.Constraint, access.AccessError) {
  access.constraint(
    support.service(service),
    support.capability("query"),
    name,
    kind,
  )
}

pub fn a_constraint_name_has_one_meaning_test() {
  let named = fn(name) { error_of(constraint("s", name, access.UpperBound)) }
  assert named("query_max") == Ok(Nil)
  assert named("query_") == Error(access.InvalidConstraintName)
  assert named("query") == Error(access.InvalidConstraintName)
  assert named("queryx_max") == Error(access.InvalidConstraintName)
  assert named("max") == Error(access.InvalidConstraintName)
  assert named("query_capabilities") == Error(access.InvalidConstraintName)
  assert named("query_a_valid_until") == Error(access.InvalidConstraintName)
  assert named("query_a=b") == Error(access.InvalidName)

  // "services" and "preimage" cannot be used either. Their caveats are read
  // before any constraint, and a capability with that name cannot change
  // that, because a constraint's name is always longer.
  let assert Ok(made) =
    access.constraint(
      support.service("s"),
      support.capability("services"),
      "services_x",
      access.UpperBound,
    )
  let assert Ok(words) = access.vocabulary([made])
  let assert Ok(caveat.Services(_)) =
    caveat.read(<<"services=s:0":utf8>>, words)
  let assert Ok(caveat.Constrained(..)) =
    caveat.read(<<"services_x=0":utf8>>, words)
  Nil
}

fn numbered(count: Int) -> List(access.Constraint) {
  list.repeat(Nil, count)
  |> list.index_map(fn(_, index) {
    let assert Ok(made) =
      constraint("s", "query_" <> int.to_string(index), access.UpperBound)
    made
  })
}

pub fn the_constraints_are_bounded_and_unique_test() {
  assert error_of(access.vocabulary(numbered(64))) == Ok(Nil)
  assert error_of(access.vocabulary(numbered(65)))
    == Error(access.TooManyConstraints)

  // Even for another service, a second one would have the same name.
  let assert Ok(first) = constraint("s", "query_max", access.UpperBound)
  let assert Ok(second) = constraint("other", "query_max", access.ExactValue)
  assert error_of(access.vocabulary([first, second]))
    == Error(access.DuplicateConstraint)
}

fn target_of(
  price: Int,
  observations: List(access.Observation),
) -> Result(Nil, access.AccessError) {
  access.target(
    service: support.service("s"),
    tier: support.tier(0),
    capability: support.capability("query"),
    resource: support.resource("r"),
    minimum_price: support.money(price),
    observations:,
  )
  |> error_of
}

pub fn a_target_is_checked_test() {
  let assert Ok(most) = constraint("s", "query_max", access.UpperBound)
  let assert Ok(exact) = constraint("s", "query_is", access.ExactValue)
  let max_bound = 9_223_372_036_854_775_807
  assert target_of(0, []) == Error(access.ZeroPrice)
  assert target_of(1, [access.Measured(most, 0), access.Observed(exact, "x")])
    == Ok(Nil)
  assert target_of(1, [access.Measured(most, max_bound)]) == Ok(Nil)
  let invalid = fn(observation) {
    assert target_of(1, [observation]) == Error(access.InvalidObservation)
  }
  invalid(access.Measured(most, -1))
  invalid(access.Measured(most, max_bound + 1))
  invalid(access.Measured(exact, 1))
  invalid(access.Observed(most, "1"))
  invalid(access.Observed(exact, ""))
  invalid(access.Observed(exact, "a b"))
  invalid(access.Observed(exact, string.repeat("a", 257)))
  assert target_of(1, [access.Observed(exact, string.repeat("a", 256))])
    == Ok(Nil)
  assert target_of(1, [access.Measured(most, 1), access.Measured(most, 2)])
    == Error(access.DuplicateConstraint)
  let observations = fn(count) {
    list.map(numbered(count), access.Measured(_, 1))
  }
  assert target_of(1, observations(64)) == Ok(Nil)
  assert target_of(1, observations(65)) == Error(access.TooManyConstraints)
  assert target_of(1, observations(1000)) == Error(access.TooManyConstraints)
}

// --- caveats -----------------------------------------------------------------------

/// Every refusal of a caveat's text. None of them says which one it was.
pub fn a_caveat_is_read_only_in_its_one_form_test() {
  let assert Ok(most) = constraint("s", "query_max", access.UpperBound)
  let assert Ok(exact) = constraint("s", "query_is", access.ExactValue)
  let assert Ok(words) = access.vocabulary([most, exact])
  let read = fn(text: String) { error_of(caveat.read(<<text:utf8>>, words)) }
  let items = fn(count, item: fn(Int) -> String) {
    list.repeat(Nil, count)
    |> list.index_map(fn(_, index) { item(index) })
    |> string.join(",")
  }
  let services = items(_, fn(index) { int.to_string(index) <> ":0" })
  let capabilities = items(_, int.to_string)

  list.each(
    [
      "services=s:0",
      "services=s:255",
      "services=s:0,t:1",
      "services=" <> services(16),
      "s_capabilities=a",
      "s_capabilities=" <> capabilities(32),
      "s_valid_until=0",
      "s_valid_until=253402300799",
      "query_max=9223372036854775807",
      "query_is=a=b:c",
      "query_is=" <> string.repeat("a", 256),
      "preimage=" <> string.repeat("0", 64),
      "a_capabilities_valid_until=1",
    ],
    fn(text) {
      assert read(text) == Ok(Nil) as text
    },
  )
  list.each(
    [
      "",
      "=",
      "services",
      "services=",
      "services=s",
      "services=s:",
      "services=:0",
      "services=s:256",
      "services=s:00",
      "services=s:-1",
      "services=s:+1",
      "services=s: 1",
      "services=s:0,",
      "services=s:0,s:0",
      "services=s:0:0",
      "services=s:99999999999999999999",
      "services=" <> services(17),
      "Services=s:0",
      "services =s:0",
      "s_capabilities=",
      "s_capabilities=a,",
      "s_capabilities=a,a",
      "s_capabilities=a b",
      "s_capabilities=" <> capabilities(33),
      "_capabilities=a",
      "_valid_until=1",
      "s_valid_until=",
      "s_valid_until=253402300800",
      "s_valid_until=01",
      "s_valid_until=1.0",
      "s_valid_until=99999999999999999999",
      "query_max=9223372036854775808",
      "query_max=-1",
      "query_max=1e3",
      "query_is=",
      "query_is=a b",
      "query_is=é",
      "query_is=" <> string.repeat("a", 257),
      "query_other=1",
      "preimage=" <> string.repeat("0", 63),
      "preimage=" <> string.repeat("0", 65),
      "preimage=" <> string.repeat("A", 64),
      "preimage=" <> string.repeat("g", 64),
      string.repeat("a", 129) <> "_valid_until=1",
    ],
    fn(text) {
      assert read(text) == Error(Nil) as text
    },
  )
}

pub fn decimal_text_is_bounded_test() {
  let limit = 9_223_372_036_854_775_807
  assert text.decimal("9223372036854775807", limit) == Ok(limit)
  assert text.decimal("9223372036854775808", limit) == Error(Nil)
  assert text.decimal(string.repeat("9", 20), limit) == Error(Nil)

  // Text with 20 digits is refused for its length, whatever the limit.
  let higher = 100_000_000_000_000_000_000
  assert text.decimal("9999999999999999999", higher)
    == Ok(9_999_999_999_999_999_999)
  assert text.decimal("10000000000000000000", higher) == Error(Nil)
  assert text.decimal(string.repeat("0", 1000), limit) == Error(Nil)
  assert text.decimal("٣", limit) == Error(Nil)
}

// --- terms and minting ---------------------------------------------------------------

fn grant_of(
  name: String,
  capabilities: issue.Capabilities,
  constraints: List(#(access.Constraint, caveat.Limit)),
) -> Result(issue.Grant, issue.TermsError) {
  issue.grant(
    service: support.service(name),
    tier: support.tier(0),
    resource: support.resource("r"),
    capabilities:,
    constraints:,
  )
}

pub fn a_grant_is_checked_test() {
  let query = support.capability("query")
  let only = fn(capabilities) {
    error_of(grant_of("s", issue.OnlyCapabilities(capabilities), []))
  }
  let many = fn(count) {
    list.repeat(Nil, count)
    |> list.index_map(fn(_, index) { support.capability(int.to_string(index)) })
  }
  assert only([query]) == Ok(Nil)
  assert only([]) == Error(issue.InvalidCapabilities)
  assert only([query, query]) == Error(issue.InvalidCapabilities)
  assert only(many(32)) == Ok(Nil)
  assert only(many(33)) == Error(issue.InvalidCapabilities)

  let assert Ok(most) = constraint("s", "query_max", access.UpperBound)
  let assert Ok(exact) = constraint("s", "query_is", access.ExactValue)
  let assert Ok(other) = constraint("t", "query_max", access.UpperBound)
  let limited = fn(constraints) {
    error_of(grant_of("s", issue.AnyCapability, constraints))
  }
  assert limited([#(most, caveat.AtMost(0)), #(exact, caveat.Exactly("x"))])
    == Ok(Nil)
  list.each(
    [
      [#(other, caveat.AtMost(0))],
      [#(most, caveat.AtMost(0)), #(most, caveat.AtMost(0))],
      [#(most, caveat.AtMost(-1))],
      [#(most, caveat.AtMost(9_223_372_036_854_775_808))],
      [#(most, caveat.Exactly("1"))],
      [#(exact, caveat.AtMost(1))],
      [#(exact, caveat.Exactly(""))],
    ],
    fn(constraints) {
      assert limited(constraints) == Error(issue.InvalidConstraint)
    },
  )
  let numbered = fn(count) {
    list.map(numbered(count), fn(made) { #(made, caveat.AtMost(1)) })
  }
  assert limited(numbered(64)) == Ok(Nil)
  assert limited(numbered(65)) == Error(issue.TooManyConstraints)
}

fn terms_of(
  price: Int,
  lifetime: Int,
  expires_at: Int,
  uses: issue.UsePolicy,
  grants: List(issue.Grant),
) -> Result(Nil, issue.TermsError) {
  issue.terms(
    network: bolt11.Mainnet,
    price: support.money(price),
    invoice_lifetime: lifetime,
    expires_at:,
    uses:,
    grants:,
  )
  |> error_of
}

pub fn terms_are_checked_test() {
  let grants = [support.search_grant()]
  let latest = 253_402_300_799
  let uses = fn(uses) { terms_of(1, 1, 0, uses, grants) }
  assert terms_of(0, 1, 1, issue.SingleUse, grants) == Error(issue.ZeroPrice)
  assert terms_of(1, 0, 1, issue.SingleUse, grants)
    == Error(issue.InvalidLifetime)
  assert terms_of(1, latest, latest, issue.SingleUse, grants) == Ok(Nil)
  assert terms_of(1, latest + 1, 1, issue.SingleUse, grants)
    == Error(issue.InvalidLifetime)
  assert terms_of(1, 1, -1, issue.SingleUse, grants)
    == Error(issue.InvalidExpiry)
  assert terms_of(1, 1, latest + 1, issue.SingleUse, grants)
    == Error(issue.InvalidExpiry)
  assert uses(issue.UntilExpiry) == Ok(Nil)
  assert uses(issue.FixedUses(1)) == Error(issue.InvalidUseCount)
  assert uses(issue.FixedUses(2)) == Ok(Nil)
  assert uses(issue.FixedUses(1_000_000)) == Ok(Nil)
  assert uses(issue.FixedUses(1_000_001)) == Error(issue.InvalidUseCount)

  let many = fn(count) {
    list.repeat(Nil, count)
    |> list.index_map(fn(_, index) {
      let assert Ok(grant) =
        grant_of("s" <> int.to_string(index), issue.AnyCapability, [])
      grant
    })
  }
  let grants = fn(grants) { terms_of(1, 1, 1, issue.SingleUse, grants) }
  assert grants([]) == Error(issue.InvalidGrants)
  assert grants(many(16)) == Ok(Nil)
  assert grants(many(17)) == Error(issue.InvalidGrants)
  assert grants([support.search_grant(), support.search_grant()])
    == Error(issue.InvalidGrants)
}

/// A token that no request could use must never be sold.
pub fn a_token_that_is_always_refused_is_never_sold_test() {
  let query = support.capability("query")
  let terms = fn(grants) { terms_of(1, 1, 1, issue.SingleUse, grants) }
  let grant = fn(name, constraints) {
    let assert Ok(grant) =
      grant_of(name, issue.OnlyCapabilities([query]), constraints)
    grant
  }
  let assert Ok(ours) = constraint("s", "query_max", access.UpperBound)
  let assert Ok(theirs) = constraint("t", "query_max", access.UpperBound)
  assert terms([
      grant("s", [#(ours, caveat.AtMost(1))]),
      grant("t", [#(theirs, caveat.AtMost(1))]),
    ])
    == Error(issue.DuplicateConstraint)
  assert terms([grant("s", []), grant("t", [#(theirs, caveat.AtMost(1))])])
    == Error(issue.AmbiguousNames)

  // The expiry of `query_extra` could be a constraint on `query`.
  assert terms([grant("s", []), grant("query_extra", [])])
    == Error(issue.AmbiguousNames)
  assert terms([grant("query_extra", [])]) == Ok(Nil)
  assert terms([grant("s", []), grant("extra", [])]) == Ok(Nil)
}

fn mint_invoice(
  text: String,
  expires_at: Int,
  now: Int,
  key_bits: Int,
) -> Result(Nil, issue.MintError) {
  let assert Ok(terms) =
    issue.terms(
      network: bolt11.Mainnet,
      price: support.money(21_000),
      invoice_lifetime: 600,
      expires_at:,
      uses: issue.SingleUse,
      grants: [support.search_grant()],
    )
  let assert Ok(token_id) = identifier.token_id(support.seed("id"))
  issue.mint(
    terms,
    support.verified(text),
    root_key: stoa_secret.new(<<1:size(key_bits)>>),
    token_id:,
    now:,
    sha256: stoa_crypto.sha256,
    hmac: stoa_crypto.hmac_sha256,
  )
  |> error_of
}

/// Each check of an invoice against the terms.
pub fn an_invoice_must_match_the_terms_test() {
  let now = support.now
  let hash = support.hash_of("terms")
  let mint = fn(prefix, timestamp, lifetime) {
    support.invoice_text(prefix, hash, timestamp, lifetime)
    |> mint_invoice(now + 601, now, 256)
  }
  assert mint("lnbc210n", now, 600) == Ok(Nil)
  assert mint("lntb210n", now, 600) == Error(issue.WrongNetwork)
  assert mint("lnbc", now, 600) == Error(issue.WrongAmount)
  assert mint("lnbc209990p", now, 600) == Error(issue.WrongAmount)
  assert mint("lnbc210010p", now, 600) == Error(issue.WrongAmount)
  assert mint("lnbc210n", now, 599) == Error(issue.WrongLifetime)
  assert mint("lnbc210n", now, 601) == Error(issue.WrongLifetime)
  assert mint("lnbc210n", now - 599, 600) == Ok(Nil)
  assert mint("lnbc210n", now - 600, 600) == Error(issue.InvoiceExpired)

  let text = support.invoice_text("lnbc210n", hash, now, 600)
  assert mint_invoice(text, now + 600, now, 256)
    == Error(issue.TokenExpiresBeforeInvoice)
  assert mint_invoice(text, now + 601, now, 256) == Ok(Nil)
}

pub fn a_root_key_is_exactly_32_bytes_test() {
  let hash = support.hash_of("key")
  let text = support.invoice_text("lnbc210n", hash, support.now, 600)
  let mint = fn(bits) {
    mint_invoice(text, support.expires_at, support.now, bits)
  }
  assert mint(0) == Error(issue.InvalidRootKey)
  assert mint(248) == Error(issue.InvalidRootKey)
  assert mint(256) == Ok(Nil)
  assert mint(257) == Error(issue.InvalidRootKey)
  assert mint(264) == Error(issue.InvalidRootKey)
}

/// Grants can be valid when their caveats do not fit in one macaroon.
pub fn a_token_that_is_too_large_is_not_minted_test() {
  let assert Ok(most) = constraint("s", "query_max", access.UpperBound)
  let limits = list.map(numbered(64), fn(made) { #(made, caveat.AtMost(1)) })
  let assert Ok(grant) = grant_of("s", issue.AnyCapability, limits)
  let terms = support.terms(issue.SingleUse, [grant])
  assert error_of(support.mint(terms, support.invoice_for("large"), "large"))
    == Error(issue.CannotBuild(macaroon.CaveatLimit))

  let names =
    list.repeat(Nil, 32)
    |> list.index_map(fn(_, index) {
      support.capability(string.repeat("a", 100) <> int.to_string(index))
    })
  let assert Ok(grant) =
    grant_of("s", issue.OnlyCapabilities(names), [#(most, caveat.AtMost(1))])
  let terms = support.terms(issue.SingleUse, [grant])
  assert error_of(support.mint(terms, support.invoice_for("large"), "large"))
    == Error(issue.CannotBuild(macaroon.InvalidField))
}

/// Only a confirmed write for the same token makes an `Issued` value. After
/// an error, the draft still gives the same request.
pub fn only_a_confirmed_record_is_issued_test() {
  let terms = support.terms(issue.SingleUse, [support.search_grant()])
  let assert Ok(draft) =
    support.mint(terms, support.invoice_for("store"), "store")
  let request = issue.store_request(draft)
  let confirm = fn(answer) { error_of(issue.confirm(draft, answer)) }
  let other = support.seed("other token")
  assert confirm(issue.StoreUnknown(request.lookup_key))
    == Error(issue.OutcomeUnknown)
  assert confirm(issue.Conflict(request.lookup_key))
    == Error(issue.StoreConflict)
  assert confirm(issue.Stored(other)) == Error(issue.DifferentToken)
  assert confirm(issue.Conflict(other)) == Error(issue.DifferentToken)
  assert confirm(issue.StoreUnknown(other)) == Error(issue.DifferentToken)

  // The `Secret` in each request is a closure, so its bytes are compared.
  let again = issue.store_request(draft)
  assert stoa_secret.expose(again.record) == stoa_secret.expose(request.record)
  assert #(again.lookup_key, again.payment_hash, again.expires_at)
    == #(request.lookup_key, request.payment_hash, request.expires_at)
  assert confirm(issue.Stored(request.lookup_key)) == Ok(Nil)
}

// --- challenges --------------------------------------------------------------------

fn parse(values: List(String)) -> Result(Nil, challenge.ParseError) {
  parse_with(values, l402.RefuseLsat)
}

fn parse_with(
  values: List(String),
  legacy: l402.LegacyScheme,
) -> Result(Nil, challenge.ParseError) {
  challenge.parse(
    values,
    channel: support.to("api.example.com"),
    legacy:,
    equal: stoa_crypto.constant_time_equal,
  )
  |> error_of
}

fn syntax(error: challenge.SyntaxError) -> Result(Nil, challenge.ParseError) {
  Error(challenge.InvalidSyntax(error))
}

/// Every way that the values can break RFC 9110's grammar, or be unclear.
pub fn challenge_grammar_is_strict_test() {
  list.each(
    [
      "=", "L402 x", "L402 a=b c", "L402 a=\"b\" c=d", "L402 a=\"b",
      "L402 a=\"b\\", "L402 a=\"b\n\"", "L402 a=\"\u{7f}\"", "L402\ta=b",
      "L402, a=b", "L402 , a=b", "Basic YQ==, a=b", "a=b", "é", "L402 a=é",
      "L402 a=b/c", "L402 a =", "L402 ==", "L402 a=b=c", "(x)",
      "L402 a=\"\\\n\"",
    ],
    fn(value) {
      let result = parse([value])
      assert result == syntax(challenge.Malformed)
        || result == Error(challenge.MissingParameters)
        && value == "L402 x"
        as value
    },
  )

  // A value cannot continue a challenge from the one before it.
  assert parse(["L402 a=b", "c=d"]) == syntax(challenge.Malformed)
}

pub fn challenge_limits_test() {
  let values = fn(count) { parse(list.repeat("Basic", count)) }
  assert values(16) == Error(challenge.NoChallenge)
  assert values(17) == syntax(challenge.TooLarge)

  let sized = fn(size) { parse(["Basic " <> string.repeat("a", size - 6)]) }
  assert sized(40_960) == Error(challenge.NoChallenge)
  assert sized(40_961) == syntax(challenge.TooLarge)
  let half = "Basic " <> string.repeat("a", 20_474)
  assert parse([half, half]) == Error(challenge.NoChallenge)
  assert parse([half, half <> "a"]) == syntax(challenge.TooLarge)

  let challenges = fn(count) {
    parse([string.join(list.repeat("Basic", count), ",")])
  }
  assert challenges(16) == Error(challenge.NoChallenge)
  assert challenges(17) == syntax(challenge.TooManyChallenges)

  let parameters = fn(count) {
    let names =
      list.repeat(Nil, count)
      |> list.index_map(fn(_, index) { "p" <> int.to_string(index) <> "=1" })
    parse(["Basic " <> string.join(names, ",")])
  }
  assert parameters(16) == Error(challenge.NoChallenge)
  assert parameters(17) == syntax(challenge.TooManyParameters)
}

/// Each refusal of a challenge with valid syntax.
pub fn challenge_parameters_are_checked_test() {
  let sale = support.sell("parameters", issue.SingleUse)
  let assert [legacy] = support.challenge_of(sale, issue.Legacy)
  let assert [_, token, _, invoice, _] = string.split(legacy, "\"")
  let given = fn(parameters) { parse(["L402 " <> parameters]) }
  let t = "token=\"" <> token <> "\""
  let i = "invoice=\"" <> invoice <> "\""

  assert parse([]) == Error(challenge.NoChallenge)
  assert parse(["L402"]) == Error(challenge.MissingParameters)
  assert parse(["L402 YWJj"]) == Error(challenge.MissingParameters)
  assert given(i) == Error(challenge.MissingToken)
  assert given(t) == Error(challenge.MissingInvoice)
  assert given(t <> "," <> i <> ",version=1")
    == Error(challenge.UnsupportedVersion)
  assert given(t <> "," <> i <> ",version=\"00\"")
    == Error(challenge.UnsupportedVersion)
  assert given(t <> "," <> i <> ",version=0") == Ok(Nil)
  assert given(t <> "," <> i <> ",version=\"\\0\"")
    == Error(challenge.EscapedParameter)
  assert given(t <> "," <> i <> ",realm=\"\\\"\"") == Ok(Nil)
  assert given(t <> "," <> i <> "," <> t)
    == syntax(challenge.DuplicateParameter)
  assert given(t <> ",INVOICE=x," <> i) == syntax(challenge.DuplicateParameter)
  assert given("token=\"\"," <> i) == Error(challenge.InvalidToken)
  assert given("token=\"YQ\"," <> i) == Error(challenge.InvalidToken)
  assert given("token=\"YR==\"," <> i) == Error(challenge.InvalidToken)
  let assert Error(challenge.InvalidInvoice(_)) = given(t <> ",invoice=x")

  // Unknown parameters are ignored, up to the limit for all of them.
  let unknown = fn(count) {
    list.repeat(Nil, count)
    |> list.index_map(fn(_, index) { ",x" <> int.to_string(index) <> "=1" })
    |> string.concat
  }
  assert given(t <> "," <> i <> unknown(14)) == Ok(Nil)
  assert given(t <> "," <> i <> unknown(15))
    == syntax(challenge.TooManyParameters)

  // Only `AcceptLsat` reads the older scheme.
  let lsat = "LSAT" <> string.drop_start(legacy, 4)
  assert parse_with([lsat], l402.AcceptLsat) == Ok(Nil)
  assert parse_with([lsat], l402.RefuseLsat) == Error(challenge.NoChallenge)
  assert parse_with([lsat, legacy], l402.RefuseLsat) == Ok(Nil)
  assert parse_with([lsat, legacy], l402.AcceptLsat) == Ok(Nil)
  assert parse_with([lsat, lsat, legacy], l402.AcceptLsat)
    == Error(challenge.AmbiguousChallenges)
}

/// The text of a token can have up to 5464 characters, as a macaroon can.
pub fn a_token_text_is_bounded_test() {
  let sale = support.sell("token text", issue.SingleUse)
  let assert [legacy] = support.challenge_of(sale, issue.Legacy)
  let assert [_, _, _, invoice, _] = string.split(legacy, "\"")
  let parse_token = fn(size) {
    parse([
      "L402 token=\""
      <> string.repeat("A", size)
      <> "\",invoice=\""
      <> invoice
      <> "\"",
    ])
  }
  assert parse_token(5464) == Ok(Nil)
  assert parse_token(5468) == Error(challenge.InvalidToken)
}

/// A token that cannot be read needs the policy. A version 0 identifier
/// never does, so a malformed one or another payment's is always refused.
pub fn a_token_the_client_cannot_read_test() {
  let sale = support.sell("unreadable", issue.SingleUse)
  let assert [legacy] = support.challenge_of(sale, issue.Legacy)
  let assert [_, _, _, invoice, _] = string.split(legacy, "\"")
  let check = fn(token, policy) {
    let assert Ok(parsed) =
      challenge.parse(
        ["L402 token=\"" <> token <> "\",invoice=\"" <> invoice <> "\""],
        channel: support.to("api.example.com"),
        legacy: l402.RefuseLsat,
        equal: stoa_crypto.constant_time_equal,
      )
    support.check_parsed(parsed, policy) |> result.map(challenge.commitment)
  }
  let both = fn(identifier: BitArray) {
    let assert Ok(key) =
      macaroon.root_key(stoa_secret.new(support.seed("any key")))
    let assert Ok(token) =
      macaroon.mint(
        key,
        identifier,
        location: "",
        hmac: stoa_crypto.hmac_sha256,
      )
    let text =
      stoa_secret.expose(macaroon.encode_base64(token, macaroon.Standard))
    #(
      check(text, challenge.RefuseUnreadable),
      check(text, challenge.AllowUnreadable),
    )
  }

  assert check("YWJj", challenge.RefuseUnreadable)
    == Error(challenge.UnreadableToken)
  assert check("YWJj", challenge.AllowUnreadable) == Ok(challenge.NotChecked)
  assert both(<<1:size(16), 0:size(512)>>)
    == #(Error(challenge.UnreadableToken), Ok(challenge.NotChecked))

  let malformed = Error(challenge.MalformedIdentifier)
  assert both(<<0:size(16), 0:size(504)>>) == #(malformed, malformed)
  assert both(<<0:size(16), 0:size(520)>>) == #(malformed, malformed)
  let mismatch = Error(challenge.PaymentHashMismatch)
  assert both(<<0:size(528)>>) == #(mismatch, mismatch)
}

/// A bad signature is refused, whatever the token is.
pub fn an_invalid_invoice_signature_is_refused_test() {
  let sale = support.sell("bad signature", issue.SingleUse)
  let assert Ok(parsed) =
    challenge.parse(
      support.challenge_of(sale, issue.Legacy),
      channel: support.to("api.example.com"),
      legacy: l402.RefuseLsat,
      equal: stoa_crypto.constant_time_equal,
    )
  assert challenge.check(
      parsed,
      challenge.AllowUnreadable,
      sha256: stoa_crypto.sha256,
      ecdsa_verify: fn(_, _, _) { False },
      equal: stoa_crypto.constant_time_equal,
    )
    |> error_of
    == Error(challenge.InvalidSignature(bolt11.InvalidSignature))
}

pub fn stored_values_are_bounded_test() {
  let storage = fn(bytes) {
    error_of(challenge.from_storage(stoa_secret.new(bytes)))
  }
  let invalid = Error(challenge.InvalidStorage)
  assert storage(<<>>) == invalid
  assert storage(<<1, 0>>) == invalid
  assert storage(<<0, 2>>) == invalid
  assert storage(<<0:size(131_072)>>) == invalid
  assert storage(<<0:size(131_080)>>) == invalid

  // A record with 16 grants and the longest resources and names. Each grant
  // has 2 + 128 + 1 + 2 + 512 bytes, after the 123 that each record has.
  let assert Ok(id) = identifier.decode(<<0:size(528)>>)
  let grants = fn(count) {
    list.repeat(Nil, count)
    |> list.index_map(fn(_, index) {
      let name = int.to_string(index + 10) <> string.repeat("a", 126)
      record.Grant(
        support.service(name),
        support.tier(0),
        support.resource(string.repeat("b", 512)),
      )
    })
  }
  let write = fn(count) {
    record.write(
      id,
      stoa_secret.new(<<0:size(256)>>),
      support.money(1),
      support.now,
      record.Once,
      grants(count),
    )
  }
  let size = bit_array.byte_size(stoa_secret.expose(write(16)))
  assert size == 119 + 16 * 645
  assert result.is_ok(record.read(write(16)))
  assert record.read(write(17)) == Error(Nil)
  assert record.read(write(0)) == Error(Nil)
  assert record.read(stoa_secret.new(<<0:size(131_080)>>)) == Error(Nil)
}

/// Stored fields that `issue.terms` would refuse are refused here too.
pub fn a_record_with_invalid_fields_is_refused_test() {
  let sale = support.sell("invalid record", issue.FixedUses(5))
  let bytes = stoa_secret.expose(sale.request.record)
  let assert <<
    head:bytes-size(99),
    price:bytes-size(8),
    expires_at:bytes-size(8),
    5:size(32),
    grants:bytes,
  >> = bytes
  let read = fn(price: BitArray, expires_at: BitArray, uses: Int) {
    record.read(
      stoa_secret.new(<<
        head:bits,
        price:bits,
        expires_at:bits,
        uses:size(32),
        grants:bits,
      >>),
    )
    |> error_of
  }
  assert read(price, expires_at, 5) == Ok(Nil)
  assert read(<<255:size(8), 0:size(56)>>, expires_at, 5) == Error(Nil)
  assert read(price, <<253_402_300_799:size(64)>>, 5) == Ok(Nil)
  assert read(price, <<253_402_300_800:size(64)>>, 5) == Error(Nil)
  assert read(price, expires_at, 1_000_000) == Ok(Nil)
  assert read(price, expires_at, 1_000_001) == Error(Nil)

  // A second grant for the same service.
  let twice = <<bytes:bits, grants:bits>>
  assert record.read(stoa_secret.new(twice)) |> error_of == Error(Nil)
}

// --- credentials -------------------------------------------------------------------

fn fields(fields: List(#(String, String))) -> Result(Nil, redeem.ParseError) {
  redeem.parse(fields, channel: support.from_client(), legacy: l402.RefuseLsat)
  |> error_of
}

pub fn every_credential_header_is_found_test() {
  let value = support.paid_header(support.sell("headers", issue.SingleUse))
  let auth = #("AuthoriZation", value)
  assert fields([]) == Error(redeem.NoCredential)
  assert fields([#("Cookie", value)]) == Error(redeem.NoCredential)
  assert fields([auth]) == Ok(Nil)
  assert fields([auth, auth]) == Error(redeem.SeveralCredentials)
  list.each(
    [
      "Macaroon", "GRPC-METADATA-MACAROON", "token", "Grpc-Metadata-Token",
      "Grpc-Metadata-Authorization",
    ],
    fn(name) {
      let other = #(name, "x")
      assert fields([other]) == Error(redeem.UnsupportedMetadata) as name
      assert fields([other, auth]) == Error(redeem.SeveralCredentials)
      assert fields([other, other]) == Error(redeem.SeveralCredentials)
    },
  )
}

pub fn the_number_of_fields_is_bounded_test() {
  let value = support.paid_header(support.sell("fields", issue.SingleUse))
  let others = fn(count) { list.repeat(#("X", "y"), count) }
  assert fields([#("Authorization", value), ..others(255)]) == Ok(Nil)
  assert fields([#("Authorization", value), ..others(256)])
    == Error(redeem.TooManyFields)

  // A second credential cannot be put after the limit to hide it.
  assert fields(list.append(others(256), [#("Authorization", value)]))
    == Error(redeem.TooManyFields)
}

/// Each refusal of a value, in the order of the checks.
pub fn a_credential_has_one_form_test() {
  let value = support.paid_header(support.sell("value", issue.SingleUse))
  let assert Ok(#(_, rest)) = string.split_once(value, " ")
  let assert Ok(#(token, digits)) = string.split_once(rest, ":")
  let given = fn(value) { fields([#("Authorization", value)]) }

  assert given("Basic " <> rest) == Error(redeem.OtherScheme)
  assert given("") == Error(redeem.OtherScheme)
  assert given(" " <> value) == Error(redeem.OtherScheme)
  assert given("LSAT " <> rest) == Error(redeem.LsatNotAccepted)
  assert given("L402") == Error(redeem.MalformedCredential)
  assert given("L402 " <> token) == Error(redeem.MalformedCredential)
  assert given("L402 " <> token <> "," <> rest)
    == Error(redeem.UnsupportedTokens)
  assert given(value <> " ") == Error(redeem.InvalidPreimage)
  assert given("L402 " <> token <> ": " <> digits)
    == Error(redeem.InvalidPreimage)
  assert given("L402 " <> token <> ":" <> string.uppercase(digits))
    == Error(redeem.InvalidPreimage)
  assert given("L402 \t" <> rest) == Error(redeem.InvalidToken(error.NotBase64))
  assert given("L402 " <> token <> " :" <> digits)
    == Error(redeem.InvalidToken(error.NotBase64))
  assert given("L402     " <> rest) == Ok(Nil)

  let of_size = fn(size) {
    given("L402 " <> string.repeat("A", size - 70) <> ":" <> digits)
  }
  assert of_size(5535) == Error(redeem.CredentialTooLarge)

  // This text has no padding, so it is 4098 bytes. The value is within the
  // limit here, and `macaroon` then refuses the token.
  assert of_size(5534) == Error(redeem.InvalidToken(error.TooLarge))
}

pub fn an_identifier_in_a_credential_is_checked_test() {
  let given = fn(identifier: BitArray) {
    let assert Ok(key) =
      macaroon.root_key(stoa_secret.new(support.seed("any key")))
    let assert Ok(token) =
      macaroon.mint(
        key,
        identifier,
        location: "",
        hmac: stoa_crypto.hmac_sha256,
      )
    let text =
      stoa_secret.expose(macaroon.encode_base64(token, macaroon.Standard))
    let digits = string.repeat("0", 64)
    fields([#("Authorization", "L402 " <> text <> ":" <> digits)])
  }
  assert given(<<0:size(528)>>) == Ok(Nil)
  assert given(<<0:size(536)>>) == Error(redeem.MalformedIdentifier)
  assert given(<<0:size(520)>>) == Error(redeem.MalformedIdentifier)
  assert given(<<>>) == Error(redeem.MalformedIdentifier)
  assert given(<<1:size(16), 0:size(512)>>) == Error(redeem.UnknownIdentifier)
}

/// Each answer that the database can give before anything is verified.
pub fn each_lookup_has_its_own_result_test() {
  let sale = support.sell("lookup", issue.SingleUse)
  let assert Ok(presented) = support.present(support.paid_header(sale))
  let verify = fn(lookup) {
    error_of(support.verify(presented, lookup, support.search_target()))
  }
  assert verify(redeem.NotFound) == Error(redeem.UnknownToken)
  assert verify(redeem.LookupUnknown) == Error(redeem.LookupUnavailable)
  assert verify(redeem.Found(stoa_secret.new(<<>>)))
    == Error(redeem.InvalidRecord)
  assert verify(redeem.Found(sale.request.record)) == Ok(Nil)
}

/// The record's own expiry is the last check, and it is exact.
pub fn a_token_expires_exactly_test() {
  // Only the stored expiry is earlier than the token's own caveat.
  let sale = support.sell("expiry", issue.UntilExpiry)
  let assert Ok(stored) = record.read(sale.request.record)
  let shorter =
    record.write(
      stored.identifier,
      stoa_secret.new(support.seed("root key expiry")),
      stored.price,
      support.now + 10,
      stored.uses,
      stored.grants,
    )
  let assert Ok(presented) = support.present(support.paid_header(sale))
  let verify = fn(stored, time) {
    support.verify_at(
      presented,
      redeem.Found(stored),
      support.search_target(),
      support.no_constraints(),
      time,
    )
    |> error_of
  }
  assert verify(shorter, support.now + 9) == Ok(Nil)
  assert verify(shorter, support.now + 10) == Error(redeem.Expired)

  // The signed caveat stops the token too, at the same second.
  assert verify(sale.request.record, support.expires_at - 1) == Ok(Nil)
  assert verify(sale.request.record, support.expires_at)
    == Error(redeem.CaveatRefused(caveat.TokenExpired(2)))
}
