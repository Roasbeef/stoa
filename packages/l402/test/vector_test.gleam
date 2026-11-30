//// Stoa's results beside what Aperture and lnget do with the same input.
////
//// Each case has Stoa's exact result, written here, and the others' result
//// from the file. `SOURCES.txt` says how they were made. A new case in a
//// file fails until its result is added here.

import bolt11
import bolt11/payment_hash
import gleam/bit_array
import gleam/dynamic/decode
import gleam/list
import gleam/option.{type Option, None}
import gleam/string
import l402
import l402/challenge
import l402/identifier
import l402/internal/record
import l402/issue
import l402/redeem
import l402_support as support
import macaroon
import stoa_crypto
import stoa_secret

// --- challenges --------------------------------------------------------------

type Client {
  Client(token: String, invoice: String)
}

fn client() -> decode.Decoder(Client) {
  use token <- decode.field("token", decode.string)
  use invoice <- decode.field("invoice", decode.string)
  decode.success(Client(token:, invoice:))
}

type ChallengeCase {
  ChallengeCase(
    name: String,
    values: List(String),
    aperture: Option(Client),
    lnget: Option(Client),
  )
}

fn challenge_cases() -> List(ChallengeCase) {
  support.vectors(
    "challenges.json",
    decode.list({
      use name <- decode.field("name", decode.string)
      use values <- decode.field("values", decode.list(decode.string))
      use aperture <- decode.field("aperture", decode.optional(client()))
      use lnget <- decode.field("lnget", decode.optional(client()))
      decode.success(ChallengeCase(name:, values:, aperture:, lnget:))
    }),
  )
}

/// Stoa's result, and then whether Aperture's client and lnget find a
/// challenge.
const challenge_results = [
  #("aperture sends", "Ok", True, True),
  #("legacy", "Ok", True, True),
  #("blip26", "Ok", False, False),
  #("both spellings", "Ok", True, True),
  #("version first", "Ok", False, False),
  #("lsat only", "Ok", True, True),
  #("lower case scheme", "Ok", False, True),
  #("no space after comma", "Ok", False, True),
  #("two spaces after scheme", "Ok", False, True),
  #("spaces around equals", "Ok", False, False),
  #("unquoted invoice", "Ok", False, False),
  #("invoice first", "Ok", False, False),
  #("unknown parameter", "Ok", True, True),
  #("duplicate parameter", "InvalidSyntax(DuplicateParameter)", True, True),
  #(
    "duplicate in another case",
    "InvalidSyntax(DuplicateParameter)",
    True,
    True,
  ),
  #("spellings conflict", "ConflictingTokens", True, True),
  #("other scheme first", "Ok", True, False),
  #("other scheme in the same value", "Ok", True, False),
  #("token68 in the same value", "Ok", True, False),
  #("challenge inside a quoted string", "NoChallenge", False, False),
  #("quoted l402 in another scheme", "NoChallenge", False, False),
  #("two l402 challenges", "AmbiguousChallenges", True, True),
  #("schemes conflict", "AmbiguousChallenges", True, True),
  #("url-safe base64", "InvalidToken", False, True),
  #("escaped invoice", "EscapedParameter", True, True),
  #("version 1", "UnsupportedVersion", False, False),
  #("no invoice", "MissingInvoice", False, False),
  #("text before the scheme", "InvalidSyntax(Malformed)", True, False),
  #("text after the invoice", "InvalidSyntax(Malformed)", True, True),
]

pub fn challenges_compared_with_go_clients_test() {
  let results =
    list.map(challenge_cases(), fn(vector) {
      let stoa = case
        support.check_challenge(vector.values, "api.example.com")
      {
        Ok(_) -> "Ok"
        Error(error) -> error
      }
      #(vector.name, stoa, vector.aperture != None, vector.lnget != None)
    })
  assert results == challenge_results
}

/// When Stoa and a Go client both accept a challenge, they use the same
/// token and invoice.
pub fn clients_that_accept_a_challenge_agree_test() {
  let agreed =
    list.flat_map(challenge_cases(), fn(vector) {
      case support.check_challenge(vector.values, "api.example.com") {
        Error(_) -> []
        Ok(checked) -> {
          let #(_, _, token) = challenge.for_credential(checked)
          let mine =
            Client(
              token: stoa_secret.expose(token),
              invoice: stoa_secret.expose(
                bolt11.text(challenge.invoice(checked)),
              ),
            )
          [vector.aperture, vector.lnget]
          |> list.filter_map(option.to_result(_, Nil))
          |> list.map(fn(other) {
            assert other == mine as vector.name
          })
        }
      }
    })
  assert list.length(agreed) >= 14
}

/// Stoa writes exactly the values that the clients were given here.
pub fn written_challenges_have_the_recorded_forms_test() {
  let assert [first, ..] = support.minted()
  let values = fn(name) {
    let assert Ok(found) =
      list.find(challenge_cases(), fn(vector) { vector.name == name })
    found.values
  }
  let sale = support.sell("forms", issue.SingleUse)
  let write = fn(form, schemes) {
    issue.challenge_headers(sale.issued, form, schemes, support.from_client())
    |> list.map(stoa_secret.expose)
  }

  // Only the token and the invoice are different.
  let assert [written] = write(issue.Legacy, issue.L402Only)
  let assert [_, token, _, invoice, _] = string.split(written, "\"")
  let same = fn(name, form, schemes) {
    let expected =
      list.map(values(name), fn(value) {
        value
        |> string.replace(first.token, token)
        |> string.replace(first.invoice, invoice)
      })
    assert write(form, schemes) == expected as name
  }
  same("blip26", issue.Blip26, issue.L402Only)
  same("legacy", issue.Legacy, issue.L402Only)
  same("both spellings", issue.BothSpellings, issue.L402Only)
  same("aperture sends", issue.Legacy, issue.LsatThenL402)
}

// --- credentials -------------------------------------------------------------

/// Stoa's result with `LSAT` accepted, and then whether Aperture reads it.
const credential_results = [
  #("l402", "Ok", True),
  #("lnget", "Ok", True),
  #("aperture sends two", "SeveralCredentials", True),
  #("lsat", "Ok", True),
  #("lower case scheme", "Ok", True),
  #("two spaces", "Ok", True),
  #("tab after scheme", "OtherScheme", False),
  #("upper case preimage", "InvalidPreimage", True),
  #("short preimage", "InvalidPreimage", False),
  #("long preimage", "InvalidPreimage", False),
  #("two tokens", "UnsupportedTokens", False),
  #("no padding", "InvalidToken(NotBase64)", False),
  #("text before", "OtherScheme", False),
  #("text after", "InvalidPreimage", False),
  #("other scheme", "OtherScheme", False),
  #("two of one scheme", "SeveralCredentials", False),
  #("another scheme too", "SeveralCredentials", False),
  #("grpc macaroon", "UnsupportedMetadata", True),
  #("grpc gateway macaroon", "UnsupportedMetadata", True),
  #("grpc macaroon without preimage", "UnsupportedMetadata", False),
  #("blip26 token metadata", "UnsupportedMetadata", False),
  #("authorization and macaroon", "SeveralCredentials", True),
  #("authorization and token", "SeveralCredentials", True),
  #("empty authorization and macaroon", "SeveralCredentials", False),
  #("nothing", "NoCredential", False),
]

fn credential_cases() -> List(#(String, List(#(String, String)), Bool)) {
  support.vectors(
    "credentials.json",
    decode.list({
      use name <- decode.field("name", decode.string)
      use fields <- decode.field(
        "fields",
        decode.list({
          use field <- decode.field(0, decode.string)
          use value <- decode.field(1, decode.string)
          decode.success(#(field, value))
        }),
      )
      use reads <- decode.field("aperture_reads", decode.bool)
      decode.success(#(name, fields, reads))
    }),
  )
}

pub fn credentials_compared_with_aperture_test() {
  let results =
    list.map(credential_cases(), fn(vector) {
      let #(name, fields, reads) = vector
      let stoa =
        redeem.parse(
          fields,
          channel: support.from_client(),
          legacy: l402.AcceptLsat,
        )
        |> describe
      #(name, stoa, reads)
    })
  assert results == credential_results
}

/// lnget adds a `preimage=` caveat and also sends the preimage. Its exact
/// header is verified here with Aperture's root key.
pub fn the_header_that_lnget_sends_is_verified_test() {
  let assert [first, ..] = support.minted()
  let assert Ok(#(_, fields, _)) =
    list.find(credential_cases(), fn(vector) { vector.0 == "lnget" })
  let assert Ok(presented) =
    redeem.parse(
      fields,
      channel: support.from_client(),
      legacy: l402.RefuseLsat,
    )
  assert support.lookup_key(presented) == Ok(first.lookup_key)
  let assert Ok(_) =
    support.verify(
      presented,
      redeem.Found(record_for(first, "search")),
      support.search_target(),
    )
}

// --- identifiers -------------------------------------------------------------

/// Stoa's result, and then whether Aperture reads the bytes. Aperture
/// ignores the extra byte, and fills in a token ID that was cut short.
const identifier_results = [
  #("valid", "Ok", True),
  #("extra byte", "Malformed", True),
  #("missing last byte", "Malformed", True),
  #("one byte of the token id", "Malformed", True),
  #("no token id", "Malformed", False),
  #("part of the hash", "Malformed", False),
  #("only a version", "Malformed", False),
  #("half a version", "Malformed", False),
  #("empty", "Malformed", False),
  #("version 1", "UnknownVersion", False),
  #("version 256", "UnknownVersion", False),
]

pub fn identifiers_compared_with_aperture_test() {
  let cases =
    support.vectors(
      "identifiers.json",
      decode.list({
        use name <- decode.field("name", decode.string)
        use bytes <- decode.field("bytes", support.hex())
        use reads <- decode.field("aperture_reads", decode.bool)
        use hash <- decode.field("payment_hash", support.hex())
        use token_id <- decode.field("token_id", support.hex())
        decode.success(#(name, bytes, reads, hash, token_id))
      }),
    )
  let results =
    list.map(cases, fn(vector) {
      let #(name, bytes, reads, hash, token_id) = vector
      let stoa = case identifier.decode(bytes) {
        Ok(found) -> {
          assert payment_hash.to_bytes(identifier.payment_hash(found)) == hash
          assert identifier.token_id_bytes(identifier.id(found)) == token_id
          assert identifier.encode(found) == bytes
          "Ok"
        }
        Error(error) -> string.inspect(error)
      }
      #(name, stoa, reads)
    })
  assert results == identifier_results
}

// --- tokens that Aperture minted ---------------------------------------------

/// The record that a server would need for one of Aperture's tokens. This
/// package does not import them, and only tests use this.
fn record_for(minted: support.Minted, name: String) {
  let assert Ok(id) = identifier.decode(minted.identifier)
  record.write(
    id,
    stoa_secret.new(minted.root_key),
    support.money(21_000),
    support.expires_at,
    record.Unlimited,
    [
      record.Grant(
        support.service(name),
        support.tier(0),
        support.resource("POST:/reports"),
      ),
    ],
  )
}

/// Stoa's result for each of Aperture's tokens, and then Aperture's.
const minted_results = [
  #("one service", "Ok", True),
  #("two services", "Ok", True),
  #("the other service", "CaveatRefused(ServiceNotAllowed(0))", False),
  #("no expiry", "Ok", True),
  #("empty capabilities", "UnknownCaveat(1)", True),
  #("no caveats", "CaveatRefused(NoServiceList)", True),
]

pub fn tokens_that_aperture_minted_test() {
  let results =
    list.map(support.minted(), fn(minted) {
      let digits = string.lowercase(bit_array.base16_encode(minted.preimage))
      let assert Ok(presented) =
        support.present("L402 " <> minted.token <> ":" <> digits)
      assert support.lookup_key(presented) == Ok(minted.lookup_key)
      let stoa =
        support.verify(
          presented,
          redeem.Found(record_for(minted, "search")),
          support.search_target(),
        )
        |> describe
      #(minted.name, stoa, minted.aperture_accepts)
    })
  assert results == minted_results
}

/// Stoa's mint makes the same identifier, key and caveats as Aperture's for
/// the same sale. Aperture's location is `lsat`, which is not signed. The
/// signatures are the same only if the whole chain is.
pub fn stoa_mints_the_same_chain_as_aperture_test() {
  let assert [_, aperture, ..] = support.minted()
  let grant = fn(name, number) {
    let assert Ok(grant) =
      issue.grant(
        service: support.service(name),
        tier: support.tier(number),
        resource: support.resource(name),
        capabilities: issue.AnyCapability,
        constraints: [],
      )
    grant
  }
  let assert Ok(terms) =
    issue.terms(
      network: bolt11.Mainnet,
      price: support.money(21_000),
      invoice_lifetime: 600,
      expires_at: support.now + 3600,
      uses: issue.UntilExpiry,
      grants: [grant("search", 0), grant("other", 1)],
    )
  let assert Ok(token_id) = identifier.token_id(aperture.token_id)
  let assert Ok(draft) =
    issue.mint(
      terms,
      support.verified(aperture.invoice),
      root_key: stoa_secret.new(aperture.root_key),
      token_id:,
      now: support.now,
      sha256: stoa_crypto.sha256,
      hmac: stoa_crypto.hmac_sha256,
    )
  let request = issue.store_request(draft)
  assert request.lookup_key == aperture.lookup_key
  assert payment_hash.to_bytes(request.payment_hash) == aperture.payment_hash

  // Aperture's `_capabilities` caveats come before all of the expiries, so
  // this leaves them out. The expected chain uses macaroon's own functions.
  let assert Ok(issued) = issue.confirm(draft, issue.Stored(request.lookup_key))
  let assert [header] =
    issue.challenge_headers(
      issued,
      issue.Legacy,
      issue.L402Only,
      support.from_client(),
    )
  let assert [_, token, ..] = string.split(stoa_secret.expose(header), "\"")
  let assert Ok(token) = macaroon.decode_base64(token, macaroon.Standard)
  assert macaroon.claimed_identifier(token) == aperture.identifier
  assert caveats_of(token, aperture.root_key)
    == [
      "services=search:0,other:1",
      "search_valid_until=1700003600",
      "other_valid_until=1700003600",
    ]
  let assert Ok(theirs) =
    macaroon.decode_base64(aperture.token, macaroon.Standard)
  assert caveats_of(theirs, aperture.root_key) == aperture.caveats
}

fn caveats_of(token: macaroon.Macaroon, root_key: BitArray) -> List(String) {
  let assert Ok(key) = macaroon.root_key(stoa_secret.new(root_key))
  let assert Ok(verified) =
    macaroon.verify(
      token,
      key,
      hmac: stoa_crypto.hmac_sha256,
      equal: stoa_crypto.constant_time_equal,
      read: bit_array.to_string,
      judge: fn(_) { macaroon.Satisfied },
    )
  macaroon.caveats(verified)
}

fn describe(result: Result(a, e)) -> String {
  case result {
    Ok(_) -> "Ok"
    Error(error) -> string.inspect(error)
  }
}
