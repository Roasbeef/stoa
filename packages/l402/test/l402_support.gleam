//// Shared helpers for the tests: an invoice encoder, functions that read
//// the vector files, and one sale from its terms to its credential.
////
//// The encoder is only for tests. It makes an invoice with any hash,
//// amount and lifetime. Its checksum is BIP 173's polynomial arithmetic,
//// written separately from `bolt11`'s table. Its signature recovers a key
//// that nobody has, and `bolt11` accepts that. Every key, preimage and
//// token ID comes from fixed text.

import bolt11.{type VerifiedInvoice}
import bolt11/msat.{type Msat}
import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/list
import gleam/string
import l402
import l402/access.{type Target, type Vocabulary}
import l402/challenge
import l402/channel
import l402/credential
import l402/identifier
import l402/issue
import l402/preimage.{type Preimage}
import l402/redeem
import macaroon
import simplifile
import stoa_crypto
import stoa_secret

/// The time of every invoice and check, in seconds.
pub const now: Int = 1_700_000_000

/// When the tokens that these helpers make expire.
pub const expires_at: Int = 1_700_086_400

/// How long their invoices last.
pub const lifetime: Int = 600

const alphabet: String = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

/// The x coordinate of the generator. As an `r`, it recovers a key for
/// every digest.
const generator_x: Int =
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798

// --- values ------------------------------------------------------------------

/// 32 bytes made from fixed text.
pub fn seed(label: String) -> BitArray {
  let assert Ok(digest) =
    stoa_crypto.sha256(<<"stoa l402 tests: ":utf8, label:utf8>>)
  digest
}

pub fn preimage_of(label: String) -> Preimage {
  let assert Ok(value) =
    preimage.from_bytes(stoa_secret.new(seed("preimage " <> label)))
  value
}

pub fn hash_of(label: String) -> BitArray {
  let assert Ok(hash) = stoa_crypto.sha256(seed("preimage " <> label))
  hash
}

pub fn money(value: Int) -> Msat {
  let assert Ok(amount) = msat.from_int(value)
  amount
}

pub fn service(name: String) -> access.Service {
  let assert Ok(value) = access.service(name)
  value
}

pub fn tier(number: Int) -> access.Tier {
  let assert Ok(value) = access.tier(number)
  value
}

pub fn capability(name: String) -> access.Capability {
  let assert Ok(value) = access.capability(name)
  value
}

pub fn resource(name: String) -> access.Resource {
  let assert Ok(value) = access.resource(name)
  value
}

pub fn no_constraints() -> Vocabulary {
  let assert Ok(value) = access.vocabulary([])
  value
}

pub fn attempt(label: String) -> redeem.AttemptId {
  let assert Ok(id) = redeem.attempt_id(seed("attempt " <> label))
  id
}

pub fn origin(host: String) -> channel.Origin {
  let assert Ok(origin) = channel.origin(host, 443)
  origin
}

pub fn to(host: String) -> channel.ClientChannel {
  let assert Ok(value) = channel.to_server(origin(host), channel.VerifiedTls)
  value
}

pub fn from_client() -> channel.ServerChannel {
  let assert Ok(value) = channel.from_client(channel.VerifiedTls)
  value
}

// --- invoices ----------------------------------------------------------------

/// The text of an invoice. The amount is the part of the prefix after the
/// network, such as `210n`, which is 21,000 millisatoshis.
pub fn invoice_text(
  prefix: String,
  hash: BitArray,
  timestamp: Int,
  lifetime: Int,
) -> String {
  let signed = <<
    timestamp:size(35),
    { field(1, padded(hash)) }:bits,
    { field(16, padded(seed("payment secret"))) }:bits,
    { field(13, padded(<<"tea":utf8>>)) }:bits,
    { field(6, shortest(lifetime)) }:bits,
  >>
  encode(prefix, <<
    signed:bits,
    generator_x:size(256),
    1:size(256),
    0:size(8),
  >>)
}

/// A verified invoice for 21,000 millisatoshis, whose preimage this module
/// makes from the label.
pub fn invoice_for(label: String) -> VerifiedInvoice {
  verified(invoice_text("lnbc210n", hash_of(label), now, lifetime))
}

pub fn verified(text: String) -> VerifiedInvoice {
  let assert Ok(invoice) = bolt11.parse(text)
  let assert Ok(invoice) =
    bolt11.verify(
      invoice,
      sha256: stoa_crypto.sha256,
      ecdsa_verify: stoa_crypto.verify_secp256k1,
    )
  invoice
}

fn field(tag: Int, data: BitArray) -> BitArray {
  let groups = bit_array.bit_size(data) / 5
  <<tag:size(5), groups:size(10), data:bits>>
}

fn padded(bytes: BitArray) -> BitArray {
  let padding = { 5 - bit_array.bit_size(bytes) % 5 } % 5
  <<bytes:bits, 0:size(padding)>>
}

/// A number in the fewest groups, which is the only form `bolt11` reads.
fn shortest(value: Int) -> BitArray {
  case value < 32 {
    True -> <<value:size(5)>>
    False -> <<{ shortest(value / 32) }:bits, { value % 32 }:size(5)>>
  }
}

fn encode(prefix: String, data: BitArray) -> String {
  let groups = to_groups(data)
  let symbols = list.append(groups, checksum(prefix, groups))
  prefix <> "1" <> string.concat(list.map(symbols, symbol))
}

fn to_groups(bits: BitArray) -> List(Int) {
  case bits {
    <<group:size(5), rest:bits>> -> [group, ..to_groups(rest)]
    _ -> []
  }
}

fn symbol(group: Int) -> String {
  string.slice(alphabet, group, 1)
}

/// BIP 173's checksum: the remainder after division by its generator
/// polynomial, x^6 + 29x^5 + 22x^4 + 20x^3 + 21x^2 + 29x + 18.
fn checksum(prefix: String, data: List(Int)) -> List(Int) {
  let codes =
    string.to_utf_codepoints(prefix) |> list.map(string.utf_codepoint_to_int)
  let values =
    list.flatten([
      [1],
      list.map(codes, fn(code) { code / 32 }),
      [0],
      list.map(codes, fn(code) { code % 32 }),
      data,
      [0, 0, 0, 0, 0, 0],
    ])
  let assert [a, b, c, d, e, last] = divide(values)
  [a, b, c, d, e, int.bitwise_exclusive_or(last, 1)]
}

fn divide(values: List(Int)) -> List(Int) {
  case values {
    [lead, a, b, c, d, e, f, ..rest] -> {
      let reduce = fn(value, term) {
        int.bitwise_exclusive_or(value, multiply(lead, term))
      }
      divide([
        reduce(a, 29),
        reduce(b, 22),
        reduce(c, 20),
        reduce(d, 21),
        reduce(e, 29),
        reduce(f, 18),
        ..rest
      ])
    }
    remainder -> remainder
  }
}

/// Multiplication in GF(32) with the modulus x^5 + x^3 + 1.
fn multiply(left: Int, right: Int) -> Int {
  case right {
    0 -> 0
    _ -> {
      let rest = multiply(left, right / 2)
      let doubled = case rest * 2 {
        value if value >= 32 -> int.bitwise_exclusive_or(value, 41)
        value -> value
      }
      case right % 2 {
        1 -> int.bitwise_exclusive_or(doubled, left)
        _ -> doubled
      }
    }
  }
}

// --- one sale ----------------------------------------------------------------

/// A token whose record was stored, with everything a test needs from it.
pub type Sale {
  Sale(
    label: String,
    request: issue.StoreRecord,
    issued: issue.Issued,
    preimage: Preimage,
  )
}

/// A grant of `search` at tier 0 for `POST:/reports`, with only `query`.
pub fn search_grant() -> issue.Grant {
  let assert Ok(grant) =
    issue.grant(
      service: service("search"),
      tier: tier(0),
      resource: resource("POST:/reports"),
      capabilities: issue.OnlyCapabilities([capability("query")]),
      constraints: [],
    )
  grant
}

/// The terms of a sale for 21,000 millisatoshis.
pub fn terms(uses: issue.UsePolicy, grants: List(issue.Grant)) -> issue.Terms {
  let assert Ok(terms) =
    issue.terms(
      network: bolt11.Mainnet,
      price: money(21_000),
      invoice_lifetime: lifetime,
      expires_at:,
      uses:,
      grants:,
    )
  terms
}

pub fn mint(
  terms: issue.Terms,
  invoice: VerifiedInvoice,
  label: String,
) -> Result(issue.Draft, issue.MintError) {
  let assert Ok(token_id) = identifier.token_id(seed("token id " <> label))
  issue.mint(
    terms,
    invoice,
    root_key: stoa_secret.new(seed("root key " <> label)),
    token_id:,
    now:,
    sha256: stoa_crypto.sha256,
    hmac: stoa_crypto.hmac_sha256,
  )
}

/// Sells `search_grant` with a use policy.
pub fn sell(label: String, uses: issue.UsePolicy) -> Sale {
  sell_terms(label, terms(uses, [search_grant()]))
}

pub fn sell_terms(label: String, terms: issue.Terms) -> Sale {
  let assert Ok(draft) = mint(terms, invoice_for(label), label)
  let request = issue.store_request(draft)
  let assert Ok(issued) = issue.confirm(draft, issue.Stored(request.lookup_key))
  Sale(label:, request:, issued:, preimage: preimage_of(label))
}

/// The values of the sale's challenge, exposed for a test to read.
pub fn challenge_of(sale: Sale, form: issue.ChallengeForm) -> List(String) {
  issue.challenge_headers(sale.issued, form, issue.L402Only, from_client())
  |> list.map(stoa_secret.expose)
}

/// What a client makes of some challenge values from one host.
pub fn check_challenge(
  values: List(String),
  host: String,
) -> Result(challenge.CheckedChallenge, String) {
  case
    challenge.parse(
      values,
      channel: to(host),
      legacy: l402.AcceptLsat,
      equal: stoa_crypto.constant_time_equal,
    )
  {
    Error(error) -> Error(string.inspect(error))
    Ok(parsed) ->
      case check_parsed(parsed, challenge.RefuseUnreadable) {
        Error(error) -> Error(string.inspect(error))
        Ok(checked) -> Ok(checked)
      }
  }
}

pub fn check_parsed(
  parsed: challenge.Challenge,
  unreadable: challenge.UnreadablePolicy,
) -> Result(challenge.CheckedChallenge, challenge.CheckError) {
  challenge.check(
    parsed,
    unreadable,
    sha256: stoa_crypto.sha256,
    ecdsa_verify: stoa_crypto.verify_secp256k1,
    equal: stoa_crypto.constant_time_equal,
  )
}

pub fn credential_for(
  checked: challenge.CheckedChallenge,
  preimage: Preimage,
) -> Result(credential.Credential, preimage.PreimageError) {
  credential.create(
    checked,
    preimage,
    sha256: stoa_crypto.sha256,
    equal: stoa_crypto.constant_time_equal,
  )
}

/// The `Authorization` value that a client makes once it has paid.
pub fn paid_header(sale: Sale) -> String {
  let assert Ok(checked) =
    check_challenge(challenge_of(sale, issue.Blip26), "api.example.com")
  let assert Ok(made) = credential_for(checked, sale.preimage)
  let assert Ok(header) = credential.header(made, to("api.example.com"))
  stoa_secret.expose(header)
}

/// The exact target that `search_grant` sells.
pub fn search_target() -> Target {
  target_with("search", 0, "query", "POST:/reports", 21_000)
}

pub fn target_with(
  name: String,
  number: Int,
  requested: String,
  wanted: String,
  price: Int,
) -> Target {
  let assert Ok(target) =
    access.target(
      service: service(name),
      tier: tier(number),
      capability: capability(requested),
      resource: resource(wanted),
      minimum_price: money(price),
      observations: [],
    )
  target
}

pub fn present(value: String) -> Result(redeem.Presented, redeem.ParseError) {
  redeem.parse(
    [#("Authorization", value)],
    channel: from_client(),
    legacy: l402.RefuseLsat,
  )
}

pub fn lookup_key(
  presented: redeem.Presented,
) -> Result(BitArray, redeem.LookupError) {
  redeem.lookup_key(
    presented,
    sha256: stoa_crypto.sha256,
    equal: stoa_crypto.constant_time_equal,
  )
}

pub fn verify(
  presented: redeem.Presented,
  lookup: redeem.Lookup,
  target: Target,
) -> Result(redeem.Verified, redeem.VerifyError) {
  verify_at(presented, lookup, target, no_constraints(), now)
}

pub fn verify_at(
  presented: redeem.Presented,
  lookup: redeem.Lookup,
  target: Target,
  vocabulary: Vocabulary,
  time: Int,
) -> Result(redeem.Verified, redeem.VerifyError) {
  redeem.verify(
    presented,
    lookup,
    target:,
    vocabulary:,
    now: time,
    sha256: stoa_crypto.sha256,
    hmac: stoa_crypto.hmac_sha256,
    equal: stoa_crypto.constant_time_equal,
  )
}

/// Verifies a header's value with a sale's record.
pub fn verify_value(
  value: String,
  sale: Sale,
  target: Target,
) -> Result(redeem.Verified, redeem.VerifyError) {
  let assert Ok(presented) = present(value)
  verify(presented, redeem.Found(sale.request.record), target)
}

/// Adds caveats to the token in a header's value, as its holder can.
pub fn attenuate(value: String, caveats: List(String)) -> String {
  let assert Ok(#(scheme, rest)) = string.split_once(value, " ")
  let assert Ok(#(token, digits)) = string.split_once(rest, ":")
  let assert Ok(token) = macaroon.decode_base64(token, macaroon.Standard)
  let assert Ok(token) =
    list.try_fold(caveats, token, fn(token, caveat) {
      macaroon.add_caveat(
        token,
        bit_array.from_string(caveat),
        hmac: stoa_crypto.hmac_sha256,
      )
    })
  let text =
    stoa_secret.expose(macaroon.encode_base64(token, macaroon.Standard))
  scheme <> " " <> text <> ":" <> digits
}

// --- vector files ------------------------------------------------------------

/// Reads a vector file. The tests run from the package's directory.
pub fn vectors(name: String, decoder: decode.Decoder(a)) -> a {
  let assert Ok(text) = simplifile.read("test/vectors/" <> name) as name
  let assert Ok(value) = json.parse(text, decoder) as name
  value
}

/// Hexadecimal bytes in a vector file.
pub fn hex() -> decode.Decoder(BitArray) {
  use text <- decode.then(decode.string)
  case bit_array.base16_decode(text) {
    Ok(bytes) -> decode.success(bytes)
    Error(Nil) -> decode.failure(<<>>, "hexadecimal")
  }
}

/// A token that Aperture minted.
pub type Minted {
  Minted(
    name: String,
    root_key: BitArray,
    identifier: BitArray,
    payment_hash: BitArray,
    token_id: BitArray,
    preimage: BitArray,
    lookup_key: BitArray,
    token: String,
    invoice: String,
    caveats: List(String),
    aperture_accepts: Bool,
  )
}

pub fn minted() -> List(Minted) {
  vectors(
    "minted.json",
    decode.list({
      use name <- decode.field("name", decode.string)
      use root_key <- decode.field("root_key", hex())
      use identifier <- decode.field("identifier", hex())
      use payment_hash <- decode.field("payment_hash", hex())
      use token_id <- decode.field("token_id", hex())
      use preimage <- decode.field("preimage", hex())
      use lookup_key <- decode.field("lookup_key", hex())
      use token <- decode.field("token", decode.string)
      use invoice <- decode.field("invoice", decode.string)
      use caveats <- decode.field("caveats", decode.list(decode.string))
      use aperture_accepts <- decode.field("aperture_accepts", decode.bool)
      decode.success(Minted(
        name:,
        root_key:,
        identifier:,
        payment_hash:,
        token_id:,
        preimage:,
        lookup_key:,
        token:,
        invoice:,
        caveats:,
        aperture_accepts:,
      ))
    }),
  )
}
