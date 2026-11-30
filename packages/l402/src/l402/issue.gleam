//// The server's side of a challenge: what it sells, the token it makes, and
//// the record that it must store before anyone sees the challenge.
////
//// ## Flow
////
//// `terms` → `mint` → `store_request` → `confirm` → `challenge_headers`
////
//// 1. `terms` checks what the service will sell. The service then asks
////    its own wallet for an invoice for exactly that price and lifetime.
//// 2. `mint` takes a verified invoice, and never only a hash. It checks the
////    invoice against the terms. The identifier gets its payment hash from
////    that invoice, and the draft keeps the same invoice for the challenge.
////    So a token cannot be minted for one hash and sent with another
////    invoice.
//// 3. `store_request` asks the database to store one record. `confirm`
////    needs its answer. Only an answer of `Stored`, for the same token,
////    makes an `Issued` value.
//// 4. `challenge_headers` takes only an `Issued` value, so the
////    challenge cannot be sent before the record is stored.
////
//// The caller draws the root key and token id. The package cannot show
//// that they are random, that the wallet made the invoice for these terms,
//// that the wallet's preimage is secret, or whose node gets paid. ADR-002
//// says what the caller must do about each one.

import bolt11.{type Network, type VerifiedInvoice}
import bolt11/msat.{type Msat}
import bolt11/payment_hash.{type PaymentHash}
import gleam/bit_array
import gleam/bool
import gleam/list
import gleam/option.{Some}
import gleam/order
import gleam/result
import l402.{type Sha256}
import l402/access.{
  type Capability, type Constraint, type Resource, type Service, type Tier,
}
import l402/caveat.{type Limit}
import l402/channel.{type ServerChannel}
import l402/identifier.{type TokenId}
import l402/internal/record
import l402/limits
import macaroon.{type Hmac, type Macaroon}
import stoa_secret.{type Secret}

/// A service that is sold, and everything that limits its use.
pub opaque type Grant {
  Grant(
    service: Service,
    tier: Tier,
    resource: Resource,
    capabilities: Capabilities,
    constraints: List(#(Constraint, Limit)),
  )
}

/// What a token can do with a service.
pub type Capabilities {
  /// Anything, as when bLIP-26's caveat is left out.
  AnyCapability

  /// Only these, and there must be at least one.
  OnlyCapabilities(List(Capability))
}

/// How many times a token can be used. There is no default. `Once` is not
/// the same as `FixedUses(1)`, which does not exist. Every token also
/// expires.
pub type UsePolicy {
  /// One use, which the database must record.
  SingleUse

  /// This many uses, which the database must record. It is between
  /// `limits.min_fixed_uses` and `limits.max_fixed_uses`.
  FixedUses(Int)

  /// Any number of uses before the token expires.
  UntilExpiry
}

/// What a service will sell for one invoice. Every part was checked.
pub opaque type Terms {
  Terms(
    network: Network,
    price: Msat,
    invoice_lifetime: Int,
    expires_at: Int,
    uses: record.Uses,
    grants: List(Grant),
  )
}

/// A token and its record, which is not stored yet. The challenge cannot be
/// written from it. It prints without its contents.
pub opaque type Draft {
  Draft(contents: Secret(Contents))
}

/// A token whose record a database says is stored. Only `confirm` makes
/// one. The challenge can be written from it.
pub opaque type Issued {
  Issued(contents: Secret(Contents))
}

/// Everything about a token, with the invoice that its identifier was made
/// from.
type Contents {
  Contents(
    lookup_key: BitArray,
    stored: Secret(BitArray),
    token: Macaroon,
    invoice: VerifiedInvoice,
    expires_at: Int,
  )
}

/// The request to store a token's record. In one transaction, the database
/// inserts it only if it has no other record with either this lookup key or
/// this payment hash. Both must be unique. If it already has exactly this
/// record, the answer is `Stored`.
///
/// The database can delete an expired record. Deleting one also revokes its
/// token. Its attempts must be kept until then, or at least be deleted in
/// the same transaction. If it is deleted before its invoice expires, its
/// payment hash must still be refused until then. Otherwise the same
/// invoice could sell another token, which the first one's preimage would
/// already pay for. Once the caller has an answer, it must drop the draft.
/// Storing it again could undo a revocation.
pub type StoreRecord {
  StoreRecord(
    lookup_key: BitArray,
    payment_hash: PaymentHash,
    record: Secret(BitArray),
    expires_at: Int,
  )
}

/// What a database says about a `StoreRecord`. The lookup key must be the
/// one in the request, so an answer for another token is not used.
pub type StoreAnswer {
  /// Exactly this record is stored durably. An earlier attempt may have
  /// stored it.
  Stored(lookup_key: BitArray)

  /// Another record has this lookup key or payment hash, so this record was
  /// not stored.
  Conflict(lookup_key: BitArray)

  /// It may have been stored. The caller must make the same request
  /// again. A timeout or a lost answer is always this, and is never
  /// `Conflict`.
  StoreUnknown(lookup_key: BitArray)
}

/// Why a record is not confirmed. No challenge can be sent.
pub type StoreError {
  /// The answer is for another token. The draft is unchanged.
  DifferentToken

  /// The record was not stored. The caller needs a new invoice and token.
  StoreConflict

  /// Nobody knows whether it was stored. Make the same request again, from
  /// the same draft.
  OutcomeUnknown
}

/// Which parameter names a challenge has. There is no default.
pub type ChallengeForm {
  /// `version="0", token="..."` and `invoice="..."`, as in bLIP-26.
  /// Aperture's client and lnget cannot read this.
  Blip26

  /// `macaroon="..."` and `invoice="..."`. Both of them can read this.
  Legacy

  /// `Legacy` followed by `version` and `token`, so it can be read by
  /// clients that know either name. The token is there twice.
  BothSpellings
}

/// Which schemes a response has. There is no default.
pub type ChallengeSchemes {
  /// Only `L402`.
  L402Only

  /// A value for `LSAT`, and then the same value for `L402`. Aperture says
  /// that some old Loop clients need `LSAT` to be first.
  LsatThenL402
}

/// Why a grant or the terms are refused.
pub type TermsError {
  /// `OnlyCapabilities` is empty, has too many, or has one twice.
  InvalidCapabilities

  /// A constraint belongs to another service, is there twice, has the wrong
  /// kind of limit, or has a limit that is out of range.
  InvalidConstraint

  /// There are too many constraints in one grant.
  TooManyConstraints

  /// There are no grants, or too many, or two for one service.
  InvalidGrants

  /// Two grants have a constraint with the same name. A server can declare
  /// only one of them, so it would always refuse the token.
  DuplicateConstraint

  /// A caveat for another service or capability starts with the name of a
  /// capability that is sold and `_`. `redeem.verify` would always refuse
  /// that capability, so nobody should pay for it.
  AmbiguousNames

  /// The price is zero.
  ZeroPrice

  /// The invoice's lifetime is not between one second and
  /// `limits.max_time`.
  InvalidLifetime

  /// The token's expiry is not between zero and `limits.max_time`.
  InvalidExpiry

  /// The number of uses in `FixedUses` is out of range.
  InvalidUseCount
}

/// Why a token is not minted. None of these means that a caller can use the
/// invoice for other terms.
pub type MintError {
  /// The invoice is for another network.
  WrongNetwork

  /// The invoice has no amount, or one that is not exactly the price.
  WrongAmount

  /// The invoice does not last for exactly as long as the terms say.
  WrongLifetime

  /// The invoice has expired.
  InvoiceExpired

  /// The token would expire before its invoice, or at the same time.
  TokenExpiresBeforeInvoice

  /// The root key is not exactly 32 bytes.
  InvalidRootKey

  /// A caveat or the whole token is too large to mint.
  CannotBuild(macaroon.BuildError)

  /// The hash function failed.
  HashFailed
}

/// A grant. Each constraint must be for the same service, with the right
/// kind of limit, and can appear only once.
///
/// ## Examples
///
/// ```gleam
/// issue.grant(
///   service: search,
///   tier: base,
///   resource: reports,
///   capabilities: issue.OnlyCapabilities([query]),
///   constraints: [],
/// )
/// // -> Ok(Grant(..))
/// ```
pub fn grant(
  service service: Service,
  tier tier: Tier,
  resource resource: Resource,
  capabilities capabilities: Capabilities,
  constraints constraints: List(#(Constraint, Limit)),
) -> Result(Grant, TermsError) {
  use Nil <- result.try(check_capabilities(capabilities))
  use <- bool.guard(
    list.drop(constraints, limits.max_constraints) != [],
    Error(TooManyConstraints),
  )
  let keys =
    list.map(constraints, fn(entry) { access.constraint_name(entry.0) })
  let is_valid = fn(entry: #(Constraint, Limit)) {
    access.constraint_service(entry.0) == service
    && caveat.is_limit(entry.0, entry.1)
  }

  // Each constraint must be valid, and appear once.
  case list.all(constraints, is_valid) && list.unique(keys) == keys {
    True -> Ok(Grant(service:, tier:, resource:, capabilities:, constraints:))
    False -> Error(InvalidConstraint)
  }
}

/// What a service will sell. The lifetime is in seconds, and must be
/// exactly what the service asks its wallet for. The token must expire
/// after that. How long after is up to the service.
///
/// ## Examples
///
/// ```gleam
/// issue.terms(
///   network: bolt11.Mainnet,
///   price:,
///   invoice_lifetime: 600,
///   expires_at: now + 86_400,
///   uses: issue.SingleUse,
///   grants: [grant],
/// )
/// // -> Ok(Terms(..))
/// ```
pub fn terms(
  network network: Network,
  price price: Msat,
  invoice_lifetime invoice_lifetime: Int,
  expires_at expires_at: Int,
  uses uses: UsePolicy,
  grants grants: List(Grant),
) -> Result(Terms, TermsError) {
  use <- bool.guard(
    msat.compare(price, msat.zero()) == order.Eq,
    Error(ZeroPrice),
  )
  use <- bool.guard(
    invoice_lifetime < 1 || invoice_lifetime > limits.max_time,
    Error(InvalidLifetime),
  )
  use <- bool.guard(
    expires_at < 0 || expires_at > limits.max_time,
    Error(InvalidExpiry),
  )
  use uses <- result.try(read_policy(uses))
  use <- bool.guard(
    grants == [] || list.drop(grants, limits.max_services) != [],
    Error(InvalidGrants),
  )
  let services = list.map(grants, fn(grant) { grant.service })
  use <- bool.guard(list.unique(services) != services, Error(InvalidGrants))
  use Nil <- result.map(check_names(grants, caveats(grants, expires_at)))
  Terms(network:, price:, invoice_lifetime:, expires_at:, uses:, grants:)
}

/// Makes a token for a verified invoice, if the invoice is exactly for
/// these terms. The caller draws 32 random bytes for the root key, and 32
/// more for the token id, and uses each one only once.
///
/// The service list is always the first caveat, so a holder cannot add one
/// before it. Each service also has a `_valid_until` caveat, so Aperture's
/// rules also enforce the expiry.
///
/// ## Examples
///
/// ```gleam
/// issue.mint(terms, invoice, root_key:, token_id:, now:, sha256:, hmac:)
/// // -> Error(WrongAmount)
/// ```
pub fn mint(
  terms: Terms,
  invoice: VerifiedInvoice,
  root_key root_key: Secret(BitArray),
  token_id token_id: TokenId,
  now now: Int,
  sha256 sha256: Sha256,
  hmac hmac: Hmac,
) -> Result(Draft, MintError) {
  use Nil <- result.try(check_invoice(terms, invoice, now))

  // A key must be 32 bytes, because the record has exactly that much space
  // for it. It is exposed only to measure it.
  use <- bool.guard(
    bit_array.bit_size(stoa_secret.expose(root_key)) != 256,
    Error(InvalidRootKey),
  )
  use key <- result.try(
    macaroon.root_key(root_key) |> result.replace_error(InvalidRootKey),
  )

  // This is the only place that makes an identifier for a new token, and
  // its payment hash comes from the same invoice as the challenge.
  let identifier = identifier.new(bolt11.payment_hash(invoice), token_id)
  use lookup_key <- result.try(
    identifier.lookup_key(identifier, sha256)
    |> result.replace_error(HashFailed),
  )

  // Nothing signs a macaroon's location, so anyone could change one. There
  // is none.
  use token <- result.map(
    macaroon.mint(key, identifier.encode(identifier), location: "", hmac:)
    |> result.try(
      list.try_fold(
        caveats(terms.grants, terms.expires_at),
        _,
        fn(token, caveat) {
          macaroon.add_caveat(token, caveat.write(caveat), hmac:)
        },
      ),
    )
    |> result.map_error(CannotBuild),
  )
  let stored =
    record.write(
      identifier,
      root_key,
      terms.price,
      terms.expires_at,
      terms.uses,
      list.map(terms.grants, stored_grant),
    )
  Contents(lookup_key:, stored:, token:, invoice:, expires_at: terms.expires_at)
  |> stoa_secret.new
  |> Draft
}

/// The request for the database to store the record. The same draft always
/// gives the same request, so it is safe to repeat after an unknown answer.
///
/// ## Examples
///
/// ```gleam
/// issue.store_request(draft)
/// // -> StoreRecord(lookup_key: .., payment_hash: .., ..)
/// ```
pub fn store_request(draft: Draft) -> StoreRecord {
  // Exposed only to copy its fields. The record in it is still secret.
  let contents = stoa_secret.expose(draft.contents)
  StoreRecord(
    lookup_key: contents.lookup_key,
    payment_hash: bolt11.payment_hash(contents.invoice),
    record: contents.stored,
    expires_at: contents.expires_at,
  )
}

/// Uses a database's answer to confirm that a draft's record was stored.
/// Only `Stored` for the same token makes an `Issued` value. After any
/// error, the draft is still valid, so an unknown answer can be tried
/// again.
///
/// The types cannot show what the database really stored. The caller's code
/// for the database must follow the rules of `StoreRecord`.
///
/// ## Examples
///
/// ```gleam
/// issue.confirm(draft, issue.StoreUnknown(request.lookup_key))
/// // -> Error(OutcomeUnknown)
/// ```
pub fn confirm(
  draft: Draft,
  answer: StoreAnswer,
) -> Result(Issued, StoreError) {
  // Exposed only to compare its lookup key, which is not secret.
  let expected = stoa_secret.expose(draft.contents).lookup_key
  use <- bool.guard(answer.lookup_key != expected, Error(DifferentToken))

  // This is the only place that makes an `Issued` value.
  case answer {
    Stored(_) -> Ok(Issued(draft.contents))
    Conflict(_) -> Error(StoreConflict)
    StoreUnknown(_) -> Error(OutcomeUnknown)
  }
}

/// Every `WWW-Authenticate` value for an issued token, in order. Each is a
/// field of its own. The caller sends them with status 402 and
/// `Cache-Control: no-store`, and must not log them. If it also sends
/// another scheme, these values must come first, because lnget reads only
/// the first one.
///
/// ## Examples
///
/// ```gleam
/// issue.challenge_headers(issued, issue.Legacy, issue.L402Only, channel)
/// // -> [Secret(..)]
/// ```
pub fn challenge_headers(
  issued: Issued,
  form: ChallengeForm,
  schemes: ChallengeSchemes,
  _destination: ServerChannel,
) -> List(Secret(String)) {
  // Everything is exposed only to write the values, which are secret.
  let contents = stoa_secret.expose(issued.contents)
  let token =
    stoa_secret.expose(macaroon.encode_base64(contents.token, macaroon.Standard))
  let invoice = stoa_secret.expose(bolt11.text(contents.invoice))
  let legacy = "macaroon=\"" <> token <> "\", invoice=\"" <> invoice <> "\""

  // Clients that use a regular expression need `macaroon` and `invoice`
  // first, in that order. They do not read anything after the invoice.
  let parameters = case form {
    Blip26 ->
      "version=\"0\", token=\"" <> token <> "\", invoice=\"" <> invoice <> "\""
    Legacy -> legacy
    BothSpellings -> legacy <> ", version=\"0\", token=\"" <> token <> "\""
  }

  // Each scheme gets a value of its own. `LSAT` is first if it is there.
  case schemes {
    L402Only -> ["L402 " <> parameters]
    LsatThenL402 -> ["LSAT " <> parameters, "L402 " <> parameters]
  }
  |> list.map(stoa_secret.new)
}

/// Every caveat that the server mints, in order. The service list must be
/// first. After it come each service's own caveats.
fn caveats(grants: List(Grant), expires_at: Int) -> List(caveat.Caveat) {
  let services = list.map(grants, fn(grant) { #(grant.service, grant.tier) })
  let others =
    list.flat_map(grants, fn(grant) {
      // Leaving the caveat out is how bLIP-26 allows every capability.
      let allowed = case sold(grant.capabilities) {
        [] -> []
        allowed -> [caveat.Capabilities(service: grant.service, allowed:)]
      }

      let constraints =
        list.map(grant.constraints, fn(entry) {
          caveat.Constrained(constraint: entry.0, limit: entry.1)
        })
      let expiry = caveat.ValidUntil(grant.service, expires_at)
      list.flatten([allowed, constraints, [expiry]])
    })
  [caveat.Services(services), ..others]
}

/// Checks that a server could accept what these grants sell. For a grant
/// with `AnyCapability`, the names of its capabilities are not known, so
/// only the server's choice of names can prevent an ambiguous one.
fn check_names(
  grants: List(Grant),
  caveats: List(caveat.Caveat),
) -> Result(Nil, TermsError) {
  let keys =
    list.flat_map(grants, fn(grant) { grant.constraints })
    |> list.map(fn(entry) { access.constraint_name(entry.0) })
  use <- bool.guard(list.unique(keys) != keys, Error(DuplicateConstraint))
  let is_ambiguous = fn(grant: Grant) {
    sold(grant.capabilities)
    |> list.any(caveat.is_ambiguous(caveats, grant.service, _))
  }

  // Every capability that is sold is checked against every caveat.
  case list.any(grants, is_ambiguous) {
    True -> Error(AmbiguousNames)
    False -> Ok(Nil)
  }
}

/// The capabilities that a grant names. `AnyCapability` names none.
fn sold(capabilities: Capabilities) -> List(Capability) {
  case capabilities {
    AnyCapability -> []
    OnlyCapabilities(sold) -> sold
  }
}

/// The part of a grant that is stored. The rest is in the signed caveats.
fn stored_grant(grant: Grant) -> record.Grant {
  record.Grant(
    service: grant.service,
    tier: grant.tier,
    resource: grant.resource,
  )
}

/// Compares an invoice with the terms. Nothing here checks who it pays.
fn check_invoice(
  terms: Terms,
  invoice: VerifiedInvoice,
  now: Int,
) -> Result(Nil, MintError) {
  let expires_at = bolt11.expires_at(invoice)
  use <- bool.guard(
    bolt11.network(invoice) != terms.network,
    Error(WrongNetwork),
  )
  use <- bool.guard(
    bolt11.amount(invoice) != Some(terms.price),
    Error(WrongAmount),
  )
  use <- bool.guard(
    expires_at - bolt11.timestamp(invoice) != terms.invoice_lifetime,
    Error(WrongLifetime),
  )
  use <- bool.guard(expires_at <= now, Error(InvoiceExpired))
  use <- bool.guard(
    terms.expires_at <= expires_at,
    Error(TokenExpiresBeforeInvoice),
  )
  Ok(Nil)
}

/// Checks that a list of capabilities can be written as a caveat that can
/// also be read.
fn check_capabilities(capabilities: Capabilities) -> Result(Nil, TermsError) {
  case capabilities {
    AnyCapability -> Ok(Nil)
    OnlyCapabilities(allowed) ->
      case
        allowed != []
        && list.drop(allowed, limits.max_capabilities) == []
        && list.unique(allowed) == allowed
      {
        True -> Ok(Nil)
        False -> Error(InvalidCapabilities)
      }
  }
}

/// Checks a policy, and gives the form that is stored. `SingleUse` is the
/// only policy with one use.
fn read_policy(uses: UsePolicy) -> Result(record.Uses, TermsError) {
  case uses {
    SingleUse -> Ok(record.Once)
    UntilExpiry -> Ok(record.Unlimited)
    FixedUses(count) ->
      case count >= limits.min_fixed_uses && count <= limits.max_fixed_uses {
        True -> Ok(record.Times(count))
        False -> Error(InvalidUseCount)
      }
  }
}
