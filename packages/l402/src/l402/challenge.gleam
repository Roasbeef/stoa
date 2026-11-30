//// The client's side of a challenge: reading it, and checking its token
//// against its invoice.
////
//// `parse` gives a `Challenge`, and nothing can be read from that. `check`
//// verifies the invoice's signature and compares its payment hash with the
//// one in the token. Only then is there a `CheckedChallenge`, whose invoice
//// can be read. The `stoa` package must still apply its spending policy
//// before anyone pays. A `CheckedChallenge` shows none of that. It does not
//// show who sent the challenge either. Only its origin does, and only as
//// far as the caller's statement about TLS is right.
////
//// ## Storing one
////
//// A client must store its challenge before it pays. Otherwise a crash can
//// lose the only token that its preimage works with. `to_storage` writes the
//// origin, scheme, exact token and exact invoice together. `from_storage`
//// gives an unchecked `Challenge` back, so `check` must verify all of it
//// again. A preimage cannot be used with a stored challenge any other way.

import bolt11.{type Invoice, type VerifiedInvoice}
import bolt11/payment_hash
import gleam/bit_array
import gleam/bool
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import l402.{type Equal, type LegacyScheme, type Sha256}
import l402/channel.{type ClientChannel, type Origin}
import l402/identifier.{type Identifier}
import l402/internal/auth_params.{Challenge as Parsed, Escaped, Plain}
import l402/internal/stored
import l402/limits
import macaroon
import stoa_secret.{type Secret}

/// A challenge that has not been checked. Nothing can be read from it.
pub opaque type Challenge {
  Challenge(contents: Secret(Contents))
}

/// A challenge whose invoice has a valid signature. If its token can be
/// read, it has that invoice's payment hash.
pub opaque type CheckedChallenge {
  CheckedChallenge(
    contents: Secret(Contents),
    invoice: VerifiedInvoice,
    commitment: Commitment,
  )
}

/// Everything from one challenge. It stays inside a secret.
type Contents {
  Contents(
    origin: Origin,
    scheme: Scheme,
    /// The exact base64 that arrived.
    token: String,
    /// The exact BOLT11 text that arrived.
    text: String,
    invoice: Invoice,
  )
}

/// The scheme that the credential will use.
@internal
pub type Scheme {
  L402

  Lsat
}

/// What the client could find out about the token.
pub type Commitment {
  /// The token has a version 0 identifier with the invoice's payment hash.
  /// Only the server can check the token's signature.
  CommitsToInvoice

  /// The token could not be read, and the policy allowed that. It may be
  /// for another payment, so paying may buy nothing.
  NotChecked
}

/// Whether to allow a token that cannot be read, such as one in another
/// format. There is no default.
pub type UnreadablePolicy {
  /// Refuse it.
  RefuseUnreadable

  /// Allow it. Even so, a token that can be read must have the invoice's
  /// payment hash.
  AllowUnreadable
}

/// Why a challenge cannot be read. No variant holds any of its text.
pub type ParseError {
  /// The values do not follow RFC 9110, or are too large.
  InvalidSyntax(SyntaxError)

  /// No value has an L402 challenge, or an LSAT one if that is accepted.
  NoChallenge

  /// Two challenges have the same scheme, or the L402 and LSAT challenges
  /// have a different token or invoice.
  AmbiguousChallenges

  /// The challenge has no parameters, or has a token68 instead.
  MissingParameters

  /// The version is not 0.
  UnsupportedVersion

  /// There is no `token` or `macaroon`.
  MissingToken

  /// Both spellings are present, and their text is not the same.
  ConflictingTokens

  /// There is no `invoice`.
  MissingInvoice

  /// A parameter that L402 uses has a backslash. Clients could disagree
  /// about its value.
  EscapedParameter

  /// The token is empty, too long, or not exactly standard base64.
  InvalidToken

  /// The invoice is not valid BOLT11. The reason has none of its text.
  InvalidInvoice(bolt11.ParseError)
}

/// Why header values do not follow RFC 9110, or are too large.
pub type SyntaxError {
  /// There are too many values, or too many bytes in them together.
  TooLarge

  /// There are too many challenges.
  TooManyChallenges

  /// A challenge has too many parameters.
  TooManyParameters

  /// A challenge has the same parameter twice.
  DuplicateParameter

  /// The values are not valid, or it is not clear where a challenge ends.
  Malformed
}

/// Why a challenge cannot be used. Nobody should pay its invoice.
pub type CheckError {
  /// The invoice's signature could not be verified.
  InvalidSignature(bolt11.VerifyError)

  /// The token has a version 0 identifier, but it is malformed.
  MalformedIdentifier

  /// The token is not a macaroon, or has another version, and the policy
  /// does not allow that.
  UnreadableToken

  /// The token's payment hash is not the invoice's. Paying would not buy
  /// this token.
  PaymentHashMismatch
}

/// Why a stored challenge cannot be read.
pub type StorageError {
  /// It is too large, has another version, or is not exactly what
  /// `to_storage` writes.
  InvalidStorage
}

/// Reads a response's `WWW-Authenticate` values, all of them and in order.
/// The channel must be to the server that sent the response, after any
/// redirects. Its origin stays with the challenge.
///
/// `equal` must compare in constant time. Both spellings of a token, and
/// two schemes' tokens, are compared with it.
///
/// ## Examples
///
/// ```gleam
/// challenge.parse(values, channel:, legacy: l402.RefuseLsat, equal:)
/// // -> Error(NoChallenge)
/// ```
pub fn parse(
  values: List(String),
  channel source: ClientChannel,
  legacy legacy: LegacyScheme,
  equal equal: Equal,
) -> Result(Challenge, ParseError) {
  use challenges <- result.try(
    auth_params.parse(values) |> result.map_error(syntax_error),
  )
  use #(scheme, #(token, text)) <- result.try(choose(
    with_scheme(challenges, "l402"),
    lsat_challenges(challenges, legacy),
    equal,
  ))
  new_contents(channel.server_origin(source), scheme, token, text)
}

/// Verifies the invoice, and compares its payment hash with the token's. In
/// production, pass `stoa_crypto`'s functions.
///
/// This does not decide whether to pay. The invoice can have any amount and
/// payee, and may have expired. The spending policy in `stoa` must check
/// all of that, and the origin too.
///
/// ## Examples
///
/// ```gleam
/// challenge.check(
///   challenge,
///   challenge.RefuseUnreadable,
///   sha256:,
///   ecdsa_verify:,
///   equal:,
/// )
/// // -> Error(PaymentHashMismatch)
/// ```
pub fn check(
  challenge: Challenge,
  unreadable: UnreadablePolicy,
  sha256 sha256: Sha256,
  ecdsa_verify ecdsa_verify: fn(BitArray, BitArray, BitArray) -> Bool,
  equal equal: Equal,
) -> Result(CheckedChallenge, CheckError) {
  // Exposed only here, and the result holds the same secret.
  let contents = stoa_secret.expose(challenge.contents)
  use invoice <- result.try(
    bolt11.verify(contents.invoice, sha256:, ecdsa_verify:)
    |> result.map_error(InvalidSignature),
  )
  let claimed =
    macaroon.decode_base64(contents.token, macaroon.Standard)
    |> result.map(fn(token) {
      identifier.decode(macaroon.claimed_identifier(token))
    })

  // Only a token that cannot be read as version 0 can use the policy. A
  // malformed or different version 0 token is always refused.
  use commitment <- result.map(case claimed, unreadable {
    Ok(Ok(found)), _ -> compare_hashes(invoice, found, equal)
    Ok(Error(identifier.Malformed)), _ -> Error(MalformedIdentifier)
    Ok(Error(identifier.UnknownVersion)), AllowUnreadable
    | Error(_), AllowUnreadable
    -> Ok(NotChecked)
    Ok(Error(identifier.UnknownVersion)), RefuseUnreadable
    | Error(_), RefuseUnreadable
    -> Error(UnreadableToken)
  })

  CheckedChallenge(contents: challenge.contents, invoice:, commitment:)
}

/// The invoice. Its signature is valid, but nothing has decided to pay it.
///
/// ## Examples
///
/// ```gleam
/// bolt11.amount(challenge.invoice(checked))
/// // -> Some(Msat(1000))
/// ```
pub fn invoice(challenge: CheckedChallenge) -> VerifiedInvoice {
  challenge.invoice
}

/// The origin that sent the challenge. The spending policy must allow it.
///
/// ## Examples
///
/// ```gleam
/// channel.host(challenge.origin(checked))
/// // -> "api.example.com"
/// ```
pub fn origin(challenge: CheckedChallenge) -> Origin {
  // The origin is not secret.
  stoa_secret.expose(challenge.contents).origin
}

/// What the client could find out about the token. The policy must look at
/// this before it pays.
///
/// ## Examples
///
/// ```gleam
/// challenge.commitment(checked)
/// // -> CommitsToInvoice
/// ```
pub fn commitment(challenge: CheckedChallenge) -> Commitment {
  challenge.commitment
}

/// A hash of the whole challenge, to store with a reservation. A preimage
/// works with every challenge for its payment hash, so a reservation must
/// keep track of both this and the invoice. The payment must use only the
/// challenge that was reserved. It has the origin, scheme, token and
/// invoice.
///
/// ## Examples
///
/// ```gleam
/// challenge.fingerprint(checked, sha256:)
/// // -> Ok(<<12, 34, ..>>)
/// ```
pub fn fingerprint(
  challenge: CheckedChallenge,
  sha256 sha256: Sha256,
) -> Result(BitArray, Nil) {
  // It is exposed only to the hash function. The token has high entropy,
  // so its hash can be stored.
  let bytes = stoa_secret.expose(to_storage(challenge))
  use digest <- result.try(sha256(bytes))

  // A broken function must not give two challenges the same fingerprint.
  case bit_array.bit_size(digest) {
    256 -> Ok(digest)
    _ -> Error(Nil)
  }
}

/// Everything needed to use this challenge after a restart. It holds the
/// whole token, so the storage must keep it secret.
///
/// ## Examples
///
/// ```gleam
/// challenge.to_storage(checked)
/// // -> Secret(..)
/// ```
pub fn to_storage(challenge: CheckedChallenge) -> Secret(BitArray) {
  // It is exposed to write it, and is then secret again.
  let contents = stoa_secret.expose(challenge.contents)
  let scheme = scheme_number(contents.scheme)
  let field = fn(text) { stored.field(bit_array.from_string(text)) }

  <<
    0:size(8),
    scheme:size(8),
    { field(channel.to_text(contents.origin)) }:bits,
    { field(contents.token) }:bits,
    { field(contents.text) }:bits,
  >>
  |> stoa_secret.new
}

/// Reads a stored challenge. It is unchecked again, so it must be given to
/// `check` before its invoice or its credential can be used.
///
/// ## Examples
///
/// ```gleam
/// challenge.from_storage(stoa_secret.new(<<>>))
/// // -> Error(InvalidStorage)
/// ```
pub fn from_storage(
  bytes: Secret(BitArray),
) -> Result(Challenge, StorageError) {
  // It is exposed only to read it, and the result is secret again.
  let bytes = stoa_secret.expose(bytes)
  use <- bool.guard(
    bit_array.byte_size(bytes) > limits.max_stored_bytes,
    Error(InvalidStorage),
  )

  {
    use #(scheme, rest) <- result.try(take_scheme(bytes))
    use #(origin, rest) <- result.try(stored.take_text(rest))
    use origin <- result.try(channel.from_text(origin))
    use #(token, rest) <- result.try(stored.take_text(rest))
    use #(text, rest) <- result.try(stored.take_text(rest))
    use <- bool.guard(rest != <<>>, Error(Nil))
    new_contents(origin, scheme, token, text) |> result.replace_error(Nil)
  }
  |> result.replace_error(InvalidStorage)
}

/// Everything that a credential needs from its challenge. Only
/// `credential` uses this.
@internal
pub fn for_credential(
  challenge: CheckedChallenge,
) -> #(Origin, Scheme, Secret(String)) {
  // The token is exposed only to put it in a secret of its own.
  let contents = stoa_secret.expose(challenge.contents)
  #(contents.origin, contents.scheme, stoa_secret.new(contents.token))
}

/// Every LSAT challenge, if the caller accepts that scheme. Otherwise it is
/// another scheme, and is ignored like the rest.
fn lsat_challenges(
  challenges: List(auth_params.Challenge),
  legacy: LegacyScheme,
) -> List(auth_params.Contents) {
  case legacy {
    l402.AcceptLsat -> with_scheme(challenges, "lsat")
    l402.RefuseLsat -> []
  }
}

/// Chooses the one challenge, and reads its token and invoice.
///
/// A second challenge of one scheme is ambiguous, even if the two are the
/// same. Aperture sends one of each scheme, and their token and invoice must
/// be the same.
fn choose(
  l402: List(auth_params.Contents),
  lsat: List(auth_params.Contents),
  equal: Equal,
) -> Result(#(Scheme, #(String, String)), ParseError) {
  // Each pair of lists is named, and only one choice allows both schemes.
  case l402, lsat {
    [], [] -> Error(NoChallenge)
    [only], [] -> result.map(read_parameters(only, equal), pair(L402, _))
    [], [only] -> result.map(read_parameters(only, equal), pair(Lsat, _))
    [first], [second] -> {
      use first <- result.try(read_parameters(first, equal))
      use second <- result.try(read_parameters(second, equal))
      result.map(require_same(first, second, equal), pair(L402, _))
    }
    [_, _, ..], _ | _, [_, _, ..] -> Error(AmbiguousChallenges)
  }
}

fn pair(scheme: Scheme, values: a) -> #(Scheme, a) {
  #(scheme, values)
}

/// Compares the payment hashes of the invoice and the token.
fn compare_hashes(
  invoice: VerifiedInvoice,
  claimed: Identifier,
  equal: Equal,
) -> Result(Commitment, CheckError) {
  let expected = payment_hash.to_bytes(bolt11.payment_hash(invoice))
  let found = payment_hash.to_bytes(identifier.payment_hash(claimed))

  // If these differ, the preimage for this invoice does not work with this
  // token.
  case equal(stoa_secret.new(expected), stoa_secret.new(found)) {
    True -> Ok(CommitsToInvoice)
    False -> Error(PaymentHashMismatch)
  }
}

/// Makes a challenge, after checking the token's text and parsing the
/// invoice.
fn new_contents(
  origin: Origin,
  scheme: Scheme,
  token: String,
  text: String,
) -> Result(Challenge, ParseError) {
  use <- bool.guard(!is_token(token), Error(InvalidToken))
  use invoice <- result.map(
    bolt11.parse(text) |> result.map_error(InvalidInvoice),
  )
  Challenge(
    stoa_secret.new(Contents(origin:, scheme:, token:, text:, invoice:)),
  )
}

/// Whether text is exactly the standard base64 of at least one byte. An
/// unreadable token needs this check, because only `macaroon` checks the
/// other ones.
fn is_token(token: String) -> Bool {
  let size = string.byte_size(token)
  use <- bool.guard(size == 0 || size > limits.max_token_text_bytes, False)

  // The text is only compared with its own encoding.
  case bit_array.base64_decode(token) {
    Ok(bytes) -> bit_array.base64_encode(bytes, True) == token
    Error(Nil) -> False
  }
}

/// The number of a scheme in storage. `take_scheme` reads it.
fn scheme_number(scheme: Scheme) -> Int {
  case scheme {
    L402 -> 0
    Lsat -> 1
  }
}

/// Reads the version of the stored form, which is 0, and the scheme.
fn take_scheme(bytes: BitArray) -> Result(#(Scheme, BitArray), Nil) {
  case bytes {
    <<0:size(8), 0:size(8), rest:bytes>> -> Ok(#(L402, rest))
    <<0:size(8), 1:size(8), rest:bytes>> -> Ok(#(Lsat, rest))
    _ -> Error(Nil)
  }
}

/// The contents of every challenge with this scheme.
fn with_scheme(
  challenges: List(auth_params.Challenge),
  scheme: String,
) -> List(auth_params.Contents) {
  list.filter_map(challenges, fn(challenge) {
    let Parsed(scheme: found, contents:) = challenge

    // Scheme names are already in lower case.
    case found == scheme {
      True -> Ok(contents)
      False -> Error(Nil)
    }
  })
}

/// Reads the token and invoice from a challenge's parameters, and checks
/// its version.
fn read_parameters(
  contents: auth_params.Contents,
  equal: Equal,
) -> Result(#(String, String), ParseError) {
  use parameters <- result.try(parameters_of(contents))
  use version <- result.try(plain(parameters, "version"))
  use token <- result.try(plain(parameters, "token"))
  use macaroon <- result.try(plain(parameters, "macaroon"))
  use invoice <- result.try(plain(parameters, "invoice"))

  use <- bool.guard(
    version != None && version != Some("0"),
    Error(UnsupportedVersion),
  )

  // Both names can be there only if their text is the same.
  use token <- result.try(case token, macaroon {
    None, None -> Error(MissingToken)
    Some(text), None | None, Some(text) -> Ok(text)
    Some(text), Some(other) ->
      case same_text(text, other, equal) {
        True -> Ok(text)
        False -> Error(ConflictingTokens)
      }
  })

  use invoice <- result.map(option.to_result(invoice, MissingInvoice))
  #(token, invoice)
}

/// A challenge's parameters. L402 never uses a token68.
fn parameters_of(
  contents: auth_params.Contents,
) -> Result(List(#(String, auth_params.Value)), ParseError) {
  case contents {
    auth_params.Parameters(parameters) -> Ok(parameters)
    auth_params.NoContents | auth_params.Token68 -> Error(MissingParameters)
  }
}

/// A parameter's value, if it is present and has no backslash.
fn plain(
  parameters: List(#(String, auth_params.Value)),
  name: String,
) -> Result(Option(String), ParseError) {
  case list.key_find(parameters, name) {
    Error(Nil) -> Ok(None)
    Ok(Plain(text)) -> Ok(Some(text))
    Ok(Escaped) -> Error(EscapedParameter)
  }
}

/// The first challenge's token and invoice, if the second has the same.
fn require_same(
  first: #(String, String),
  second: #(String, String),
  equal: Equal,
) -> Result(#(String, String), ParseError) {
  case
    same_text(first.0, second.0, equal) && same_text(first.1, second.1, equal)
  {
    True -> Ok(first)
    False -> Error(AmbiguousChallenges)
  }
}

/// Whether two secret texts are the same, in constant time.
fn same_text(a: String, b: String, equal: Equal) -> Bool {
  equal(
    stoa_secret.new(bit_array.from_string(a)),
    stoa_secret.new(bit_array.from_string(b)),
  )
}

/// Every syntax error, by name, so a new one needs a public variant.
fn syntax_error(error: auth_params.SyntaxError) -> ParseError {
  InvalidSyntax(case error {
    auth_params.TooLarge -> TooLarge
    auth_params.TooManyChallenges -> TooManyChallenges
    auth_params.TooManyParameters -> TooManyParameters
    auth_params.DuplicateParameter -> DuplicateParameter
    auth_params.Malformed -> Malformed
  })
}
