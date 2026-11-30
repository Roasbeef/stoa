//// The server's side of a credential: reading it, checking it, and
//// accepting a use of it.
////
//// ## Flow
////
//// `parse` → `lookup_key` → `verify` → `begin` → `use_request` → `resolve`
////
//// 1. `parse` reads every header field, so a second credential cannot be
////    missed. A `Presented` credential can do nothing on its own.
//// 2. `lookup_key` needs a preimage that matches the identifier. An
////    attacker can make a pair that match, so this does not show that the
////    token is real.
//// 3. The caller's database looks for the record. `verify` takes its answer,
////    and checks the preimage, the record and then the whole HMAC chain.
////    Only after that does it read a caveat, and every caveat must be one
////    that it knows. `caveat.evaluate` then checks them all together. Last
////    come the record's own service, resource, price and expiry.
//// 4. A `Verified` credential does not release anything. `begin` checks the
////    expiry again. If uses are limited, it gives a `PendingUse`, and the
////    database must record that before anything is released.
////    After a restart, `resume` takes the place of `begin`.
//// 5. `resolve` makes a use `Accepted` only from the answer for the same
////    pending use. The module's types cannot check what was really stored,
////    so the contract on `RecordUse` must cover that.
////
//// This is not a state machine, because there is only one write to wait for
//// and no other effect. ADR-002 compares the two designs.
////
//// ## What a client can learn
////
//// The error types are for the operator. If a credential is refused, the
//// client must get the same answer whatever the reason. It must not learn
//// whether a record exists, or which check failed. Only an answer that the
//// database could not give can be different, because it says nothing about
//// the token. No error holds a refused value.

import bolt11/msat.{type Msat}
import bolt11/payment_hash.{type PaymentHash}
import gleam/bit_array
import gleam/bool
import gleam/int
import gleam/list
import gleam/option
import gleam/order
import gleam/result
import gleam/string
import l402.{type Equal, type LegacyScheme, type Sha256}
import l402/access.{type Target, type Vocabulary}
import l402/caveat
import l402/channel.{type ServerChannel}
import l402/identifier.{type Identifier, type TokenId}
import l402/internal/record.{type Record}
import l402/internal/stored
import l402/limits
import l402/preimage.{type Preimage}
import macaroon.{type Hmac, type Macaroon}
import macaroon/error.{type DecodeError}
import stoa_secret.{type Secret}

/// A credential from a request. Nothing about it has been verified, and
/// nothing can be read from it. It prints without its contents.
pub opaque type Presented {
  Presented(contents: Secret(Contents))
}

/// What a credential has before it is verified.
type Contents {
  Contents(token: Macaroon, identifier: Identifier, preimage: Preimage)
}

/// A credential whose signature, preimage, caveats, resource, price and
/// expiry were all checked, for one target. It does not release the
/// resource, because its use has not been accepted. Only `verify` makes
/// one.
pub opaque type Verified {
  Verified(details: Details, uses: record.Uses, expires_at: Int)
}

/// Everything that identifies a use of a token. It holds no secrets.
type Details {
  Details(
    lookup_key: BitArray,
    identifier: Identifier,
    price: Msat,
    target: Target,
    target_hash: BitArray,
  )
}

/// 32 random bytes that the server makes for each request. It must never
/// come from the client. Otherwise someone could use the same ID again and
/// make a second use look like the first. Only `resume` can be given one
/// that was used before.
pub opaque type AttemptId {
  AttemptId(bytes: BitArray)
}

/// A use that the database must record before it can be accepted.
pub opaque type PendingUse {
  PendingUse(
    details: Details,
    attempt: AttemptId,
    max_uses: Int,
    earlier: Earlier,
  )
}

/// Who could have recorded this attempt before the next answer.
type Earlier {
  /// Nobody. This is a new attempt, and every answer so far was known.
  NobodyCould

  /// Only this pending use. It is a new attempt, and an answer was unknown.
  OnlyThisCould

  /// Another process, before a restart. It may have released the resource
  /// too. An unknown answer does not change this.
  AnotherCould
}

/// A use that can release the target's resource. For a limited policy, the
/// database said that it recorded this use. Only `begin` and `resolve` make
/// one.
///
/// A Gleam value can be used twice, and these types cannot stop that. Use
/// each value for one release only.
pub opaque type Accepted {
  Accepted(details: Details)
}

/// A use that was recorded before this process asked. The caller must
/// return only the result that it stored for this attempt. It must not do
/// the work again. This cannot become an `Accepted` value.
pub opaque type Repeated {
  Repeated(details: Details)
}

/// The answer from the database that has the records.
pub type Lookup {
  /// A record was found, and this is exactly what was stored.
  Found(record: Secret(BitArray))

  /// There is no record. The token was never issued here, has been
  /// revoked, or expired and was deleted.
  NotFound

  /// The database did not answer. This says nothing about the token.
  LookupUnknown
}

/// The next step for a verified credential.
pub type Begun {
  /// The policy allows any number of uses until the token expires, so
  /// nothing needs to be recorded.
  Ready(Accepted)

  /// The database must record the use first.
  MustRecord(PendingUse)
}

/// The one request to record a use. In one transaction, in this order, the
/// database must:
///
/// 1. answer `TokenRemoved` if the token's record is gone;
/// 2. look for this attempt in this token's uses. If it is there, answer
///    `RecordedEarlier` if its target hash is the same, or
///    `AttemptConflict` if not;
/// 3. answer `AllUsesTaken` if the token already has `max_uses` uses;
/// 4. record the attempt and its target hash durably, and answer
///    `RecordedNow`.
///
/// The second step must come before the third, so that a repeat of the last
/// use can find it. If the database does not know what happened, the answer
/// is `OutcomeUnknown`. If a crash must not lose work that was paid for,
/// the fourth step must also store that work, for something durable to
/// finish.
pub type RecordUse {
  RecordUse(
    lookup_key: BitArray,
    attempt: BitArray,
    target_hash: BitArray,
    max_uses: Int,
  )
}

/// An answer to a `RecordUse`, with the lookup key and attempt of that
/// request. An answer for another request changes nothing.
pub type UseAnswer {
  UseAnswer(lookup_key: BitArray, attempt: BitArray, outcome: UseOutcome)
}

/// What the database says happened to a use.
pub type UseOutcome {
  /// This request recorded the use.
  RecordedNow

  /// The same attempt was already recorded, for the same target.
  RecordedEarlier

  /// The token has no uses left, and this attempt is not one of them.
  AllUsesTaken

  /// The token's record is gone, so it was revoked or deleted.
  TokenRemoved

  /// The attempt is there for another target. An attempt ID was used twice,
  /// which must not happen.
  AttemptConflict

  /// The use may or may not have been recorded. A lost answer is always
  /// this.
  OutcomeUnknown
}

/// The result of an answer about a pending use.
pub type Resolution {
  /// This use was recorded. Release the target's resource once.
  UseAccepted(Accepted)

  /// The use was recorded before this process asked. Return only its stored
  /// result.
  UseRepeated(Repeated)

  /// The use was not recorded for this request, and never will be.
  UseRefused(UseRefusal)

  /// The outcome is still unknown. Make the same request again, with this
  /// value. Never start a new attempt instead.
  StillPending(PendingUse)
}

/// Why a use is refused.
pub type UseRefusal {
  /// The token has no uses left.
  NoUsesLeft

  /// The token's record is gone.
  Removed

  /// The attempt was already used for another target.
  ConflictingAttempt
}

/// Why a request has no credential that Stoa accepts. Its headers could
/// hold another scheme's credential. No variant holds any of their text.
pub type ParseError {
  /// There are more header fields than `limits.max_request_fields`.
  TooManyFields

  /// There is no credential in any header.
  NoCredential

  /// There is more than one `Authorization` value, or one together with a
  /// metadata header.
  SeveralCredentials

  /// The credential is only in a metadata header. Aperture's gRPC client
  /// sends this, and so do Loop and Pool. Stoa does not support it.
  UnsupportedMetadata

  /// The value has another scheme.
  OtherScheme

  /// The value has the `LSAT` scheme, which the caller does not accept.
  LsatNotAccepted

  /// The value is longer than `limits.max_credential_bytes`.
  CredentialTooLarge

  /// The value is not a scheme, a token, a colon and a preimage.
  MalformedCredential

  /// There is more than one token in the value. Stoa does not support that.
  UnsupportedTokens

  /// The preimage is not exactly 64 lower-case hexadecimal digits.
  InvalidPreimage

  /// The token is not one macaroon in standard base64. The reason has none
  /// of its bytes.
  InvalidToken(DecodeError)

  /// The token's identifier has another version.
  UnknownIdentifier

  /// The token's identifier is not exactly 66 bytes.
  MalformedIdentifier
}

/// Why a presented credential has no key for the database.
pub type LookupError {
  /// The preimage does not match the identifier. The credential is refused
  /// before the database is asked.
  WrongPreimage

  /// A hash function failed, or did not return 32 bytes.
  CannotHash
}

/// Why a credential is not verified. Every reason except
/// `LookupUnavailable` and `VerificationFailed` means that it is refused.
pub type VerifyError {
  /// The preimage does not match the payment hash in the identifier.
  PreimageMismatch

  /// There is no record.
  UnknownToken

  /// The database did not answer. Try the lookup again. This does not mean
  /// that the token is bad.
  LookupUnavailable

  /// The stored bytes are not a valid record. Something is wrong with the
  /// storage, so an operator must look at it.
  InvalidRecord

  /// The record is for another token.
  WrongRecord

  /// The token's signature is wrong. Nothing read its caveats.
  WrongSignature

  /// A hash or HMAC function failed.
  VerificationFailed

  /// A caveat is not one that this server supports. Its position counts
  /// from zero.
  UnknownCaveat(position: Int)

  /// A caveat, or all of them together, do not allow this request.
  CaveatRefused(caveat.Refusal)

  /// The token was not sold for this service and tier.
  ServiceNotSold

  /// The token was sold for another resource.
  WrongResource

  /// The token was sold for less than this request costs now.
  PriceTooLow

  /// The token has expired. A caveat can give an earlier expiry, which is
  /// refused as `CaveatRefused`.
  Expired
}

/// Why a verified credential cannot begin a use.
pub type BeginError {
  /// The token has expired since it was verified.
  ExpiredBeforeUse
}

/// Why an answer is not for this pending use. The pending use has not
/// changed.
pub type AnswerError {
  /// The answer has another lookup key or attempt.
  DifferentUse
}

/// Reads a request's credential. Pass every header field in the request,
/// with repeated ones in order. Then a second credential in a header that
/// the caller did not expect cannot be missed. The names can be in any
/// case.
///
/// Anyone can cause this work. It looks at no more than
/// `limits.max_request_fields` names, and decodes only one value of a
/// bounded size.
///
/// ## Examples
///
/// ```gleam
/// redeem.parse(fields, channel:, legacy: l402.RefuseLsat)
/// // -> Error(NoCredential)
/// ```
pub fn parse(
  fields: List(#(String, String)),
  channel _source: ServerChannel,
  legacy legacy: LegacyScheme,
) -> Result(Presented, ParseError) {
  use <- bool.guard(
    list.drop(fields, limits.max_request_fields) != [],
    Error(TooManyFields),
  )
  let authorization = list.filter(fields, has_name(_, ["authorization"]))
  let metadata = list.filter(fields, has_name(_, metadata_names))

  // Nothing here chooses between two credentials. A metadata header is
  // refused even if it has the same token.
  case authorization, metadata {
    [], [] -> Error(NoCredential)
    [], [_] -> Error(UnsupportedMetadata)
    [#(_, value)], [] -> parse_value(value, legacy)
    [], [_, _, ..] | [_, _, ..], _ | [_], [_, ..] -> Error(SeveralCredentials)
  }
}

/// Every other header that can carry an L402 credential. Aperture's client
/// uses the first two, and bLIP-26 the third. grpc-gateway gives the last
/// two to a backend as metadata.
const metadata_names = [
  "macaroon", "grpc-metadata-macaroon", "token", "grpc-metadata-token",
  "grpc-metadata-authorization",
]

/// The key for the token's record. It is the SHA-256 of the whole
/// identifier. It is given only if the preimage matches the identifier.
/// Someone with a token that has not been paid for cannot cause a lookup.
/// Anyone can still make a new pair, so the caller needs a rate limit.
///
/// ## Examples
///
/// ```gleam
/// redeem.lookup_key(presented, sha256:, equal:)
/// // -> Ok(<<12, 34, ..>>)
/// ```
pub fn lookup_key(
  presented: Presented,
  sha256 sha256: Sha256,
  equal equal: Equal,
) -> Result(BitArray, LookupError) {
  // Exposed only to check the preimage and hash the identifier.
  let contents = stoa_secret.expose(presented.contents)
  use Nil <- result.try(
    check_preimage(contents, sha256, equal)
    |> result.map_error(fn(error) {
      case error {
        PreimageNotMatched -> WrongPreimage
        PreimageNotChecked -> CannotHash
      }
    }),
  )
  identifier.lookup_key(contents.identifier, sha256)
  |> result.replace_error(CannotHash)
}

/// Verifies a credential for one target, using the database's answer for
/// the key from `lookup_key`. ADR-002 lists the order of these checks, and
/// the reason for each one.
///
/// In production, the functions are `stoa_crypto.sha256`,
/// `stoa_crypto.hmac_sha256` and `stoa_crypto.constant_time_equal`. `now`
/// is in seconds since 1970, from a clock that the server trusts.
///
/// ## Examples
///
/// ```gleam
/// redeem.verify(
///   presented,
///   redeem.Found(record),
///   target:,
///   vocabulary:,
///   now:,
///   sha256:,
///   hmac:,
///   equal:,
/// )
/// // -> Error(WrongSignature)
/// ```
pub fn verify(
  presented: Presented,
  lookup: Lookup,
  target target: Target,
  vocabulary vocabulary: Vocabulary,
  now now: Int,
  sha256 sha256: Sha256,
  hmac hmac: Hmac,
  equal equal: Equal,
) -> Result(Verified, VerifyError) {
  // Exposed only for these checks. Each field in it keeps its own secret.
  let contents = stoa_secret.expose(presented.contents)
  use Nil <- result.try(
    check_preimage(contents, sha256, equal)
    |> result.map_error(fn(error) {
      case error {
        PreimageNotMatched -> PreimageMismatch
        PreimageNotChecked -> VerificationFailed
      }
    }),
  )
  use stored <- result.try(read_lookup(lookup))
  use <- bool.guard(
    !same_identifier(stored.identifier, contents.identifier, equal),
    Error(WrongRecord),
  )

  // The signature is checked before any caveat is read.
  use caveats <- result.try(read_caveats(
    contents.token,
    stored,
    vocabulary,
    hmac,
    equal,
  ))
  use caveat_expiry <- result.try(
    caveat.evaluate(caveats, target, contents.preimage, now, equal)
    |> result.map_error(CaveatRefused),
  )
  use Nil <- result.try(check_record(stored, target, now))

  use lookup_key <- result.try(
    identifier.lookup_key(stored.identifier, sha256)
    |> result.replace_error(VerificationFailed),
  )
  use target_hash <- result.map(
    hash_target(target, sha256) |> result.replace_error(VerificationFailed),
  )
  let expires_at =
    option.unwrap(caveat_expiry, stored.expires_at)
    |> int.min(stored.expires_at)

  // This is the only place that makes a `Verified` value.
  Verified(
    details: Details(
      lookup_key:,
      identifier: stored.identifier,
      price: stored.price,
      target:,
      target_hash:,
    ),
    uses: stored.uses,
    expires_at:,
  )
}

/// An attempt ID, if there are exactly 32 bytes. The server must draw them
/// at random for each request.
///
/// ## Examples
///
/// ```gleam
/// redeem.attempt_id(<<1, 2>>)
/// // -> Error(Nil)
/// ```
pub fn attempt_id(bytes: BitArray) -> Result(AttemptId, Nil) {
  case bytes {
    <<_:bytes-size(32)>> -> Ok(AttemptId(bytes))
    _ -> Error(Nil)
  }
}

/// Begins one use of a verified credential, with a new attempt ID that has
/// never been used. After a restart, use `resume` for an attempt that was
/// stored. The time is checked again, so
/// a `Verified` value that was kept cannot be used after it expires. A
/// pending use that was begun in time can finish later, because its outcome
/// may already be recorded.
///
/// ## Examples
///
/// ```gleam
/// redeem.begin(verified, attempt, now:)
/// // -> Ok(MustRecord(PendingUse(..)))
/// ```
pub fn begin(
  verified: Verified,
  attempt: AttemptId,
  now now: Int,
) -> Result(Begun, BeginError) {
  start(verified, attempt, NobodyCould, now)
}

/// Begins again with an attempt that was stored before a restart. Use this,
/// and never `begin`, for an attempt ID that might have been used before.
///
/// Another process could have recorded this attempt and released the
/// resource. So `RecordedEarlier` always gives `Repeated`, even after an
/// unknown answer. If the database says `RecordedNow`, nobody had recorded
/// it, and the resource can be released. With `begin`, an unknown answer
/// and then `RecordedEarlier` would release the resource again.
///
/// Under `UntilExpiry`, no use is recorded, so this is the same as `begin`.
/// Then only the service's own storage can show whether its work was done.
///
/// ## Examples
///
/// ```gleam
/// redeem.resume(verified, stored_attempt, now:)
/// // -> Ok(MustRecord(PendingUse(..)))
/// ```
pub fn resume(
  verified: Verified,
  attempt: AttemptId,
  now now: Int,
) -> Result(Begun, BeginError) {
  start(verified, attempt, AnotherCould, now)
}

/// Starts a use. `begin` and `resume` each say who could have recorded its
/// attempt already.
fn start(
  verified: Verified,
  attempt: AttemptId,
  earlier: Earlier,
  now: Int,
) -> Result(Begun, BeginError) {
  use <- bool.guard(now >= verified.expires_at, Error(ExpiredBeforeUse))
  let details = verified.details
  let pending = fn(max_uses) {
    PendingUse(details:, attempt:, max_uses:, earlier:)
  }

  // Only a policy with no limit can skip the database.
  case verified.uses {
    record.Unlimited -> Ok(Ready(Accepted(details)))
    record.Once -> Ok(MustRecord(pending(1)))
    record.Times(count) -> Ok(MustRecord(pending(count)))
  }
}

/// The request to record a pending use. It is always the same for one
/// pending use, so it is safe to repeat.
///
/// ## Examples
///
/// ```gleam
/// redeem.use_request(pending)
/// // -> RecordUse(lookup_key: .., attempt: .., ..)
/// ```
pub fn use_request(pending: PendingUse) -> RecordUse {
  RecordUse(
    lookup_key: pending.details.lookup_key,
    attempt: pending.attempt.bytes,
    target_hash: pending.details.target_hash,
    max_uses: pending.max_uses,
  )
}

/// Uses the database's answer to decide what happens to a pending use. If
/// the answer is for another request, the pending use does not change. The
/// caller can wait for the right answer, or ask again.
///
/// `RecordedEarlier` means that this pending use was recorded only if it
/// came from `begin` and an earlier answer about it was unknown. The
/// resource can then be released. In every other case, another process
/// could have recorded and released it. Only its stored result can be
/// returned.
///
/// ## Examples
///
/// ```gleam
/// redeem.resolve(pending, answer)
/// // -> Ok(StillPending(PendingUse(..)))
/// ```
pub fn resolve(
  pending: PendingUse,
  answer: UseAnswer,
) -> Result(Resolution, AnswerError) {
  // These two values are not secret. The caller gave them to its database.
  use <- bool.guard(
    answer.lookup_key != pending.details.lookup_key
      || answer.attempt != pending.attempt.bytes,
    Error(DifferentUse),
  )

  Ok(case answer.outcome, pending.earlier {
    // Apart from `start`, this is the only place that makes an `Accepted`.
    RecordedNow, _ | RecordedEarlier, OnlyThisCould ->
      UseAccepted(Accepted(pending.details))
    RecordedEarlier, NobodyCould | RecordedEarlier, AnotherCould ->
      UseRepeated(Repeated(pending.details))
    AllUsesTaken, _ -> UseRefused(NoUsesLeft)
    TokenRemoved, _ -> UseRefused(Removed)
    AttemptConflict, _ -> UseRefused(ConflictingAttempt)
    OutcomeUnknown, NobodyCould | OutcomeUnknown, OnlyThisCould ->
      StillPending(PendingUse(..pending, earlier: OnlyThisCould))
    OutcomeUnknown, AnotherCould -> StillPending(pending)
  })
}

/// Everything that an accepted use was checked for. Release only the
/// resource in this target.
///
/// ## Examples
///
/// ```gleam
/// access.target_resource(redeem.target(accepted))
/// // -> Resource("POST:/reports")
/// ```
pub fn target(accepted: Accepted) -> Target {
  accepted.details.target
}

/// The target of a repeated use. Use it only to find its stored result.
///
/// ## Examples
///
/// ```gleam
/// redeem.repeated_target(repeated)
/// // -> Target(..)
/// ```
pub fn repeated_target(repeated: Repeated) -> Target {
  repeated.details.target
}

/// The verified token ID of an accepted use. It identifies the token, and
/// not a person: anyone with the token and its preimage can use it.
///
/// ## Examples
///
/// ```gleam
/// redeem.token_id(accepted)
/// // -> TokenId(..)
/// ```
pub fn token_id(accepted: Accepted) -> TokenId {
  identifier.id(accepted.details.identifier)
}

/// The payment hash of an accepted use. The preimage matched it.
///
/// ## Examples
///
/// ```gleam
/// payment_hash.to_bytes(redeem.payment_hash(accepted))
/// // -> <<12, 34, ..>>
/// ```
pub fn payment_hash(accepted: Accepted) -> PaymentHash {
  identifier.payment_hash(accepted.details.identifier)
}

/// The exact price that the token was sold for. Its invoice had the same
/// amount.
///
/// ## Examples
///
/// ```gleam
/// msat.to_int(redeem.price(accepted))
/// // -> 1000
/// ```
pub fn price(accepted: Accepted) -> Msat {
  accepted.details.price
}

/// Whether a header field has one of these names, which are in lower case.
/// A longer name than any of them is not changed to lower case, so each
/// name takes a bounded amount of work.
fn has_name(field: #(String, String), names: List(String)) -> Bool {
  string.byte_size(field.0) <= 32
  && list.contains(names, string.lowercase(field.0))
}

/// Reads one `Authorization` value. The size is checked first.
fn parse_value(
  value: String,
  legacy: LegacyScheme,
) -> Result(Presented, ParseError) {
  use <- bool.guard(
    string.byte_size(value) > limits.max_credential_bytes,
    Error(CredentialTooLarge),
  )
  let #(scheme, rest) =
    string.split_once(value, " ") |> result.unwrap(#(value, ""))

  use Nil <- result.try(check_scheme(scheme, legacy))
  use #(token, digits) <- result.try(
    string.split_once(skip_spaces(rest), ":")
    |> result.replace_error(MalformedCredential),
  )
  use <- bool.guard(string.contains(token, ","), Error(UnsupportedTokens))
  use preimage <- result.try(
    preimage.from_hex(digits) |> result.replace_error(InvalidPreimage),
  )
  use token <- result.try(
    macaroon.decode_base64(token, macaroon.Standard)
    |> result.map_error(InvalidToken),
  )

  // Nothing has checked this identifier. It is used only to find the record
  // and to check the preimage, and `verify` checks it again.
  use identifier <- result.map(
    identifier.decode(macaroon.claimed_identifier(token))
    |> result.map_error(fn(error) {
      case error {
        identifier.UnknownVersion -> UnknownIdentifier
        identifier.Malformed -> MalformedIdentifier
      }
    }),
  )
  Presented(stoa_secret.new(Contents(token:, identifier:, preimage:)))
}

/// Checks a scheme, whose name can be in any case.
fn check_scheme(
  scheme: String,
  legacy: LegacyScheme,
) -> Result(Nil, ParseError) {
  case string.lowercase(scheme), legacy {
    "l402", _ | "lsat", l402.AcceptLsat -> Ok(Nil)
    "lsat", l402.RefuseLsat -> Error(LsatNotAccepted)
    _, _ -> Error(OtherScheme)
  }
}

/// Skips every space at the start. RFC 9110 allows more than one after a
/// scheme.
fn skip_spaces(text: String) -> String {
  case text {
    " " <> rest -> skip_spaces(rest)
    _ -> text
  }
}

/// The result of comparing a preimage with a claimed identifier.
type PreimageProblem {
  PreimageNotMatched

  PreimageNotChecked
}

/// Checks the preimage against the payment hash in the identifier, which is
/// not verified yet. `verify` also checks that the record has the same
/// identifier.
fn check_preimage(
  contents: Contents,
  sha256: Sha256,
  equal: Equal,
) -> Result(Nil, PreimageProblem) {
  let hash = identifier.payment_hash(contents.identifier)
  preimage.check(contents.preimage, hash, sha256:, equal:)
  |> result.map_error(fn(error) {
    case error {
      preimage.DoesNotMatch | preimage.WrongLength -> PreimageNotMatched
      preimage.HashFailed -> PreimageNotChecked
    }
  })
}

/// Reads the record, or gives the reason that there is none. Each answer
/// from the database has its own result.
fn read_lookup(lookup: Lookup) -> Result(Record, VerifyError) {
  case lookup {
    Found(stored) -> record.read(stored) |> result.replace_error(InvalidRecord)
    NotFound -> Error(UnknownToken)
    LookupUnknown -> Error(LookupUnavailable)
  }
}

/// Compares whole identifiers. They are not secret. Comparing them in
/// constant time means that it does not matter how the caller found the
/// record.
fn same_identifier(a: Identifier, b: Identifier, equal: Equal) -> Bool {
  equal(
    stoa_secret.new(identifier.encode(a)),
    stoa_secret.new(identifier.encode(b)),
  )
}

/// Checks the whole HMAC chain, and then reads every caveat.
///
/// `macaroon.verify` judges one caveat at a time. A caveat about another
/// service depends on the service list, and each repeated caveat depends
/// on the one before it. So `judge` says yes here, and `caveat.evaluate`
/// must check every caveat in the result. Only `verify` can see that
/// result.
fn read_caveats(
  token: Macaroon,
  stored: Record,
  vocabulary: Vocabulary,
  hmac: Hmac,
  equal: Equal,
) -> Result(List(caveat.Caveat), VerifyError) {
  use verified <- result.map(
    macaroon.verify(
      token,
      stored.root_key,
      hmac:,
      equal:,
      read: caveat.read(_, vocabulary),
      judge: fn(_) { macaroon.Satisfied },
    )
    |> result.map_error(fn(error) {
      case error {
        macaroon.HmacFailed -> VerificationFailed
        macaroon.InvalidSignature -> WrongSignature
        macaroon.UnknownCaveat(position:) -> UnknownCaveat(position:)

        // `judge` never says no, so this does not happen. It still refuses
        // the token, in case that changes.
        macaroon.CaveatNotSatisfied(position:) -> UnknownCaveat(position:)
      }
    }),
  )
  macaroon.caveats(verified)
}

/// Checks what was sold against the target. A service appears only once in
/// a record. The token's own service list was already checked.
fn check_record(
  stored: Record,
  target: Target,
  now: Int,
) -> Result(Nil, VerifyError) {
  use grant <- result.try(
    list.find(stored.grants, fn(grant) {
      grant.service == access.target_service(target)
      && grant.tier == access.target_tier(target)
    })
    |> result.replace_error(ServiceNotSold),
  )
  use <- bool.guard(
    grant.resource != access.target_resource(target),
    Error(WrongResource),
  )
  use <- bool.guard(
    msat.compare(stored.price, access.minimum_price(target)) == order.Lt,
    Error(PriceTooLow),
  )
  use <- bool.guard(now >= stored.expires_at, Error(Expired))
  Ok(Nil)
}

/// The SHA-256 of everything in the target that says what is released. If
/// an attempt ID is ever used for another target, the database can see it.
/// The price and the constraints do not say what is released, so they are
/// not part of this. Otherwise, a price that changed before a restart would
/// make the same attempt look like a conflict.
fn hash_target(target: Target, sha256: Sha256) -> Result(BitArray, Nil) {
  let field = fn(text) { stored.field(bit_array.from_string(text)) }
  let service = access.service_name(access.target_service(target))
  let capability = access.capability_name(access.target_capability(target))
  let resource = access.resource_name(access.target_resource(target))

  use digest <- result.try(
    sha256(<<
      { field("stoa l402 target 0") }:bits,
      { field(service) }:bits,
      { access.tier_number(access.target_tier(target)) }:size(8),
      { field(capability) }:bits,
      { field(resource) }:bits,
    >>),
  )

  // A broken function must not give two targets the same hash.
  case bit_array.bit_size(digest) {
    256 -> Ok(digest)
    _ -> Error(Nil)
  }
}
