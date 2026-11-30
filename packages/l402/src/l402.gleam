//// L402 over HTTP, as bLIP-26 describes it at commit `697ae35`. ADR-002 has
//// the decisions behind this package, and where it is stricter.
////
//// A client reads a challenge with `l402/challenge`, and checks it against
//// its invoice. Once the invoice is paid, `l402/credential` makes the
//// credential to send. A server makes a token and its challenge with
//// `l402/issue`. `l402/redeem` checks a credential, and then accepts a use
//// of it.
////
//// Nothing here pays, or reads a clock, a database or a network. This
//// module has the types that both sides share.

import stoa_secret.{type Secret}

/// The SHA-256 of some data. In production, `stoa_crypto.sha256`.
pub type Sha256 =
  fn(BitArray) -> Result(BitArray, Nil)

/// Whether two secrets are equal, found in constant time. In production,
/// `stoa_crypto.constant_time_equal`.
pub type Equal =
  fn(Secret(BitArray), Secret(BitArray)) -> Bool

/// Whether to read the scheme's older name. There is no default.
pub type LegacyScheme {
  /// Read `LSAT` as well as `L402`.
  AcceptLsat

  /// Read only `L402`.
  RefuseLsat
}
