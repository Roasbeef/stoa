//// The client's side of a credential: the token from a challenge, and the
//// preimage that pays for it.
////
//// A `Credential` is made from one checked challenge and a 32-byte preimage
//// whose SHA-256 is that invoice's payment hash. It has that challenge's
//// exact token, origin and scheme. Its header can be written only for a
//// protected channel to the same origin, so a credential that was stored or
//// redirected cannot be sent somewhere else through this package.
////
//// **This is not proof that a spending policy allowed the payment.** The
//// `Paid` type that shows that will be in `stoa`, and `stoa` must give this
//// package its preimage only after that check. Until then, anyone who has
//// the preimage can call `create`. Two challenges for one invoice can use
//// the same preimage. `challenge.fingerprint` lets `stoa` reserve exactly
//// one.

import bolt11
import gleam/result
import l402.{type Equal, type Sha256}
import l402/challenge.{type CheckedChallenge}
import l402/channel.{type ClientChannel, type Origin}
import l402/preimage.{type Preimage, type PreimageError}
import stoa_secret.{type Secret}

/// A credential for one challenge and its origin. It prints without the
/// token or preimage.
pub opaque type Credential {
  Credential(
    origin: Origin,
    scheme: challenge.Scheme,
    token: Secret(String),
    preimage: Preimage,
  )
}

/// Why a header cannot be written.
pub type HeaderError {
  /// The channel is to another origin, as after a redirect. Do not send the
  /// credential there.
  WrongOrigin
}

/// Makes the credential for a challenge, if the preimage is the one for its
/// invoice. `stoa` must call this only for its own paid challenge.
///
/// ## Examples
///
/// ```gleam
/// credential.create(checked, preimage, sha256:, equal:)
/// // -> Error(DoesNotMatch)
/// ```
pub fn create(
  checked: CheckedChallenge,
  preimage: Preimage,
  sha256 sha256: Sha256,
  equal equal: Equal,
) -> Result(Credential, PreimageError) {
  let hash = bolt11.payment_hash(challenge.invoice(checked))
  use Nil <- result.map(preimage.check(preimage, hash, sha256:, equal:))
  let #(origin, scheme, token) = challenge.for_credential(checked)
  Credential(origin:, scheme:, token:, preimage:)
}

/// The origin that the credential can be sent to.
///
/// ## Examples
///
/// ```gleam
/// channel.host(credential.origin(credential))
/// // -> "api.example.com"
/// ```
pub fn origin(credential: Credential) -> Origin {
  credential.origin
}

/// The whole value of an `Authorization` header, for the credential's own
/// origin. Send it only as that header, and only through this channel. The
/// HTTP client must remove it before it follows a redirect to another
/// origin, and must never log it or put it in a URL.
///
/// The scheme, one space and the hex in lower case are what Aperture
/// v0.4.0 accepts, and the token is exactly as it arrived.
///
/// ## Examples
///
/// ```gleam
/// credential.header(credential, channel)
/// // -> Error(WrongOrigin)
/// ```
pub fn header(
  credential: Credential,
  destination: ClientChannel,
) -> Result(Secret(String), HeaderError) {
  // A redirect or a mistake in storage can change the destination.
  case channel.server_origin(destination) == credential.origin {
    False -> Error(WrongOrigin)
    True -> {
      // `LSAT` is used only if the server did not offer `L402`.
      let scheme = case credential.scheme {
        challenge.L402 -> "L402 "
        challenge.Lsat -> "LSAT "
      }

      // Both are exposed to write the header, which is then secret.
      let token = stoa_secret.expose(credential.token)
      let digits = stoa_secret.expose(preimage.to_hex(credential.preimage))
      Ok(stoa_secret.new(scheme <> token <> ":" <> digits))
    }
  }
}
