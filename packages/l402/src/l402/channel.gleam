//// The caller's statement that a channel is protected.
////
//// Whoever reads an L402 token and preimage can use them. This package
//// makes no connection and cannot see one, so it cannot check that one is
//// protected. Instead, a caller must say so, and the types need that
//// statement. A challenge or credential cannot be read or written without a
//// channel, and an unprotected channel has no value here. Only TLS can be
//// stated. ADR-002 says that any other channel, such as an onion service,
//// needs a record of its own.
////
//// A client's channel also has an origin. The client must give the origin
//// of the server that answered, after any redirects. The origin stays with
//// the challenge and its credential, and the credential can be written
//// only for the same origin.

import gleam/bool
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import l402/internal/text
import l402/limits

/// How the caller's connection is protected.
pub type Protection {
  /// TLS on every part of the connection. A client has also checked the
  /// server's certificate for the origin's host.
  VerifiedTls

  /// Anything else. Neither kind of channel can be made from this.
  NotProtected
}

/// The host and port of an HTTPS server. Its one form can be compared
/// exactly.
pub opaque type Origin {
  Origin(host: String, port: Int)
}

/// A client's protected connection to one origin.
pub opaque type ClientChannel {
  ClientChannel(origin: Origin)
}

/// A server's protected connection from a client. A server does not need
/// to know the client's origin to check a credential.
pub opaque type ServerChannel {
  ServerChannel
}

/// Why a host and port are not an origin.
pub type OriginError {
  /// The host is empty, too long, or not in its one form. It must be a DNS
  /// name in lower case, or an IPv4 address in dotted decimal. A name with
  /// other characters must be in its ASCII form.
  InvalidHost

  /// The port is not between 1 and 65,535.
  InvalidPort
}

/// Why a channel cannot be used.
pub type ChannelError {
  /// The caller said that it is not protected.
  ChannelNotProtected
}

/// The origin of an HTTPS server. Give the port even if it is 443, the
/// default, so that one origin cannot have two forms.
///
/// ## Examples
///
/// ```gleam
/// channel.origin("api.example.com", 443)
/// // -> Ok(Origin(..))
/// ```
///
/// ```gleam
/// channel.origin("API.example.com", 443)
/// // -> Error(InvalidHost)
/// ```
pub fn origin(host: String, port: Int) -> Result(Origin, OriginError) {
  use <- bool.guard(port < 1 || port > 65_535, Error(InvalidPort))
  use <- bool.guard(
    string.byte_size(host) > limits.max_host_bytes,
    Error(InvalidHost),
  )

  // The host is never changed to its one form. It must already be in it.
  case is_host(string.split(host, ".")) {
    True -> Ok(Origin(host:, port:))
    False -> Error(InvalidHost)
  }
}

/// The host in an origin.
///
/// ## Examples
///
/// ```gleam
/// channel.host(origin)
/// // -> "api.example.com"
/// ```
pub fn host(origin: Origin) -> String {
  origin.host
}

/// The port in an origin.
///
/// ## Examples
///
/// ```gleam
/// channel.port(origin)
/// // -> 443
/// ```
pub fn port(origin: Origin) -> Int {
  origin.port
}

/// A client's channel to the origin that sent the response it is reading,
/// or will receive the request it is writing. After a redirect, that is the
/// new server's origin, and not the first one.
///
/// ## Examples
///
/// ```gleam
/// channel.to_server(origin, channel.NotProtected)
/// // -> Error(ChannelNotProtected)
/// ```
pub fn to_server(
  origin: Origin,
  protection: Protection,
) -> Result(ClientChannel, ChannelError) {
  case protection {
    VerifiedTls -> Ok(ClientChannel(origin))
    NotProtected -> Error(ChannelNotProtected)
  }
}

/// The server's channel from a client. If a proxy ends the client's TLS
/// connection, the caller's statement also covers the part from the proxy
/// to this server.
///
/// ## Examples
///
/// ```gleam
/// channel.from_client(channel.VerifiedTls)
/// // -> Ok(ServerChannel)
/// ```
pub fn from_client(
  protection: Protection,
) -> Result(ServerChannel, ChannelError) {
  case protection {
    VerifiedTls -> Ok(ServerChannel)
    NotProtected -> Error(ChannelNotProtected)
  }
}

/// The origin of a client's channel.
///
/// ## Examples
///
/// ```gleam
/// channel.server_origin(channel)
/// // -> Origin(..)
/// ```
pub fn server_origin(channel: ClientChannel) -> Origin {
  channel.origin
}

/// Whether a host's labels make a DNS name or an IPv4 address. URL parsers
/// read a name whose last label is a number as an IPv4 address, even in an
/// unusual form such as `127.1`. Only the usual form is allowed, so two
/// texts cannot name the same address.
fn is_host(labels: List(String)) -> Bool {
  use <- bool.guard(!list.all(labels, is_label), False)

  // Only the last label decides whether this is an address or a name.
  case list.last(labels) {
    Error(Nil) -> False
    Ok(last) ->
      case looks_numeric(last) {
        True -> is_ipv4(labels)
        False -> True
      }
  }
}

/// Whether a URL parser would read this last label as part of an IPv4
/// address: it is all digits, or starts with `0x`.
fn looks_numeric(label: String) -> Bool {
  string.starts_with(label, "0x") || text.every_byte(label, text.is_digit)
}

/// Four decimal numbers up to 255, with no leading zeros.
fn is_ipv4(labels: List(String)) -> Bool {
  case labels {
    [_, _, _, _] -> list.try_map(labels, text.decimal(_, 255)) |> result.is_ok
    _ -> False
  }
}

/// Whether a label has between 1 and 63 lower-case letters, digits or
/// hyphens, and no hyphen at either end.
fn is_label(label: String) -> Bool {
  let size = string.byte_size(label)
  size >= 1
  && size <= 63
  && !string.starts_with(label, "-")
  && !string.ends_with(label, "-")
  && text.every_byte(label, fn(byte) {
    text.is_digit(byte) || text.is_lower(byte) || byte == 0x2d
  })
}

/// The bytes of an origin for storage. Only this package can read them.
@internal
pub fn to_text(origin: Origin) -> String {
  origin.host <> ":" <> int.to_string(origin.port)
}

/// Reads an origin that `to_text` wrote, with the same checks as `origin`.
@internal
pub fn from_text(stored: String) -> Result(Origin, Nil) {
  use #(host, port) <- result.try(string.split_once(stored, ":"))
  use port <- result.try(text.decimal(port, 65_535))
  origin(host, port) |> result.replace_error(Nil)
}
