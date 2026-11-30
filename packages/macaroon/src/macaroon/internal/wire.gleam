//// The two binary formats that L402 macaroons use.
////
//// Aperture makes version 2 macaroons, and both Aperture and lnget also
//// read version 1. Neither sends or reads the JSON formats, so Stoa does
//// not read those.
////
//// **Each format is read in exactly one form.** Whatever `decode` accepts,
//// `encode` gives back byte for byte. So it refuses bytes after the end, a
//// length that is longer than it needs to be, and an empty optional field.
//// macaroon.v2 accepts all three. It also reads a caveat with an empty
//// verification id as a first-party caveat, and this reader refuses that.
////
//// Third-party caveats are refused. To check one, a server needs a second
//// macaroon and decryption. L402 uses neither, and Aperture refuses them
//// too, because it passes no discharge macaroons to its check.
////
//// ## Version 1
////
//// Each field is a packet: four lower-case hexadecimal digits for its
//// whole length, a name, a space, the data and a newline. The packets are
//// `location`, `identifier`, any number of `cid`, and `signature`.
////
//// ## Version 2
////
//// A byte `2`, then fields. Each is a type, a length and its data, and a
//// zero byte ends a section. The sections are the header (an optional
//// location, type 1, and the identifier, type 2), one for each caveat (its
//// text, type 2), and an empty one that ends the list. The signature (type
//// 6) comes last. Each length has seven bits in a byte, lowest first. The
//// high bit means that another byte follows.

import gleam/bit_array
import gleam/bool
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import macaroon/error.{
  type DecodeError, FieldTooLarge, Malformed, ThirdPartyCaveat, TooLarge,
  TooManyCaveats, TrailingBytes, UnknownFormat, WrongSignatureLength,
}
import macaroon/limits

/// Which format a macaroon uses. Adding a caveat does not change it.
pub type Format {
  /// The text packets of libmacaroons.
  Version1

  /// The shorter binary format that Aperture uses.
  Version2
}

/// Everything in an encoded macaroon. It holds its signature, so it must
/// not be printed, and `macaroon` always keeps it inside a secret.
pub type Contents {
  Contents(
    format: Format,
    /// A hint that is not signed. Empty means that there is none.
    location: BitArray,
    identifier: BitArray,
    /// The first-party caveats, in order.
    caveats: List(BitArray),
    /// The signature, which is 32 bytes.
    signature: BitArray,
  )
}

/// Reads a macaroon in either format.
///
/// ## Examples
///
/// ```gleam
/// wire.decode(<<3>>)
/// // -> Error(UnknownFormat)
/// ```
pub fn decode(bytes: BitArray) -> Result(Contents, DecodeError) {
  use <- bool.guard(
    bit_array.byte_size(bytes) > limits.max_bytes,
    Error(TooLarge),
  )

  // A version 1 macaroon starts with a hexadecimal digit, which is never 2
  // as a byte, so the first byte says which format this is.
  case bytes {
    <<2, rest:bytes>> -> decode_v2(rest)
    <<digit, _:bytes>> if digit >= 0x30 && digit <= 0x39 -> decode_v1(bytes)
    <<digit, _:bytes>> if digit >= 0x61 && digit <= 0x66 -> decode_v1(bytes)
    _ -> Error(UnknownFormat)
  }
}

/// Writes a macaroon in its own format. The result is the authority that
/// the macaroon gives, so it must be treated as secret.
///
/// ## Examples
///
/// ```gleam
/// wire.encode(contents)
/// // -> <<2, 1, 4, "lsat":utf8, 2, 66, ..>>
/// ```
pub fn encode(contents: Contents) -> BitArray {
  // Each format has its own layout for the same fields.
  case contents.format {
    Version1 ->
      [
        packet("location", contents.location),
        packet("identifier", contents.identifier),
        bit_array.concat(list.map(contents.caveats, packet("cid", _))),
        packet("signature", contents.signature),
      ]
      |> bit_array.concat

    Version2 -> {
      // An empty location is left out, because an empty field is refused
      // when it is read.
      let location = case contents.location {
        <<>> -> <<>>
        location -> field(1, location)
      }

      let caveats =
        contents.caveats
        |> list.map(fn(caveat) { <<{ field(2, caveat) }:bits, 0>> })
        |> bit_array.concat
      <<
        2,
        location:bits,
        { field(2, contents.identifier) }:bits,
        0,
        caveats:bits,
        0,
        { field(6, contents.signature) }:bits,
      >>
    }
  }
}

// --- version 1 ----------------------------------------------------------------

/// Reads a version 1 macaroon: the location, the identifier, the caveats
/// and the signature, in that order.
fn decode_v1(bytes: BitArray) -> Result(Contents, DecodeError) {
  use #(body, rest) <- result.try(read_packet(bytes))
  use location <- result.try(named(body, <<"location ":utf8>>))
  use #(body, rest) <- result.try(read_packet(rest))
  use identifier <- result.try(named(body, <<"identifier ":utf8>>))
  use #(caveats, signature) <- result.map(read_caveats_v1(rest, [], 0))

  Contents(format: Version1, location:, identifier:, caveats:, signature:)
}

/// Reads caveats until the signature, which must be the last packet. The
/// count is checked before each caveat is kept.
fn read_caveats_v1(
  bytes: BitArray,
  caveats: List(BitArray),
  count: Int,
) -> Result(#(List(BitArray), BitArray), DecodeError) {
  use #(body, rest) <- result.try(read_packet(bytes))

  // `vid` and `cl` appear only in a third-party caveat.
  case body {
    <<"cid ":utf8, caveat:bytes>> -> {
      use <- bool.guard(count >= limits.max_caveats, Error(TooManyCaveats))
      use caveat <- result.try(bounded(caveat))
      read_caveats_v1(rest, [caveat, ..caveats], count + 1)
    }
    <<"vid ":utf8, _:bytes>> | <<"cl ":utf8, _:bytes>> ->
      Error(ThirdPartyCaveat)
    <<"signature ":utf8, signature:bytes>> -> finish(caveats, signature, rest)
    _ -> Error(Malformed)
  }
}

/// Splits one packet from the rest. The length includes its own four
/// digits. The name, the space and the data are returned without the
/// newline.
fn read_packet(bytes: BitArray) -> Result(#(BitArray, BitArray), DecodeError) {
  // The length comes first, so it is read before any of the data.
  case bytes {
    <<a, b, c, d, rest:bytes>> -> {
      use length <- result.try(
        list.try_fold([a, b, c, d], 0, fn(total, digit) {
          result.map(hex_digit(digit), fn(value) { total * 16 + value })
        }),
      )

      // Take away the four digits and the newline.
      let size = length - 5

      // All of the data must be there, with the newline after it.
      case rest {
        <<body:bytes-size(size), 0x0a, rest:bytes>> if size > 0 ->
          Ok(#(body, rest))
        _ -> Error(Malformed)
      }
    }
    _ -> Error(Malformed)
  }
}

/// A lower-case hexadecimal digit. An upper-case one would give one packet
/// two forms, and macaroon.v2 refuses it too.
fn hex_digit(byte: Int) -> Result(Int, DecodeError) {
  case byte {
    _ if byte >= 0x30 && byte <= 0x39 -> Ok(byte - 0x30)
    _ if byte >= 0x61 && byte <= 0x66 -> Ok(byte - 0x61 + 10)
    _ -> Error(Malformed)
  }
}

/// The data of a packet that must have this name.
fn named(body: BitArray, name: BitArray) -> Result(BitArray, DecodeError) {
  let size = bit_array.byte_size(name)

  // The name and the space after it must be exactly these bytes.
  case body {
    <<start:bytes-size(size), data:bytes>> if start == name -> bounded(data)
    _ -> Error(Malformed)
  }
}

/// One version 1 packet. The limits keep its length far below the format's
/// own limit of 65535.
fn packet(name: String, data: BitArray) -> BitArray {
  let length = string.byte_size(name) + bit_array.byte_size(data) + 6
  let digits =
    int.to_base16(length)
    |> string.lowercase
    |> string.pad_start(4, "0")
  <<digits:utf8, name:utf8, " ":utf8, data:bits, "\n":utf8>>
}

// --- version 2 ----------------------------------------------------------------

/// Reads everything after the version byte.
fn decode_v2(bytes: BitArray) -> Result(Contents, DecodeError) {
  // An empty location would give the same macaroon a second form.
  use #(location, rest) <- result.try(case bytes {
    <<1, rest:bytes>> ->
      case read_field(rest) {
        Ok(#(<<>>, _)) -> Error(Malformed)
        other -> other
      }
    _ -> Ok(#(<<>>, bytes))
  })

  // Every macaroon has an identifier.
  use #(identifier, rest) <- result.try(case rest {
    <<2, rest:bytes>> -> read_field(rest)
    _ -> Error(Malformed)
  })

  // Nothing else can be in the header.
  use rest <- result.try(case rest {
    <<0, rest:bytes>> -> Ok(rest)
    _ -> Error(Malformed)
  })

  use #(caveats, signature) <- result.map(read_caveats_v2(rest, [], 0))

  Contents(format: Version2, location:, identifier:, caveats:, signature:)
}

/// Reads one section for each caveat, then the empty section and the
/// signature. The count is checked before each caveat is kept.
fn read_caveats_v2(
  bytes: BitArray,
  caveats: List(BitArray),
  count: Int,
) -> Result(#(List(BitArray), BitArray), DecodeError) {
  // The first byte says what comes next: the signature, or a caveat.
  case bytes {
    <<0, 6, rest:bytes>> -> {
      use #(signature, rest) <- result.try(read_field(rest))
      finish(caveats, signature, rest)
    }

    // Only a third-party caveat has a location.
    <<1, _:bytes>> -> Error(ThirdPartyCaveat)
    <<2, rest:bytes>> -> {
      use <- bool.guard(count >= limits.max_caveats, Error(TooManyCaveats))
      use #(caveat, rest) <- result.try(read_field(rest))

      // A verification id (type 4) makes this a third-party caveat, even if
      // it is empty.
      case rest {
        <<0, rest:bytes>> ->
          read_caveats_v2(rest, [caveat, ..caveats], count + 1)
        <<4, _:bytes>> -> Error(ThirdPartyCaveat)
        _ -> Error(Malformed)
      }
    }
    _ -> Error(Malformed)
  }
}

/// A field's length and data. A length has at most two bytes, because
/// `limits.max_field_bytes` needs no more. A second byte of zero adds
/// nothing, so the length would have two forms.
fn read_field(bytes: BitArray) -> Result(#(BitArray, BitArray), DecodeError) {
  // The rows are for one byte, a useless second byte, two bytes, and three
  // or more.
  use #(length, rest) <- result.try(case bytes {
    <<0:size(1), length:size(7), rest:bytes>> -> Ok(#(length, rest))
    <<1:size(1), _:size(7), 0, _:bytes>> -> Error(Malformed)
    <<1:size(1), low:size(7), 0:size(1), high:size(7), rest:bytes>> ->
      Ok(#(high * 128 + low, rest))
    <<1:size(1), _:size(7), 1:size(1), _:size(7), _:bytes>> ->
      Error(FieldTooLarge)
    _ -> Error(Malformed)
  })

  use <- bool.guard(length > limits.max_field_bytes, Error(FieldTooLarge))

  // All of the data must be there.
  case rest {
    <<data:bytes-size(length), rest:bytes>> -> Ok(#(data, rest))
    _ -> Error(Malformed)
  }
}

/// One version 2 field. The limits keep its length within two bytes.
fn field(kind: Int, data: BitArray) -> BitArray {
  let length = bit_array.byte_size(data)

  // The low seven bits come first.
  let encoded = case length < 128 {
    True -> <<length>>
    False -> <<{ length % 128 + 128 }, { length / 128 }>>
  }

  <<kind, encoded:bits, data:bits>>
}

// --- both formats ---------------------------------------------------------------

/// Checks the signature's length and that nothing comes after it.
fn finish(
  reversed: List(BitArray),
  signature: BitArray,
  rest: BitArray,
) -> Result(#(List(BitArray), BitArray), DecodeError) {
  case signature, rest {
    <<_:bytes-size(32)>>, <<>> -> Ok(#(list.reverse(reversed), signature))
    <<_:bytes-size(32)>>, _ -> Error(TrailingBytes)
    _, _ -> Error(WrongSignatureLength)
  }
}

/// A field's data, if it is not too long.
fn bounded(data: BitArray) -> Result(BitArray, DecodeError) {
  case bit_array.byte_size(data) > limits.max_field_bytes {
    True -> Error(FieldTooLarge)
    False -> Ok(data)
  }
}
