//// Shared helpers for the tests: the vector file, and a separate model of
//// the HMAC chain and the two formats.

import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/list
import gleam/string
import macaroon.{type Macaroon, type RootKey}
import simplifile
import stoa_crypto
import stoa_secret

/// One macaroon that macaroon.v2 made.
pub type Vector {
  Vector(
    name: String,
    version: Int,
    key: BitArray,
    location: String,
    identifier: BitArray,
    caveats: List(BitArray),
    steps: List(BitArray),
    binary: BitArray,
    base64: String,
    base64_url: String,
    third_party: Bool,
  )
}

pub fn vectors() -> List(Vector) {
  let one = {
    use name <- decode.field("name", decode.string)
    use version <- decode.field("version", decode.int)
    use key <- decode.field("root_key", hex())
    use location <- decode.field("location", decode.string)
    use identifier <- decode.field("identifier", hex())
    use caveats <- decode.field("caveats", decode.list(hex()))
    use steps <- decode.field("steps", decode.list(hex()))
    use binary <- decode.field("binary", hex())
    use base64 <- decode.field("base64", decode.string)
    use base64_url <- decode.field("base64_url", decode.string)
    use third_party <- decode.field("third_party", decode.bool)
    decode.success(Vector(
      name:,
      version:,
      key:,
      location:,
      identifier:,
      caveats:,
      steps:,
      binary:,
      base64:,
      base64_url:,
      third_party:,
    ))
  }
  let path = "test/vectors/macaroons.json"
  let assert Ok(text) = simplifile.read(path) as path
  let assert Ok(all) = json.parse(text, decode.list(one)) as path
  all
}

/// The vector with this name.
pub fn vector(name: String) -> Vector {
  let assert Ok(found) = list.find(vectors(), fn(v) { v.name == name }) as name
  found
}

fn hex() -> decode.Decoder(BitArray) {
  use text <- decode.then(decode.string)
  case bit_array.base16_decode(text) {
    Ok(bytes) -> decode.success(bytes)
    Error(Nil) -> decode.failure(<<>>, "hexadecimal")
  }
}

/// A key of 32 bytes that the tests use when its value does not matter.
pub const key_bytes: BitArray = <<"the root key of the tests is 32B":utf8>>

pub fn key(bytes: BitArray) -> RootKey {
  let assert Ok(key) = macaroon.root_key(stoa_secret.new(bytes))
  key
}

/// Verifies with the production functions. Each caveat is read as its own
/// bytes and is satisfied.
pub fn accept_all(
  token: Macaroon,
  key_bytes: BitArray,
) -> Result(List(BitArray), macaroon.VerifyError) {
  case
    macaroon.verify(
      token,
      key(key_bytes),
      hmac: stoa_crypto.hmac_sha256,
      equal: stoa_crypto.constant_time_equal,
      read: Ok,
      judge: fn(_) { macaroon.Satisfied },
    )
  {
    Ok(verified) -> Ok(macaroon.caveats(verified))
    Error(error) -> Error(error)
  }
}

/// Makes a macaroon with these caveats, through the public functions.
pub fn mint(identifier: BitArray, caveats: List(BitArray)) -> Macaroon {
  let assert Ok(token) =
    macaroon.mint(
      key(key_bytes),
      identifier,
      location: "lsat",
      hmac: stoa_crypto.hmac_sha256,
    )
  let assert Ok(token) =
    list.try_fold(caveats, token, fn(token, caveat) {
      macaroon.add_caveat(token, caveat, hmac: stoa_crypto.hmac_sha256)
    })
  token
}

/// A model of the chain. It uses only the hash, so it shares no code with
/// the library: the HMAC is built here from RFC 2104.
pub fn model_signature(
  key: BitArray,
  identifier: BitArray,
  caveats: List(BitArray),
) -> BitArray {
  let start = model_hmac(<<"macaroons-key-generator":utf8>>, key)
  list.fold([identifier, ..caveats], start, model_hmac)
}

/// HMAC-SHA256 from its definition. A key longer than 64 bytes is hashed
/// first, and then the key is padded with zeros to 64.
pub fn model_hmac(key: BitArray, data: BitArray) -> BitArray {
  let key = case bit_array.byte_size(key) > 64 {
    True -> hash(key)
    False -> key
  }
  let padding = { 64 - bit_array.byte_size(key) } * 8
  let padded = <<key:bits, 0:size(padding)>>
  let inner = hash(<<{ xor(padded, 0x36) }:bits, data:bits>>)
  hash(<<{ xor(padded, 0x5c) }:bits, inner:bits>>)
}

fn hash(bytes: BitArray) -> BitArray {
  let assert Ok(digest) = stoa_crypto.sha256(bytes)
  digest
}

fn xor(bytes: BitArray, with: Int) -> BitArray {
  case bytes {
    <<byte, rest:bytes>> -> <<
      { int.bitwise_exclusive_or(byte, with) },
      { xor(rest, with) }:bits,
    >>
    _ -> <<>>
  }
}

/// A model of the version 1 format.
pub fn model_v1(
  location: BitArray,
  identifier: BitArray,
  caveats: List(BitArray),
  signature: BitArray,
) -> BitArray {
  let cids = list.map(caveats, fn(caveat) { #("cid", caveat) })
  [#("location", location), #("identifier", identifier)]
  |> list.append(cids)
  |> list.append([#("signature", signature)])
  |> list.map(fn(entry) { v1_packet(entry.0, entry.1) })
  |> bit_array.concat
}

/// One version 1 packet, whatever its name and data.
pub fn v1_packet(name: String, data: BitArray) -> BitArray {
  let body = <<name:utf8, " ":utf8, data:bits, "\n":utf8>>
  let length = bit_array.byte_size(body) + 4
  let digit = fn(shift) {
    string.slice("0123456789abcdef", length / shift % 16, 1)
  }
  <<
    { digit(4096) <> digit(256) <> digit(16) <> digit(1) }:utf8,
    body:bits,
  >>
}

/// A model of the version 2 format. Each field is a type and its data. A
/// type of zero ends a section.
pub fn model_v2(
  location: BitArray,
  identifier: BitArray,
  caveats: List(BitArray),
  signature: BitArray,
) -> BitArray {
  let header = case location {
    <<>> -> [#(2, identifier), #(0, <<>>)]
    _ -> [#(1, location), #(2, identifier), #(0, <<>>)]
  }
  let sections =
    list.flat_map(caveats, fn(caveat) { [#(2, caveat), #(0, <<>>)] })
  let fields = list.flatten([header, sections, [#(0, <<>>), #(6, signature)]])
  <<2, { v2_fields(fields) }:bits>>
}

/// Version 2 fields, whatever their types. The lengths are always in their
/// shortest form.
pub fn v2_fields(fields: List(#(Int, BitArray))) -> BitArray {
  list.map(fields, fn(entry) {
    case entry.0 {
      0 -> <<0>>
      kind -> <<
        kind,
        { varint(bit_array.byte_size(entry.1)) }:bits,
        { entry.1 }:bits,
      >>
    }
  })
  |> bit_array.concat
}

fn varint(value: Int) -> BitArray {
  case value < 128 {
    True -> <<value>>
    False -> <<{ value % 128 + 128 }, { varint(value / 128) }:bits>>
  }
}
