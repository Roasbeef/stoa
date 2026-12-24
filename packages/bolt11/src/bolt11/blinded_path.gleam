//// Blinded paths, which let a payee be paid without saying which node it
//// is (bLIP-39, in the `b` field).
////
//// An ordinary invoice names its payee, or its signature does. The payee of
//// a blinded one chooses a node that it does not mind showing, the
//// introduction node, and encrypts the rest of the route from there. A
//// payer sends the payment to the introduction node with the encrypted
//// data, and each hop decrypts only its own part.
////
//// **What a path hides depends on its hops, so check them.** A path with no
//// hops after the introduction node hides nothing: the introduction node is
//// the payee. A longer one can also have been padded, or start at a node
//// that has only one channel. No reader can see that.
////
//// The signature covers every value here, but only the payee says that they
//// are true. The fees and the delay are for the whole path, and the payer
//// pays them, so a spending policy must limit them.
////
//// `read` is stricter than bLIP-39, which does not mention these cases:
////
//// - **A path with no introduction node.** Its hop count is zero.
//// - **A key that is not a point on the curve.** No payment could use it.
//// - **Features that start with a zero byte, and a length that is not in
////   its shortest form.** One path then has only one encoding.
//// - **An HTLC limit above `msat.max`,** which is every bitcoin.
//// - **Bytes after the last path.** lnd ignores them.

import bolt11/features.{type Features}
import bolt11/internal/secp256k1
import bolt11/msat.{type Msat}
import gleam/list
import gleam/result
import stoa_secret.{type Secret}

/// One blinded path to the payee.
pub type BlindedPath {
  BlindedPath(
    /// The real key of the node where the path starts, a point of 33 bytes.
    /// If `hops` is empty, this node is the payee.
    introduction_node: BitArray,
    /// The data that only the introduction node can decrypt. In a path with
    /// no other hops it holds the payee's own identifier for the payment,
    /// which takes the place of a payment secret.
    introduction_data: Secret(BitArray),
    /// The key that the payer gives to the introduction node, so that it
    /// can decrypt its data. It is a point of 33 bytes.
    blinding_point: BitArray,
    /// The hops after the introduction node. The last one is the payee.
    hops: List(BlindedHop),
    /// The fixed part of the fee for the whole path.
    fee_base: Msat,
    /// The part of the whole path's fee that depends on the amount, in
    /// millionths.
    fee_proportional_millionths: Int,
    /// The delay of the whole path, in blocks. It includes the payee's own
    /// final delay.
    cltv_expiry_delta: Int,
    /// The least that the path carries in one HTLC.
    htlc_minimum: Msat,
    /// The most that the path carries in one HTLC. It can be less than the
    /// minimum, and then nobody can use the path.
    htlc_maximum: Msat,
    /// The features that the payer needs for this path. They are not the
    /// invoice's own features, and `features.unsupported` applies to both.
    features: Features,
  )
}

/// One hop after the introduction node. Its real node is not known.
pub type BlindedHop {
  BlindedHop(
    /// The hop's blinded key, a point of 33 bytes. It is not a node's id.
    blinded_node: BitArray,
    /// The data that only this hop can decrypt.
    encrypted_data: Secret(BitArray),
  )
}

/// Why some bytes are not blinded paths. `bolt11.parse` gives each one as
/// its own error.
@internal
pub type ReadError {
  /// They end inside a path, or have something after the last one, or are
  /// empty.
  WrongLength

  /// A path has no introduction node.
  NoHops

  /// A path's features or a length is not in its shortest form.
  NotShortest

  /// A key is not a point on the curve.
  InvalidKey

  /// An HTLC limit is more than `msat.max`.
  TooLarge
}

/// Reads the bytes of one `b` field. They hold one path or more, as bLIP-39
/// says. lnd writes one in each field, and reads only the first.
///
/// ## Examples
///
/// ```gleam
/// blinded_path.read(<<>>)
/// // -> Error(WrongLength)
/// ```
@internal
pub fn read(bytes: BitArray) -> Result(List(BlindedPath), ReadError) {
  read_paths(bytes, [])
}

/// Reads paths until nothing is left. There must be at least one.
fn read_paths(
  bytes: BitArray,
  found: List(BlindedPath),
) -> Result(List(BlindedPath), ReadError) {
  // The end is only valid after at least one path.
  case bytes, found {
    <<>>, [_, ..] -> Ok(list.reverse(found))
    _, _ -> {
      use #(path, rest) <- result.try(read_path(bytes))
      read_paths(rest, [path, ..found])
    }
  }
}

/// Reads one path, and gives the bytes after it.
fn read_path(bytes: BitArray) -> Result(#(BlindedPath, BitArray), ReadError) {
  // The features have their own size, and the hops follow with theirs. A
  // path that is cut short before its hops does not match.
  case bytes {
    <<
      fee_base:size(32),
      fee_proportional_millionths:size(32),
      cltv_expiry_delta:size(16),
      htlc_minimum:size(64),
      htlc_maximum:size(64),
      features_size:size(16),
      features:bytes-size(features_size),
      blinding_point:bytes-size(33),
      count:size(8),
      rest:bytes,
    >> -> {
      use fee_base <- result.try(money(fee_base))
      use htlc_minimum <- result.try(money(htlc_minimum))
      use htlc_maximum <- result.try(money(htlc_maximum))
      use features <- result.try(path_features(features))
      use Nil <- result.try(point(blinding_point))

      use #(hops, rest) <- result.try(read_hops(rest, count, []))

      // The introduction node is the first hop on the wire. Its key is a
      // real one and the others are blinded, so it gets its own fields.
      case hops {
        [] -> Error(NoHops)
        [introduction, ..hops] -> {
          let path =
            BlindedPath(
              introduction_node: introduction.blinded_node,
              introduction_data: introduction.encrypted_data,
              blinding_point:,
              hops:,
              fee_base:,
              fee_proportional_millionths:,
              cltv_expiry_delta:,
              htlc_minimum:,
              htlc_maximum:,
              features:,
            )
          Ok(#(path, rest))
        }
      }
    }
    _ -> Error(WrongLength)
  }
}

/// Reads exactly this many hops. The count is at most 255, and each hop
/// takes at least 34 bytes, so the field's own length ends this sooner.
fn read_hops(
  bytes: BitArray,
  count: Int,
  found: List(BlindedHop),
) -> Result(#(List(BlindedHop), BitArray), ReadError) {
  // Once the count is used up, what is left belongs to the next path.
  case count, bytes {
    0, _ -> Ok(#(list.reverse(found), bytes))
    _, <<blinded_node:bytes-size(33), rest:bytes>> -> {
      use Nil <- result.try(point(blinded_node))
      use #(data, rest) <- result.try(read_data(rest))
      let hop = BlindedHop(blinded_node:, encrypted_data: stoa_secret.new(data))
      read_hops(rest, count - 1, [hop, ..found])
    }
    _, _ -> Error(WrongLength)
  }
}

/// Reads a hop's encrypted data, after its length as BOLT 1's BigSize.
fn read_data(bytes: BitArray) -> Result(#(BitArray, BitArray), ReadError) {
  case bytes {
    <<size:size(8), data:bytes-size(size), rest:bytes>> if size < 0xfd ->
      Ok(#(data, rest))
    <<0xfd, size:size(16), _:bytes>> if size < 0xfd -> Error(NotShortest)
    <<0xfd, size:size(16), data:bytes-size(size), rest:bytes>> ->
      Ok(#(data, rest))

    // The two longer forms are for lengths above 65,535. A field holds at
    // most 639 bytes, so their data can never be there.
    _ -> Error(WrongLength)
  }
}

/// A path's features. BOLT 1 numbers them from the last bit, so a zero byte
/// at the start would give the same features another encoding.
fn path_features(bytes: BitArray) -> Result(Features, ReadError) {
  case bytes {
    <<0, _:bytes>> -> Error(NotShortest)
    _ -> Ok(features.from_field(bytes))
  }
}

/// Refuses a key that is not on the curve.
fn point(key: BitArray) -> Result(Nil, ReadError) {
  case secp256k1.is_public_key(key) {
    True -> Ok(Nil)
    False -> Error(InvalidKey)
  }
}

/// An amount in the path. It is never negative, so the only error is one
/// that is too large.
fn money(value: Int) -> Result(Msat, ReadError) {
  msat.from_int(value) |> result.replace_error(TooLarge)
}
