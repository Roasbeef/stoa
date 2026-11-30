//// What a server stores about one token, as a single value.
////
//// It has the root key, so it is secret. All the fields are read together,
//// so nobody can use one token's key with another token's price. They are
//// only what the signed token cannot show: the exact resource and price,
//// when it can be deleted, and how many times it can be used.

import bolt11/msat.{type Msat}
import gleam/bit_array
import gleam/bool
import gleam/list
import gleam/result
import l402/access.{type Resource, type Service, type Tier}
import l402/identifier.{type Identifier}
import l402/internal/stored
import l402/limits
import macaroon.{type RootKey}
import stoa_secret.{type Secret}

/// Everything that a server stores about one token.
pub type Record {
  Record(
    identifier: Identifier,
    root_key: RootKey,
    price: Msat,
    expires_at: Int,
    uses: Uses,
    grants: List(Grant),
  )
}

/// One service that was sold.
pub type Grant {
  Grant(service: Service, tier: Tier, resource: Resource)
}

/// How many times a token can be used.
pub type Uses {
  Once

  /// From `limits.min_fixed_uses` to `limits.max_fixed_uses`.
  Times(Int)

  Unlimited
}

/// Writes a record. The root key comes as its own argument, because its
/// bytes cannot be read from a `RootKey`.
pub fn write(
  identifier: Identifier,
  root_key: Secret(BitArray),
  price: Msat,
  expires_at: Int,
  uses: Uses,
  grants: List(Grant),
) -> Secret(BitArray) {
  // `Times` never has zero or one, so each number has one meaning.
  let uses = case uses {
    Unlimited -> 0
    Once -> 1
    Times(count) -> count
  }

  // The key is exposed to write it, and the whole record is then secret.
  <<
    0:size(8),
    { identifier.encode(identifier) }:bits,
    { stoa_secret.expose(root_key) }:bits,
    { msat.to_int(price) }:size(64),
    expires_at:size(64),
    uses:size(32),
    { bit_array.concat(list.map(grants, write_grant)) }:bits,
  >>
  |> stoa_secret.new
}

/// Writes one grant. Its tier is one byte, as its limit allows.
fn write_grant(grant: Grant) -> BitArray {
  let text = fn(value) { stored.field(bit_array.from_string(value)) }
  <<
    { text(access.service_name(grant.service)) }:bits,
    { access.tier_number(grant.tier) }:size(8),
    { text(access.resource_name(grant.resource)) }:bits,
  >>
}

/// Reads a record. It must be exactly what `write` gives. Every value is
/// checked in the same way as when the record was made.
pub fn read(bytes: Secret(BitArray)) -> Result(Record, Nil) {
  // It is exposed only to read it, and its key is then a `RootKey`.
  let bytes = stoa_secret.expose(bytes)
  use <- bool.guard(
    bit_array.byte_size(bytes) > limits.max_stored_bytes,
    Error(Nil),
  )

  // The version comes first, so another form can be added later.
  case bytes {
    <<
      0:size(8),
      identifier:bytes-size(66),
      root_key:bytes-size(32),
      price:size(64),
      expires_at:size(64),
      uses:size(32),
      grants:bytes,
    >> -> {
      use identifier <- result.try(
        identifier.decode(identifier) |> result.replace_error(Nil),
      )
      use root_key <- result.try(
        macaroon.root_key(stoa_secret.new(root_key))
        |> result.replace_error(Nil),
      )
      use price <- result.try(msat.from_int(price) |> result.replace_error(Nil))
      use uses <- result.try(read_uses(uses))
      use <- bool.guard(expires_at > limits.max_time, Error(Nil))
      use grants <- result.map(read_grants(grants, []))
      Record(identifier:, root_key:, price:, expires_at:, uses:, grants:)
    }
    _ -> Error(Nil)
  }
}

/// Reads a use policy, whose count must be in range.
fn read_uses(count: Int) -> Result(Uses, Nil) {
  case count {
    0 -> Ok(Unlimited)
    1 -> Ok(Once)
    _ if count >= limits.min_fixed_uses && count <= limits.max_fixed_uses ->
      Ok(Times(count))
    _ -> Error(Nil)
  }
}

/// Reads grants until the end. There is at least one, and at most
/// `limits.max_services`. A service cannot appear twice.
fn read_grants(
  bytes: BitArray,
  grants: List(Grant),
) -> Result(List(Grant), Nil) {
  // The grants end only where the record does.
  case bytes, grants {
    <<>>, [_, ..] -> Ok(list.reverse(grants))
    <<>>, [] -> Error(Nil)
    _, _ -> {
      use #(service, rest) <- result.try(stored.take_text(bytes))
      use service <- result.try(nil_error(access.service(service)))
      use #(tier, rest) <- result.try(take_byte(rest))
      use tier <- result.try(nil_error(access.tier(tier)))
      use #(resource, rest) <- result.try(stored.take_text(rest))
      use resource <- result.try(nil_error(access.resource(resource)))

      use <- bool.guard(
        list.any(grants, fn(grant) { grant.service == service })
          || list.drop(grants, limits.max_services - 1) != [],
        Error(Nil),
      )
      read_grants(rest, [Grant(service:, tier:, resource:), ..grants])
    }
  }
}

/// Reads the one byte of a tier.
fn take_byte(bytes: BitArray) -> Result(#(Int, BitArray), Nil) {
  case bytes {
    <<byte:size(8), rest:bytes>> -> Ok(#(byte, rest))
    _ -> Error(Nil)
  }
}

fn nil_error(result: Result(a, e)) -> Result(a, Nil) {
  result.replace_error(result, Nil)
}
