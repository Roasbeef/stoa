//// The caveats that Stoa understands, and the rule for using them.
////
//// A holder can add a caveat to its token, but only after the ones that
//// the server minted. It can never remove, change or reorder one. So the
//// first caveat is the server's if the server minted one. Stoa always
//// mints a `services` list first. That first one is the **signed service
//// list**.
////
//// Aperture checks only the caveats that it knows. For each name, it checks
//// each caveat against the one before, and then whether the last one holds.
//// It ignores the rest. Here every caveat must become one of the five
//// values of `Caveat`, and `evaluate` uses all of them:
////
//// - A caveat about the target must hold, whatever comes after it. A
////   constraint on another capability does not limit the request.
//// - A caveat about another service can be skipped only if that service is
////   in the **first** list. A list that the holder adds cannot change
////   this.
//// - A repeated caveat can never widen an earlier one, even for another
////   service.
//// - If a caveat does not apply, but its name starts with the requested
////   capability and `_`, then it could be a constraint on the request. Such
////   a token is refused.
////
//// So each caveat that `evaluate` skips has one reason to be skipped, and
//// adding a kind of caveat stops the code from compiling until `evaluate`
//// handles it. ADR-002 compares this rule with Aperture's, and explains
//// why Stoa never accepts a token that Aperture's checks refuse.

import gleam/bit_array
import gleam/bool
import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import l402.{type Equal}
import l402/access.{
  type Capability, type Constraint, type Service, type Target, type Tier,
  type Vocabulary,
}
import l402/internal/text
import l402/limits
import l402/preimage.{type Preimage}
import stoa_secret

/// The bound or value in a constraint's caveat.
pub type Limit {
  /// The most that an `access.UpperBound` allows.
  AtMost(Int)

  /// The only value that an `access.ExactValue` allows.
  Exactly(String)
}

/// Every caveat that Stoa understands. There is no value for any other.
@internal
pub type Caveat {
  /// The services and tiers that the token can be used for.
  Services(List(#(Service, Tier)))

  /// All that the token can do with a service.
  Capabilities(service: Service, allowed: List(Capability))

  /// The token cannot be used with a service at or after this time.
  ValidUntil(service: Service, time: Int)

  /// A condition that the server declared.
  Constrained(constraint: Constraint, limit: Limit)

  /// A preimage that a client added, which must equal the header's.
  PreimageIs(Preimage)
}

/// Why caveats do not allow a request. No variant holds a caveat's text.
/// Positions count from zero.
pub type Refusal {
  /// The first caveat is not a service list. Nothing shows which services
  /// the token was made for.
  NoServiceList

  /// The target's service or tier is not in a service list.
  ServiceNotAllowed(position: Int)

  /// A caveat is about a service that is not in the first list.
  ServiceNotListed(position: Int)

  /// A caveat does not apply, but it could be about the requested
  /// capability.
  AmbiguousCaveat(position: Int)

  /// A repeated caveat allows something that an earlier one does not.
  WidensEarlierCaveat(position: Int)

  /// The requested capability is not in a capabilities caveat.
  CapabilityNotAllowed(position: Int)

  /// The token has expired for the target service.
  TokenExpired(position: Int)

  /// A constraint does not hold.
  ConstraintNotSatisfied(position: Int)

  /// The request does not say what a constraint's actual value is.
  ConstraintNotObserved(position: Int)

  /// A preimage caveat is not the preimage in the header.
  PreimageConflict(position: Int)
}

/// What `evaluate` knows from the caveats so far. It keeps the last caveat
/// of each kind, for each service or constraint. Each new one is checked
/// against the one before. If a chain never widens, then nothing in it is
/// wider than any earlier caveat.
type State {
  State(
    /// The first service list, which decides what can be skipped.
    signed: List(#(Service, Tier)),
    services: List(#(Service, Tier)),
    capabilities: Dict(Service, List(Capability)),
    expiries: Dict(Service, Int),
    constraints: Dict(String, Limit),
    /// The earliest expiry that applies to the target.
    expires_at: Option(Int),
  )
}

/// Whether a caveat applies to the request.
type Scope {
  Applies

  /// The first service list shows that it is about another service, or its
  /// declaration shows that it is about another capability.
  DoesNotApply
}

/// Reads one caveat. An error means that the caveat is not one of the five
/// kinds, or is not in its one form. Every part is bounded, and only a
/// constraint that the server declared can be read as one.
@internal
pub fn read(bytes: BitArray, vocabulary: Vocabulary) -> Result(Caveat, Nil) {
  use caveat <- result.try(bit_array.to_string(bytes))
  use #(key, value) <- result.try(string.split_once(caveat, "="))

  // The first two names are fixed. The others are about a service.
  case key {
    "services" -> read_services(value)
    "preimage" -> result.map(preimage.from_hex(value), PreimageIs)
    _ -> read_about_service(key, value, vocabulary)
  }
}

/// Reads a caveat whose name shows that it is about a service, or that is
/// a declared constraint. A declaration cannot have either ending, so each
/// name has only one reading here.
fn read_about_service(
  key: String,
  value: String,
  vocabulary: Vocabulary,
) -> Result(Caveat, Nil) {
  // Neither ending is the end of the other, so at most one matches.
  case
    string.ends_with(key, "_capabilities"),
    string.ends_with(key, "_valid_until")
  {
    True, _ -> {
      use service <- result.try(service_before(key, "_capabilities"))
      use allowed <- result.map(read_capabilities(value))
      Capabilities(service:, allowed:)
    }
    _, True -> {
      use service <- result.try(service_before(key, "_valid_until"))
      use time <- result.map(text.decimal(value, limits.max_time))
      ValidUntil(service:, time:)
    }
    False, False -> {
      use constraint <- result.try(access.declared(vocabulary, key))
      use limit <- result.map(read_limit(constraint, value))
      Constrained(constraint:, limit:)
    }
  }
}

fn service_before(key: String, suffix: String) -> Result(Service, Nil) {
  string.drop_end(key, string.length(suffix))
  |> access.service
  |> result.replace_error(Nil)
}

/// Reads a service list. Each service appears once, so it has one tier.
fn read_services(value: String) -> Result(Caveat, Nil) {
  use parts <- result.try(split_list(value, limits.max_services))
  use services <- result.try(list.try_map(parts, read_service))
  let names = list.map(services, fn(entry) { entry.0 })

  // Two tiers for one service would have two meanings.
  case list.unique(names) == names {
    True -> Ok(Services(services))
    False -> Error(Nil)
  }
}

/// Reads one service and its tier. Splitting at the first colon leaves any
/// other one in the tier, where it is refused.
fn read_service(part: String) -> Result(#(Service, Tier), Nil) {
  use #(name, tier) <- result.try(string.split_once(part, ":"))
  use service <- result.try(access.service(name) |> result.replace_error(Nil))
  use number <- result.try(text.decimal(tier, limits.max_tier))
  use tier <- result.map(access.tier(number) |> result.replace_error(Nil))
  #(service, tier)
}

/// Reads a list of capabilities. It cannot be empty, and no name in it can
/// be empty or appear twice. Aperture mints an empty list for a service
/// that has none set. ADR-002 says what follows from refusing it.
fn read_capabilities(value: String) -> Result(List(Capability), Nil) {
  use parts <- result.try(split_list(value, limits.max_capabilities))
  use capabilities <- result.try(
    list.try_map(parts, access.capability) |> result.replace_error(Nil),
  )

  // Repeating a name would be a second way to write the same set.
  case list.unique(capabilities) == capabilities {
    True -> Ok(capabilities)
    False -> Error(Nil)
  }
}

/// Reads the value that a constraint's kind needs.
fn read_limit(constraint: Constraint, value: String) -> Result(Limit, Nil) {
  case access.constraint_kind(constraint) {
    access.UpperBound ->
      result.map(text.decimal(value, limits.max_bound), AtMost)
    access.ExactValue ->
      case text.is_visible(value, limits.max_value_bytes) {
        True -> Ok(Exactly(value))
        False -> Error(Nil)
      }
  }
}

/// Splits a list at its commas, if it does not have too many items.
fn split_list(value: String, most: Int) -> Result(List(String), Nil) {
  let parts = string.split(value, ",")

  // One more item than the limit is enough to refuse it.
  case list.drop(parts, most) {
    [] -> Ok(parts)
    _ -> Error(Nil)
  }
}

/// Checks all the caveats of a token whose signature is valid. The result
/// is the earliest expiry for the target service, if there is one.
/// `macaroon.verify` has already checked that each one could be read.
@internal
pub fn evaluate(
  caveats: List(Caveat),
  target: Target,
  presented: Preimage,
  now: Int,
  equal: Equal,
) -> Result(Option(Int), Refusal) {
  case caveats {
    // The holder cannot put anything before this list, so nothing it adds
    // can decide which services a caveat is for.
    [Services(signed), ..rest] -> {
      use _ <- result.try(check_services(signed, target, 0))
      State(
        signed:,
        services: signed,
        capabilities: dict.new(),
        expiries: dict.new(),
        constraints: dict.new(),
        expires_at: None,
      )
      |> evaluate_rest(rest, 1, target, presented, now, equal)
    }
    [Capabilities(..), ..]
    | [ValidUntil(..), ..]
    | [Constrained(..), ..]
    | [PreimageIs(..), ..]
    | [] -> Error(NoServiceList)
  }
}

/// Checks each caveat after the first, in the order they were added. Every
/// kind is named, so a new kind cannot be skipped.
fn evaluate_rest(
  state: State,
  caveats: List(Caveat),
  position: Int,
  target: Target,
  presented: Preimage,
  now: Int,
  equal: Equal,
) -> Result(Option(Int), Refusal) {
  // The request is allowed only at the end of the list.
  case caveats {
    [] -> Ok(state.expires_at)
    [caveat, ..rest] -> {
      // No arm matches a kind that it does not name.
      use state <- result.try(case caveat {
        Services(services) -> narrow_services(state, services, target, position)
        Capabilities(service:, allowed:) ->
          narrow_capabilities(state, service, allowed, target, position)
        ValidUntil(service:, time:) ->
          narrow_expiry(state, service, time, target, now, position)
        Constrained(constraint:, limit:) ->
          narrow_constraint(state, constraint, limit, target, position)
        PreimageIs(expected) ->
          case preimage.same(expected, presented, equal) {
            True -> Ok(state)
            False -> Error(PreimageConflict(position))
          }
      })

      evaluate_rest(state, rest, position + 1, target, presented, now, equal)
    }
  }
}

/// A later service list must have only services that the one before it
/// has, with the same tiers, and must still have the target.
fn narrow_services(
  state: State,
  services: List(#(Service, Tier)),
  target: Target,
  position: Int,
) -> Result(State, Refusal) {
  use _ <- result.try(check_services(services, target, position))
  use <- bool.guard(
    !is_subset(services, state.services),
    Error(WidensEarlierCaveat(position)),
  )
  Ok(State(..state, services:))
}

/// Checks a capabilities caveat against an earlier one, and against the
/// request if it applies.
fn narrow_capabilities(
  state: State,
  service: Service,
  allowed: List(Capability),
  target: Target,
  position: Int,
) -> Result(State, Refusal) {
  let name = capabilities_key(service)
  use scope <- result.try(scope_of(state, service, name, target, position))
  use <- bool.guard(
    widens(state.capabilities, service, fn(earlier) {
      !is_subset(allowed, earlier)
    }),
    Error(WidensEarlierCaveat(position)),
  )
  let holds = list.contains(allowed, access.target_capability(target))
  let state =
    State(
      ..state,
      capabilities: dict.insert(state.capabilities, service, allowed),
    )

  // A caveat for another service was still checked against earlier ones.
  case scope, holds {
    DoesNotApply, _ | Applies, True -> Ok(state)
    Applies, False -> Error(CapabilityNotAllowed(position))
  }
}

/// Checks an expiry against an earlier one, and against the time if it
/// applies.
fn narrow_expiry(
  state: State,
  service: Service,
  time: Int,
  target: Target,
  now: Int,
  position: Int,
) -> Result(State, Refusal) {
  let name = expiry_key(service)
  use scope <- result.try(scope_of(state, service, name, target, position))
  use <- bool.guard(
    widens(state.expiries, service, fn(earlier) { time > earlier }),
    Error(WidensEarlierCaveat(position)),
  )
  let state =
    State(..state, expiries: dict.insert(state.expiries, service, time))

  // The token can be used only before its expiry.
  case scope, now < time {
    DoesNotApply, _ -> Ok(state)

    // Each one for the target is no later than the one before it.
    Applies, True -> Ok(State(..state, expires_at: Some(time)))
    Applies, False -> Error(TokenExpired(position))
  }
}

/// Checks a constraint against an earlier one, and against its actual value
/// if it is for the target's service and capability.
fn narrow_constraint(
  state: State,
  constraint: Constraint,
  limit: Limit,
  target: Target,
  position: Int,
) -> Result(State, Refusal) {
  let key = access.constraint_name(constraint)
  let service = access.constraint_service(constraint)
  use scope <- result.try(scope_of(state, service, key, target, position))
  let is_requested =
    access.constraint_capability(constraint) == access.target_capability(target)

  // A constraint on the target service can still be for another capability.
  use scope <- result.try(case scope, is_requested {
    Applies, False -> does_not_apply(key, target, position)
    Applies, True | DoesNotApply, _ -> Ok(scope)
  })

  use <- bool.guard(
    widens(state.constraints, key, fn(earlier) { !is_within(limit, earlier) }),
    Error(WidensEarlierCaveat(position)),
  )
  let state =
    State(..state, constraints: dict.insert(state.constraints, key, limit))

  // A constraint that applies needs an actual value that satisfies it.
  case scope {
    DoesNotApply -> Ok(state)
    Applies -> {
      use _ <- result.map(check_constraint(constraint, limit, target, position))
      state
    }
  }
}

/// Decides whether a caveat about a service applies to the target. It looks
/// only at the first service list. If the caveat does not apply, its name
/// must also not look like a constraint on the requested capability.
fn scope_of(
  state: State,
  service: Service,
  key: String,
  target: Target,
  position: Int,
) -> Result(Scope, Refusal) {
  let is_listed = list.any(state.signed, fn(entry) { entry.0 == service })

  // `state.services` can come from the holder, so it is not used here.
  case is_listed, service == access.target_service(target) {
    False, _ -> Error(ServiceNotListed(position))
    True, True -> Ok(Applies)
    True, False -> does_not_apply(key, target, position)
  }
}

/// Skips a caveat, unless its name could be a constraint on the requested
/// capability.
fn does_not_apply(
  key: String,
  target: Target,
  position: Int,
) -> Result(Scope, Refusal) {
  case could_limit(key, access.target_capability(target)) {
    True -> Error(AmbiguousCaveat(position))
    False -> Ok(DoesNotApply)
  }
}

/// Whether a caveat's name could be a constraint on a capability. Such a
/// name starts with the capability's name and `_`, so it could have two
/// meanings.
fn could_limit(key: String, capability: Capability) -> Bool {
  string.starts_with(key, access.capability_name(capability) <> "_")
}

/// Whether `evaluate` would refuse every request for a service's
/// capability, because a caveat that does not apply to it could be a
/// constraint on it. A server checks this before it sells a token.
@internal
pub fn is_ambiguous(
  caveats: List(Caveat),
  service: Service,
  capability: Capability,
) -> Bool {
  list.any(caveats, fn(caveat) {
    case caveat {
      Services(_) | PreimageIs(_) -> False
      Capabilities(service: about, ..) ->
        about != service && could_limit(capabilities_key(about), capability)
      ValidUntil(service: about, ..) ->
        about != service && could_limit(expiry_key(about), capability)
      Constrained(constraint:, ..) ->
        {
          access.constraint_service(constraint) != service
          || access.constraint_capability(constraint) != capability
        }
        && could_limit(access.constraint_name(constraint), capability)
    }
  })
}

fn capabilities_key(service: Service) -> String {
  access.service_name(service) <> "_capabilities"
}

fn expiry_key(service: Service) -> String {
  access.service_name(service) <> "_valid_until"
}

/// Checks that a service list has the target's service and tier.
fn check_services(
  services: List(#(Service, Tier)),
  target: Target,
  position: Int,
) -> Result(Nil, Refusal) {
  let wanted = #(access.target_service(target), access.target_tier(target))

  // The name and the tier must both be the same.
  case list.contains(services, wanted) {
    True -> Ok(Nil)
    False -> Error(ServiceNotAllowed(position))
  }
}

/// Checks a constraint against the actual value in the request. If the
/// request gave none, there is no default.
fn check_constraint(
  constraint: Constraint,
  limit: Limit,
  target: Target,
  position: Int,
) -> Result(Nil, Refusal) {
  use observation <- result.try(
    access.observed(target, constraint)
    |> result.replace_error(ConstraintNotObserved(position)),
  )

  // Each failure is named. There is no arm that matches everything.
  case limit, observation {
    AtMost(most), access.Measured(value:, ..) if value <= most -> Ok(Nil)
    Exactly(expected), access.Observed(value:, ..) if value == expected ->
      Ok(Nil)
    AtMost(_), access.Measured(..)
    | AtMost(_), access.Observed(..)
    | Exactly(_), access.Measured(..)
    | Exactly(_), access.Observed(..)
    -> Error(ConstraintNotSatisfied(position))
  }
}

/// Whether a caveat widens the one of its kind before it, if there is one.
fn widens(
  earlier: Dict(key, value),
  key: key,
  is_wider: fn(value) -> Bool,
) -> Bool {
  dict.get(earlier, key) |> result.map(is_wider) |> result.unwrap(False)
}

/// Whether a later limit allows nothing that an earlier one does not.
fn is_within(limit: Limit, earlier: Limit) -> Bool {
  case limit, earlier {
    AtMost(later), AtMost(before) -> later <= before
    Exactly(later), Exactly(before) -> later == before
    AtMost(_), Exactly(_) | Exactly(_), AtMost(_) -> False
  }
}

fn is_subset(items: List(a), of: List(a)) -> Bool {
  list.all(items, list.contains(of, _))
}

/// Whether a constraint can have this limit in a caveat.
@internal
pub fn is_limit(constraint: Constraint, limit: Limit) -> Bool {
  read_limit(constraint, limit_text(limit)) == Ok(limit)
}

/// Writes a caveat in its one form.
@internal
pub fn write(caveat: Caveat) -> BitArray {
  case caveat {
    Services(services) -> "services=" <> join(services, service_text)
    Capabilities(service:, allowed:) ->
      capabilities_key(service) <> "=" <> join(allowed, access.capability_name)
    ValidUntil(service:, time:) ->
      expiry_key(service) <> "=" <> int.to_string(time)
    Constrained(constraint:, limit:) ->
      access.constraint_name(constraint) <> "=" <> limit_text(limit)

    // Stoa never mints one. This is here because `case` must be complete,
    // and is exposed only to a macaroon, which keeps its caveats secret.
    PreimageIs(value) ->
      "preimage=" <> stoa_secret.expose(preimage.to_hex(value))
  }
  |> bit_array.from_string
}

fn service_text(entry: #(Service, Tier)) -> String {
  let #(service, tier) = entry
  access.service_name(service) <> ":" <> int.to_string(access.tier_number(tier))
}

fn limit_text(limit: Limit) -> String {
  case limit {
    AtMost(value) -> int.to_string(value)
    Exactly(value) -> value
  }
}

fn join(items: List(a), to_text: fn(a) -> String) -> String {
  list.map(items, to_text) |> string.join(",")
}
