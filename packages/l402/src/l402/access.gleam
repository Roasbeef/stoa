//// What a server sells, and what a request asks for.
////
//// Services, tiers and capabilities are in signed caveats. A resource is in
//// the stored record. A service chooses a name for everything that its
//// price covers, such as `POST:/reports`. These names are compared exactly,
//// and are never parsed as URLs. A service must give each operation with
//// its own price its own capability or resource.
////
//// A `Target` is everything that is checked about one request. It has the
//// lowest price that the service will accept now. So a token that was
//// cheaper cannot be used for it, even if both have the same resource name.

import bolt11/msat.{type Msat}
import gleam/bool
import gleam/list
import gleam/order
import gleam/result
import gleam/string
import l402/internal/text
import l402/limits

/// A service's name.
pub opaque type Service {
  Service(name: String)
}

/// A service's tier, from 0 to 255. A higher tier does not include a lower
/// one. Both must be exactly the same.
pub opaque type Tier {
  Tier(number: Int)
}

/// The name of something that a service can do.
pub opaque type Capability {
  Capability(name: String)
}

/// What was bought, as a name that the service chose.
pub opaque type Resource {
  Resource(name: String)
}

/// A condition that this server supports. Its declaration says which
/// service and capability it belongs to, because its name in a caveat does
/// not always show them.
pub opaque type Constraint {
  Constraint(service: Service, capability: Capability, key: String, kind: Kind)
}

/// How a constraint's condition is checked.
pub type Kind {
  /// The request's number must be at most the bound.
  UpperBound

  /// The request's value must be exactly this text.
  ExactValue
}

/// Every constraint that a server supports. No two have the same name.
pub opaque type Vocabulary {
  Vocabulary(constraints: List(Constraint))
}

/// The actual value of one constraint for a request.
pub type Observation {
  /// A count or an amount that includes this request.
  Measured(constraint: Constraint, value: Int)

  /// Text such as the client's address, from a source that the server
  /// trusts. It must never come only from a request header.
  Observed(constraint: Constraint, value: String)
}

/// The request that a credential must cover.
pub opaque type Target {
  Target(
    service: Service,
    tier: Tier,
    capability: Capability,
    resource: Resource,
    minimum_price: Msat,
    observations: List(Observation),
  )
}

/// Why a name or a target is refused. No variant holds a refused value.
pub type AccessError {
  /// A name is empty or too long, or has a character that is not allowed.
  InvalidName

  /// A tier is not between 0 and 255.
  InvalidTier

  /// A constraint's name does not start with its capability and `_`, or
  /// ends like a caveat about a service.
  InvalidConstraintName

  /// Two constraints or observations have the same name.
  DuplicateConstraint

  /// There are too many constraints or observations.
  TooManyConstraints

  /// An observation is for the wrong kind of constraint, or its value is
  /// out of range.
  InvalidObservation

  /// The minimum price is zero. A free request does not need a token.
  ZeroPrice
}

/// A service's name. It can have visible ASCII characters, except `,`, `:`,
/// `=`, `"` and `\`.
///
/// ## Examples
///
/// ```gleam
/// access.service("search")
/// // -> Ok(Service(..))
/// ```
pub fn service(name: String) -> Result(Service, AccessError) {
  case text.is_name(name) {
    True -> Ok(Service(name))
    False -> Error(InvalidName)
  }
}

/// A service's tier.
///
/// ## Examples
///
/// ```gleam
/// access.tier(256)
/// // -> Error(InvalidTier)
/// ```
pub fn tier(number: Int) -> Result(Tier, AccessError) {
  case number >= 0 && number <= limits.max_tier {
    True -> Ok(Tier(number))
    False -> Error(InvalidTier)
  }
}

/// The name of something a service can do. It has the same characters as
/// a service's name.
///
/// ## Examples
///
/// ```gleam
/// access.capability("")
/// // -> Error(InvalidName)
/// ```
pub fn capability(name: String) -> Result(Capability, AccessError) {
  case text.is_name(name) {
    True -> Ok(Capability(name))
    False -> Error(InvalidName)
  }
}

/// A name for what is sold. Its spaces, if it needs any, must be encoded,
/// because spaces are not allowed.
///
/// ## Examples
///
/// ```gleam
/// access.resource("POST:/reports")
/// // -> Ok(Resource(..))
/// ```
pub fn resource(name: String) -> Result(Resource, AccessError) {
  case text.is_visible(name, limits.max_resource_bytes) {
    True -> Ok(Resource(name))
    False -> Error(InvalidName)
  }
}

/// Declares a constraint. Its name must start with its capability's name
/// and `_`, and have something after that. It cannot have the ending of a
/// capabilities or expiry caveat, because that would give one caveat two
/// meanings.
///
/// ## Examples
///
/// ```gleam
/// access.constraint(search, query, "query_daily_limit", access.UpperBound)
/// // -> Ok(Constraint(..))
/// ```
pub fn constraint(
  service: Service,
  capability: Capability,
  name: String,
  kind: Kind,
) -> Result(Constraint, AccessError) {
  let prefix = capability.name <> "_"
  use <- bool.guard(!text.is_name(name), Error(InvalidName))

  // The two endings are the ones that `caveat.read` takes for a service.
  case
    string.starts_with(name, prefix)
    && name != prefix
    && !string.ends_with(name, "_capabilities")
    && !string.ends_with(name, "_valid_until")
  {
    True -> Ok(Constraint(service:, capability:, key: name, kind:))
    False -> Error(InvalidConstraintName)
  }
}

/// Every constraint that a server supports. If two had the same name, their
/// caveats could apply to the wrong service, so that is refused.
///
/// ## Examples
///
/// ```gleam
/// access.vocabulary([])
/// // -> Ok(Vocabulary(..))
/// ```
pub fn vocabulary(
  constraints: List(Constraint),
) -> Result(Vocabulary, AccessError) {
  use _ <- result.map(unique_keys(constraints))
  Vocabulary(constraints)
}

/// A request for one capability and resource. The minimum price is what the
/// service requires for it now. Each constraint has at most one
/// observation.
///
/// ## Examples
///
/// ```gleam
/// access.target(
///   service: search,
///   tier: base,
///   capability: query,
///   resource: reports,
///   minimum_price: price,
///   observations: [],
/// )
/// // -> Ok(Target(..))
/// ```
pub fn target(
  service service: Service,
  tier tier: Tier,
  capability capability: Capability,
  resource resource: Resource,
  minimum_price minimum_price: Msat,
  observations observations: List(Observation),
) -> Result(Target, AccessError) {
  // An exact zero would let any token pass the price check.
  use <- bool.guard(
    msat.compare(minimum_price, msat.zero()) == order.Eq,
    Error(ZeroPrice),
  )
  use _ <- result.try(
    unique_keys(list.take(
      list.map(observations, observed_constraint),
      limits.max_constraints + 1,
    )),
  )

  // Each value must be one that a caveat's limit can be compared with.
  case list.all(observations, is_observation) {
    True ->
      Ok(Target(
        service:,
        tier:,
        capability:,
        resource:,
        minimum_price:,
        observations:,
      ))
    False -> Error(InvalidObservation)
  }
}

/// The service in a target.
///
/// ## Examples
///
/// ```gleam
/// access.target_service(target)
/// // -> Service("search")
/// ```
pub fn target_service(target: Target) -> Service {
  target.service
}

/// The tier in a target.
///
/// ## Examples
///
/// ```gleam
/// access.target_tier(target)
/// // -> Tier(0)
/// ```
pub fn target_tier(target: Target) -> Tier {
  target.tier
}

/// The capability in a target.
///
/// ## Examples
///
/// ```gleam
/// access.target_capability(target)
/// // -> Capability("query")
/// ```
pub fn target_capability(target: Target) -> Capability {
  target.capability
}

/// The resource in a target. Only release this one.
///
/// ## Examples
///
/// ```gleam
/// access.target_resource(target)
/// // -> Resource("POST:/reports")
/// ```
pub fn target_resource(target: Target) -> Resource {
  target.resource
}

/// The lowest price that a target allows.
///
/// ## Examples
///
/// ```gleam
/// msat.to_int(access.minimum_price(target))
/// // -> 1000
/// ```
pub fn minimum_price(target: Target) -> Msat {
  target.minimum_price
}

/// The name of a service.
///
/// ## Examples
///
/// ```gleam
/// access.service_name(search)
/// // -> "search"
/// ```
pub fn service_name(service: Service) -> String {
  service.name
}

/// The number of a tier.
///
/// ## Examples
///
/// ```gleam
/// access.tier_number(base)
/// // -> 0
/// ```
pub fn tier_number(tier: Tier) -> Int {
  tier.number
}

/// The name of a capability.
///
/// ## Examples
///
/// ```gleam
/// access.capability_name(query)
/// // -> "query"
/// ```
pub fn capability_name(capability: Capability) -> String {
  capability.name
}

/// The name of a resource.
///
/// ## Examples
///
/// ```gleam
/// access.resource_name(reports)
/// // -> "POST:/reports"
/// ```
pub fn resource_name(resource: Resource) -> String {
  resource.name
}

/// The service that a constraint belongs to.
@internal
pub fn constraint_service(constraint: Constraint) -> Service {
  constraint.service
}

/// The capability that a constraint limits.
@internal
pub fn constraint_capability(constraint: Constraint) -> Capability {
  constraint.capability
}

/// A constraint's name in a caveat.
@internal
pub fn constraint_name(constraint: Constraint) -> String {
  constraint.key
}

/// How a constraint is checked.
@internal
pub fn constraint_kind(constraint: Constraint) -> Kind {
  constraint.kind
}

/// The constraint with this name, if it was declared.
@internal
pub fn declared(
  vocabulary: Vocabulary,
  name: String,
) -> Result(Constraint, Nil) {
  list.find(vocabulary.constraints, fn(constraint) { constraint.key == name })
}

/// What the request gave for exactly this constraint. A constraint with the
/// same name but another declaration is not the same.
@internal
pub fn observed(
  target: Target,
  constraint: Constraint,
) -> Result(Observation, Nil) {
  list.find(target.observations, fn(observation) {
    observed_constraint(observation) == constraint
  })
}

fn observed_constraint(observation: Observation) -> Constraint {
  case observation {
    Measured(constraint:, ..) -> constraint
    Observed(constraint:, ..) -> constraint
  }
}

/// Whether an observation's kind is its constraint's, and its value is in
/// the same range as a caveat's.
fn is_observation(observation: Observation) -> Bool {
  case observation {
    Measured(constraint:, value:) ->
      constraint.kind == UpperBound && value >= 0 && value <= limits.max_bound
    Observed(constraint:, value:) ->
      constraint.kind == ExactValue
      && text.is_visible(value, limits.max_value_bytes)
  }
}

/// Checks the number of constraints, and that each name appears once.
fn unique_keys(constraints: List(Constraint)) -> Result(Nil, AccessError) {
  use <- bool.guard(
    list.drop(constraints, limits.max_constraints) != [],
    Error(TooManyConstraints),
  )
  let keys = list.map(constraints, fn(constraint) { constraint.key })

  // With two of the same name, only the first would ever be found.
  case list.unique(keys) == keys {
    True -> Ok(Nil)
    False -> Error(DuplicateConstraint)
  }
}
