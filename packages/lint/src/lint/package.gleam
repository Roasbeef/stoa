//// Every package this repository may hold, and what each one may use.
////
//// Stoa's safety argument rests on who may import whom (ADR-001 and its
//// addendum on effects). The protocol packages are pure, `l402` and `mpp`
//// do not know each other, foreign code lives in one production package,
//// and only `stoa_runtime` may start a process. Gleam checks none of that.
//// This module is the rule as data, and `lint/boundary` enforces it.
////
//// It is the only list of packages. R6's portable packages, R16's project
//// roots, R4's harness exemption and R21/R22's literate packages are all
//// derived from it, so a new package is either in every rule or in none,
//// and none means that `lint/boundary` rejects it by name. Five of these
//// packages do not exist yet. They are listed so that their first commit is
//// already held to the rules.
////
//// A package that the table does not let another one use is refused. `mpp`
//// may not use `macaroon`, for example, because it has no use for one.
//// Adding a row or a name here is a design decision, so make it in the ADR
//// first.

import gleam/list

/// What a package is for, which decides its third-party dependencies and
/// whether it may contain foreign code.
pub type Role {
  /// Pure values and functions: no foreign code, no processes and no I/O.
  /// `stoa_secret` is in this group too, because the others are built on it.
  Protocol

  /// The production cryptography, and the only released package with
  /// foreign code.
  Crypto

  /// Carries out effects on the BEAM, and the only released package that
  /// may start a process. It has no foreign code: Weft and the OTP
  /// packages already wrap what it needs.
  Runtime

  /// The deterministic simulation. It is never released, and its scheduler
  /// may need foreign code.
  Simulation

  /// This linter, which no other package may use.
  Tool
}

/// A set of names that a package may use.
pub type Reach {
  /// Only these names.
  Only(names: List(String))

  /// Any name. Only the simulation, which is never released, has this.
  Anything
}

/// One package.
pub type Package {
  Package(
    /// Its directory, its name in `gleam.toml`, and the first segment of
    /// every module in its `src/`. All three must be the same.
    name: String,
    /// What it is for.
    role: Role,
    /// The Stoa packages that its `src/` and `[dependencies]` may name.
    uses: Reach,
    /// The extra Stoa packages that only `test/`, `dev/` and
    /// `[dev_dependencies]` may name. `src/` is never checked against this
    /// list, so it cannot bring a package into `src/`.
    tests_use: Reach,
  )
}

/// Every package, in dependency order.
///
/// Each protocol package may use `stoa_crypto` in its tests only, because a
/// signature or an HMAC chain is only tested properly against the functions
/// that production uses. `stoa_crypto` may use the three packages that
/// exist in its tests, because it is the only place where a test may call
/// the foreign code that catches a crash, and the crash tests for their
/// secrets need that. Gleam does not follow a dependency's own development
/// dependencies, so this makes no cycle.
///
/// ## Examples
///
/// ```gleam
/// list.length(package.all())
/// // -> 10
/// ```
pub fn all() -> List(Package) {
  let crypto_in_tests = Only(["stoa_crypto"])
  [
    Package("stoa_secret", Protocol, Only([]), Only([])),
    Package("bolt11", Protocol, Only(["stoa_secret"]), crypto_in_tests),
    Package("macaroon", Protocol, Only(["stoa_secret"]), crypto_in_tests),
    Package(
      "l402",
      Protocol,
      Only(["stoa_secret", "bolt11", "macaroon"]),
      crypto_in_tests,
    ),
    Package("mpp", Protocol, Only(["stoa_secret", "bolt11"]), crypto_in_tests),
    Package(
      "stoa",
      Protocol,
      Only(["stoa_secret", "bolt11", "macaroon", "l402", "mpp"]),
      crypto_in_tests,
    ),
    Package(
      "stoa_crypto",
      Crypto,
      Only(["stoa_secret"]),
      Only(["bolt11", "macaroon"]),
    ),
    Package("stoa_runtime", Runtime, Only(["stoa", "stoa_crypto"]), Only([])),
    Package("stoa_sim", Simulation, Anything, Anything),
    Package("lint", Tool, Only([]), Only([])),
  ]
}

/// The package with this name, if there is one.
///
/// ## Examples
///
/// ```gleam
/// package.find("l403")
/// // -> Error(Nil)
/// ```
pub fn find(name: String) -> Result(Package, Nil) {
  list.find(all(), fn(package) { package.name == name })
}

/// The name of every package, in dependency order.
///
/// ## Examples
///
/// ```gleam
/// list.contains(package.names(), "mpp")
/// // -> True
/// ```
pub fn names() -> List(String) {
  list.map(all(), fn(package) { package.name })
}

/// The names of every package with a role.
///
/// ## Examples
///
/// ```gleam
/// package.with_role(package.Runtime)
/// // -> ["stoa_runtime"]
/// ```
pub fn with_role(role: Role) -> List(String) {
  all()
  |> list.filter(fn(package) { package.role == role })
  |> list.map(fn(package) { package.name })
}

/// The third-party packages that `[dependencies]` may name.
///
/// This is a list of what is allowed, not of what is refused. A list of
/// refusals would stop `gleam_otp` but let through an HTTP client, a random
/// number generator or a wrapper around OTP with another name.
///
/// ## Examples
///
/// ```gleam
/// package.externals(package.Protocol)
/// // -> Only(["gleam_stdlib"])
/// ```
pub fn externals(role: Role) -> Reach {
  case role {
    Protocol | Crypto -> Only(["gleam_stdlib"])
    Runtime -> Only(["gleam_stdlib", "weft", "gleam_otp", "gleam_erlang"])
    Simulation -> Anything
    Tool ->
      Only([
        "gleam_stdlib", "glance", "glexer", "simplifile", "filepath", "argv",
        "tom", "gleam_regexp",
      ])
  }
}

/// The extra third-party packages that only `[dev_dependencies]` may name:
/// the test runner, the property tests, and what reads the vector files.
/// None of them can start a process for a protocol package's tests.
///
/// ## Examples
///
/// ```gleam
/// package.test_externals()
/// // -> Only(["gleeunit", "qcheck", "simplifile", "gleam_json"])
/// ```
pub fn test_externals() -> Reach {
  Only(["gleeunit", "qcheck", "simplifile", "gleam_json"])
}

/// Whether a set of names allows this one.
///
/// ## Examples
///
/// ```gleam
/// package.allows(package.Only(["bolt11"]), "macaroon")
/// // -> False
/// ```
pub fn allows(reach: Reach, name: String) -> Bool {
  case reach {
    Anything -> True
    Only(names:) -> list.contains(names, name)
  }
}

/// Whether a package with this role may hold foreign code, in its sources
/// or in its tests.
///
/// ## Examples
///
/// ```gleam
/// package.may_hold_foreign_code(package.Runtime)
/// // -> False
/// ```
pub fn may_hold_foreign_code(role: Role) -> Bool {
  case role {
    Crypto | Simulation -> True
    Protocol | Runtime | Tool -> False
  }
}
