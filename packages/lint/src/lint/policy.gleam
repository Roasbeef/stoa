//// What the rules are configured with: the eager-combinator table, the
//// nesting threshold, and whether the file being linted is allowed to
//// `panic`.
////
//// The table is data rather than a `case` in the walker so that adding a
//// combinator is a one-line change and so that the tests can enumerate what
//// the linter claims to know about.

import gleam/list
import gleam/option.{type Option, None, Some}
import lint/package.{Protocol, Simulation}

/// One eager combinator and the argument it evaluates unconditionally.
pub type Eager {
  Eager(
    /// The module path as imported, e.g. `gleam/bool`.
    module: String,
    /// The function name, e.g. `guard`.
    function: String,
    /// The label of the eager argument, when it is given by label.
    label: String,
    /// The eager argument's position when it is given positionally, counting
    /// from zero in the call as written.
    position: Int,
    /// What to reach for instead: the name of the lazy variant, which the
    /// finding sets in a code span. A row with no variant to name may
    /// spell the change out in a sentence and set its own spans instead;
    /// `scan.advice` tells the two apart by the backticks.
    lazy: String,
  )
}

/// The eager combinators the linter knows by name.
///
/// Each of these is an ordinary function, so the named argument is built on
/// every call, taken or not. That is a correctness hazard when the argument
/// recurses and a performance hazard when it is merely expensive — the
/// `core/json` regression at `08cdbce` was the second kind.
///
/// This is the half of R1 that knows its combinators by name, all from the
/// standard library. `scan.local_eager_rows` finds every local combinator
/// that can be called with `use`, such as the `or_fault` pattern, by its
/// signature, so none of those needs an entry here.
pub fn eager_combinators() -> List(Eager) {
  [
    Eager("gleam/bool", "guard", "return", 1, "bool.lazy_guard"),
    Eager("gleam/result", "replace_error", "error", 1, "result.map_error"),
    Eager("gleam/result", "unwrap", "or", 1, "result.lazy_unwrap"),
    Eager("gleam/option", "unwrap", "or", 1, "option.lazy_unwrap"),
    Eager("gleam/result", "or", "second", 1, "result.lazy_or"),
    Eager("gleam/option", "or", "second", 1, "option.lazy_or"),
  ]
}

/// A counting call R5 watches being compared against a bound, and the
/// bounded question to ask instead.
///
/// The two spellings of the same hazard: `list.length` walks a list to the
/// end, `string.length` walks a string grapheme by grapheme, and either one
/// answers "is this longer than k" by measuring the whole of it. `noun`,
/// `unit`, `stop` and `empty` are what the finding says instead of guessing
/// — the advice for a string is not `list.drop`.
pub type Counted {
  Counted(
    /// The module path as imported, e.g. `gleam/string`.
    module: String,
    /// The counting function within it, e.g. `length`.
    function: String,
    /// What it walks, for the finding's prose: `list`, `string`.
    noun: String,
    /// What it walks over, for the finding's prose: `elements`, `graphemes`.
    unit: String,
    /// The bounded question, up to the bound: `list.drop(xs, `.
    stop: String,
    /// What the bounded question compares against: `[]`, `""`.
    empty: String,
  )
}

/// The counting calls R5 watches.
///
/// `gleam/list.length` is the one the `core/json` regression was written
/// with; `gleam/string.length` is the same rule in the spelling that hid
/// two hot sites from the first census — a report built on
/// every corruption, and a length test run per token of every scrubbed log
/// line.
pub fn counted_calls() -> List(Counted) {
  [
    Counted(
      module: "gleam/list",
      function: "length",
      noun: "list",
      unit: "elements",
      stop: "list.drop(xs, ",
      empty: "[]",
    ),
    Counted(
      module: "gleam/string",
      function: "length",
      noun: "string",
      unit: "graphemes",
      stop: "string.drop_start(text, ",
      empty: "\"\"",
    ),
  ]
}

/// How the rules are tuned for one run.
pub type Policy {
  Policy(
    /// R2 fires when a function's `case` nesting strictly exceeds this.
    nesting_threshold: Int,
    /// R4 is off for test sources, where both constructs are house style.
    allow_panic: Bool,
    /// R3 fires on a `case` with more than one subject. Off by default: a
    /// multi-subject catch-all stands for a matrix of combinations, and
    /// "you could enumerate it" is usually false.
    catch_all_multi_subject: Bool,
    /// R7 requires every admitted `let assert` to name the invariant it
    /// rests on. Off for test sources, where destructuring a fixture is
    /// the house style and the test's own name is the message.
    assert_message: Bool,
    /// R8 fires on a private function with strictly more parameters than
    /// this and exactly one caller.
    lone_caller_arity: Int,
    /// R11 fires on a function whose longest unbroken run of statements —
    /// nothing but code between them, no blank line and no comment —
    /// strictly exceeds this. Counted in statements, never in lines: a
    /// constructor the formatter broke over nine lines is one statement.
    dense_stanza_run: Int,
    /// R13 requires a `//// ## Flow` spine in any module with at least this
    /// many lines. A thousand is where a reader stops holding a module in
    /// their head and starts navigating it.
    spine_lines: Int,
    /// R17 reports a module with at least this many private functions that
    /// have an in-module caller…
    flow_order_min_helpers: Int,
    /// …when strictly more than this percentage of them are defined above
    /// their first caller.
    flow_order_percent: Int,
    /// R18 counts a one-caller private function whose body spans at most
    /// this many lines.
    unnamed_helper_lines: Int,
    /// R22 requires a `///` doc comment on a private function whose body
    /// spans strictly more than this many lines, and on any public function
    /// in a module with a `////` doc (or spanning strictly more than this).
    function_doc_lines: Int,
  )
}

/// The default policy: what the census was taken with.
pub fn default() -> Policy {
  Policy(
    nesting_threshold: 3,
    allow_panic: False,
    catch_all_multi_subject: False,
    assert_message: True,
    lone_caller_arity: 7,
    dense_stanza_run: 8,
    spine_lines: 1000,
    flow_order_min_helpers: 10,
    flow_order_percent: 50,
    unnamed_helper_lines: 6,
    function_doc_lines: 6,
  )
}

/// The policy for a test source: everything but R4 and R7.
///
/// R7 goes off here for the reason R4 does. A test that destructures a
/// fixture with `let assert` is naming the invariant in the test's own
/// name, and the failure it produces is the report; the rule is about
/// `src/`, where the crash reaches an operator instead.
pub fn for_tests() -> Policy {
  for_tests_like(default())
}

/// The same relaxations, applied to a policy the command line built rather
/// than to `default()`. Two functions because `lint/cli` must not lose a
/// `--depth` while granting a test source its exemptions — and one place
/// that decides what a test source is exempt from, rather than a copy in
/// the CLI that a new rule would have to remember to update.
pub fn for_tests_like(base: Policy) -> Policy {
  Policy(..base, allow_panic: True, assert_message: False)
}

/// The packages whose `src/` is test infrastructure, so R4 does not apply.
///
/// R4 decides that a file is a test by looking for `test/` in its path, but
/// the simulation is a test harness that compiles as a library. Its
/// `let assert`s are assertions, and a crash there is how a failure is
/// reported. The list is every package with the `Simulation` role, so no
/// released package can be on it.
///
/// This only allows the construct. R7 still requires each `let assert` there
/// to have an `as "message"` that names its invariant.
pub fn harness_packages() -> List(String) {
  package.with_role(Simulation)
}

/// `base`, with R4 off when the source belongs to a package whose `src/`
/// is a test harness. `None` — a path outside the tree's layout — is never
/// exempt.
///
/// This is `for_tests` keyed by package instead of by directory. It lives
/// here rather than in `lint/cli` so that the exemption is part of the
/// library's answer about a path: a caller that asks `lint.check` about a
/// harness source gets the same verdict `make lint` does.
/// R7 is deliberately not part of this exemption: `harness_packages`
/// excuses the *construct*, never the missing message.
pub fn for_package(base: Policy, package: Option(String)) -> Policy {
  case is_harness(package) {
    True -> Policy(..base, allow_panic: True)
    False -> base
  }
}

fn is_harness(package: Option(String)) -> Bool {
  case package {
    Some(name) -> list.contains(harness_packages(), name)
    None -> False
  }
}

/// The packages R6 keeps pure, with no `@external` and no BEAM-only
/// dependency in their sources or in `gleam.toml`. They are every package
/// with the `Protocol` role. `lint/portable` says why.
pub fn portable_packages() -> List(String) {
  package.with_role(Protocol)
}

/// The packages where an R21 (`case-stanza`) or R22 (`function-doc`) finding
/// fails the build even if those rules were only warnings. Every package is
/// on the list. Both rules also fail the build by default, so this list
/// matters only if that default changes.
pub fn literate_packages() -> List(String) {
  package.names()
}

/// A dependency that exists only on the BEAM, named from both sides.
pub type BeamOnly {
  BeamOnly(
    /// The dependency name as `gleam.toml` declares it, e.g. `gleam_otp`.
    package: String,
    /// The prefix its modules are imported under, e.g. `gleam/otp`.
    module_prefix: String,
  )
}

/// The BEAM-only dependencies R6 refuses. Two, and they are the two that
/// decide the question: `gleam_otp` has no JavaScript target at all, and
/// `gleam_erlang` is the process, atom and node surface underneath it.
/// A package outside this table may still be BEAM-shaped in practice —
/// `simplifile` is, in the sense that its JavaScript target is Node — but
/// the rule refuses only what cannot compile at all, so that a finding is
/// never a matter of opinion.
pub fn beam_only_dependencies() -> List(BeamOnly) {
  [
    BeamOnly("gleam_erlang", "gleam/erlang"),
    BeamOnly("gleam_otp", "gleam/otp"),
  ]
}
