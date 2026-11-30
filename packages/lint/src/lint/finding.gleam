//// What the linter reports, and how a report reads.
////
//// A `Finding` is one rule firing at one place. Nothing here decides
//// anything; the vocabulary lives apart from the analysis so the rules, the
//// census, and the tests all name a violation the same way.

import gleam/int
import gleam/list
import gleam/string
import lint/policy

/// The house rules this linter knows. Each is a separate promotion decision:
/// a rule that over-reports stays a warning and says so, as
/// `scripts/doc_check.sh` does with the citations it cannot decide.
pub type Rule {
  /// R0. The file did not parse. Not a house rule — a report that the
  /// linter could say nothing about this file, so a parse failure is never
  /// silence.
  Unparseable

  /// R1. An eager combinator whose eagerly-evaluated argument is not a
  /// trivially cheap value. Gleam evaluates call arguments unconditionally,
  /// so that argument is built on every call whether the fallback is taken
  /// or not. Two ways a call qualifies: it names one of six hand-curated
  /// stdlib combinators (`bool.guard`, `result.replace_error`,
  /// `result.unwrap`, `option.unwrap`, `result.or`, `option.or`, plus the
  /// occasional locally-defined one the structural check below cannot
  /// reach), or it calls a locally-defined function whose *signature* makes
  /// it `use`-compatible the same way — last parameter `fn(…)`, every other
  /// parameter not — which is what finds the `or_fault` lineage by shape
  /// rather than by name.
  EagerFallback

  /// R2. A function whose `case` expressions nest deeper than the policy
  /// threshold. Measured on the AST, so a wide literal that the formatter
  /// wrapped one argument per line does not count as depth.
  NestingDepth

  /// R3. A `_ ->` arm in a `case` whose other arms match constructors — a
  /// place the compiler could have checked exhaustiveness had the arm not
  /// swallowed everything.
  CatchAll

  /// R4. `panic` or `let assert` outside tests. Stoa's policy forbids both in
  /// `src/` (CLAUDE.md, gleam-style Part IV).
  PanicInSource

  /// R5. A count — `list.length(xs)`, `string.length(text)` — compared
  /// against a bound: an O(n) answer to a question settled by the first
  /// `k+1` elements or graphemes. The bound need not be a literal.
  BoundedLength

  /// R6. `@external`, a BEAM-only import, or a BEAM-only dependency in one
  /// of the packages held to the portable subset. What that subset is
  /// and what rests on it is argued in `lint/portable`.
  PortablePurity

  /// R7. A `let assert` in `src/` with no `as "message"`. R4 asks whether
  /// the construct is admitted here at all; this asks whether the one that
  /// is admitted says what invariant it rests on, which is the other half
  /// of the same house rule (gleam-style Part IV, rule 3) and the half
  /// nothing checked.
  AssertWithoutMessage

  /// R8. A private function with more than the policy's parameters and
  /// exactly one caller. Not a hazard — a census. It measures what a
  /// depth metric rewards: a block lifted out of its caller with its
  /// locals re-declared as a signature, which reads shallower and is not
  /// simpler.
  LoneCallerArity

  /// R9. A `Bool` in a function parameter or a record field. `True` at a
  /// call site names nothing, and a field typed `Bool` makes the reader
  /// carry the polarity of its name in their head; a two-variant type
  /// says which state it is at both ends (gleam-style Part III, "Type
  /// design"). Return position is deliberately not this rule's business:
  /// `is_empty(xs) -> Bool` is the predicate the whole language is built
  /// to consume.
  NakedBool

  /// R10. A `//` comment between two siblings — statements of a block, or
  /// arms of a `case` — with code on the line directly above it. A comment
  /// welded to the line above reads as that line's trailing note; the
  /// blank line is what makes it the heading of the stanza below.
  CommentStanza

  /// R11. A function whose longest unbroken run of statements — no blank
  /// line, no comment, anywhere between them — exceeds the policy's
  /// threshold. The unit is statements rather than lines, so a wide
  /// literal the formatter broke one argument per line is not density,
  /// for the reason R2 measures depth on the AST.
  DenseStanza

  /// R12. A closure uses an outer binding only as the container of field
  /// accesses. Projecting those fields before the closure prevents the
  /// closure environment from retaining the complete outer value. The AST
  /// has no type widths or lifetime information, so this is a warning about
  /// a measurable capture shape rather than a claim about memory cost.
  BroadClosureCapture

  /// R13. A module over the policy's line threshold whose module doc has no
  /// `//// ## Flow` spine, or whose spine names a function the module does
  /// not define. The spine is the local orientation a reader dropped in by
  /// "go to definition" needs; checking every name it lists
  /// is what keeps it from going stale silently.
  FlowSpine

  /// R14. A transition table marked `<!-- transitions: module.Type -->` in a
  /// module doc whose rows do not match the constructors of the named type
  /// exactly. The cells stay prose; the row set is checked,
  /// so adding a state without updating the table fails the gate.
  TransitionTable

  /// R15. A state-machine module whose state, message or effect types are
  /// defined after its first function. A reader should see
  /// the state space before the code that moves through it.
  StateFirst

  /// R16. An unqualified import of a function from one of Stoa's own
  /// modules. The qualifier says which domain a call belongs to — the
  /// closest thing Gleam has to a method receiver.
  QualifiedDomainCall

  /// R17. A census: modules where many private helpers are defined before
  /// their first caller, so the file does not read in call order. Helpers shared by several callers have no single right
  /// place, so this warns forever.
  FlowOrder

  /// R18. A census: a short private function with one caller whose name
  /// the module doc never mentions — a likely helper that hides a step
  /// rather than naming a domain operation. Whether a name
  /// is a domain operation is judgement, so this warns forever.
  UnnamedHelper

  /// R19. A prerequisite skip printed to stdout from a test source. EUnit
  /// discards a passing test's stdout, so nobody sees the `SKIP`
  /// line; `io.println_error` is the emitter that does.
  /// Scoped to `test/` sources.
  StdoutSkip

  /// R23. A package that uses another one it may not, or that holds foreign
  /// code it may not, or a package that `lint/package` does not know. R20
  /// was a rule for browser tests in the project this linter came from, and
  /// its number is not used again.
  PackageBoundary

  /// R21. A `case` statement in a multi-statement body (or a single-statement
  /// `case` with block arms) that lacks a `//` comment above it or is welded
  /// to an adjacent statement without a blank line between them.
  CaseStanza

  /// R22. A public function, or a private function longer than the policy
  /// threshold, with no `///` doc comment above it.
  FunctionDoc
}

/// Every rule, in report order.
pub fn rules() -> List(Rule) {
  [
    Unparseable,
    EagerFallback,
    NestingDepth,
    CatchAll,
    PanicInSource,
    BoundedLength,
    PortablePurity,
    AssertWithoutMessage,
    LoneCallerArity,
    NakedBool,
    CommentStanza,
    DenseStanza,
    BroadClosureCapture,
    FlowSpine,
    TransitionTable,
    StateFirst,
    QualifiedDomainCall,
    FlowOrder,
    UnnamedHelper,
    StdoutSkip,
    PackageBoundary,
    CaseStanza,
    FunctionDoc,
  ]
}

/// The rules that fail the build. The rest only warn.
///
/// A rule may fail the build only when three things are true. It can be
/// decided from the source alone, the tree has no findings, and the property
/// it protects is worth a failed build. A rule that rejects correct code
/// gets turned off, so a rule that needs judgement stays a warning.
///
/// - **R0** gates because most other rules say nothing about a source that
///   does not parse. Without it, a syntax the parser does not know would
///   turn the linter off for that file, and nobody would have decided to.
/// - **R1** and **R2** are decided on the AST. Each protects something that
///   is lost one small change at a time: cheap arguments to eager functions,
///   and shallow `case` nesting. A literal that the formatter wrapped is not
///   nesting.
/// - **R4** and **R7** enforce a written rule. Released code has no `panic`
///   and no `let assert`, and the simulation's `let assert`s say what they
///   rely on. R4 also counts the tokens, so a construct that the parser
///   dropped is still reported.
/// - **R6** and **R23** are ADR-001's purity and dependency rules. Each is
///   useful only if it has no findings, and a warning is easy to miss.
/// - **R10**, **R11**, **R21** and **R22** are the layout and documentation
///   rules. R10 never asks for a blank line that `gleam format` removes, so
///   it can always be satisfied. R11's limit of eight statements is a
///   judgement, but a body can always be divided to meet it.
/// - **R13** to **R16** help a reader find their way in a large module.
///   R13 and R14 check the function and constructor names in a module's
///   documentation, so a rename fails the build until the text is updated.
/// - **R19** gates because EUnit throws away the output of a test that
///   passes, so a skip printed to stdout is lost exactly when the suite is
///   green.
///
/// These rules always warn:
///
/// - **R3** and **R12** need types that the AST does not have.
/// - **R8**, **R17** and **R18** report a shape that may be right, so their
///   findings are for a reviewer to read. Do not add helper names to a
///   module's documentation to silence R18.
/// - **R5** and **R9** can be decided, but both have findings today, and
///   R9's are in the linter's own older modules.
pub fn error_by_default() -> List(Rule) {
  [
    Unparseable,
    EagerFallback,
    NestingDepth,
    PanicInSource,
    PortablePurity,
    AssertWithoutMessage,
    CommentStanza,
    DenseStanza,
    FlowSpine,
    TransitionTable,
    StateFirst,
    QualifiedDomainCall,
    StdoutSkip,
    PackageBoundary,
    CaseStanza,
    FunctionDoc,
  ]
}

/// How a run's findings divide into the ones that fail a build and the ones
/// that only report: `#(errors, warnings)`, which is the `# <errors>
/// <warnings>` line `lint/cli` prints last and `scripts/lint.sh` reads to
/// choose its exit code.
///
/// Public because a promotion is only real if it moves this number. A test
/// that asserts a rule *fires* has not tested the gate — the rule fired
/// before the promotion too, into a report nothing reads — and the
/// difference between an error and a warning is the whole of what
/// `error_by_default` decides.
///
/// ## Examples
///
/// ```gleam
/// let counts = finding.gate(findings, finding.error_by_default())
/// assert counts == #(0, 12)
/// ```
///
pub fn gate(findings: List(Finding), errors: List(Rule)) -> #(Int, Int) {
  let #(gated, warned) =
    list.partition(findings, fn(found) { is_gated(found, errors) })
  #(list.length(gated), list.length(warned))
}

/// Whether `found` fails the build: either its rule is in `errors`, or it is
/// an R21/R22 finding in a package listed by `policy.literate_packages()`.
fn is_gated(found: Finding, errors: List(Rule)) -> Bool {
  list.contains(errors, found.rule) || is_ratcheted_literate(found)
}

/// Whether `found` is an R21 or R22 finding in one of
/// `policy.literate_packages()`.
fn is_ratcheted_literate(found: Finding) -> Bool {
  case found.rule {
    CaseStanza | FunctionDoc ->
      case package_name(found.path) {
        Ok(pkg) -> list.contains(policy.literate_packages(), pkg)
        Error(Nil) -> False
      }
    Unparseable
    | EagerFallback
    | NestingDepth
    | CatchAll
    | PanicInSource
    | BoundedLength
    | PortablePurity
    | AssertWithoutMessage
    | LoneCallerArity
    | NakedBool
    | CommentStanza
    | DenseStanza
    | BroadClosureCapture
    | FlowSpine
    | TransitionTable
    | StateFirst
    | QualifiedDomainCall
    | FlowOrder
    | UnnamedHelper
    | StdoutSkip
    | PackageBoundary -> False
  }
}

/// Extracts the package name from a `packages/<pkg>/...` path.
fn package_name(path: String) -> Result(String, Nil) {
  // Strip any leading prefix before `packages/` and take the first segment.
  case string.split_once(path, "packages/") {
    Error(Nil) -> Error(Nil)
    Ok(#(_, rest)) ->
      case string.split(rest, "/") {
        [name, _, ..] -> Ok(name)
        _ -> Error(Nil)
      }
  }
}

/// The short identifier a report and a `--error` flag both use.
pub fn id(rule: Rule) -> String {
  case rule {
    Unparseable -> "R0"
    EagerFallback -> "R1"
    NestingDepth -> "R2"
    CatchAll -> "R3"
    PanicInSource -> "R4"
    BoundedLength -> "R5"
    PortablePurity -> "R6"
    AssertWithoutMessage -> "R7"
    LoneCallerArity -> "R8"
    NakedBool -> "R9"
    CommentStanza -> "R10"
    DenseStanza -> "R11"
    BroadClosureCapture -> "R12"
    FlowSpine -> "R13"
    TransitionTable -> "R14"
    StateFirst -> "R15"
    QualifiedDomainCall -> "R16"
    FlowOrder -> "R17"
    UnnamedHelper -> "R18"
    StdoutSkip -> "R19"
    PackageBoundary -> "R23"
    CaseStanza -> "R21"
    FunctionDoc -> "R22"
  }
}

/// The rule's name as the census prints it.
pub fn name(rule: Rule) -> String {
  case rule {
    Unparseable -> "unparseable"
    EagerFallback -> "eager-fallback"
    NestingDepth -> "nesting-depth"
    CatchAll -> "catch-all"
    PanicInSource -> "panic-in-src"
    BoundedLength -> "bounded-length"
    PortablePurity -> "portable-purity"
    AssertWithoutMessage -> "assert-without-message"
    LoneCallerArity -> "lone-caller-arity"
    NakedBool -> "naked-bool"
    CommentStanza -> "comment-stanza"
    DenseStanza -> "dense-stanza"
    BroadClosureCapture -> "broad-closure-capture"
    FlowSpine -> "flow-spine"
    TransitionTable -> "transition-table"
    StateFirst -> "state-first"
    QualifiedDomainCall -> "qualified-domain-call"
    FlowOrder -> "flow-order"
    UnnamedHelper -> "unnamed-helper"
    StdoutSkip -> "stdout-skip"
    PackageBoundary -> "package-boundary"
    CaseStanza -> "case-stanza"
    FunctionDoc -> "function-doc"
  }
}

/// Parse a rule identifier (`R1`, `r1`, or the rule's name). Total.
pub fn parse(text: String) -> Result(Rule, Nil) {
  let wanted = string.lowercase(string.trim(text))

  // Match either the short rule id (`r1`) or the kebab-case rule name.
  case find_rule(rules(), wanted) {
    [rule, ..] -> Ok(rule)
    [] -> Error(Nil)
  }
}

/// Returns the first rule in `candidates` whose short id or name matches
/// `wanted`.
fn find_rule(candidates: List(Rule), wanted: String) -> List(Rule) {
  case candidates {
    [] -> []
    [rule, ..rest] ->
      case string.lowercase(id(rule)) == wanted || name(rule) == wanted {
        True -> [rule]
        False -> find_rule(rest, wanted)
      }
  }
}

/// One rule firing at one place.
pub type Finding {
  Finding(
    rule: Rule,
    path: String,
    line: Int,
    /// The enclosing function's name, or `""` at module level.
    function: String,
    /// What fired and what to do about it, in one line.
    detail: String,
  )
}

/// One finding as a line of report: `path:line: R1 eager-fallback  detail`.
pub fn render(finding: Finding) -> String {
  finding.path
  <> ":"
  <> int.to_string(finding.line)
  <> ": "
  <> id(finding.rule)
  <> " "
  <> name(finding.rule)
  <> "  "
  <> in_function(finding.function)
  <> finding.detail
}

fn in_function(function: String) -> String {
  case function {
    "" -> ""
    named -> "`" <> named <> "`: "
  }
}
