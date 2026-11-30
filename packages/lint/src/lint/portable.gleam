//// R6: the pure packages, and what their purity protects.
////
//// ADR-001 says that a protocol package makes no network or database call,
//// reads no clock, draws no randomness and has no foreign code. Two
//// properties depend on that:
////
//// - **Every interleaving can be tested.** Time, randomness and the results
////   of effects arrive as arguments and events, so a test can repeat any
////   order of them without starting a process. Foreign code is trusted
////   without being checked, so one `@external` would break that, however
////   well its function behaves.
//// - **A caller can use the protocols with any runtime.** The caller can
////   choose its own processes, wallet and database, and can compile these
////   packages for the JavaScript target. The second is allowed but not
////   tested.
////
//// The rule checks what can be decided from the source: `@external`, an
//// import of `gleam_erlang` or `gleam_otp`, either one in `gleam.toml`,
//// `gleam/io`, the standard library's random functions, and `echo`. The
//// last three matter because the standard library is the only dependency a
//// protocol package may have, and it can print and draw randomness.
//// `lint/boundary` (R23) checks the rest: every dependency, and which
//// packages may use each other.
////
//// # Why `@external` for any target
////
//// An Erlang external makes a package unusable on JavaScript, and a
//// JavaScript one breaks the BEAM build. A matched pair still puts
//// unchecked code in a package that claims to be pure. So the rule names no
//// target. Outside the pure packages, R6 also requires `@external` to be in
//// an `internal/ffi_*.gleam` module, and R23 says which packages may have
//// one at all.
////
//// # Where each check looks
////
//// The `@external`, `echo` and random checks read the tokens, so a source
//// that `glance` cannot parse is still checked. The import check reads the
//// AST. The `gleam.toml` check reads lines and does not distinguish
//// `[dependencies]` from `[dev_dependencies]`, because a protocol package
//// may use neither `gleam_erlang` nor `gleam_otp` in either. R23 reads the
//// same file with a TOML parser.

import glance
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import lint/finding
import lint/policy.{type BeamOnly}
import lint/scan.{type Raw, Raw}
import lint/source

/// Every `@external` in a portable package's source, or outside
/// `*/internal/ffi_*.gleam` in any other package, given the offsets
/// `source.external_offsets` lexed out of it.
pub fn externals(package: Option(String), offsets: List(Int)) -> List(Raw) {
  externals_at(package, "", offsets)
}

/// `externals`, with the module path so non-portable packages also check that
/// every `@external` lives inside an `internal/ffi_*.gleam` module (gleam-style
/// Part IV §4).
pub fn externals_at(
  package: Option(String),
  module_path: String,
  offsets: List(Int),
) -> List(Raw) {
  case package {
    None -> []
    Some(name) ->
      case list.contains(policy.portable_packages(), name) {
        True ->
          list.map(offsets, fn(offset) {
            Raw(
              rule: finding.PortablePurity,
              offset:,
              function: "",
              detail: "`@external` in a package that may hold none. "
                <> protects(name)
                <> ". Any target closes both: an Erlang external ends the "
                <> "portability, a JavaScript one breaks the BEAM build instead, "
                <> "and a matched pair still puts trusted-unchecked foreign code "
                <> "where the purity claim is",
            )
          })
        False ->
          case is_confined_ffi_module(module_path) {
            True -> []
            False ->
              list.map(offsets, fn(offset) {
                Raw(
                  rule: finding.PortablePurity,
                  offset:,
                  function: "",
                  detail: "`@external` outside `internal/ffi_*.gleam` (in `"
                    <> module_path
                    <> "`). Foreign bindings are confined to `internal/ffi_*.gleam` "
                    <> "modules (gleam-style Part IV §4)",
                )
              })
          }
      }
  }
}

/// Checks whether the module path matches approved FFI encapsulation boundaries.
fn is_confined_ffi_module(module_path: String) -> Bool {
  module_path == ""
  || string.starts_with(module_path, "internal/ffi_")
  || string.contains(module_path, "/internal/ffi_")
}

/// Every BEAM-only import in a portable package's parsed module.
pub fn imports(package: Option(String), module: glance.Module) -> List(Raw) {
  use name <- for_portable(package)
  list.flat_map(module.imports, fn(imported) {
    let import_ = imported.definition
    matching(
      fn(dependency) { under(import_.module, dependency.module_prefix) },
      fn(dependency) {
        Raw(
          rule: finding.PortablePurity,
          offset: import_.location.start,
          function: "",
          detail: "`import "
            <> import_.module
            <> "` reaches "
            <> dependency.package
            <> ", which has no JavaScript target. "
            <> protects(name)
            <> ". Reaching a process from here closes both at once",
        )
      },
    )
  })
}

/// Every BEAM-only dependency a portable package's `gleam.toml` declares.
///
/// A line scan rather than a TOML parse, and blind to which table the key
/// sits in; this module's doc argues both.
pub fn manifest(package: Option(String), code: String) -> List(Raw) {
  use name <- for_portable(package)
  let #(_, found) =
    list.fold(string.split(code, "\n"), #(0, []), fn(state, line) {
      let #(offset, found) = state

      // Byte offsets, not codepoints: `lint/source`'s line index counts
      // bytes because `glance` reports bytes, and the two must agree.
      #(offset + string.byte_size(line) + 1, [
        declarations(line, offset, name),
        ..found
      ])
    })
  found |> list.reverse |> list.flatten
}

/// Checks a gleam.toml line for forbidden non-portable package declarations.
fn declarations(line: String, offset: Int, package: String) -> List(Raw) {
  matching(
    fn(dependency) { declares(line, dependency.package) },
    fn(dependency) {
      Raw(
        rule: finding.PortablePurity,
        offset:,
        function: "",
        detail: "`"
          <> dependency.package
          <> "` is declared here and has no JavaScript target. "
          <> protects(package)
          <> ". Declaring it ends the portability outright and leaves the "
          <> "testability one import away",
      )
    },
  )
}

/// What R6 protects, for every finding.
///
/// A finding that gives only the violation does not let a reader judge
/// whether their case deserves an exception, so each one also says what
/// depends on the rule and where the reasons are.
fn protects(package: String) -> String {
  "`"
  <> package
  <> "` is one of the packages ("
  <> string.join(policy.portable_packages(), ", ")
  <> ") that ADR-001 keeps pure, and two properties depend on that. Their "
  <> "behaviour can be property-tested without starting processes, and a "
  <> "caller can use them with its own runtime or compile them for the "
  <> "JavaScript target. `lint/portable` has the reasons"
}

/// Standard library functions that draw randomness.
const random_functions: List(#(String, String)) = [
  #("gleam/int", "random"),
  #("gleam/float", "random"),
  #("gleam/list", "shuffle"),
  #("gleam/list", "sample"),
]

/// Every place where a pure package's source prints or draws randomness
/// through the standard library.
///
/// ## Examples
///
/// ```gleam
/// portable.effects(Some("mpp"), module, source.word_offsets(code))
/// // -> []
/// ```
pub fn effects(
  package: Option(String),
  module: glance.Module,
  words: source.Words,
) -> List(Raw) {
  use name <- for_portable(package)
  let printing =
    module.imports
    |> list.filter(fn(imported) { imported.definition.module == "gleam/io" })
    |> list.map(fn(imported) {
      effect(name, imported.definition.location.start, "`import gleam/io`")
    })
  let echoes = list.map(words.echoes, effect(name, _, "`echo`"))
  let random =
    list.flat_map(module.imports, fn(imported) {
      random_uses(name, imported.definition, words.qualified)
    })

  list.flatten([printing, echoes, random])
}

/// The random functions that one import makes available: each use through
/// its qualifier, and each name that it imports directly.
fn random_uses(
  package: String,
  imported: glance.Import,
  qualified: List(#(String, String, Int)),
) -> List(Raw) {
  // A call site uses the alias if there is one, and otherwise the module's
  // last path segment.
  let qualifier = case imported.alias {
    Some(glance.Named(alias)) -> alias
    Some(glance.Discarded(_)) | None ->
      list.last(string.split(imported.module, "/")) |> result.unwrap("")
  }

  // Both ways of naming a function are checked, so importing it directly
  // does not hide it.
  random_functions
  |> list.filter(fn(entry) { entry.0 == imported.module })
  |> list.flat_map(fn(entry) {
    let text = "`" <> entry.0 <> "." <> entry.1 <> "`"
    let direct =
      imported.unqualified_values
      |> list.filter(fn(value) { value.name == entry.1 })
      |> list.map(fn(_) { effect(package, imported.location.start, text) })
    let through =
      qualified
      |> list.filter(fn(use_) { use_.0 == qualifier && use_.1 == entry.1 })
      |> list.map(fn(use_) { effect(package, use_.2, text) })
    list.append(direct, through)
  })
}

/// A finding for something that prints or draws randomness.
fn effect(package: String, offset: Int, text: String) -> Raw {
  Raw(
    rule: finding.PortablePurity,
    offset:,
    function: "",
    detail: text
      <> " prints or draws randomness. "
      <> protects(package)
      <> ". Return an effect, or take the value as an argument",
  )
}

/// Run `continue` only for a source that belongs to a portable package.
///
/// `None` is a path outside the tree's layout — a doctest snippet, a
/// scratch file — and gets no finding rather than a guess at which package
/// it would have been in.
fn for_portable(
  package: Option(String),
  continue: fn(String) -> List(Raw),
) -> List(Raw) {
  case package {
    None -> []
    Some(name) ->
      case list.contains(policy.portable_packages(), name) {
        True -> continue(name)
        False -> []
      }
  }
}

/// The findings for every BEAM-only dependency a predicate accepts.
fn matching(
  wanted: fn(BeamOnly) -> Bool,
  report: fn(BeamOnly) -> Raw,
) -> List(Raw) {
  policy.beam_only_dependencies()
  |> list.filter(wanted)
  |> list.map(report)
}

/// A module path that belongs to a package: the prefix itself, or anything
/// beneath it. `gleam/erlangish/thing` is neither.
fn under(module: String, prefix: String) -> Bool {
  module == prefix || string.starts_with(module, prefix <> "/")
}

/// A line declaring `name` as a dependency: the key, then `=`, whitespace
/// aside. A comment that mentions the name, or a path inside a value, is
/// not a declaration and does not fire.
fn declares(line: String, name: String) -> Bool {
  case string.split_once(string.trim(line), "=") {
    Error(Nil) -> False
    Ok(#(key, _)) -> string.trim(key) == name
  }
}
