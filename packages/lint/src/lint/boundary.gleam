//// R23, package boundaries: a package uses only what `lint/package` lets it
//// use, and foreign code stays where it is allowed.
////
//// The rule looks in four places, because a check in only one of them can
//// be passed while the rule is still broken:
////
//// - **`gleam.toml`** decides what a package can be built with. It is read
////   with a TOML parser, so a quoted key, an inline table, a
////   `[dependencies.x]` table and both spellings of the development table
////   are all seen. A manifest that does not parse is a finding.
//// - **Imports**, in `src/`, `test/` and `dev/`. A package could import a
////   module it reaches through another dependency without declaring it.
////   `src/` is checked only against `uses`, so a development dependency
////   never excuses an import there.
//// - **`@external` and native source files** (`.erl`, `.mjs` and so on) in
////   all three directories. The attribute is found in the tokens, so a file
////   that does not parse is still checked.
//// - **Where things are.** A package's directory, its declared name and its
////   module root must all be the same known name. A package with an unknown
////   name, a nested package, or a module under another package's root is
////   refused, so adding a package cannot avoid the rules.
////
//// Nothing is skipped. A test source that does not parse is an R0 finding
//// here, because no other rule parses every test source.
////
//// This module is pure. `lint/cli` finds the files and reads them.

import glance
import gleam/bool
import gleam/dict.{type Dict}
import gleam/list
import gleam/result
import gleam/string
import lint/finding
import lint/package.{type Package, type Reach}
import lint/scan.{type Raw, Raw}
import lint/source
import tom.{type Toml}

/// Which part of a package a file is in. Only `Released` code reaches a
/// user, so only the others may use the test-only lists.
pub type Place {
  /// `src/`, or `[dependencies]`.
  Released

  /// `test/`, `dev/`, or `[dev_dependencies]`.
  Support
}

/// A file inside a package.
pub type Location {
  Location(
    /// The package's directory under `packages/`.
    directory: String,
    /// Whether the file is released.
    place: Place,
    /// The path below `src/`, `test/` or `dev/`.
    inner: String,
  )
}

/// File endings that the Gleam build compiles or copies as foreign code.
const native_endings: List(String) = [
  ".erl", ".hrl", ".ex", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".tsx",
  ".c", ".h", ".rs", ".so", ".beam",
]

/// Modules that start or control processes, with the dependency that each
/// comes from. Only a role that may name the dependency may import them.
const process_modules: List(#(String, String)) = [
  #("gleam/otp", "gleam_otp"),
  #("gleam/erlang", "gleam_erlang"),
  #("weft", "weft"),
]

/// Where a path under `packages/` is, or an error if it is not in a
/// directory that Gleam compiles.
///
/// ## Examples
///
/// ```gleam
/// boundary.locate("packages/mpp/test/mpp_test.gleam")
/// // -> Ok(Location("mpp", Support, "mpp_test.gleam"))
/// ```
pub fn locate(path: String) -> Result(Location, Nil) {
  case string.split(path, "/") {
    ["packages", directory, "src", ..rest] ->
      Ok(Location(directory, Released, string.join(rest, "/")))
    ["packages", directory, "test", ..rest]
    | ["packages", directory, "dev", ..rest] ->
      Ok(Location(directory, Support, string.join(rest, "/")))
    _ -> Error(Nil)
  }
}

/// Every boundary finding in a package's manifest.
///
/// ## Examples
///
/// ```gleam
/// boundary.manifest("packages/l403/gleam.toml", "name = \"l403\"\n")
/// // -> [Raw(rule: PackageBoundary, ..)]
/// ```
pub fn manifest(path: String, code: String) -> List(Raw) {
  // Only `packages/<name>/gleam.toml` is a package, so any other place is
  // refused before the manifest is read.
  case string.split(path, "/") {
    ["packages", directory, "gleam.toml"] -> {
      use package <- known(directory)

      // A manifest that cannot be read is refused, because an empty list of
      // findings would mean that it had passed.
      case tom.parse(code) {
        Error(_) -> [
          finding_at(
            0,
            "this `gleam.toml` is not valid TOML, so none of its "
              <> "dependencies were checked",
          ),
        ]
        Ok(document) -> declared(package, document, code)
      }
    }
    _ -> [
      finding_at(
        0,
        "a package must be at `packages/<name>/gleam.toml`. A manifest "
          <> "anywhere else is outside every package rule",
      ),
    ]
  }
}

/// Every boundary finding in one Gleam source file.
///
/// ## Examples
///
/// ```gleam
/// boundary.source("packages/l402/src/l402.gleam", "import mpp\n")
/// // -> [Raw(rule: PackageBoundary, ..)]
/// ```
pub fn source(path: String, code: String) -> List(Raw) {
  // A path that Gleam does not compile belongs to no package. `lint/cli`
  // only passes paths below a package it has found.
  case locate(path) {
    Error(Nil) -> []
    Ok(location) -> {
      use package <- known(location.directory)
      list.flatten([
        module_root(package, location),
        foreign_attributes(package, code),
        imports(package, location.place, code),
      ])
    }
  }
}

/// The finding for a native source file, unless its package may hold one.
/// Any other file gives nothing.
///
/// ## Examples
///
/// ```gleam
/// boundary.native("packages/mpp/src/mpp_ffi.erl")
/// // -> [Raw(rule: PackageBoundary, ..)]
/// ```
pub fn native(path: String) -> List(Raw) {
  // Only a file in a directory that Gleam compiles, with an ending it
  // would build or copy, is foreign code.
  case locate(path), is_native(path) {
    Ok(location), True -> {
      use package <- known(location.directory)

      // The role decides this, not the directory, so a foreign test helper
      // is refused in the same way as foreign code in `src/`.
      case package.may_hold_foreign_code(package.role) {
        True -> []
        False -> [finding_at(0, foreign_detail(package))]
      }
    }
    _, _ -> []
  }
}

/// Whether the Gleam build would compile or copy this file as foreign code.
///
/// ## Examples
///
/// ```gleam
/// boundary.is_native("packages/mpp/test/vectors.json")
/// // -> False
/// ```
pub fn is_native(path: String) -> Bool {
  list.any(native_endings, string.ends_with(path, _))
}

/// Run `check` for a package in the table, or refuse an unknown name.
fn known(directory: String, check: fn(Package) -> List(Raw)) -> List(Raw) {
  case package.find(directory) {
    Ok(package) -> check(package)
    Error(Nil) -> [
      finding_at(
        0,
        "`packages/"
          <> directory
          <> "` is not in `lint/package`, so no rule says what it may use. "
          <> "Decide that in an ADR, then add it to the table",
      ),
    ]
  }
}

/// The findings for a parsed manifest: its name and both of its tables.
fn declared(
  package: Package,
  document: Dict(String, Toml),
  code: String,
) -> List(Raw) {
  // The declared name must be the directory's, or the table would be
  // applied to a package with another name.
  let name = case tom.get_string(document, ["name"]) {
    Ok(name) if name == package.name -> []
    _ -> [
      finding_at(
        key_offset(code, "name"),
        "the name here must be `" <> package.name <> "`, as its directory is",
      ),
    ]
  }

  list.flatten([
    name,
    table(package, Released, document, "dependencies", code),
    table(package, Support, document, "dev_dependencies", code),
    table(package, Support, document, "dev-dependencies", code),
  ])
}

/// The findings for one dependency table.
fn table(
  package: Package,
  place: Place,
  document: Dict(String, Toml),
  key: String,
  code: String,
) -> List(Raw) {
  case dict.get(document, key) {
    Error(Nil) -> []
    Ok(value) ->
      case tom.as_table(value) {
        Error(_) -> [
          finding_at(key_offset(code, key), "`" <> key <> "` must be a table"),
        ]
        Ok(entries) ->
          entries
          |> dict.to_list
          |> list.flat_map(fn(entry) {
            dependency(package, place, entry.0, entry.1)
            |> list.map(finding_at(key_offset(code, entry.0), _))
          })
      }
  }
}

/// What is wrong with one declared dependency.
fn dependency(
  package: Package,
  place: Place,
  name: String,
  value: Toml,
) -> List(String) {
  let path = path_of(value)

  // A Stoa package must come from this repository, so a package with the
  // same name on Hex cannot replace it. Any other package must not come
  // from a path, because that path could be outside the repository.
  case package.find(name) {
    Ok(_) ->
      list.append(
        bool.guard(may_use(package, place, name), [], fn() {
          [sibling_detail(package, place, name)]
        }),
        bool.guard(path == Ok("../" <> name), [], fn() {
          ["`" <> name <> "` must be `{ path = \"../" <> name <> "\" }`"]
        }),
      )

    Error(Nil) ->
      list.append(
        bool.guard(may_depend(package, place, name), [], fn() {
          [external_detail(package, place, name)]
        }),
        bool.guard(path == Error(Nil), [], fn() {
          ["`" <> name <> "` is not a Stoa package but uses a path"]
        }),
      )
  }
}

/// The `path` of a dependency, if it has one. A `git` dependency's `path`
/// is a folder in the other repository, so it does not count.
fn path_of(value: Toml) -> Result(String, Nil) {
  use entry <- result.try(tom.as_table(value) |> result.replace_error(Nil))

  // With a `git` key, the path is inside the other repository.
  case dict.has_key(entry, "git") {
    True -> Error(Nil)
    False -> tom.get_string(entry, ["path"]) |> result.replace_error(Nil)
  }
}

/// Whether a package may use another Stoa package in this place.
fn may_use(package: Package, place: Place, name: String) -> Bool {
  package.allows(package.uses, name)
  || in_support(place, package.tests_use, name)
}

/// Whether a package may declare a third-party dependency in this place.
fn may_depend(package: Package, place: Place, name: String) -> Bool {
  package.allows(package.externals(package.role), name)
  || in_support(place, package.test_externals(), name)
}

/// Whether the test-only list allows a name. It never does in `Released`
/// code, whatever the list says.
fn in_support(place: Place, reach: Reach, name: String) -> Bool {
  case place {
    Released -> False
    Support -> package.allows(reach, name)
  }
}

/// A module under `src/` must be under its own package's root.
fn module_root(package: Package, location: Location) -> List(Raw) {
  let own =
    location.inner == package.name <> ".gleam"
    || string.starts_with(location.inner, package.name <> "/")

  // A test module is never imported by another package, so only a released
  // module could pass as part of another one.
  case location.place, own {
    Released, False -> [
      finding_at(
        0,
        "a module in `"
          <> package.name
          <> "` must be `"
          <> package.name
          <> "` or under `"
          <> package.name
          <> "/`, so that an import names the package it comes from",
      ),
    ]
    Released, True | Support, _ -> []
  }
}

/// Every `@external` in a package that may not hold one.
fn foreign_attributes(package: Package, code: String) -> List(Raw) {
  case package.may_hold_foreign_code(package.role) {
    True -> []
    False ->
      list.map(source.external_offsets(code), finding_at(
        _,
        foreign_detail(package),
      ))
  }
}

/// The findings for a source's imports. A source that does not parse is an
/// R0 finding: an unread file must not look like a clean one.
fn imports(package: Package, place: Place, code: String) -> List(Raw) {
  case glance.module(code) {
    Error(_) -> [
      Raw(
        rule: finding.Unparseable,
        offset: 0,
        function: "",
        detail: "the source could not be parsed, so its imports were not checked",
      ),
    ]
    Ok(module) ->
      list.flat_map(module.imports, fn(definition) {
        let imported = definition.definition
        imported_detail(package, place, imported.module)
        |> list.map(finding_at(imported.location.start, _))
      })
  }
}

/// What is wrong with importing one module.
fn imported_detail(
  package: Package,
  place: Place,
  module: String,
) -> List(String) {
  let root = first_segment(module)

  // An import of a Stoa package is checked against the table, and any other
  // import only against the modules that control processes. The manifest
  // decides every other third-party module.
  case root == package.name, package.find(root) {
    True, _ -> []
    False, Ok(_) ->
      case may_use(package, place, root) {
        True -> []
        False -> [sibling_detail(package, place, root)]
      }
    False, Error(Nil) ->
      process_modules
      |> list.filter(fn(entry) { under(module, entry.0) })
      |> list.filter(fn(entry) { !may_depend(package, place, entry.1) })
      |> list.map(fn(entry) { external_detail(package, place, entry.1) })
  }
}

/// The text before the first `/`.
fn first_segment(module: String) -> String {
  case string.split_once(module, "/") {
    Ok(#(root, _)) -> root
    Error(Nil) -> module
  }
}

/// Whether a module is the prefix itself or below it.
fn under(module: String, prefix: String) -> Bool {
  module == prefix || string.starts_with(module, prefix <> "/")
}

/// Why a Stoa package may not be used here.
fn sibling_detail(package: Package, place: Place, name: String) -> String {
  "`"
  <> package.name
  <> "` may not use `"
  <> name
  <> "` "
  <> place_text(place)
  <> " (ADR-001; the allowed uses are in `lint/package`)"
}

/// Why a third-party package may not be used here.
fn external_detail(package: Package, place: Place, name: String) -> String {
  "`"
  <> package.name
  <> "` may not depend on `"
  <> name
  <> "` "
  <> place_text(place)
  <> ". Only `stoa_runtime` may use Weft, `gleam_otp` or `gleam_erlang` in "
  <> "released code, and the rest is listed in `lint/package` (ADR-001)"
}

/// Why foreign code may not be here.
fn foreign_detail(package: Package) -> String {
  "`"
  <> package.name
  <> "` may not hold foreign code, not even in its tests. Only `stoa_crypto` "
  <> "may, and the unreleased `stoa_sim` (ADR-001)"
}

/// The place, as a finding says it.
fn place_text(place: Place) -> String {
  case place {
    Released -> "in released code"
    Support -> "in tests"
  }
}

/// The byte offset of the first line that mentions a key, or the start of
/// the file. It only places the finding; the parser decides whether there
/// is one.
fn key_offset(code: String, key: String) -> Int {
  key_offset_loop(string.split(code, "\n"), key, 0)
}

/// Walks the lines with the offset of the first one left.
fn key_offset_loop(lines: List(String), key: String, offset: Int) -> Int {
  case lines {
    [] -> 0
    [line, ..rest] ->
      case mentions(line, key) {
        True -> offset
        False -> key_offset_loop(rest, key, offset + string.byte_size(line) + 1)
      }
  }
}

/// Whether a line gives this key or opens its table.
fn mentions(line: String, key: String) -> Bool {
  let line = string.trim(line)
  list.any(
    [key <> " ", key <> "=", "\"" <> key <> "\"", "[" <> key <> "]"],
    string.starts_with(line, _),
  )
  || string.ends_with(line, "." <> key <> "]")
}

/// A finding of this rule.
fn finding_at(offset: Int, detail: String) -> Raw {
  Raw(rule: finding.PackageBoundary, offset:, function: "", detail:)
}
