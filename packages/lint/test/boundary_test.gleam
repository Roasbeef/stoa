//// R23 (package boundaries) and the part of R6 that checks for printing and
//// randomness.
////
//// Each rule is tested in a source import and in `gleam.toml`, and has a
//// case it must refuse beside one it must allow. A rule that refused
//// everything would pass the first half of these tests. Most names here are
//// packages that do not exist yet, which is how the tests show that those
//// packages will be held to the rules from their first commit.

import gleam/list
import gleam/string
import lint
import lint/boundary
import lint/finding.{type Finding}
import lint/package
import lint/policy

// --- helpers ----------------------------------------------------------------

/// R23's findings for a source that imports `module`, in one of the
/// package's source directories.
fn importing(
  package: String,
  directory: String,
  module: String,
) -> List(Finding) {
  lint.check_boundary(
    path(package, directory),
    "import " <> module <> "\n\npub fn f() { 1 }\n",
  )
}

/// A module under the package's own root, in one of its directories.
fn path(package: String, directory: String) -> String {
  "packages/" <> package <> "/" <> directory <> "/" <> package <> "/x.gleam"
}

/// R23's findings for a manifest with one line in one table.
fn declaring(package: String, table: String, line: String) -> List(Finding) {
  manifest(package, "[" <> table <> "]\n" <> line <> "\n")
}

/// R23's findings for a manifest that names its package correctly.
fn manifest(package: String, body: String) -> List(Finding) {
  lint.check_manifest(
    "packages/" <> package <> "/gleam.toml",
    "name = \"" <> package <> "\"\n" <> body,
  )
  |> list.filter(fn(found) { found.rule == finding.PackageBoundary })
}

/// A sibling dependency, as `gleam.toml` writes it.
fn sibling(name: String) -> String {
  name <> " = { path = \"../" <> name <> "\" }"
}

/// Checks that a package may not use another one anywhere in `src/` or
/// `[dependencies]`.
fn refused_in_released_code(package: String, name: String) -> Nil {
  assert importing(package, "src", name) != [] as { package <> " " <> name }
  assert importing(package, "src", name <> "/thing") != []
  assert declaring(package, "dependencies", sibling(name)) != []
  Nil
}

/// Checks that a package may not use another one anywhere at all.
fn refused_everywhere(package: String, name: String) -> Nil {
  refused_in_released_code(package, name)
  assert importing(package, "test", name) != [] as { package <> " " <> name }
  assert importing(package, "dev", name) != []
  assert declaring(package, "dev_dependencies", sibling(name)) != []
  Nil
}

/// Checks that a package may use another one in `src/` and
/// `[dependencies]`.
fn allowed(package: String, name: String) -> Nil {
  assert importing(package, "src", name) == [] as { package <> " " <> name }
  assert importing(package, "test", name <> "/thing") == []
  assert declaring(package, "dependencies", sibling(name)) == []
  Nil
}

/// The packages that are released.
fn released() -> List(String) {
  package.names()
  |> list.filter(fn(name) { name != "stoa_sim" })
}

// --- the direction of each dependency ----------------------------------------

pub fn bolt11_and_macaroon_use_no_protocol_package_test() {
  list.each(["bolt11", "macaroon"], fn(own) {
    ["bolt11", "macaroon", "l402", "mpp", "stoa"]
    |> list.filter(fn(name) { name != own })
    |> list.each(refused_everywhere(own, _))
    allowed(own, "stoa_secret")
  })
}

pub fn the_secret_type_uses_no_stoa_package_test() {
  package.names()
  |> list.filter(fn(name) { name != "stoa_secret" })
  |> list.each(refused_everywhere("stoa_secret", _))
}

pub fn l402_and_mpp_never_use_each_other_test() {
  refused_everywhere("l402", "mpp")
  refused_everywhere("mpp", "l402")
  allowed("l402", "bolt11")
  allowed("l402", "macaroon")
  allowed("mpp", "bolt11")
}

pub fn only_stoa_and_the_simulation_use_both_protocols_test() {
  let both =
    list.filter(package.names(), fn(name) {
      importing(name, "src", "l402") == []
      && importing(name, "src", "mpp") == []
    })
  assert both == ["stoa", "stoa_sim"]

  let declared =
    list.filter(package.names(), fn(name) {
      declaring(name, "dependencies", sibling("l402")) == []
      && declaring(name, "dependencies", sibling("mpp")) == []
    })
  assert declared == ["stoa", "stoa_sim"]
}

pub fn no_protocol_package_uses_the_runtime_or_the_simulation_test() {
  list.each(policy.portable_packages(), fn(name) {
    refused_everywhere(name, "stoa_runtime")
    refused_everywhere(name, "stoa_sim")
    refused_in_released_code(name, "stoa_crypto")
  })
}

/// A protocol package may use `stoa_crypto` only in its tests. Moving the
/// same import or dependency to released code is refused.
pub fn a_test_only_package_never_reaches_src_test() {
  ["bolt11", "macaroon", "l402", "mpp", "stoa"]
  |> list.each(fn(name) {
    assert importing(name, "test", "stoa_crypto") == []
    assert importing(name, "dev", "stoa_crypto") == []
    assert declaring(name, "dev_dependencies", sibling("stoa_crypto")) == []
    assert declaring(name, "dev-dependencies", sibling("stoa_crypto")) == []

    assert importing(name, "src", "stoa_crypto") != []
    assert declaring(name, "dependencies", sibling("stoa_crypto")) != []
  })

  assert importing("stoa_crypto", "test", "macaroon") == []
  refused_in_released_code("stoa_crypto", "macaroon")
  refused_in_released_code("stoa_crypto", "bolt11")
}

pub fn the_runtime_uses_only_stoa_and_the_crypto_package_test() {
  allowed("stoa_runtime", "stoa")
  allowed("stoa_runtime", "stoa_crypto")
  ["stoa_secret", "bolt11", "macaroon", "l402", "mpp", "stoa_sim", "lint"]
  |> list.each(refused_everywhere("stoa_runtime", _))
}

pub fn the_simulation_uses_anything_and_nothing_released_uses_it_test() {
  package.names()
  |> list.filter(fn(name) { name != "stoa_sim" })
  |> list.each(allowed("stoa_sim", _))
  list.each(released(), refused_everywhere(_, "stoa_sim"))
}

pub fn nothing_released_uses_the_linter_test() {
  released()
  |> list.filter(fn(name) { name != "lint" })
  |> list.each(refused_everywhere(_, "lint"))
}

// --- Weft and the OTP packages -------------------------------------------------

const process_packages: List(#(String, String)) = [
  #("weft", "weft/state_machine"),
  #("gleam_otp", "gleam/otp/actor"),
  #("gleam_erlang", "gleam/erlang/process"),
]

pub fn only_the_runtime_uses_weft_or_otp_test() {
  list.each(process_packages, fn(entry) {
    let #(dependency, module) = entry
    let line = dependency <> " = \">= 1.0.0\""

    let importers =
      list.filter(package.names(), fn(name) {
        importing(name, "src", module) == []
      })
    assert importers == ["stoa_runtime", "stoa_sim"] as dependency

    let declarers =
      list.filter(package.names(), fn(name) {
        declaring(name, "dependencies", line) == []
      })
    assert declarers == ["stoa_runtime", "stoa_sim"] as dependency
  })
}

/// A development dependency or a test import is not a way around the rule.
pub fn tests_may_not_use_weft_or_otp_either_test() {
  released()
  |> list.filter(fn(name) { name != "stoa_runtime" })
  |> list.each(fn(name) {
    list.each(process_packages, fn(entry) {
      assert importing(name, "test", entry.1) != [] as name
      assert declaring(name, "dev_dependencies", entry.0 <> " = \">= 1.0.0\"")
        != []
    })
  })
}

pub fn a_module_whose_name_only_starts_like_weft_is_allowed_test() {
  assert importing("bolt11", "src", "wefty/thing") == []
  assert importing("bolt11", "src", "gleam/otpish") == []
}

// --- third-party dependencies ---------------------------------------------------

pub fn a_released_dependency_must_be_on_the_list_test() {
  assert declaring("mpp", "dependencies", "gleam_stdlib = \">= 1.0.0\"") == []
  assert declaring("mpp", "dependencies", "gleam_httpc = \">= 1.0.0\"") != []
  assert declaring("mpp", "dependencies", "qcheck = \">= 1.0.0\"") != []
  assert declaring("stoa_crypto", "dependencies", "gleam_crypto = \">= 1.0.0\"")
    != []
}

pub fn a_test_dependency_must_be_on_its_own_list_test() {
  assert declaring("mpp", "dev_dependencies", "qcheck = \">= 1.0.0\"") == []
  assert declaring("mpp", "dev_dependencies", "gleam_httpc = \">= 1.0.0\"")
    != []
}

pub fn the_linter_keeps_its_own_dependencies_test() {
  assert declaring("lint", "dependencies", "tom = \">= 2.1.0\"") == []
  assert declaring("lint", "dependencies", "gleam_json = \">= 1.0.0\"") != []
}

// --- every way to write a dependency ---------------------------------------------

pub fn every_spelling_of_a_dependency_is_read_test() {
  [
    "[dependencies]\nl402 = { path = \"../l402\" }\n",
    "[dependencies]\n\"l402\" = { path = \"../l402\" }\n",
    "[dependencies.l402]\npath = \"../l402\"\n",
    "[\"dependencies\"]\nl402 = { path = \"../l402\" }\n",
    "dependencies = { l402 = { path = \"../l402\" } }\n",
    "dependencies.l402.path = \"../l402\"\n",
    "[dev_dependencies]\nl402 = { path = \"../l402\" }\n",
    "[dev-dependencies]\nl402 = { path = \"../l402\" }\n",
    "[dev-dependencies.l402]\npath = \"../l402\"\n",
  ]
  |> list.each(fn(body) {
    assert list.length(manifest("mpp", body)) == 1 as body
  })
}

pub fn a_commented_dependency_is_not_one_test() {
  assert manifest("mpp", "[dependencies]\n# l402 = { path = \"../l402\" }\n")
    == []
}

pub fn a_manifest_that_does_not_parse_is_refused_test() {
  assert manifest("mpp", "[dependencies\n") != []
  assert manifest("mpp", "dependencies = 1\n") != []
}

/// A package of the same name from Hex, from another repository, or from
/// another folder must not replace a Stoa package.
pub fn a_stoa_package_comes_only_from_this_repository_test() {
  [
    "bolt11 = \">= 1.0.0\"",
    "bolt11 = { path = \"../../../elsewhere/bolt11\" }",
    "bolt11 = { path = \"../macaroon\" }",
    "bolt11 = { git = \"https://example.invalid/x\", ref = \"a\", path = \"../bolt11\" }",
  ]
  |> list.each(fn(line) {
    assert declaring("mpp", "dependencies", line) != [] as line
  })
}

pub fn a_third_party_package_may_not_come_from_a_path_test() {
  assert declaring(
      "mpp",
      "dependencies",
      "gleam_stdlib = { path = \"../../../stdlib\" }",
    )
    != []

  // A Git dependency's `path` is a folder in the other repository.
  assert declaring(
      "stoa_runtime",
      "dependencies",
      "weft = { git = \"https://example.invalid/w\", ref = \"a\", path = \"w\" }",
    )
    == []
}

pub fn a_manifest_finding_points_to_its_line_test() {
  let assert [found] =
    manifest("mpp", "\n[dependencies]\nl402 = { path = \"../l402\" }\n")
  assert found.line == 4
}

// --- packages that no rule knows ---------------------------------------------------

pub fn an_unknown_package_is_refused_everywhere_test() {
  assert manifest("l403", "") != []
  assert importing("l403", "src", "gleam/list") != []
  assert importing("l403", "test", "gleam/list") != []
  assert lint.check_native("packages/l403/src/l403_ffi.erl") != []
}

pub fn a_package_must_use_its_directory_name_test() {
  let named = fn(name) {
    lint.check_manifest(
      "packages/bolt11/gleam.toml",
      "name = \"" <> name <> "\"\n",
    )
  }
  assert named("bolt11") == []
  assert named("stoa_runtime") != []
  assert lint.check_manifest("packages/bolt11/gleam.toml", "") != []
}

pub fn a_manifest_outside_the_package_directory_is_refused_test() {
  ["gleam.toml", "packages/a/bolt11/gleam.toml", "extras/bolt11/gleam.toml"]
  |> list.each(fn(path) {
    assert lint.check_manifest(path, "name = \"bolt11\"\n") != [] as path
  })
}

/// If another package could own the `l402` root, an import of `l402` from
/// it would be checked against the wrong row.
pub fn a_released_module_must_be_under_its_package_root_test() {
  let at = fn(inner) {
    lint.check_boundary("packages/mpp/" <> inner, "pub fn f() { 1 }\n")
  }
  assert at("src/mpp.gleam") == []
  assert at("src/mpp/charge.gleam") == []
  assert at("src/l402/charge.gleam") != []
  assert at("src/mppx.gleam") != []
  assert at("test/support/gen.gleam") == []
}

// --- foreign code --------------------------------------------------------------------

const external: String =
  "@external(erlang, \"erlang\", \"phash2\")
pub fn hash(term: String) -> Int
"

pub fn foreign_code_is_only_in_the_crypto_and_simulation_packages_test() {
  ["src", "test", "dev"]
  |> list.each(fn(directory) {
    let with_external =
      list.filter(package.names(), fn(name) {
        lint.check_boundary(path(name, directory), external) == []
      })
    assert with_external == ["stoa_crypto", "stoa_sim"]

    [".erl", ".hrl", ".mjs", ".js", ".ex", ".so"]
    |> list.each(fn(ending) {
      let with_file =
        list.filter(package.names(), fn(name) {
          lint.check_native(
            "packages/" <> name <> "/" <> directory <> "/ffi" <> ending,
          )
          == []
        })
      assert with_file == ["stoa_crypto", "stoa_sim"]
    })
  })
}

pub fn foreign_code_in_a_source_that_does_not_parse_is_reported_test() {
  let rules =
    lint.check_boundary(path("mpp", "test"), external <> "\npub fn ( { ")
    |> list.map(fn(found) { found.rule })
  assert list.contains(rules, finding.PackageBoundary)
  assert list.contains(rules, finding.Unparseable)
}

pub fn a_data_file_is_not_foreign_code_test() {
  assert lint.check_native("packages/bolt11/test/vectors/spec.json") == []
  assert boundary.is_native("packages/bolt11/test/vectors/spec.json") == False
}

/// R6 still requires `stoa_crypto` to keep its externals in one kind of
/// module, so R23's permission does not spread them through the package.
pub fn the_crypto_package_still_confines_its_externals_test() {
  let rules = fn(path) {
    lint.check(path, external, policy.default())
    |> list.map(fn(found) { found.rule })
  }
  let inside = "packages/stoa_crypto/src/stoa_crypto/internal/ffi_hash.gleam"
  assert !list.contains(rules(inside), finding.PortablePurity)
  assert list.contains(
    rules("packages/stoa_crypto/src/stoa_crypto.gleam"),
    finding.PortablePurity,
  )
}

/// The linter that this one was copied from allowed two modules, by name,
/// to hold externals outside `internal/ffi_*`. Stoa has no such exception.
pub fn no_module_is_exempt_by_name_test() {
  ["host/bootstrap", "tui/internal/workspace_file"]
  |> list.each(fn(module) {
    let found =
      lint.check(
        "packages/stoa_crypto/src/" <> module <> ".gleam",
        external,
        policy.default(),
      )
    assert list.any(found, fn(f) { f.rule == finding.PortablePurity })
  })
}

// --- printing and randomness -----------------------------------------------------------

/// Whether R6 finds something in a `bolt11` source.
fn impure(package: String, code: String) -> Bool {
  lint.check(
    "packages/" <> package <> "/src/" <> package <> "/x.gleam",
    code,
    policy.default(),
  )
  |> list.any(fn(found) { found.rule == finding.PortablePurity })
}

pub fn a_pure_package_may_not_print_or_draw_randomness_test() {
  [
    "import gleam/io\n\npub fn f() { io.println(\"x\") }\n",
    "pub fn f(x) { echo x }\n",
    "import gleam/int\n\npub fn f() { int.random(5) }\n",
    "import gleam/int as number\n\npub fn f() { number.random(5) }\n",
    "import gleam/int.{random}\n\npub fn f() { random(5) }\n",
    "import gleam/int.{random as draw}\n\npub fn f() { draw(5) }\n",
    "import gleam/float\n\npub fn f() { float.random() }\n",
    "import gleam/list\n\npub fn f(xs) { list.shuffle(xs) }\n",
    "import gleam/list\n\npub fn f(xs) { xs |> list.sample(2) }\n",
  ]
  |> list.each(fn(code) {
    assert impure("bolt11", code) as code
    assert !impure("stoa_runtime", code) as code
  })
}

pub fn ordinary_code_is_not_called_impure_test() {
  [
    "import gleam/int\n\npub fn f(x) { int.to_string(x) }\n",
    "import gleam/list\n\npub fn f(xs) { list.map(xs, fn(x) { x }) }\n",
    "import thing as int\n\npub fn f() { int.random(5) }\n",
    "// echo, and int.random\npub fn f() { \"echo int.random(5)\" }\n",
  ]
  |> list.each(fn(code) {
    assert !impure("bolt11", code) as code
  })
}

// --- the gate and the text ----------------------------------------------------------------

pub fn r23_gates_test() {
  let found = importing("l402", "src", "mpp")
  assert finding.gate(found, finding.error_by_default()) == #(1, 0)
  let assert [only] = found
  assert string.contains(only.detail, "`l402` may not use `mpp`")
}
