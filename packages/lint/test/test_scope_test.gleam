//// R19, a SKIP diagnostic printed to stdout, the rule that reads only
//// `test/`. Each case is a way that an earlier text-based check was wrong:
//// a call in a comment or a string is not a call, and a `//` inside a URL
//// does not hide the code after it. The rule gates, so one test checks the
//// `#(errors, warnings)` split as well.

import gleam/list
import lint
import lint/finding.{type Finding}
import lint/policy

// --- helpers ----------------------------------------------------------------

const test_path: String = "packages/bolt11/test/skip_test.gleam"

fn skips(code: String) -> List(Finding) {
  lint.check_tests(test_path, code)
}

// --- R19: what is reported --------------------------------------------------

pub fn a_skip_printed_with_println_is_reported_test() {
  let assert [found] =
    skips(
      "import gleam/io
pub fn t() { io.println(\"SKIP example: absent\") }
",
    )
  assert found.rule == finding.StdoutSkip
  assert found.function == "t"
  assert found.line == 2
}

pub fn a_skip_printed_with_print_is_reported_test() {
  assert list.length(skips(
      "import gleam/io\npub fn t() { io.print(\"SKIP x: y\") }\n",
    ))
    == 1
}

pub fn a_skip_message_built_by_concatenation_is_reported_test() {
  let code =
    "import gleam/io
pub fn t(name, reason) {
  io.println(
    \"SKIP \" <> name <> \": \" <> reason,
  )
}
"
  assert list.length(skips(code)) == 1
}

pub fn a_skip_with_a_comment_before_the_literal_is_reported_test() {
  let code =
    "import gleam/io
pub fn t() {
  io.println( // Prerequisite absent.
    \"SKIP example\")
}
"
  assert list.length(skips(code)) == 1
}

pub fn a_skip_piped_into_println_is_reported_test() {
  assert list.length(skips(
      "import gleam/io\npub fn t() { \"SKIP x: y\" |> io.println }\n",
    ))
    == 1
}

pub fn a_skip_through_an_import_alias_is_reported_test() {
  let code =
    "import gleam/io as out
pub fn t() { out.println(\"SKIP x: y\") }
"
  assert list.length(skips(code)) == 1
}

pub fn a_skip_through_an_unqualified_import_is_reported_test() {
  let code =
    "import gleam/io.{println as say}
pub fn t() { say(\"SKIP x: y\") }
"
  assert list.length(skips(code)) == 1
}

pub fn a_skip_in_a_nested_closure_is_reported_test() {
  let code =
    "import gleam/io
pub fn t() { fn() { case True { True -> io.println(\"SKIP x\") False -> Nil } } }
"
  assert list.length(skips(code)) == 1
}

pub fn a_url_in_a_string_does_not_hide_the_call_test() {
  let code =
    "import gleam/io
pub fn t() {
  let url = \"https://example.invalid\"
  io.println(\"SKIP example\")
}
"
  assert list.length(skips(code)) == 1
}

// --- R19: what is not -------------------------------------------------------

pub fn the_stderr_emitter_is_silent_test() {
  assert skips(
      "import gleam/io\npub fn t() { io.println_error(\"SKIP example\") }\n",
    )
    == []
}

pub fn ordinary_output_mentioning_skip_is_silent_test() {
  assert skips(
      "import gleam/io\npub fn t() { io.println(\"ordinary output mentioning SKIP\") }\n",
    )
    == []
}

pub fn a_longer_word_is_not_the_marker_test() {
  assert skips("import gleam/io\npub fn t() { io.println(\"SKIPPED x\") }\n")
    == []
}

pub fn a_call_in_a_comment_is_silent_test() {
  let code =
    "import gleam/io
pub fn t() {
  // io.println(\"SKIP example\")
  let x = 1 // io.println(\"SKIP example\")
  x
}
"
  assert skips(code) == []
}

pub fn a_call_quoted_in_a_string_is_silent_test() {
  let code =
    "pub fn t() {
  \"io.println(\\\"SKIP example\\\")\"
}
"
  assert skips(code) == []
}

pub fn another_modules_println_is_silent_test() {
  let code =
    "import logger
pub fn t() { logger.println(\"SKIP example\") }
"
  assert skips(code) == []
}

pub fn an_unimported_println_is_silent_test() {
  assert skips("pub fn t() { println(\"SKIP example\") }\n") == []
}

pub fn a_skip_in_the_middle_of_a_message_is_silent_test() {
  let code =
    "import gleam/io
pub fn t(name) { io.println(name <> \"SKIP x\") }
"
  assert skips(code) == []
}

// --- R19: scope and gate ----------------------------------------------------

pub fn an_unparseable_test_is_reported_as_r0_test() {
  let assert [found] = skips("pub fn t( { \"SKIP\"")
  assert found.rule == finding.Unparseable
}

pub fn the_ordinary_rules_do_not_read_a_stdout_skip_test() {
  let code = "import gleam/io\npub fn t() { io.println(\"SKIP x: y\") }\n"
  assert lint.check(test_path, code, policy.for_tests())
    |> list.filter(fn(found) { found.rule == finding.StdoutSkip })
    == []
}

pub fn r19_gates_test() {
  let code = "import gleam/io\npub fn t() { io.println(\"SKIP x: y\") }\n"
  assert finding.gate(skips(code), finding.error_by_default()) == #(1, 0)
}

pub fn a_test_without_the_marker_is_not_parsed_test() {
  assert skips("pub fn t( {\n  no marker, and not Gleam") == []
}
