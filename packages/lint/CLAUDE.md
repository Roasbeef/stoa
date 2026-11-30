# lint

## Purpose

Stoa's own linter. The compiler and the formatter cannot check the rules
that this project depends on. The most important ones keep the packages
apart, keep foreign code in one released package, and keep the protocol
packages pure. The others are about style. The linter was adapted from
Pondline's, which was adapted from Loom's.

It is a developer tool, not a security control. It helps the people who
work on Stoa follow the rules. It cannot stop someone who is trying to
break them.

## How it runs

`scripts/lint.sh` runs `lint/cli`, and `make lint` and `make check` run that
script. The last line of output is `# <errors> <warnings>`. The script
fails if there are any errors, or if that line is missing.

- **The script passes paths relative to this package.** `lint/cli` finds a
  package by splitting each path at `/src/`. An absolute path can contain
  an earlier one, such as `~/gocode/src/...`. The linter would then look
  for a `gleam.toml` that does not exist. In the linter that this one came
  from, it then skipped the manifest without saying so. That meant R6
  never checked a manifest in such a checkout. A file that cannot be read
  is now an error too.
- **R23 checks whole packages**, whichever paths are given: the manifest,
  and every file in `src/`, `test/` and `dev/`. A full run also passes
  every `gleam.toml` in the repository, so it finds a package that is
  nested, or has no `src/`.
- **R19** reads tests in every run. The other rules check tests only with
  `--tests`. No source is exempt from a rule because of its header.
- It reads each source twice. The first time, it collects the combinators
  that R1 must know. The second time, it checks every rule.

Options: `--error=R5` makes a rule fail this run, `--depth=N` changes R2's
limit, and `--limit=N` shows N findings for each rule (0 shows all).
`--quiet` shows only the totals, `--tests` checks tests with every rule,
and `--multi-subject` makes R3 check a `case` with more than one subject.

## Modules

- `lint/package` is the **only list of packages**. Each row has a package's
  role, the Stoa packages its `src/` may use, and the extra ones that only
  its tests may use. The role decides its third-party packages and
  whether it may have foreign code. R6's pure packages, R16's roots, R4's
  exemption, and R21's and R22's packages all come from this list.
- `lint/boundary` is R23. It reads a manifest with `tom`, and finds
  externals in the tokens.
- `lint/portable` is R6.
- `lint` has the library functions: `check`, `check_with`, `check_tests`,
  `check_boundary`, `check_native`, `check_manifest` and `package_of`.
- `lint/finding` has the rules, their names, and `error_by_default`, with a
  reason for each rule that fails the build. `gate` divides findings into
  errors and warnings.
- `lint/policy` has the limits, and the functions that R1 and R5 know.
- `lint/scan` is the walk over the AST for R1 to R5, R7 to R9 and R12.
- `lint/layout` is R10, R11 and R21. `lint/source` has the token scans and
  the table of lines.
- R13 to R19 and R22 each have a module: `spine`, `transitions`,
  `state_first`, `qualified`, `flow_order`, `unnamed_helper`, `skip_stdout`
  and `function_doc`. `lint/module_doc` and `lint/calls` are shared.
- `lint/cli` is the only module that performs I/O.

## Rules

A rule marked **error** fails the build.

| Rule | What it finds |
| --- | --- |
| R0 **error** | A source that does not parse. Most other rules cannot check one. |
| R1 **error** | A costly argument to an eager function, such as `bool.guard`'s `return:`. Combinators in this repository are found by their signature. |
| R2 **error** | `case` expressions nested more than three deep. |
| R3 | A last arm that matches anything, where the variants could be listed. |
| R4 **error** | `panic` or `let assert` in `src/`, except in `stoa_sim`. |
| R5 | A list or string that is measured in full, just to compare it with a bound. |
| R6 **error** | In a protocol package: `@external`, `gleam_erlang` or `gleam_otp`, `gleam/io`, `echo`, or the standard library's random functions. In any package: `@external` outside `internal/ffi_*.gleam`. |
| R7 **error** | A `let assert` in `src/` with no message. |
| R8 | A private function with more than seven parameters and only one caller. |
| R9 | A `Bool` as a parameter or a field. |
| R10 **error** | A comment with no blank line above it. |
| R11 **error** | More than eight statements with no break. A statement with a `case` or a longer closure counts as two. |
| R12 | A closure that keeps a whole record, when it uses only some of the fields. |
| R13 **error** | A module of 1000 lines or more with no `## Flow` section, or a Flow section that names a function the module does not have. |
| R14 **error** | A transition table whose rows are not exactly its type's variants. |
| R15 **error** | A state machine's types defined after its first function. |
| R16 **error** | A function imported from a Stoa module without its qualifier. |
| R17 | A module in which most helpers are above their first caller. |
| R18 | A short helper with one caller, which the module's documentation does not name. |
| R19 **error** | A skipped test that prints to stdout, which EUnit discards when the test passes. |
| R21 **error** | A `case` statement with no comment that explains it, or no blank line before or after it. |
| R22 **error** | A function without documentation, if it is public, or private and longer than six lines. |
| R23 **error** | Any of the boundary problems below. |

**R23** finds all of these:

- A package that is not in `lint/package`. That includes one in another
  directory, or whose `gleam.toml` has another name.
- A module in `src/` that is not under its package's own name.
- An import or dependency that the package's row does not allow. Only
  tests can use the extra packages. `src/` and `[dependencies]` are never
  checked against that list. R23 also checks `[dev-dependencies]`, the
  other spelling that Gleam accepts.
- A third-party dependency that is not allowed for the package's role. The
  list says what is allowed, and everything else is refused, so a new HTTP
  client or OTP wrapper is refused too. Only `stoa_runtime` and
  `stoa_sim` may use Weft, `gleam_otp` or `gleam_erlang`, in `src/` or in
  tests.
- A Stoa package that comes from anywhere but `../<name>`, or another
  package that comes from a path.
- `@external` or a native file, such as `.erl` or `.mjs`, in any source
  directory, unless the package is `stoa_crypto` or `stoa_sim`.
- A `gleam.toml` that is not valid TOML, or any file it cannot read. If a
  source does not parse, R23 gives R0, even for a test.

R23 cannot check everything in ADR-001. It cannot tell whether a pure
function is correct, or whether a runtime process makes a decision that
belongs in the pure step. It also cannot tell whether an effect waited for
its event.

R20 is not used. It was a rule about browser tests in Loom. The linter also
had a row for one function in Loom, and exceptions by name for two modules
outside `internal/ffi_*`. It also skipped any file with a `DO NOT EDIT`
header, which Pondline needed for its generated SQL. All of those were
removed. A file could have used the header to avoid the rule on foreign
code.

## Relationships

It depends on `glance`, `glexer`, `simplifile`, `filepath`, `argv`, `tom`
and `gleam_regexp`. No Stoa package depends on it, and it depends on none.
R23 keeps it that way. It has no foreign code.

## When you change it

- **Adding a package, or letting one use another, starts with the ADR.**
  Then change the row in `lint/package`, and the tests in
  `boundary_test.gleam`.
- A rule may fail the build only if it can be decided from the source, has
  no findings today, and protects something worth a failed build. Write
  that reason in `finding.error_by_default`. If a rule that fails the build
  finds something, fix the source. Do not change the rule to a warning.
- Each rule needs a test that it must find and a test that it must not.
  Each rule that fails the build also needs a test of `finding.gate`.
- Before you change a layout rule, run `gleam format --stdin`. A rule must
  not ask for a blank line that the formatter removes.
- A `case` over a `glance` type names every variant. The compiler then
  finds each place that must change if `glance` adds a new one.
- `glance` can still panic on some input that no one has found, and the
  linter would then stop. The script would fail, because the last line
  would be missing.
