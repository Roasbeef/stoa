# Gleam for Stoa: style, idiom and a short tour of the language

This guide collects conventions from the official `gleam-lang` repositories
and from the official [conventions, patterns and anti-patterns
document](https://gleam.run/documentation/conventions-patterns-and-anti-patterns/).
Part I is a short tour for people new to Gleam. Parts II and III are the
rules for style and idiom. Part IV is Stoa's own policy, which serves the
design in `docs/adr/001-design.md`. The guide was adapted from Pondline's,
which was itself adapted from Loom's.

`make lint` runs the house rules in `packages/lint` and is part of
`make check`. Some rules fail the build, and the others are warnings for a
reviewer. The `CLAUDE.md` in `packages/lint` says what each rule checks.

---

## Part I — A brief tour of the language

Gleam is a small, statically typed, immutable, expression-based language that
compiles to Erlang (our target) and JavaScript. The fastest way to build the
right mental model is by what it deliberately **does not have**:

- **No loops.** Iteration is recursion, almost always via `gleam/list`
  functions (`map`, `filter`, `fold`, …).
- **No `if`/`else`.** All flow control is `case` pattern matching, with
  compiler-checked exhaustiveness.
- **No early return.** Everything is an expression; a function's value is its
  last expression.
- **No null.** `Nil` is a unit type, not a member of other types. Absence is
  modeled with `Option(a)`.
- **No exceptions.** Fallible functions return `Result(a, e)` and the
  compiler forces callers to handle both cases.
- **No mutation.** Rebinding with `let` shadows; it never mutates. Records,
  lists, and dicts are persistent data structures.
- **No overloading, no macros, no type classes, no OOP, no reflection.**
  First-class functions and pattern matching are the whole toolkit. (The
  no-reflection property matters here too: bytes from a message can never
  name a function or a module.)

### Bindings, blocks, and expressions

```gleam
let x = "Original"
let x = "New"          // rebinding shadows; nothing was mutated
let _ignored = 1000    // leading underscore silences unused warnings

let celsius = { fahrenheit - 32 } * 5 / 9   // blocks group; last expr is the value
```

Type annotations on `let` are legal but unidiomatic — annotate functions, not
bindings.

### Numbers, strings, bools

Operators are not overloaded: `Int` uses `+ - * / %`, `Float` uses
`+. -. *. /.` and `>.`-style comparisons. `<>` concatenates strings. Use
underscores in long literals: `1_000_000`. On the Erlang target integers are
arbitrary precision; division by zero is defined as zero (stdlib offers
`Result`-returning alternatives). `&&`/`||` short-circuit.

### Lists and tuples

`List(a)` is an immutable singly-linked list: prepending (`[x, ..rest]`) is
cheap; indexing is not — if you need random access, a list is the wrong
structure. Tuples `#(1, 2.2, "three")` are for quick ad-hoc grouping; reach
for a named record once a tuple crosses a function boundary or grows past two
or three elements.

### Custom types and records

```gleam
pub type SchoolPerson {
  Teacher(name: String, subject: String)
  Student(name: String)
}

let teacher = Teacher(name: "Ms Doe", subject: "ICT")
let renamed = Teacher(..teacher, name: "Ms Ray")   // record update: a new value
```

A single-variant custom type whose variant shares the type's name is Gleam's
struct. Field access via `record.name` works across variants only when the
field has the same name, position, and type in every variant; otherwise
pattern-match first. Type parameters are lowercase names:
`pub type Option(inner) { Some(inner) None }`.

### Pattern matching

`case` is the only conditional, and its exhaustiveness checking is the
language's headline refactoring tool:

```gleam
case lists, limit {
  [], _ -> []
  [first, ..] , l if first > l -> [first]     // guards: no function calls allowed
  [_, ..rest], l -> search(rest, l)
}
```

Patterns compose: multiple subjects (`case x, y`), alternatives
(`2 | 4 | 6 -> ...`), aliases (`[_, ..] as pair`), string prefixes
(`"Hello, " <> name -> ...`), list shapes (`[_, _, ..]`), and bit arrays
(`<<len:size(16), rest:bits>>`).

### Recursion and tail calls

Loops are written as recursion with an accumulator; the tail-recursive worker
is a private function suffixed `_loop`, and the accumulator never leaks into
the public signature:

```gleam
pub fn factorial(x: Int) -> Int {
  factorial_loop(x, 1)
}

fn factorial_loop(x: Int, accumulator: Int) -> Int {
  case x {
    0 | 1 -> accumulator
    _ -> factorial_loop(x - 1, accumulator * x)
  }
}
```

### Result, Option, Nil

`Result(a, e)` is the error channel; `Option(a)` is a data-modeling type.
The official policy (from the stdlib's own docs): **all fallible functions
return `Result`** — `Nil` as the error when there is nothing to say — and
`Option` is only for optional values in arguments and data structures.

```gleam
pub type PurchaseError {
  NotEnoughMoney(required: Int)
  NotLuckyEnough
}

fn buy_pastry(money: Int) -> Result(Int, PurchaseError) {
  case money >= 5 {
    True -> Ok(money - 5)
    False -> Error(NotEnoughMoney(required: 5))
  }
}
```

### `use` expressions

`use` is sugar for passing the rest of the block as a final-argument
callback. It is how Gleam recovers flat, readable error propagation without
exceptions or early returns:

```gleam
pub fn log_in() -> Result(String, Nil) {
  use username <- result.try(get_username())
  use password <- result.try(get_password())
  use greeting <- result.map(authenticate(username, password))
  greeting <> ", " <> username
}
```

Everything below a `use` line becomes `fn(username) { ... }` passed to
`result.try`. The same mechanism powers `bool.guard` (early-exit),
`decode.field` (decoders), and resource-scoping helpers. Overuse hurts
clarity: keep the right-hand side a simple call, and prefer a plain function
call when `use` buys no indentation.

### Labelled arguments

Labels make call sites read as prose, cost nothing at runtime, and may be
reordered or omitted:

```gleam
pub fn fold(over list: List(a), from initial: acc, with fun: fn(acc, a) -> acc) -> acc

list.fold(over: items, from: 0, with: int.add)
```

The shorthand `Cat(name:, lives:)` punning collapses `name: name` — used
heavily in both construction and destructuring (`let Request(headers:, ..)`).

### Opaque types

`pub opaque type` exports the type but not its constructors, so invariants
can be enforced by smart constructors — the module boundary becomes a proof
boundary:

```gleam
pub opaque type PositiveInt {
  PositiveInt(inner: Int)
}

pub fn new(i: Int) -> PositiveInt {
  case i >= 0 {
    True -> PositiveInt(i)
    False -> PositiveInt(0)
  }
}
```

### The crash ladder

Four escalating crash mechanisms, all supporting `as "message"`, all
discouraged outside their niche:

| Construct | Meaning | Where it's acceptable |
|---|---|---|
| `todo` | unfinished code (compiler warns) | during development only |
| `panic` | "this is unreachable" | almost never; prefer types that make the state impossible |
| `let assert Ok(x) = ...` | partial pattern, crash on mismatch | tests; documented invariants |
| `assert expr` | boolean check, crash on `False` | test code |

### Externals and targets

`@external(erlang, "module", "function")` binds a Gleam signature to foreign
code; the annotation is trusted unchecked, so FFI is the one place where the
type system takes your word for it. External types
(`pub type Pid` with no constructors) name foreign values without exposing
structure. A function can carry an external for one target and a Gleam body
as the fallback for the other. Details and house rules in Part III.

---

## Part II — Code style

### Formatting

`gleam format` is canonical and has no configuration. All code is formatted;
CI runs `gleam format --check`. Never hand-align anything; never argue with
the formatter. Build with `--warnings-as-errors` in CI; no warnings in
committed code.

### Naming

The compiler enforces `snake_case` for values/functions/modules and
`PascalCase` for types and constructors. On top of that, the official
conventions:

- **Write names in full.** `capacity`, not `cap`; `process_data(session)`,
  not `proc_dat(ss)`. The ecosystem uses full words even for long names
  (`absolute_value`, `exclusive_or`).
- **Acronyms are single words**: `Json`, `parse_http` — never `JSON`.
- **Module names are singular** (`payment_hash`, not `payment_hashes`), one
  concept per module, path segments included.
- **No design-pattern or category-theory names.** `monadic_bind`,
  `app/utilities`, `Monoid` — all officially called out as anti-patterns.
  Name things for the domain.

The stdlib's verb vocabulary is consistent enough to treat as a contract —
reuse it rather than inventing synonyms:

| Name shape | Meaning | Examples |
|---|---|---|
| `map` | transform the inner value(s) | `list.map`, `result.map` |
| `try` / `try_*` | same, but the callback is fallible and short-circuits | `result.try`, `list.try_map`, `list.try_fold` |
| `fold` | accumulate; callback is `fn(acc, a) -> acc`, accumulator first | `list.fold`, `list.index_fold` |
| `each` | side effects, returns `Nil` | `list.each` |
| `filter_map` | keep the `Ok`s | `list.filter_map` |
| `is_*` | predicate | `is_empty`, `is_ok` |
| `to_*` / `from_*` | conversion | `to_string`, `from_list` |
| `x_to_y` | conversion when both ends need naming | `method_to_string` |
| `parse_*` | fallible from-string | `parse_method` |
| `lazy_*` | thunk instead of eager value | `lazy_unwrap`, `lazy_guard` |
| `new` | empty/default constructor | `dict.new`, `request.new` |
| `*_loop` | private tail-recursive worker | `map_loop`, `parse_body_loop` |
| `do_*` | private per-target or arg-order-adapting impl | `do_insert`, `do_parse` |
| `*_forever` | infinite-timeout variant | `receive_forever`, `call_forever` |

Drop redundant type prefixes when the module carries the type's name:
`identifier.to_string`, never `identifier.identifier_to_string`. Getters
have no `get_` prefix unless paired with a `set_` (`get_header`/`set_header`).

### Module organization

- **Do not prematurely split modules.** Large modules are not a problem; the
  official conventions doc explicitly warns that fragmenting into
  `client`/`config`/`error`/`types` modules is an anti-pattern "especially
  common with AI-generated code." Split by business domain
  (`mpp/charge`, `l402/identifier`), never by kind (`mpp/types`,
  `mpp/helpers`).
- All modules live under the package's namespace directory
  (`src/mpp.gleam` + `src/mpp/...`, which R23 checks); never place modules in
  another package's namespace.
- Code that must be `pub` for testing but is not API goes in
  `internal` modules (the default `internal_modules` glob covers
  `$PACKAGE/internal[/*]`), or is marked `@internal`.
- Three source directories with strict roles: `src` (may import only
  dependencies and `src`), `test`, and `dev` (both may import anything).
- Tool configuration lives in `gleam.toml` under `[tools.*]`, not in
  standalone config files.

### Imports

Functions and constants are used **qualified** (`list.reverse`, not
`import gleam/list.{reverse}`). Types are commonly imported unqualified with
the `type` keyword, along with ubiquitous constructors:

```gleam
import gleam/erlang/process.{type Pid, type Subject}
import gleam/option.{type Option, None, Some}
import gleam/otp/static_supervisor.{type Supervisor} as supervisor
```

Module aliasing (`as supervisor`) is fine when it improves call sites.

### Type annotations

Annotate **all module functions** — arguments and return type, private
functions included (the stdlib annotates its `_loop` workers too). Do not
annotate `let` bindings.

### Doc comments

`////` for module docs at the top of the file; `///` on every public
function, type, and even individual record fields and variants. Function
docs use an `## Examples` section (plural, even for one), each example in
its own fenced block, calling the function module-qualified, written as a
runnable `assert`:

```gleam
/// Returns the first element of a list, if there is one.
///
/// ## Examples
///
/// ```gleam
/// assert list.first([]) == Error(Nil)
/// ```
///
/// ```gleam
/// assert list.first([0]) == Ok(0)
/// ```
///
pub fn first(list: List(a)) -> Result(a, Nil)
```

For side-effecting or nondeterministic examples, use the `// -> result`
comment convention instead of `assert`. Docs also state complexity and
per-target behavior where relevant ("runs in linear time", "constant time on
Erlang, linear on JavaScript"), and every function that can panic documents
it under a `# Panics` heading. Module docs may be long-form tutorials —
`gleam/otp/actor` and `gleam/dynamic/decode` both carry ~150+ line worked
examples, and the otp repo compiles its module-doc example as a real test.

Lead documentation with the contract a caller cannot recover from the type
signature alone. For a process or effect boundary, answer three questions in
this order:

1. **Why does this boundary exist?** Name the race, failure domain, security
   property, or ownership rule which requires it.
2. **How does it preserve that property?** Describe the message order, state
   transition, supervision relationship, or durable write that carries the
   invariant.
3. **What may the caller rely on?** State the acknowledgement, terminal state,
   error meaning, and any work which can remain after return.

The name and signature already say what values move. A comment which stops at
"starts a worker" or "returns a result" has not documented the API.

Private helpers longer than `policy.function_doc_lines` (default 6 lines, where
R18's short-helper census leaves off) also carry a `///` doc comment stating
what the helper establishes so a reader does not have to reconstruct it from
the body. Lint R22 (`function-doc`) checks `///` doc comments on public
functions and on private helpers above that line threshold.

### Plain comments: the literate register

Comment liberally, in a literate register. The reader of a Stoa module
should be able to follow the *story* of the code from its comments alone:
long modules open sections with a short banner comment saying what the
section owns; non-obvious function bodies open with a sentence or two of
prose stating the mechanism and why it is shaped that way; `case` arms in
intricate logic carry the reasoning for the arm, not a restatement of it.
The stdlib's merge-sort commentary and the `secp256k1` module in `bolt11`
are the register to imitate.

In particular, explain **why this operation occurs here** and **how its order
preserves the invariant**. Do not translate syntax into prose:

```gleam
// Bad: restates the next line.
// Check the signature.
case ecdsa_verify(payee, digest, signature) {

// Good: says what depends on this line.
// This is the only place that makes a `VerifiedInvoice`.
case ecdsa_verify(payee, digest, signature) {
```

For a multi-process protocol, narrate the handoffs at both ends. The sender's
comment says what ownership or ordering it transfers; the receiver's comment
says what is now safe to do. For a timeout, say separately whether the caller
stops waiting, the queued job is withdrawn, the running work is cancelled, and
which event proves the work is gone. "Timed out" alone answers none of those
questions.

Density has a direction, not a cap: every place where a reader would
otherwise reconstruct intent from the code deserves prose, and invariants
that live in another module's doc comment deserve a cross-reference at the
site that relies on them. The old discipline still holds underneath — a
comment that restates the next line is noise, and a wrong comment is worse
than none, so comments state what the author verified, never what they
hoped. `//` comments go on the line before the item, never trailing.

Where the prose *sits* is the next section: a comment inside a function
body always has a blank line above it, which is a rule about layout rather
than about wording and is the one R10 checks.

### Stanzas: how code breathes

A function body is prose, so give it paragraphs. Two rules, both
mechanical, both checked by the linter.

**A comment has a blank line above it.** Not a suggestion — lint R10
**gates**, so a welded comment fails the build. The blank line is what
turns the comment from a footnote on the line above into the heading of
the stanza below, and the difference is the whole of whether a reader
scanning a four-hundred-line module can find the part they need. It
applies in three places: between the statements of a body, between the
arms of a `case`, and between the variants of a custom type. Compare:

```gleam
// Wrong: the comment reads as a note about the line above it.
let signed_bits = bit_size(data) - 520
// A shorter invoice cannot hold a timestamp and a signature.
use <- bool.guard(signed_bits < 35, Error(TooShort))

// Right: the blank line makes the comment a heading for what follows.
let signed_bits = bit_size(data) - 520

// A shorter invoice cannot hold a timestamp and a signature.
use <- bool.guard(signed_bits < 35, Error(TooShort))
```

The variants of a custom type need the same space:

```gleam
// Wrong: nothing separates one variant's documentation from the next.
pub type VerifyError {
  /// The signature is not valid for the payee's key.
  InvalidSignature
  /// No key can be recovered from the signature.
  NotRecoverable
}

// Right.
pub type VerifyError {
  /// The signature is not valid for the payee's key.
  InvalidSignature

  /// No key can be recovered from the signature.
  NotRecoverable
}
```

**The exemptions are the formatter's decision, not a matter of taste, and
there are two.** A comment that is the **first line of a block** cannot
have a blank line above it, because `gleam format` deletes one at the top
of a function body or a `case`. And a comment between two **fields of a
constructor** cannot either — the formatter deletes that one too, which is
the sharp edge here, because it *preserves* the same blank line between
two variants of the same type:

```gleam
pub type Finding {
  Finding(
    /// Which rule fired.
    rule: Rule,
    /// No blank line here: `gleam format` would delete it.
    path: String,
  )
}
```

So the rule reaches variants and not fields. If you are ever unsure
whether a blank line survives somewhere, do not guess — `gleam format
--stdin < probe.gleam` answers in a second, and that is how both of these
were settled.

**A body does not run more than about eight statements without a break.**
A blank line or a comment, either counts — a paragraph break is a
paragraph break. The reason is not aesthetic: a body with no paragraphs
has nowhere to put the prose the section above asks for.

Two things deliberately do **not** count as density, and both are the same
distinction R2 makes about nesting:

- **A wrapped literal is one statement.** `gleam format` gives a wide call
  one argument per line, so a thirty-line `json.Object([..])` looks dense
  to a line counter and is a single step. Count statements, never lines,
  and do not break a data literal into paragraphs — a comment naming one
  element of one belongs directly above that element, with no blank line
  owed.
- **A `use` chain is a table, not a paragraph.** A decoder with nineteen
  `use field <- result.try(…)` lines and nothing between them is right, and
  breaking it at some field would make it worse. `use` bindings carry a run
  across without lengthening it, so ten `let`s threaded through a decoder
  chain still read as ten.

Likewise `case` arms are a table. Twelve one-line arms dispatching a
message type want no blank lines at all — but a comment giving the
*reasoning* for an arm still wants one above it, which is the first rule
arriving in the second place. By contrast, a `case` *statement* inside a
multi-statement body (`case …`, `let x = case …`, `use x <- result.try(case …)`)
is a stanza of its own: open it with a blank line and a `//` comment stating
what the branch decides, and leave a blank line after its closing brace before
the next statement. Lint R21 (`case-stanza`) checks both, and R11 weights
statements that embed a `case` or a multi-statement closure as two steps
(`Compound`) so a wall of branching closures cannot hide inside a small
statement count.

### What the formatter decides, and what you do

`gleam format` gives a call or signature exactly two layouts: everything
on one line when the whole form fits in 80 columns, otherwise one
argument per line. There is no packed middle mode and no configuration,
so the vertical cost of a wide call is the formatter's canon — do not
fight it, and do not hand-pack arguments; the gate would reject it.
The one honest lever is writing forms that fit: drop call-site labels
that add width without disambiguating (stdlib practice), name
intermediates so the call takes short references, and split a function
whose signature cannot fit rather than living with a tall one. Never
trade clarity for a saved line.

### Orientation in large modules

Stanzas orient a reader inside one body. This section orients a reader
inside one *module*, and it is a rule about layout rather than about any
single function, which is why it sits beside the stanza rules and not in
Part III. The reader it serves arrives from "go to definition" or a search
hit, lands in the middle of a two-thousand-line file, and has not read the
module doc, the types or the function above. Small bodies and prose over
every stanza keep each function readable, but they do not tell that reader
where the function sits in the whole. Six rules do. They ask only for what the author
already knows.

| # | Rule | Lint | Tier |
| --- | --- | --- | --- |
| 1 | A large module opens with a flow spine | R13 | gates |
| 2 | Functions follow the call flow | R17 | census |
| 3 | Domain functions are called qualified | R16 | gates |
| 4 | A helper is extracted only if it names a domain operation | R18 | census |
| 5 | State, message and effect types come before the first function | R15 | gates |
| 6 | A critical state machine carries a checked transition table | R14 | gates |

R13, R14, R15 and R16 are decidable without judgement, so they gate once
the tree is clean. R17 and R18 never gate: they are censuses that warn
forever. A helper shared by several callers has no single right place
(R17), and whether a name is a domain operation is a judgement that a
program can only approximate (R18). Read their warnings as a prompt to
look, as you read R8's.

**1. Open a large module with a flow spine.** A module of a thousand lines
or more (`policy.spine_lines`) carries a `//// ## Flow` section in its
module doc, after the paragraphs that say why the module exists. The
section runs to the next `#` or `##` heading, so put it before the deeper
sections rather than above a paragraph it would swallow. The spine is one
arrow line naming the main path, then a numbered
list saying what each step does, in the order a reader meets the steps. It
runs ten to twenty lines. It shows the main road and leaves the detail to
the doc comment on each function. This is part of `bolt11`'s:

```gleam
//// ## Flow
////
//// `parse` → `read_prefix` → `read_signed` → `read_fields` → `read_field` →
//// `finish`, then `verify` → `payee_of`
////
//// 1. `parse` limits the text's size, checks the bech32 form and splits the
////    data into the signed part and the signature.
//// 2. `read_prefix` reads the network and the amount.
```

A path with branches can be a diagram in a ```` ```text ```` fence instead.

The lint checks the names, which keeps a spine from rotting the way a
paragraph would. Every backticked snake_case name in the section must be a
function defined in the module, and `alias.name` must use an alias the
module imports (the function behind it is not
checked). A spine names at least three local functions and holds no fenced
code block, which would hide names from the check. Anything else in
backticks, such as a type or a constructor, is prose and is left alone.
That includes a quoted literal, which is how a spine names a wire field:
`settle` runs on `"message_stop"`, not on `message_stop`, which the lint
would read as a function the module lacks. A parameter, a field or a
constant is not a function either, so write it as a plain word.
Inside a `text` diagram there are no backticks to say which words are
names, so the check goes by shape. A word with an interior underscore
(`begin_server`) or written as a call (`ask(Acquire)`) must be a function
or a constant of the module, because prose has no such words. A plain
word (`door`, `handle`) is not checked, though it counts towards the three
when it is a function. A qualified word (`backend.connect`) is not checked
in a diagram, where it is as often a field call as an import, and a
pattern such as `decode_<name>` or `render_*` names a family. Any fence
that is not `text` is a code listing and is refused.
Rename a function and the build fails until the spine follows. A smaller
module may carry a spine too, and it is checked the same way. R13 gates.

**2. Order a large file by call flow.** Put an entry point above the
helpers it calls, and the helpers in the order the entry point reaches
them, so that reading downward follows the spine. Gleam
does not care about definition order, so the order is yours to give. R17
counts a module's private helpers that sit above their first caller, and
warns when a module has ten or more helpers and more than half of them are
out of order. It is a census because a helper called from five places has no
single right position, and moving one to please the count would hurt four
callers to help one.

**3. Call domain functions qualified.** Import a Stoa module and write
`msat.add(...)`, not `import bolt11/msat.{add}` and a bare `add(...)`. A
bare `add` in the middle of a body could be this module's own function or
another's. With the qualifier, the line says which module owns the step.
R16 enforces this and gates. It reaches only Stoa's own modules, whose
first segment is a name in `lint/package`. Types and constructors may be
imported without a qualifier. The rule has an allow list,
`qualified.allowed`, for a name that reads better without one. It is
empty.

```gleam
// Bad: `add` could be this module's, or anyone's.
import bolt11/msat.{add}

use total <- result.try(add(amount, fee))

// Good: the line says which module owns the step.
import bolt11/msat

use total <- result.try(msat.add(amount, fee))
```

**4. Extract a helper only if its name is a domain operation.** A helper
is worth having if it names a step of the domain. `read_prefix` and
`payee_of` each say what they produce,
so the reader of the caller can skip the body because the name is the
summary. `do_thing2`, `helper` and `process_inner` name only where the
author cut the function. They add a jump without a meaning, and the reader
pays the jump to learn that the body is no more than the lines the caller
lost. When you cannot name the extracted piece as an operation, it is
probably not one, and the better change is a stanza break and a comment
inside the caller.

This complements R8 and does not repeat it. R8 looks at the shape of a
one-caller function wide enough to be a pyramid moved elsewhere. R18 looks
at the name of a small one: a private function with exactly one caller,
spanning six lines or fewer (`policy.unnamed_helper_lines`), whose name the
module doc never mentions. A helper the module doc names has been promoted
to part of the module's story by the one reader entitled to say so. Both
warn and neither is a reason to inline by itself, because naming a domain
operation is a judgement. Never add helper names to a module doc to quiet
R18: that defeats the only signal it gives.

**5. Put the state, message and effect types first.** In a module that is
a state machine (a reducer, a channel, a supervisor loop), define its
custom types above its first function. A reader of a transition needs the
states before the transitions, and "go to definition" on a constructor
should land near the top and not at line 1,100. The move is free because
Gleam resolves types in any order. R15 decides which module is a state
machine and which types are its state space without guessing from names: a
module that defines a step function (`update`, `step`, `transition`,
`handle_message` or `handle`, the table in `state_first.step_names`) is
one, and the local types its signature names, through type arguments,
tuples and function types, are the state space. Each must be defined above
the first function. R15 gates.

**6. Give a critical state machine a checked transition table.** A
function that dispatches on a state type shows what happens in each case
but never lets the reader see one state whole. A table does: one row per
state, one column per event. For the machines whose misuse costs the most,
put the table in the module doc under a marker that names the type, and
the lint holds it to the code. This example is for a payment:

```gleam
//// <!-- transitions: payment.Phase -->
////
//// | state | stored | paid | unknown |
//// | --- | --- | --- | --- |
//// | `Reserving` | `Paying` | ignored | ignored |
//// | `Paying` | ignored | `Settled` | `LookingUp` |
//// | `LookingUp` | ignored | `Settled` | look up again |
//// | `Settled` | ignored | ignored | ignored |
```

The marker names `module.Type`, where `module` is the last path segment
or the full path, and the type must be a custom type defined in the
module. The body rows must name exactly the type's variants: a missing,
extra or duplicated row fails, as does a row whose cell count differs from
the header's and an empty cell. Adding a variant to `Phase` fails the
build until someone decides what every event does to it, which is the
decision the table exists to force. The cells are prose: name the next
state, say "refused" or "ignored", and add a few words where the answer
depends on something. The lint checks the shape and not the claims, so
write the table with the code open beside it. R14 gates.

### Deprecation

`@deprecated("Use x instead")` with a message that names the replacement;
deprecate for a release cycle, then remove.

---

## Part III — Idiomatic Gleam

### Error handling

- **`Result` for everything fallible; `Option` never signals failure.**
  `Result(a, Nil)` is the default when the caller needs no explanation
  (`list.first`, `dict.get`, `int.parse` all return it). Introduce an error
  ADT only when callers genuinely branch on the cause.
- **Design descriptive errors.** Variants named for the domain failure, each
  carrying context: `NoteCouldNotBeRead(path: String, reason: FileError)`.
  Wrapping a dependency's raw error as your entire error type is an
  anti-pattern.
- **Chain with `use` + `result.try`/`result.map`**, `bool.guard` for early
  exits (`use <- bool.guard(when: input == "", return: Error(Nil))` — note
  that `return:` there is a constant, which is the only kind of argument the
  eager form should carry). Nested `case` on `Result`s is a smell; `case` is
  for ADT dispatch. The sections below explain this, and the problem
  that guards bring with them.
- **Never check-then-assert** (`result.is_ok` followed by
  `let assert Ok(..)`) — pattern match once.
- **Avoid catch-all `_ ->` patterns.** Exhaustiveness checking is how the
  compiler finds every site affected by a new variant; a catch-all disables
  it. Match variants explicitly unless the type is genuinely open-ended.
- **Libraries must not panic.** `panic`/`let assert` in library code is
  reserved for documented invariant violations where crashing the process is
  the design (OTP supervision absorbs it) — and then always with an
  `as "message"` explaining the invariant:

```gleam
let assert Ok(pid) = named(name) as "Sending to unregistered name"
```

### Flattening nested `case`

The bullet above is easy to miss, so it gets sections of its own.

The shape to recognize: a `case` whose error arm is one line and whose
success arm swallows the rest of the function into another level of
indentation. That is a `use` line pretending to be a block. When both sides
are `Result`, `result.try` and `result.map` take it directly; when they are
not, the file writes a small combinator (see below) rather than accepting
the pyramid.

**Depth from data is not a pyramid.** `gleam format` gives a wide call one
argument per line, so a nested `json.Object([#("k", json.Array(...))])`
indents as far as any staircase and means nothing of the kind. Do not
rewrite an encoder to please a measure of indentation.

The converse also matters: extracting a helper just to shorten a wrapped
argument list can make the indentation census better and the file longer.
Count the parameters before extracting. If a helper needs more than three
or four threaded values, consider passing the record they came from;
otherwise the two call blocks may cost more than the body they replace.
Lint R8 measures wide one-caller helpers, but its census is a prompt to
read the code, not a reason to extract or bundle by itself.

**Never flatten at the cost of exhaustiveness.** This is the catch-all rule
above, arriving from the other direction: collapsing two nested matches into
one often means writing a final arm that is a bare variable, and a bare
variable is a catch-all whatever you call it. Two levels and a working
exhaustiveness check beat one level and a silent hole; the check is the
whole reason we match variants by name.

### Eager arguments: `return:`, replacements, and fallbacks

`bool.guard` is a function, not syntax. So is `result.replace_error`, and so
are `result.unwrap` and `option.unwrap`. Gleam evaluates call arguments
eagerly, which means **`return:`, the replacement error, and the fallback
value are all computed on every call, whether or not the branch that uses
them is taken.**

This is a correctness hazard when the argument recurses, because it recurses
on every call. Keep a plain `case` there. It is also a performance hazard
when the argument is expensive. In the project this guide came from, an
eager guard built a full error report for every character of a JSON
string. Each report also walked all the input that was left, so the parser
became quadratic. Every unit test still passed.

```gleam
// Wrong: `fail` runs for every character, not only on failure.
use <- bool.guard(when: code < 0x20, return: Error(fail(cursor)))

// Right: `fail` runs only on failure.
use <- bool.lazy_guard(when: code < 0x20, return: fn() {
  Error(fail(cursor))
})
```

**The rule.** Use the eager form only when `return:` is a value you would
happily compute anyway — a constant, or a bare constructor over data you
already have in hand. `Error(TooShort)` is one, and the eager form is right
there. If the
argument recurses, allocates, walks a list, or formats a message, reach for
`bool.lazy_guard`, `result.map_error`, `result.lazy_unwrap` /
`option.lazy_unwrap` — or leave the plain `case`, which is always correct
and sometimes clearest. The `lazy_*` row in the naming table exists for this
and is not a micro-optimisation: here it was the difference between linear
and quadratic.

The same care applies to a fallback between two sources. A value that is
missing and one that is malformed are different, and a chain that turns
both into one error changes what the code does. Keep a `case` that tells
them apart.

### Short-circuit combinators, and why every file grows its own

Where the two sides are not both `Result`, write a small combinator. It
takes the fallible value first and the continuation last, so it reads well
with `use`. `once` in `bolt11` is one:

```gleam
fn once(
  existing: Option(a),
  field: Field,
  next: fn() -> Result(Fields, ParseError),
) -> Result(Fields, ParseError) {
  case existing {
    None -> next()
    Some(_) -> Error(RepeatedField(field))
  }
}
```

```gleam
use <- once(fields.payment_hash, PaymentHashField)
```

Gleam has no type classes, so each combinator has one source type and one
result type. Each file needs its own, and that is not duplication. Every
argument between the first and the last is eager. Pass a function for any
that must build something, and call it only where it is needed. R1 checks
these arguments by the combinator's signature.

If the other branch also does something, such as sending a reply, its name
must say so. Do not hide clean-up work in a function that converts an
error. Give each step its own named function that undoes its own work.

### Frictions the language imposes

None of these has a workaround.

- **Guards cannot call functions.** A pattern guard can only be an inline
  expression, so a check that needs a function stays in a nested match.
- **`use` does not cross a closure.** It takes the rest of its own block,
  and the callback of a `list.fold` is another block.
- **A function capture has exactly one hole.** `f(a, _, c)` is allowed. For
  two holes, write a `fn(x, y)`.
- **`bool.guard`'s `return:` has the type of the rest of the block.** Each
  guard therefore repeats the whole value.

### Verifying a refactor that changes no behaviour

Unit tests check results, but a refactor can also change how much work is
done. After a refactor on a path that runs often, measure the time before
and after, taking turns between the two versions. Change one file at a
time, and measure exactly the thing that you think changed. Two changes
with one measurement do not tell you which one made the difference.

### Type design

- **Make invalid states impossible.** Prefer
  `LoggedIn(id: Int, email: String) | Guest` over
  `User(id: Option(Int), email: Option(String))`. Encode invariants in
  constructors, not in runtime checks.
- **No naked `Bool` in a parameter or a field.** See below.
- **Opaque types guard invariants**: anything with a validity condition
  (`Subject`, `Set`, `Decoder`) is `pub opaque type` with smart
  constructors. External types (`pub type Pid` — no constructors at all)
  name foreign values.
- **Dicts are second-class.** No literal syntax, no pattern matching, no
  ordering guarantees; custom types with named fields are the default for
  structured data.
- Type aliases add no safety and are used rarely — mostly to shorten
  recurring shapes (`pub type Header = #(String, String)`, with invariants
  documented and enforced by functions) or re-export
  (`pub type Dynamic = dynamic.Dynamic`).
- Descriptive type variables where the parameter is domain-relevant:
  `Request(body)`, `fn set_body(req: Request(old_body), body: new_body) ->
  Request(new_body)`; single letters (`a`, `e`, `k`, `v`, `acc`) elsewhere.

### No naked `Bool`

`Bool` is the one type in the language that carries no domain meaning. The
rule:
**a `Bool` may not be a function parameter or a record field.** Model the
question with a two-variant type named for the domain.

```gleam
// Wrong. The call site says `render(document, True)`, which names
// nothing, and finding out what the `True` was costs a jump to the
// signature.
fn render(document: Document, compact: Bool) -> String

// Right. The call site says `render(document, Compact)`, and the two
// states cannot be got backwards.
pub type Density { Compact  Expanded }
fn render(document: Document, density: Density) -> String
```

A label helps the call site and does not settle the question: labels are
optional at the call site in Gleam, so `f(terminate: True)` and
`f(x, True)` are the same call, and neither the reader of the body nor the
reader of a `case` over the value gets anything from the label at all.

The argument is stronger for a **field** than for a parameter. `retry:
Bool` in a record makes every reader carry the polarity of the name in
their head at every construction site and every match, and it makes
`Retry | GiveUp` — which cannot be got backwards — a change to every
construction site rather than a change to one declaration. A field is
read at a greater distance from its declaration than a parameter is.

**Return position is deliberately outside the rule.** `is_empty(xs) ->
Bool` is the predicate `case`, `&&` and `bool.guard` are built to consume,
`is_*` is in the naming table above, and a function that takes a predicate
(`list.filter(xs, is_ready)`) is passing that same legitimate shape as an
argument. A function that answers a domain question with a domain type is
better where it is natural; it is not a rule, and R9 does not ask.

There are two exceptions:

- **Code about booleans**, such as the wire's own boolean in a JSON type.
- **A foreign or standard library signature** that has a `Bool`. Convert it
  at the boundary, and use a two-variant type on Stoa's side.

`make lint` counts these as R9, which is a warning.

### Pipelines and function values

Functions put the subject first so `|>` works; one step per line for chains of
three or more. The capture shorthand `f(x, _)` pipes into a non-first
position; use it sparingly. Pass named functions directly when arity fits
(`list.map(names, string.uppercase)`), otherwise a literal `fn(x) { ... }`.
Point-free composition is un-Gleam — the stdlib removed its `compose`/`tap`
helpers.

```gleam
string
|> string_tree.from_string
|> string_tree.reverse
|> string_tree.to_string
```

### The builder pattern

The house pattern for configurable construction, used identically by
`actor`, `static_supervisor`, and HTTP requests: an (often opaque) record,
`new` with sensible defaults, pipeable setters using record-update syntax
and label punning, and a terminal verb:

```gleam
pub fn start_supervisor() -> actor.StartResult(Supervisor) {
  supervisor.new(supervisor.OneForOne)
  |> supervisor.add(database_pool.supervised())
  |> supervisor.add(http_server.supervised())
  |> supervisor.start
}
```

Setters are two-liners: compute the new field into a `let` named after the
field, then `Request(..request, headers:)`.

### Core libraries and the sans-io pattern

Use the maintained core packages — `gleam_stdlib`, `gleam_erlang`,
`gleam_otp`, `gleam_json`, `gleam_http`, `gleam_time` — rather than
replicating what they provide; they are the ecosystem's shared foundation.
`gleam_http` also models the official **sans-io pattern** for API surfaces:
a package of pure types plus request-builder and response-parser functions,
with the actual I/O supplied by the caller. Every protocol package in Stoa
works this way (Part IV).

### Decoders and encoders

JSON/dynamic decoding uses `gleam/dynamic/decode` with `use`-chained fields
ending in `decode.success` + punned construction (older
`dynamic.field` pipelines are obsolete):

```gleam
let cat_decoder = {
  use name <- decode.field("name", decode.string)
  use lives <- decode.field("lives", decode.int)
  decode.success(Cat(name:, lives:))
}
```

Encoders are plain `t -> Json` functions composed with `json.object`
tuple-lists and `json.array(items, of: encoder)`; `Option` maps to null via
`json.nullable(from: value, of: encoder)`.

### Processes, actors, supervision

Only `stoa_runtime` may start a process, and it does not exist yet. These
rules are for whoever builds it. ADR-001's addendum on effects has the
reasons, and R23 checks which packages may use Weft and the OTP packages.

- **Start a process only when a function call is not enough.** Then choose
  the simplest of these. Use Weft's runs for work that needs a deadline or
  a limit on how much happens at once. Use an actor for state with no
  phases. Use Weft's `state_machine` for real phases or named timeouts. Do
  not write your own version of something that Weft already has.
- **The process only passes events and runs effects.** It gives each event
  to the pure step and carries out the effects it returns. It never
  decides whether to pay or accept, and never has the only copy of
  something that a crash must not lose.
- **Message types** have one variant for each message, with labelled
  fields. A reply goes to a `Subject` called `reply_with:`.
- **Wrap the messages in functions.** A caller calls `stack.push(subject,
  x)` and never builds a message.
- **Everything that can start** has `start` and `supervised()`. The second
  returns a child specification for a supervisor.
- **A timeout is expected, and a dead process is not.** `receive` returns a
  `Result`. `call` panics if the other process dies or does not answer in
  time. Timeouts are in milliseconds and have a label.

### FFI

FFI is the guarded escape hatch — both in official guidance ("most projects
won't use any at all"). In Stoa, only `stoa_crypto` may have any in a
release (Part IV):

- **Design the Gleam API first**; never mirror the foreign API's shape.
  Define precise external types (`pub type ZipHandle`), **never `Dynamic`**,
  for foreign values.
- A package's `src/` has at most one Erlang shim, `<package>_ffi.erl`. Call OTP
  directly when the types match and it cannot raise. Every external has
  full types and labels.
- **A shim never raises.** An exception's stack trace holds the arguments,
  and a crash report prints them. A shim checks its inputs, has a last
  clause that refuses everything else, and catches any exception around
  each call. `byte_size/1` rounds up, so it does not check that bits are
  whole bytes. `is_binary/1` does.
- When an Erlang function returns a meaningless or leaky value, wrap it with
  the `DoNotLeak` idiom — the external returns a private empty type and a
  public wrapper discards it and returns `Nil`.
- Single-variant private types stand in for Erlang atoms so no atom is built
  at runtime: `type KillFlag { Kill }`.
- A `do_` wrapper adapts argument order when the foreign function isn't
  subject-first.

### Testing

- gleeunit: `test/<package>_test.gleam` has `pub fn main() {
  gleeunit.main() }`; every public function ending in `_test` anywhere under
  `test/` runs as a test. The test tree mirrors `src`.
- **Assert with the `assert` keyword** — `assert some_function() == "Hi!"` —
  not the deprecated `gleeunit/should` module. `let assert` destructures
  expected shapes (`let assert Error(json.UnexpectedByte(byte)) = result`);
  `panic as "..."` marks branches a test must not reach.
- **One small scenario per test, named for it**: `first_ok_test`,
  `from_list_duplicate_key_test`. Many micro-tests beat few mega-tests.
- Shared assertion helpers are plain local functions
  (`fn should_encode(data, expected)`); fixtures are local closures.

### Property and model-based tests

A property test must be repeatable, and it must reach the code that it
claims to test. It cannot show either of those by itself, so these rules
do:

- **Use qcheck with a fixed, named seed.** The seed is a constant in the
  module, with a comment. Never use `qcheck.given`, because its seed is
  random and a failure may not happen again. No environment variable
  changes a seed. Use one `qcheck.run` for each test.
- **Generate only the cases the property is about.** A filter inside the
  property can hide a mistake in the generator.
- **Make failures shrink well.** qcheck shrinks a number towards the low end
  of its range, so give the simplest choice zero. Combine independent
  values with `map2` or `tuple2`. `bind` makes everything after it again
  when it shrinks, so use it only when the next value depends on the
  previous one.
- **Check that the important cases are reached.** Count the cases that
  matter, and fail if there are too few. Otherwise a generator can stop
  producing one, and the test still passes. The property in `bolt11` that
  OpenSSL accepts each recovered key fails unless enough keys were
  recovered.
- **Compare with a model where you can.** A model is a much simpler version
  of the same thing, written separately. If one cannot be written
  separately, say so, and check invariants or another implementation's
  vectors instead.
- **Test sequences, not only single values.** When a step depends on what
  earlier steps did, generate a list of commands. Check the invariants and
  the model after each one, not only at the end. A command is data, and it
  names earlier things by their position, so it still means something when
  a shrink removes others. The generator reads only the model, and each run
  starts with a new system.
- **Never weaken a property that fails.** Change the code or the text that
  described it. Narrow the property only when the narrower one is really
  the rule, and say where that rule is written. BOLT 11 is an example.
  "Any change to an invoice is refused" is false, because recovery finds a
  key for almost any change. The property that holds is that no change
  keeps the same payee.
- **Use mutations to check the tests.** Break each rule once, and check that
  the test for that rule fails. Then read the smallest failing example. If
  it is long, the generator needs work. A mutation that only causes a
  compile error shows nothing.

The state machines need more than property tests. ADR-001's addendum on
effects describes the simulation of the pure machines, and of the real
runtime in `stoa_sim`. Part IV has the short rules.

---

## Part IV — Stoa's policy

`docs/adr/001-design.md` has the reasons for these rules. It also has the
rules about money and proofs, which are not repeated here.

1. **Versions.** Gleam 1.19.2 or later, and Erlang/OTP 29 or later. The
   code is formatted and has no warnings.
2. **Package boundaries.** `lint/package` lists every package and what it
   may use, and R23 checks imports, manifests and foreign code against it.
   A new package or a new use starts with the ADR. A development
   dependency is only for tests.
3. **Pure protocol packages.** A protocol package has no foreign code. It
   makes no network or database call, reads no clock, draws no randomness
   and prints nothing. It depends only on the standard library and on
   other protocol packages. Cryptography comes in as function arguments.
   R6 and R23 check all of this that the source can show.
4. **Foreign code.** Only `stoa_crypto` may have any in a release, and only
   in an `internal/ffi_*.gleam` module, with its one Erlang shim. A comment
   on each external says why Gleam cannot do it. `stoa_sim`, which is
   never released, may have some for its scheduler. `stoa_runtime` may not.
5. **State machines are pure steps.** A machine has the shape `step(model,
   event) -> #(model, List(Effect))`, or returns a typed refusal and leaves
   the model unchanged. A decoder or a verifier is not a state machine, so
   leave it as a function. For each machine:
   - An effect is a value that describes work. The step never does the
     work.
   - An effect that can have a result carries an identifier, and the event
     with its result carries the same one. Test that a late, repeated or
     unexpected event is safe.
   - **An effect that needs a durable write waits for the event that says
     the write was stored.** Return it when you handle that event. The
     order of effects in a list never shows that a write was stored.
   - A result that is unknown has its own event. It is not a failure.
   - Test each crash by rebuilding the machine from what was stored, and
     then repeating anything that may already have happened.
   - Use types to rule out states that cannot happen. Give each phase its
     own state machine if that removes more of them.
6. **The runtime.** Only `stoa_runtime` may use Weft, `gleam_otp` or
   `gleam_erlang` in a release. Part III has the rules for its processes.
   It gets the wallet, the database, the HTTP client, the clock and the
   timers through small typed interfaces. Protocol packages never see
   those interfaces.
7. **Testing state machines** has three layers:
   - **Property tests** send each step long sequences of events, with late,
     repeated and unexpected ones. They check its invariants after every
     event, and compare it with a simpler model if one can be written
     separately.
   - **A simulation of the pure machines** runs a client, a server and fake
     services from one seed. It covers each crash point, and each answer
     that can be lost, repeated or reordered.
   - **`stoa_sim`** does the same to the real runtime. It adds faults only
     at the caller's interfaces. It runs each seed twice, and fails if the
     two traces differ.

   Both simulations check the invariants after each event, then stop
   adding faults. Every operation must then finish, or end in a result
   that an operator can act on, without a restart or extra time that hides
   a stall. A campaign reports what it reached, and fails if it missed
   anything that it must cover. Trust a simulation only after it has found
   known bugs that were put back. Keep every seed that fails, and never
   weaken one to make a check pass.
8. **Total decoders.** A decoder checks the size first. For any input, it
   returns a value or a typed error. Bytes from a message never become
   atoms or Erlang terms. If two forms could mean the same thing, accept
   only one. An error never holds any of its input.
9. **Parsed is not verified.** They are different types, and only the
   verifier makes the second one. A caller should not be able to read from
   the first anything that it could make a decision with. A check takes
   functions that return something other than success by default.
10. **Secrets.** A secret value is a `stoa_secret.Secret`, and so is any
    record that holds one. An opaque type alone does not stop a value from
    being printed. Say why at each `expose`. Test that the value is not
    printed, and that an error and a crash report do not have it. Compare
    secrets only with a constant-time function.
11. **Limits** for a package are in one module, each with its reason. Each
    limit has a test at its exact edge.
12. **No `panic` or `let assert` outside tests.** The one exception is
    `stoa_sim`, where each `let assert` names its invariant. R4 and R7
    check this.
13. **Documentation and layout.** Every public item has documentation. A
    comment has a blank line above it, and a body has no more than about
    eight statements without a break. A `Bool` is not a parameter or a
    field. R10, R11, R21 and R22 fail the build, and R9 only warns.
14. **Test data** has a `SOURCES.txt` beside it. That file says where the
    data came from, its licence, and how to make it again. Generated data
    has its generator in `scripts/vectors`. Say which vectors are
    independent of Stoa's own code. No test uses the network or real
    money, and no test skips without saying so.
