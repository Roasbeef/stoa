# Stoa

Stoa is a Gleam library of typed, sans-I/O payment protocols: L402 and the
Machine Payments Protocol (MPP), both over Lightning. A mistake here can
spend someone's money or give away what they sell, so when a rule and
convenience disagree, follow the rule.

## Read these first

1. **`docs/adr/001-design.md`**, including its addenda, is the
   specification. It has the packages, the protocol revisions, the rules
   for paying and for accepting a payment, and how everything is tested.
   `docs/adr/README.md` lists every record.
2. **`docs/gleam-style.md`** has the style and idioms, and Stoa's policy in
   Part IV. Read Parts II to IV before you write code.
3. **The `CLAUDE.md` of each package you will change** has its API, its
   rules, and what its tests do and do not cover.

## What exists

| Package | State |
| --- | --- |
| `stoa_secret` | Built. A value that cannot be printed by accident. |
| `bolt11` | Built. Reads an invoice and checks its signature. It does not decide whether to pay. |
| `macaroon` | Built. The encodings, the HMAC chain, and checking caveats. |
| `stoa_crypto` | Built. The functions the others take as arguments, on OTP's `crypto`. |
| `lint` | Built. Stoa's own linter. It is not a library. |
| `l402` | Built. Challenges, credentials and token checks. It cannot pay (ADR-002, proposed). |
| `mpp`, `stoa` | Not built. |
| `stoa_runtime`, `stoa_sim` | Not built. |

No state machine exists yet, and nothing here can make a payment.
`packages/lint/src/lint/package.gleam` already knows the packages that are
not built, so the rules apply to their first commit.

## Commands

You need Gleam 1.19.2 or later and Erlang/OTP 29, with secp256k1 in its
OpenSSL.

```sh
make check          # every check, for every package; this is what CI runs
make check-bolt11   # every check, for one package
make fmt            # format every package
make help           # every other command
```

`make check` runs the format check, a build that allows no warnings, the
tests, the lint and the doc check. It stops at the first failure.

## Rules

Part IV of the style guide has all of these, with more detail. The ADR has
the reasons.

- **Boundaries.** R23 checks which packages each one may use, and where
  foreign code may be. A new package, or a new use, starts with the ADR.
  Then add it to `lint/package`, and to the tests for that list. A
  development dependency is only for tests, and never excuses an import in
  `src/`.
- **Purity.** A protocol package never performs I/O, never reads a clock,
  and never draws randomness. It takes its cryptography as arguments. Only
  `stoa_crypto` may have foreign code in a release. The unreleased
  `stoa_sim` may have some too, and `stoa_runtime` may not.
- **Parsed is not verified.** Use different types, and let only the
  verifier make the second one. Do not add a function that reads a value
  from the first one if someone could use that value to make a decision.
- **Refuse what is unclear.** A decoder is total, bounded and strict, and
  accepts only one form of each value. If Stoa is stricter than a
  specification, say so in the code and have a test for it. If it is less
  strict, it needs an ADR.
- **Secrets.** Use `stoa_secret.Secret` for a secret, and for any record
  that holds one. Test that it does not appear when printed, in an error
  or in a crash report. `stoa_crypto`'s tests check the crash reports,
  because only that package may have the foreign code to catch a crash.
- **Money** is an `Msat`. It is never a plain integer or a float, and it
  is never rounded.
- **Add no dependency** without asking first. R23 lists the allowed ones.

### State machines, the runtime and simulation

None of these exist yet. The addendum to ADR-001 about effects has the
reasons for each rule. If you build one:

- Write it as a pure `step(model, event) -> #(model, List(Effect))`. A
  refusal is typed and leaves the model unchanged. An effect is a value
  that describes work. A decoder or a verifier is not a state machine.
- **An effect that depends on a durable write waits for the event that
  confirms the write.** Never return the write and the effect together.
  For example, the step that asks to store a reservation cannot also ask
  for the payment.
- If an effect can have a result, give it an identifier that its result
  event repeats. A late, repeated or unexpected event must be safe. A
  result that is unknown has its own event, and it is not a failure.
- Only `stoa_runtime` may use Weft, `gleam_otp` or `gleam_erlang`. Start a
  process only when a function call is not enough. It passes events to
  the step and runs the effects that come back. It makes no decision about
  a payment, and never has the only copy of something that a crash must
  not lose.
- Test every machine in three layers: properties, a simulation of the
  pure machines, and `stoa_sim` for the real runtime. Check the invariants
  after every event. Include crashes, lost answers and repeats. Each
  simulation ends with a heal phase that cannot hide a stall, and it must
  show that it reached each important case.

## Tests

- Write a test for every refusal, and one at the exact edge of every limit.
- Compare the code with vectors that Stoa did not make. Put a
  `SOURCES.txt` beside them, with where they came from, their licence, and
  how to make them again. `scripts/vectors` has the programs that make
  vectors. No test runs those programs, and no test uses the network.
- Use property tests with a fixed seed, and compare with a separately
  written model where you can. If you cannot, say so in the package's
  `CLAUDE.md`.
- Check each security rule with a mutation: break the rule in a copy, and
  see which test fails. A compile error does not count. Never weaken a
  test to make it pass.
- Trust only a command's own exit code, not the exit code of a pipe or a
  wrapper around it.

## Documentation

- Comments explain why, and are part of the code. Every public item has
  documentation, and each module starts by explaining why it exists. The
  linter checks the layout.
- Each package has a `CLAUDE.md`, and an `AGENTS.md` beside it with exactly
  the same text. The root does too. Copy the first to the second with `cp`,
  and never edit the copy. `make doc-check` compares them.
- An ADR is never edited once it is accepted. Add a dated addendum, or
  write a new record. If the code and the ADR disagree, stop and report it.
- Keep the README's status true.

## Commits

Make small commits that each tell one part of the story. Write the subject
as `package: what it does`, in under 50 characters. Use `multi:`, `docs:`,
`build:`, `ci:` or `test:` when it is not about one package. The body says
why. Do not add a line that credits an AI tool. Generated files and lock
files get their own commits.
