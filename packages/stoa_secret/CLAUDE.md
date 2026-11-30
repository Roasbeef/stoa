# stoa_secret

## Purpose

A value that cannot be printed by accident. On the BEAM, an opaque type
still prints its fields in `string.inspect`, in `echo` and in a crash
report. A `Secret` holds its value in a closure, and the BEAM never prints
what a closure holds.

The package is separate because `bolt11` and `macaroon` both need the type,
and `l402` and `mpp` will too. None of them should depend on another just
for this type. It is as pure as they are, so it does not weaken the
boundaries.

## API

- `Secret(value)` is opaque and can hold any type.
- `new(value)` wraps a value.
- `expose(secret)` gives it back. Give a reason at each call.

## Relationships

It depends only on `gleam_stdlib`. `bolt11`, `macaroon` and `stoa_crypto`
depend on it. `stoa_runtime` may not name it, because ADR-001's addendum
lets that package use only `stoa` and `stoa_crypto`.

## Rules

- Nothing else gives the value back, and nothing here writes it to text.
- Do not compare secrets with `==`, because it is not constant time. Use
  `stoa_crypto.constant_time_equal`.
- A record that holds a secret in a plain field prints everything else.
  Put the whole record in a `Secret`, as `bolt11` and `macaroon` do.
- `expose` gives plain data. If the caller passes it to a function that
  crashes, the crash report contains it.

## Tests

The tests here check `string.inspect`. A crash can only be caught by
foreign code, so `packages/stoa_crypto/test/crash_test.gleam` tests those.
