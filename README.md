# Stoa

Typed, sans-I/O payment protocols for machines, in Gleam.

A *stoa* was one of the covered halls around a Greek agora, where
merchants traded. *Agoric computing*, in which programs buy and sell
resources from each other, takes its name from the same agora. Stoa
houses the protocols that such a market needs.

It is being built to support two protocols that answer a request with
HTTP 402:

- **L402**, where a token commits to the payment hash of a Lightning
  invoice, and the preimage proves that the invoice was paid.
- **MPP**, the Machine Payments Protocol, which is the `Payment` HTTP
  authentication scheme with its Lightning methods.

## Status

Stoa cannot make a payment yet. Its foundation is built: reading
BOLT11 invoices, blinded ones included, and checking their signatures
(`bolt11`), the macaroons that L402 uses (`macaroon`), the cryptography
they need (`stoa_crypto`), and a type for values that must not be printed
(`stoa_secret`). The project's own linter keeps the packages apart.

L402's challenges, credentials and token checks (`l402`) are built too.
Their design, ADR-002, is still a proposal.

MPP, the spending policy, the payment state machines, their runtime and
their simulation do not exist. The API will change, and no outside
reader has reviewed any of this, so do not use it with real money.

The specifications for L402 and MPP are drafts. `docs/adr/001-design.md`
says which revision of each one Stoa will follow, and where it will be
stricter.

## Principles

These are the rules for the whole design. The payment and state-machine
parts are not built yet.

- **Sans-I/O.** The protocol packages make no network or database call,
  read no clock and draw no randomness. Those arrive as events and typed
  values, and what to do next comes back as a typed action. You choose
  the wallet, the HTTP client, the database and the concurrency.
- **Invalid states cannot be represented.** An unverified invoice cannot
  be paid, an unpaid challenge cannot become a proof, and a spent proof
  cannot be accepted again, because no value or transition exists for it.
- **Unsafe input is refused.** Every decoder is total and bounded. Where
  a draft is unclear, Stoa takes the stricter reading and writes it down.
- **Secrets stay out of output.** Preimages, tokens and server keys are
  opaque types that never appear in a log, an error or a printed value.

## Building

You need Gleam 1.19.2 or later and Erlang/OTP 29, with the curve secp256k1
in its OpenSSL. Some Linux distributions leave that curve out. Then no
invoice can be verified.

```sh
make check          # format, build, tests, lint and docs, as CI does
make check-bolt11   # the same checks for one package
make help           # every command
```

The first build downloads the Gleam dependencies. After that, no check
uses the network.

To use a package in another project, add it as a Git dependency. Gleam gets
the Stoa packages that it needs from the same commit. Give every Stoa
package the same `ref`:

```toml
[dependencies]
bolt11 = { git = "<repository URL>", ref = "<commit>", path = "packages/bolt11" }
```

`CLAUDE.md` has the rules for working on Stoa, and `docs/gleam-style.md` is
the style guide.

## Licence

MIT. See `LICENSE`.
