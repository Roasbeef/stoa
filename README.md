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

Design only. No protocol code has been written, and the API will change.
Do not use it with real money. The specifications are drafts too:
`docs/adr/001-design.md` says which revision of each one Stoa follows
and where it is stricter.

## Principles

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

There is nothing to build yet. Stoa will need Gleam 1.19.2 or later and
Erlang/OTP 29.

## Licence

MIT. See `LICENSE`.
