# l402

## Purpose

L402 over HTTP, for a client and a server, as bLIP-26 describes it at
commit `697ae35`. `docs/adr/002-l402.md` has every decision, with its
evidence and each place where this is stricter. It is proposed, and not
accepted yet. Read it before you change anything here.

It cannot pay an invoice, and does not decide whether to. It makes no
connection, and has no clock, random numbers or database.

## API

A **client** reads a challenge, checks it, and then makes a credential:

- `channel.origin(host, port)`, and `channel.to_server(origin, VerifiedTls)`.
- `challenge.parse(values, channel:, legacy:, equal:)` gives a `Challenge`.
  Nothing can be read from it.
- `challenge.check(challenge, unreadable, sha256:, ecdsa_verify:, equal:)`
  gives a `CheckedChallenge`. From that you can read its `invoice`,
  `origin`, `commitment` and `fingerprint`.
- `challenge.to_storage` and `from_storage`. What is read back is unchecked.
- `credential.create(checked, preimage, ..)`, and then
  `credential.header(credential, channel)`, which needs the same origin.

A **server** issues a token, and then accepts uses of it:

- `access` has the names: `service`, `tier`, `capability`, `resource`,
  `constraint` and `vocabulary`. `access.target` is everything that one
  request must be allowed to do, with its lowest price.
- `issue.grant`, `terms`, `mint`, `store_request`, `confirm` and
  `challenge_headers`, in that order.
- `redeem.parse`, `lookup_key`, `verify`, `begin`, `use_request` and
  `resolve`, in that order. After a restart, `resume` takes the place of
  `begin`.
- An `Accepted` use has a `target`, `token_id`, `payment_hash` and `price`.
- `limits` has each limit, with its reason.

Pass `stoa_crypto`'s functions as `sha256`, `hmac`, `equal` and
`ecdsa_verify`. `@internal` functions are for this package and its tests.
Gleam does not stop another package from calling them.

## Relationships

It depends on `gleam_stdlib`, `stoa_secret`, `bolt11` and `macaroon`, and
its tests also depend on `stoa_crypto`. It knows nothing about MPP. R23
checks this.

## What the types rule out

| Type | Only made by | What it means |
| --- | --- | --- |
| `Challenge` | `challenge.parse` or `from_storage` | It was read, and not checked. |
| `CheckedChallenge` | `challenge.check` | Its invoice's signature is valid. Its token has the same hash, unless `commitment` is `NotChecked`. |
| `Credential` | `credential.create` | It has one challenge's token and origin, and that challenge's preimage. |
| `Draft` | `issue.mint` | Its token and its invoice have the same payment hash. Nothing is stored. |
| `Issued` | `issue.confirm`, after `Stored` | The caller says that the record is stored, so a challenge can be written. |
| `Presented` | `redeem.parse` | It was read from a request, and not checked. |
| `Verified` | `redeem.verify` | Everything was checked for one target, and no use is accepted yet. |
| `PendingUse` | `begin` or `resume`, for a limited policy | The database must record it before any release. |
| `Accepted` | `resolve`. For `UntilExpiry`, `begin` or `resume`. | The resource can be released once. |
| `Repeated` | `resolve` | Only the stored result can be returned. |

**What they cannot prove:**

- That a spending policy allowed a payment. `stoa` must add `Payable` and
  `Paid`. Do not add a function here that turns a challenge into a payment.
- What a database stored. A caller can make any `StoreAnswer` or
  `UseAnswer`. The contracts are on `issue.StoreRecord` and
  `redeem.RecordUse`, and nothing here tests a real database.
- That a value is used only once. The same `Accepted`, `PendingUse` or
  answer can be used twice in memory.
- That a channel really uses TLS, or that its origin is the one that
  answered after any redirects.
- That a root key, token ID or attempt ID is random and new, or that
  `begin` was not used for an old attempt ID.
- Who an invoice pays, or that the wallet has a secret preimage for it.

## Rules

- **Nothing reads a caveat before the signature check.** Then every caveat
  must be one of the five kinds in `caveat.Caveat`. `judge` agrees to every
  caveat, because it can see only one at a time. `caveat.evaluate` then
  checks them all together. **Never use the result of `macaroon.verify`
  without calling `evaluate`.**
- **The first caveat must be the service list.** It must come from the
  server, so `issue` mints it first. A caveat about another service is
  skipped only if that service is in the first list. A caveat that could
  have two meanings refuses the token.
- **Add no catch-all** to `evaluate_rest`. A new kind of caveat must make
  the compiler point out every place that needs a decision. ADR-002's proof
  that Stoa accepts nothing that Aperture refuses must still hold.
- **The preimage comes only from the header.** A `preimage=` caveat must
  equal it. It proves nothing by itself.
- **A payment hash is never an argument to `mint`.** It comes from the same
  `VerifiedInvoice` as the challenge.
- **The record is one opaque value.** It has its own format and version, and
  so does a stored challenge. Never let a caller build either from fields.
- **`begin` is for a new attempt ID, and `resume` for a stored one.** After
  `resume`, `RecordedEarlier` never releases the resource, even after an
  unknown answer. Another process may have released it before a restart.
- `issue.terms` refuses names that would make `verify` always refuse a
  token. Otherwise a customer could pay for a token that can never work. If
  a grant has `AnyCapability`, the service must choose safe names itself.
- A target's price is not part of its hash, so a new price does not make a
  retry look like a conflict.
- Errors are for an operator. A client gets the same answer for every
  refusal, and errors never have a refused value. ADR-002 says what else a
  client can learn.

## How deployed clients differ

`test/vector_test.gleam` has all of these results.

- Aperture's client and lnget cannot read bLIP-26's `token` challenge. They
  can read `Legacy` and `BothSpellings`.
- lnget sends a `preimage=` caveat and the same preimage in the header.
  Stoa accepts that.
- **Aperture's gRPC client, which Loop and Pool use, is not supported.** It
  sends only a macaroon in metadata. A Stoa server behind Aperture does not
  work either, because Aperture sends two `Authorization` values.
- Stoa cannot read records for Aperture's tokens. Most of Aperture's tokens
  also have an empty list of capabilities, which Stoa refuses.

## Tests

- `vector_test`: 29 challenges, 25 credentials, 11 identifiers and six
  minted tokens, with Stoa's results beside Aperture's and lnget's.
- `caveat_test`: 435,825 sequences of caveats. Stoa agrees with a separate
  model on every one. Stoa accepts 21,105, and Aperture accepts those too.
  Both refuse 197,098, and only Stoa refuses 217,622. The test fails unless
  each reason in ADR-002's table that these caveats can reach has a case,
  and no other reason does. Every 89th sequence in one group also goes
  through `redeem.verify`. A property checks that adding a caveat never
  grants access, using up to ten caveats.
- `use_test`: for one use and for three, 2,000 sequences of commands,
  compared with a separate model. It counts each kind of result.
- `property_test`: the parsers, round trips, every changed bit of a token
  and every credential with the wrong challenge. For 600 sets of grants,
  each set that can be sold makes a token that works.
- `refusal_test`: every refusal, and the exact edge of every limit.
- `attack_test`: attacks on a client, on minting and on a server.
- `spec_test`: bLIP-26's examples. The example token is not valid base64,
  its preimage has 12 bytes, and its invoice has no payment secret.
- `secret_test`: what values and errors print. Its first test finds secrets
  that really do leak. Crash reports need foreign code, so a test for them
  belongs in `stoa_crypto`, which may not use `l402` yet.

**No vector from another project covers** the limits, constraints, the use
policy, records, stored challenges, origins, or any rule that is stricter
than Aperture. Only the tests in this package cover those. The model of the
caveat rules is separate code by the same author, so it can share a
misunderstanding. Only two Go clients were tested. `SOURCES.txt` says where
every vector is from. No test measures whether a comparison takes a
constant time.
