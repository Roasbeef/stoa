# bolt11

## Purpose

Reads a BOLT11 invoice and checks its signature. It follows BOLT 11 at
commit `1914628` of lightning/bolts, from 19 October 2026. It also reads
blinded paths from bLIP-39, a draft, at commit `ca04f37` of lightning/blips.
It does not decide whether to pay, and it does not make invoices. The
encoder in `test/bolt11_support.gleam` is only for tests.

## API

- `bolt11.parse(text) -> Result(Invoice, ParseError)`. Nothing can be read
  from an `Invoice`, so its contents cannot be used before its signature
  is checked.
- `bolt11.verify(invoice, sha256:, ecdsa_verify:)` is the only function
  that makes a `VerifiedInvoice`. In production, pass `stoa_crypto.sha256`
  and `stoa_crypto.verify_secp256k1`.
- These read a `VerifiedInvoice`: `network`, `amount`, `payment_hash`,
  `payee`, `timestamp`, `expires_at`, `destination`, `features`,
  `description`, `fallbacks`, `metadata`, and `text`. `text` is the exact
  text that was parsed, for the wallet. The last two give a `Secret`. A
  description is `UntrustedText`, and only `expose_untrusted` gives its
  text.
- `destination` is `Direct`, with the payment secret, the final CLTV delta
  and the routes, or `Blinded`, with one blinded path or more. An invoice
  has one or the other.
- `bolt11/blinded_path`: `BlindedPath` and `BlindedHop`. If a path's `hops`
  is empty, its introduction node is the payee, and it hides nothing.
- `bolt11/msat`: `Msat` is from zero to 21 million bitcoin. Each conversion
  is exact, or gives an error.
- `bolt11/payment_hash`: `PaymentHash`, which is 32 bytes.
- `bolt11/features`: `bits`, and `unsupported(features, supported)`. If
  `unsupported` returns anything, do not pay.
- `bolt11/limits`: each limit, with its reason.

`Msat` is in this package and not in one of its own. Anything that handles
an amount also compares it with an invoice, so it needs this package
anyway.

## Relationships

It depends on `gleam_stdlib` and `stoa_secret`, and its tests also depend on
`stoa_crypto`. It knows nothing about either payment protocol. It has no
foreign code, as R6 and R23 require.

## What verification shows

**It shows that everything in the invoice belongs with its `payee`, and
nothing more.** Anyone can change an invoice and compute a new checksum.
Recovery then finds another key, and almost every changed invoice is still
accepted. Its payee is a key that nobody has.

An `n` field does not prevent this. If one bit of its tag is changed, it
becomes an unknown field or metadata. A reader then recovers a key
instead. Three of the one-bit changes in `property_test.gleam` do exactly
that.

No change keeps the same payee. A caller that knows which node it expects
must compare `payee` with it. Otherwise, only the channel that the invoice
came over shows who sent it.

With a `Blinded` destination, the payee is usually a key that was made for
that invoice alone. It names no node, so there is nothing to compare it
with.

## Rules

- **An invoice goes to a node or into a blinded path, never both.** A
  payment secret or a route beside a blinded path is refused. A wallet that
  used either one would go around the path and show who the payee is. A
  final CLTV delta beside a path is read and dropped, because lnd writes
  one that means nothing.
- **Each hop's encrypted data is a `Secret`,** because the last one takes
  the place of the payment secret.
- **Each key in a blinded path must be on the curve.** The keys in an
  ordinary route are not checked, and the wallet must check them.
- **A blinded path's fees, delay and HTLC limits are only what the payee
  says.** They have no limit that a policy could use, apart from `msat.max`,
  and the maximum can be below the minimum.
- **The hash covers the bits that arrived.** They are never decoded and
  encoded again. For text in upper case, the prefix is made lower case
  first, as BIP 173 requires.
- **With an `n` field**, the signature must be valid for that key, and `s`
  must be low. **Without one**, the key is recovered, and `s` can be high.
  In both cases, the function that the caller passes in must accept the
  signature. `r` and `s` must be in range too. Verification never falls
  back to recovery after a check of the named key has failed, and an `n`
  that is not a point on the curve is refused.
- **`internal/secp256k1`** has the arithmetic. All of its inputs are public,
  so it is not constant time, and it must never be given a secret. A key
  that it recovers is never trusted until the caller's function accepts
  it. On an Apple M4 Max, with other work running, recovery took about
  0.6 ms. With OpenSSL's check, it took about 0.75 ms.
- **Repeated fields are refused**, except for `f`, `r` and `b`. The text only
  says this about `p` and `s`. Two readers could each use a different one
  of the others.
- The current text says to fail when a `p`, `s`, `h` or `n` field has the
  wrong length, and older versions said to skip it. Unknown fields, and
  fallback addresses with an unknown version, are skipped.
- **An error never has any of the text in it**, because the text holds the
  payment secret.
- `final_cltv_delta` has no limit that a policy could use, because it can
  be in the billions. `fallbacks` are never a way to pay, because an
  on-chain payment gives no preimage. An invoice without an amount can be
  verified, but it must not be paid. The spending policy must handle all
  three.
- A description must be UTF-8, with none of the characters that BOLT 1
  forbids, such as newlines, control characters and the ones that change
  the direction of text. The text also forbids the character that joins
  some emoji into one. The table in `internal/text` is from Unicode 17.

## How lnd differs

These are for lnd v0.21.8-beta's zpay32. lnd accepts each of them, and Stoa
refuses it. The crafted invoices test the first, the second for `s` and
`n`, the third for `n`, and the rest:

- A high `s` in an invoice with an `n` field. BOLT 11 says to refuse it.
- A second field that can appear only once. lnd uses the first one, except
  for `p`, which it refuses to repeat.
- An `n` field of the wrong length. lnd skips it. Its code does the same
  for `s` and `h`.
- A recovery id above 3 in an invoice with an `n` field.
- A payment secret beside a blinded path. bLIP-39 forbids it.
- A blinded path with no hops, with features that start with a zero byte,
  with an HTLC limit above every bitcoin, or whose last encrypted data is
  cut short.
- Bytes after the first path in a `b` field, which lnd ignores. If they
  are another whole path, bLIP-39 allows it, and Stoa reads that path too.

lnd also multiplies an amount as an unsigned 64-bit number without checking
for overflow. Its code does this, but no test here runs it.

## Tests

- `spec_test`: all 31 examples in BOLT 11, each with its own expected
  result. The last invalid one is meant to show a high `s` with an `n`
  field. It also has two `s` fields, which is the reason it is refused. The
  crafted invoices have a high `s` without that problem.
- `differential_test`: 60 invoices from lnd's encoder, with every network,
  multiplier and tagged field, and 34 crafted ones. Each crafted invoice
  has lnd's result beside Stoa's.
- `blinded_path_test`: bLIP-39's one example, seven invoices from lnd's
  encoder, every refusal, and generated paths compared with a model.
- `secp256k1_test`: 186 recoveries compared with decred's library. They
  include both high recovery ids, infinity and every edge. All 252
  Wycheproof tests check that recovery finds a key exactly when the
  signature is valid for that key. OpenSSL also judges the keys recovered
  from generated values.
- `property_test`: the changes described above, with correct checksums.
  Any text or data gives a result. Field values and amounts are compared
  with a model.
- `refusal_test`: every refusal, and the exact edge of every limit.
- `msat_test`: compared with plain integers.

`bolt11_support` builds invoices with its own version of the checksum, which
uses polynomials over GF(32). Its field layout is also written separately.
No vector from another project covers the order of Stoa's checks, the
limits, or the rules that are stricter than the text. Only the tests in
this package cover those.
