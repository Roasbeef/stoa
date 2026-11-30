# macaroon

## Purpose

The macaroons that L402 uses: reading and writing them, making one, adding
a caveat, and checking the HMAC chain and every caveat. L402's identifier,
preimage, caveat format and headers belong in `l402`, which does not exist
yet.

## API

- `root_key(secret) -> Result(RootKey, RootKeyError)`. A key needs at least
  32 bytes, so an empty setting can never become a key.
- `mint(key, identifier, location:, hmac:)` makes a version 2 macaroon, as
  Aperture does. `add_caveat(macaroon, caveat, hmac:)` keeps the
  macaroon's format.
- `decode`, `encode`, `decode_base64(text, variant)` and
  `encode_base64(macaroon, variant)`. Whatever is encoded is a `Secret`. A
  `Base64` is `Standard`, with padding, or `UrlSafe`, without it.
- `claimed_identifier(macaroon)` is not verified. A server uses it to find
  the root key. A client uses it to compare the token with an invoice.
- `verify(macaroon, key, hmac:, equal:, read:, judge:)` gives a
  `Verified(caveat)`, and only then do `identifier` and `caveats` work. In
  production, pass `stoa_crypto.hmac_sha256` and
  `stoa_crypto.constant_time_equal`.
- `macaroon/error` has `DecodeError`. `macaroon/limits` has each limit, with
  its reason.

## Relationships

It depends on `gleam_stdlib` and `stoa_secret`, and its tests also depend on
`stoa_crypto`. It knows nothing about L402 or MPP. It has no foreign code,
as R6 and R23 require.

## Rules

- **The chain** starts with the constant `macaroons-key-generator` as the
  HMAC key and the root key as its data. The result is the key for the
  identifier, and then each signature is the key for the next caveat. The
  location is not signed, and no function returns it.
- **A caveat cannot be ignored.** The signature is checked before any caveat
  is read. Then `read` must turn each one into the caller's own type. If
  it returns an error, the caveat is unknown and the macaroon is refused.
  There is no value for an unknown caveat, so nothing can call one
  satisfied. Then `judge` must call each one satisfied. All of them must
  hold, so an added caveat can only restrict the token.
- **What this cannot prevent.** A caller can still write a `read` that
  accepts everything and a `judge` that agrees. It would have to add a
  catch-all constructor to its own type. It still cannot accept a token
  without a valid signature, and `caveats` still returns what it accepted.
  `a_reader_that_accepts_everything_still_needs_a_valid_signature_test`
  shows this.
- **Each format has one form.** `decode` accepts only what `encode` gives
  back. macaroon.v2 also accepts bytes after the end, lengths that are
  longer than needed, and an empty verification id. Stoa refuses all
  three.
- **Third-party caveats are refused.** Aperture refuses them too, because
  it checks tokens without discharge macaroons.
- **The caller names the base64 variant.** Aperture writes `Standard` and
  reads only that. lnget reads `Standard` and then `UrlSafe`. The
  characters, the padding and the unused last bits must be exactly right.
  Go's decoder allows newlines and unused bits that are not zero.
- **The whole token is secret.** A caveat can be `preimage=...`, so caveats
  do not print either. A printed `Verified` shows its identifier.
- An HMAC that fails, or that is not 32 bytes, is an error. Otherwise, a
  broken function could make every signature the same.

## How other implementations differ

- **Aperture skips a caveat it does not recognise.** At `1f2e5a1`,
  `l402.VerifyCaveats` checks only the conditions that it has a satisfier
  for, and `mint.VerifyL402` skips a caveat it cannot decode. For
  conditions that it does know, it compares each caveat with the one
  before and checks only the last. Stoa requires every one to hold. Some
  clients add a `preimage=` caveat, so `l402` must be able to read that.
- **macaroon.v2 2.1.0 can drop a caveat.** Its `AddFirstPartyCaveat` ignores
  an error. If a version 1 macaroon is given a caveat that is not UTF-8,
  the caveat is not added, and the caller gets no error. `add_caveat` adds
  it.
- macaroon.v2 also has a JSON format. Neither Aperture nor lnget sends or
  reads it, so this package does not.

## Tests

- 17 macaroons from macaroon.v2, in both formats. They have from no caveats
  to 64. The tests use 13 to check every HMAC step, with its key and its
  data. The other four have a short key or a third-party caveat, and are
  refused. `test/vectors/SOURCES.txt` gives the sources. No macaroon was
  found in Aperture's or lnget's files, so none of the vectors is from a
  server that is in use.
- The model of the chain in `macaroon_support` builds its HMAC from
  SHA-256. Sequences of up to 64 caveats are compared with the model after
  each one is added. The two formats have their own models.
- Each byte of three macaroons is changed. Only a change to the location,
  which is not signed, is accepted.
- The exact edge of every limit, both when reading and when making one.

No vector from another project covers the limits, the refusal of unknown
caveats, or the rules that are stricter than macaroon.v2. Only the tests in
this package cover those.
