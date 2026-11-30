# stoa_crypto

## Purpose

The cryptographic functions that the protocol packages take as arguments,
built on OTP's `crypto`. This is the only released package that may have
foreign code. Add a function only when a package needs it.

## API

| Function | What it does |
| --- | --- |
| `sha256(data)` | A digest of 32 bytes. |
| `hmac_sha256(key:, data:)` | An HMAC of 32 bytes. The key, the data and the result are all `Secret`. |
| `constant_time_equal(a, b)` | Whether two secrets have the same bytes. A difference in length is found at once. |
| `verify_secp256k1(key, digest, signature)` | Whether an ECDSA signature is valid. It takes a compressed key (33 bytes), a digest (32 bytes), and `r` and `s` (64 bytes). It accepts a low or a high `s`. |

The data of an HMAC is secret too, because the first step of a macaroon's
chain has the root key as its data.

## Relationships

It depends on `gleam_stdlib` and `stoa_secret`. The tests of `bolt11` and
`macaroon` depend on it. Its own tests depend on both of them, for the crash
tests. Gleam does not follow a dependency's development dependencies, so
this makes no cycle, and R23 keeps both out of `src/`.

## Rules

- **No function raises an exception.** OTP puts the arguments of a failed
  call into the stack trace, and a crash report prints it. For
  `crypto:mac/4`, that includes the key. Data that is not a whole number
  of bytes is enough to cause it. `crypto:hash_equals/2` does the same with
  both of its arguments. Pondline's shim, which this one started from,
  leaves both of those calls unguarded.
- The shim checks each argument with `is_binary/1`, because `byte_size/1`
  rounds up and so cannot show that bits are whole bytes. Each function
  ends with a clause that refuses everything else, and catches exceptions
  around its call to OTP.
- Invalid input is an error or `False`, and never a success.
- Every key must be compressed. OpenSSL also accepts the uncompressed and
  hybrid forms, but those have 65 bytes, so the length check refuses them.
  For a key of 33 bytes, OpenSSL refuses any first byte except 2 and 3. A
  test checks all 256 first bytes.
- OTP has no public-key recovery. `crypto` has no function for it, and
  neither does `public_key`. OTP's source does call OpenSSL's
  `EVP_PKEY_verify_recover`, but that is for RSA signatures. `bolt11`
  recovers keys in Gleam, and has them checked with `verify_secp256k1`.
- The check needs secp256k1 in OpenSSL. Without that curve, every
  signature check gives `False`. CI checks for it first.

## Tests

- SHA-256 is checked against FIPS 180-4's published examples, and HMAC
  against RFC 4231. Signatures are checked against all 252 of Wycheproof's
  secp256k1 tests. `test/vectors/SOURCES.txt` gives the sources.
- Invalid input of every kind is checked at the public functions, and again
  at the shim.
- `crash_test.gleam` causes crashes on purpose. Its first test shows that a
  leaked key is found. The others check the secret types in this package,
  `bolt11` and `macaroon`.
- No test measures whether the comparison takes a constant time. That
  depends on OTP and OpenSSL.
