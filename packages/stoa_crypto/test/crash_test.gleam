//// What a crash report shows when the crashing code holds a secret.
////
//// Each test here causes a crash and searches everything that OTP reports
//// about it: the reason, the stack trace and the arguments. They are in
//// this package because only it may have the foreign code that catches a
//// crash. The first test shows that the search finds a key that does leak,
//// so the others cannot pass just because the search fails.

import bolt11
import gleam/bit_array
import gleam/list
import gleam/string
import internal/ffi_crash
import macaroon
import stoa_crypto
import stoa_secret

/// A value that is easy to find in a report, whether it is printed as text
/// or as numbers.
const secret_text: String = "a secret of exactly thirty-two b"

fn secret() -> BitArray {
  bit_array.from_string(secret_text)
}

/// An error that holds a value. The compiler cannot tell that it is always
/// an error, so it allows a pattern match that always crashes.
fn refuse(value: a) -> Result(Nil, a) {
  Error(value)
}

/// Whether a crash report contains the secret, in either form.
fn leaks(report: String) -> Bool {
  string.contains(report, "exactly thirty")
  || string.contains(report, "101,120,97,99,116,108,121")
  || string.contains(report, "101, 120, 97")
}

pub fn the_search_finds_a_key_that_otp_puts_in_a_crash_test() {
  let assert Ok(report) =
    ffi_crash.crash_report(fn() { ffi_crash.badly_called_mac(secret()) })
  assert leaks(report)

  let assert Ok(report) =
    ffi_crash.crash_report(fn() { panic as string.inspect(secret()) })
  assert leaks(report)
}

/// The released functions return an error for the input that makes OTP
/// raise, so there is no crash.
pub fn the_released_functions_do_not_crash_test() {
  let key = stoa_secret.new(secret())
  let partial = stoa_secret.new(<<1:size(3)>>)
  let no_crash = fn(run) {
    assert ffi_crash.crash_report(run) == Error(Nil)
  }
  no_crash(fn() { stoa_crypto.hmac_sha256(key:, data: partial) })
  no_crash(fn() { stoa_crypto.hmac_sha256(key: partial, data: key) })
}

/// A crash whose reason, message and captured values all hold each kind of
/// secret value. The report must not have any of their contents.
fn crashes_without_leaking(value: a) -> Nil {
  let assert Ok(report) =
    ffi_crash.crash_report(fn() {
      let assert Ok(Nil) = refuse(value)
    })
  assert string.contains(report, "let_assert")
  assert !leaks(report) as report
  assert !leaks(string.inspect(value))
}

pub fn a_crash_shows_no_secret_test() {
  crashes_without_leaking(stoa_secret.new(secret()))
  crashes_without_leaking([#("preimage", stoa_secret.new(secret_text))])
}

pub fn a_crash_shows_nothing_from_a_macaroon_test() {
  let assert Ok(key) = macaroon.root_key(stoa_secret.new(secret()))
  let hmac = stoa_crypto.hmac_sha256
  let assert Ok(token) =
    macaroon.mint(key, <<"id":utf8>>, location: secret_text, hmac:)
  let assert Ok(token) = macaroon.add_caveat(token, secret(), hmac:)
  let verify = fn(read) {
    macaroon.verify(
      token,
      key,
      hmac:,
      equal: stoa_crypto.constant_time_equal,
      read:,
      judge: fn(_) { macaroon.Satisfied },
    )
  }
  let assert Ok(verified) = verify(Ok)
  let encoded = macaroon.encode(token)
  let text = macaroon.encode_base64(token, macaroon.Standard)
  let assert Ok(decoded) = macaroon.decode(stoa_secret.expose(encoded))

  crashes_without_leaking(key)
  crashes_without_leaking(#(token, decoded, verified, encoded, text))
  crashes_without_leaking(verify(fn(_) { Error(Nil) }))
}

/// A caller's function that crashes during `verify` adds the library's own
/// stack frames to the report. None of them may show the macaroon, its
/// caveats or the key. The HMAC function gets its values as secrets too.
pub fn a_crash_inside_verify_shows_nothing_test() {
  let assert Ok(key) = macaroon.root_key(stoa_secret.new(secret()))
  let assert Ok(token) =
    macaroon.mint(
      key,
      <<"id":utf8>>,
      location: "",
      hmac: stoa_crypto.hmac_sha256,
    )
  let assert Ok(token) =
    macaroon.add_caveat(token, secret(), hmac: stoa_crypto.hmac_sha256)
  let run = fn(hmac, judge) {
    let assert Ok(report) =
      ffi_crash.crash_report(fn() {
        macaroon.verify(
          token,
          key,
          hmac:,
          equal: stoa_crypto.constant_time_equal,
          read: fn(_) { Ok(Nil) },
          judge:,
        )
      })
    assert !leaks(report) as report
  }
  run(stoa_crypto.hmac_sha256, fn(_) { panic as "the judge crashed" })
  run(
    fn(key, data) {
      let assert Ok(Nil) = refuse(#(key, data))
      Error(Nil)
    },
    fn(_) { macaroon.Satisfied },
  )
}

/// BOLT 11's first example, whose payment secret is 32 bytes of `0x11`.
const invoice_text: String =
  "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql"

pub fn a_crash_shows_nothing_from_an_invoice_test() {
  let assert Ok(invoice) = bolt11.parse(invoice_text)
  let assert Ok(verified) =
    bolt11.verify(
      invoice,
      sha256: stoa_crypto.sha256,
      ecdsa_verify: stoa_crypto.verify_secp256k1,
    )
  let value = #(
    invoice,
    verified,
    bolt11.text(verified),
    bolt11.destination(verified),
    bolt11.description(verified),
  )
  let assert Ok(report) =
    ffi_crash.crash_report(fn() {
      let assert Ok(Nil) = refuse(value)
    })
  ["17,17,17", "\\x{11}", "lnbc1", "consider supporting", "80,108,101,97"]
  |> list.each(fn(part) {
    assert !string.contains(report, part) as part
  })

  // Without the types, the same values are found.
  let assert bolt11.Direct(payment_secret:, ..) = bolt11.destination(verified)
  let exposed = stoa_secret.expose(payment_secret)
  let assert Ok(report) =
    ffi_crash.crash_report(fn() {
      let assert Ok(Nil) = refuse(#(exposed, invoice_text))
    })
  assert string.contains(report, "17,17,17")
  assert string.contains(report, "lnbc1")
}
