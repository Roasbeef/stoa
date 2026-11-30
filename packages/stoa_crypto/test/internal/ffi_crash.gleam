//// The bindings to the test-only shim that catches a crash. Gleam cannot
//// catch one, and only this package may have foreign code.

/// Everything OTP reports when a function crashes in its own process, or an
/// error if it did not crash. The shim uses `spawn_monitor/1`, which Gleam
/// has no equivalent of.
@external(erlang, "stoa_crypto_crash_ffi", "crash_report")
pub fn crash_report(run: fn() -> a) -> Result(String, Nil)

/// Calls `crypto:mac/4` without the checks that the released shim makes, so
/// the key is in the exception. Gleam has no HMAC to call in this way.
@external(erlang, "stoa_crypto_crash_ffi", "badly_called_mac")
pub fn badly_called_mac(key: BitArray) -> BitArray
