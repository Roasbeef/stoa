//// A value that cannot be printed by accident.
////
//// Preimages, tokens and server keys must never reach a log, an error or a
//// crash report (ADR-001, "Text and secrets"). An opaque type is not
//// enough to prevent that on the BEAM. `string.inspect`, `echo` and every
//// crash report print the fields of a record, even when Gleam hides them.
//// So a `Secret` holds its value inside a closure. The BEAM prints a
//// closure as a function's name and never prints what the function holds.
////
//// The value comes out only through `expose`, so a reviewer can find every
//// place that handles one by searching for that name. Code that exposes a
//// value is responsible for it. If that value is passed to a function that
//// crashes, the crash report prints it.
////
//// This type has its own package because every protocol package needs it,
//// and none of them may depend on another just to get it. It is as pure as
//// they are, and depends only on the standard library.
////
//// Do not compare two secrets with `==`. The BEAM compares what the
//// closures hold, but not in constant time. Pass both to a constant-time
//// comparison, such as `stoa_crypto.constant_time_equal`.

/// A value that must not be printed.
pub opaque type Secret(value) {
  Secret(reveal: fn() -> value)
}

/// Wraps a value as a secret.
///
/// ## Examples
///
/// ```gleam
/// string.inspect(stoa_secret.new(<<1, 2, 3>>))
/// // -> "Secret(//fn() { ... })"
/// ```
pub fn new(value: value) -> Secret(value) {
  Secret(reveal: fn() { value })
}

/// The value. A caller handles secret data from here on, and should say
/// why in a comment.
///
/// ## Examples
///
/// ```gleam
/// stoa_secret.expose(stoa_secret.new(<<1, 2, 3>>))
/// // -> <<1, 2, 3>>
/// ```
pub fn expose(secret: Secret(value)) -> value {
  secret.reveal()
}
