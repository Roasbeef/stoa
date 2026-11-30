//// Why a macaroon could not be read.
////
//// This type has its own module because the code that reads the two
//// formats is internal, and a caller still needs to match on the reason.

/// Why bytes are not a macaroon that Stoa accepts. No variant holds any of
/// the bytes.
pub type DecodeError {
  /// The text is not base64 in the stated alphabet. That includes wrong
  /// padding, extra characters and leftover bits that are not zero.
  NotBase64

  /// It is longer than `limits.max_bytes`.
  TooLarge

  /// Its first byte is neither format's.
  UnknownFormat

  /// It is cut short, or is not written as its format requires.
  Malformed

  /// A field is longer than `limits.max_field_bytes`.
  FieldTooLarge

  /// It has more than `limits.max_caveats` caveats.
  TooManyCaveats

  /// It has a third-party caveat.
  ThirdPartyCaveat

  /// Its signature is not 32 bytes.
  WrongSignatureLength

  /// There are more bytes after the signature.
  TrailingBytes
}
