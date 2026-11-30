//// Reads `WWW-Authenticate` values with the grammar in RFC 9110, section
//// 11: a list of challenges, each with a token68 or with parameters.
////
//// A comma separates challenges, and it also separates the parameters of
//// one challenge. A regular expression that looks for one scheme can find
//// its text inside another scheme's quoted value. This reads every value
//// from start to end, so text in a quoted string is never a challenge.
////
//// ## Where a challenge starts
////
//// After a comma, a token that is followed by `=` is a parameter of the
//// challenge before it. Any other token is a new scheme. RFC 9110 allows
//// an empty list item between a scheme and its first parameter. Here, such
//// a parameter is refused, because it is not clear that it belongs to the
//// scheme. The grammar has no other choice, so nothing is read twice
//// except a name that turns out to be a token68. The time is linear in the
//// size, apart from the bounded check for duplicate parameters.

import gleam/bit_array
import gleam/bool
import gleam/list
import gleam/result
import gleam/string
import l402/internal/text
import l402/limits

/// One challenge. Its scheme and parameter names are in lower case.
pub type Challenge {
  Challenge(scheme: String, contents: Contents)
}

/// What follows a scheme.
pub type Contents {
  /// Nothing at all.
  NoContents

  /// A token68, whose value L402 does not use.
  Token68

  /// Parameters, with each name once. The first one is last in the list.
  Parameters(List(#(String, Value)))
}

/// A parameter's value.
pub type Value {
  /// The text that arrived, which had no backslash.
  Plain(String)

  /// A quoted string that had a backslash. Nothing here needs its value.
  Escaped
}

/// Why the values were refused. No variant holds any of their text.
pub type SyntaxError {
  /// There are too many values, or too many bytes in them together.
  TooLarge

  /// There are too many challenges in the values together.
  TooManyChallenges

  /// There are too many parameters in one challenge.
  TooManyParameters

  /// A parameter appears twice in one challenge.
  DuplicateParameter

  /// A value does not follow the grammar, or its challenges are not clear.
  Malformed
}

/// Reads every value. They are not joined, so a value cannot continue a
/// challenge from another one.
pub fn parse(values: List(String)) -> Result(List(Challenge), SyntaxError) {
  use <- bool.guard(
    list.drop(values, limits.max_challenge_values) != [],
    Error(TooLarge),
  )
  let size =
    list.fold(values, 0, fn(total, value) { total + string.byte_size(value) })
  use <- bool.guard(size > limits.max_challenge_bytes, Error(TooLarge))

  list.try_fold(values, [], fn(challenges, value) {
    read_list(bit_array.from_string(value), challenges, StartOfValue)
  })
  |> result.map(list.reverse)
}

/// What came before the next item in one value.
type Before {
  /// Nothing, or only empty items.
  StartOfValue

  /// A challenge in this value that has parameters. The next item can be
  /// one more of them.
  AfterParameter

  /// A challenge with a token68 or nothing. The next item must be a new
  /// challenge.
  AfterChallenge
}

/// Reads the next item in a list, after its commas and spaces. `challenges`
/// is in reverse order.
fn read_list(
  bytes: BitArray,
  challenges: List(Challenge),
  before: Before,
) -> Result(List(Challenge), SyntaxError) {
  case skip_separators(bytes) {
    <<>> -> Ok(challenges)
    rest -> read_item(rest, challenges, before)
  }
}

/// Reads a parameter of the last challenge, or a new challenge.
fn read_item(
  bytes: BitArray,
  challenges: List(Challenge),
  before: Before,
) -> Result(List(Challenge), SyntaxError) {
  use #(name, rest) <- result.try(read_token(bytes))

  // A parameter is the only item with `=` after its first token. Only a
  // parameter before it can make this one belong to a challenge.
  case skip_spaces(rest), before, challenges {
    <<"=":utf8, _:bits>>,
      AfterParameter,
      [Challenge(scheme, Parameters(parameters)), ..others]
    -> {
      use #(parameter, rest) <- result.try(read_parameter(bytes))
      use parameters <- result.try(add_parameter(parameters, parameter))
      [Challenge(scheme, Parameters(parameters)), ..others]
      |> next_item(rest, _, AfterParameter)
    }
    <<"=":utf8, _:bits>>, _, _ -> Error(Malformed)
    _, _, _ -> read_challenge(string.lowercase(name), rest, challenges)
  }
}

/// Reads what follows a scheme. There must be a space before it.
fn read_challenge(
  scheme: String,
  bytes: BitArray,
  challenges: List(Challenge),
) -> Result(List(Challenge), SyntaxError) {
  use <- bool.guard(
    list.drop(challenges, limits.max_challenges - 1) != [],
    Error(TooManyChallenges),
  )
  let add = fn(contents) { [Challenge(scheme:, contents:), ..challenges] }

  // A tab cannot be between a scheme and its contents. `next_item` allows
  // only a comma after the scheme, or the end of the value.
  case bytes {
    <<" ":utf8, _:bits>> ->
      case skip_scheme_spaces(bytes) {
        <<>> -> Ok(add(NoContents))
        <<",":utf8, _:bits>> as rest ->
          next_item(rest, add(NoContents), AfterChallenge)
        rest -> read_contents(rest, add)
      }
    _ -> next_item(bytes, add(NoContents), AfterChallenge)
  }
}

/// Reads a first parameter, or a token68. Both can start with the same
/// token. A parameter has a value after its `=`, and a token68 ends there.
fn read_contents(
  bytes: BitArray,
  add: fn(Contents) -> List(Challenge),
) -> Result(List(Challenge), SyntaxError) {
  case read_parameter(bytes) {
    Ok(#(parameter, rest)) ->
      next_item(rest, add(Parameters([parameter])), AfterParameter)

    // A token68 has no parameters. If the text is neither, `next_item`
    // finds the character that cannot be part of a token68.
    Error(_) -> {
      use rest <- result.try(read_token68(bytes))
      next_item(rest, add(Token68), AfterChallenge)
    }
  }
}

/// Requires a comma or the end of the value before the next item.
fn next_item(
  bytes: BitArray,
  challenges: List(Challenge),
  before: Before,
) -> Result(List(Challenge), SyntaxError) {
  case skip_spaces(bytes) {
    <<>> -> Ok(challenges)
    <<",":utf8, rest:bytes>> -> read_list(rest, challenges, before)
    _ -> Error(Malformed)
  }
}

/// Adds a parameter if its challenge does not have it, and has space.
fn add_parameter(
  parameters: List(#(String, Value)),
  parameter: #(String, Value),
) -> Result(List(#(String, Value)), SyntaxError) {
  use <- bool.guard(
    list.drop(parameters, limits.max_parameters - 1) != [],
    Error(TooManyParameters),
  )

  // Two readers could each use a different one of a repeated parameter.
  case list.key_find(parameters, parameter.0) {
    Ok(_) -> Error(DuplicateParameter)
    Error(Nil) -> Ok([parameter, ..parameters])
  }
}

/// Reads a name, `=` and a value. Spaces and tabs can be around the `=`.
fn read_parameter(
  bytes: BitArray,
) -> Result(#(#(String, Value), BitArray), SyntaxError) {
  use #(name, rest) <- result.try(read_token(bytes))
  use #(value, rest) <- result.map(read_value(skip_spaces(rest)))
  #(#(string.lowercase(name), value), rest)
}

/// Reads `=` and a value, which is a quoted string or a token.
fn read_value(bytes: BitArray) -> Result(#(Value, BitArray), SyntaxError) {
  // There must be an `=`. RFC 9110 allows spaces and tabs after it.
  use rest <- result.try(case bytes {
    <<"=":utf8, rest:bytes>> -> Ok(skip_spaces(rest))
    _ -> Error(Malformed)
  })

  // A quoted string starts with a quotation mark, and a token cannot.
  case rest {
    <<"\"":utf8, rest:bytes>> -> read_quoted(rest, rest, 0, Plain(""))
    _ -> {
      use #(value, rest) <- result.map(read_token(rest))
      #(Plain(value), rest)
    }
  }
}

/// Reads a quoted string after its first quotation mark. `size` counts the
/// bytes before the end. `found` becomes `Escaped` at the first backslash.
fn read_quoted(
  whole: BitArray,
  bytes: BitArray,
  size: Int,
  found: Value,
) -> Result(#(Value, BitArray), SyntaxError) {
  case bytes {
    <<"\"":utf8, rest:bytes>> ->
      case found {
        Escaped -> Ok(#(Escaped, rest))
        Plain(_) -> {
          use text <- result.map(slice(whole, size))
          #(Plain(text), rest)
        }
      }

    // The escaped byte is skipped, so an escaped quotation mark does not
    // end the string.
    <<"\\":utf8, byte, rest:bytes>> ->
      case is_text(byte) {
        True -> read_quoted(whole, rest, size + 2, Escaped)
        False -> Error(Malformed)
      }
    <<byte, rest:bytes>> ->
      case is_text(byte) {
        True -> read_quoted(whole, rest, size + 1, found)
        False -> Error(Malformed)
      }
    _ -> Error(Malformed)
  }
}

/// Skips a token68: at least one of its characters, then any number of `=`.
fn read_token68(bytes: BitArray) -> Result(BitArray, SyntaxError) {
  // Its value is not needed, so only its end is found.
  case count(bytes, is_token68_byte, 0) {
    0 -> Error(Malformed)
    size -> {
      let rest = drop(bytes, size)
      Ok(drop(rest, count(rest, fn(byte) { byte == 0x3d }, 0)))
    }
  }
}

/// Reads a token of at least one character.
fn read_token(bytes: BitArray) -> Result(#(String, BitArray), SyntaxError) {
  // An empty token would let a separator count as a name.
  case count(bytes, is_token_byte, 0) {
    0 -> Error(Malformed)
    size -> {
      use token <- result.map(slice(bytes, size))
      #(token, drop(bytes, size))
    }
  }
}

/// How many bytes at the start pass a check.
fn count(bytes: BitArray, check: fn(Int) -> Bool, total: Int) -> Int {
  case bytes {
    <<byte, rest:bytes>> ->
      case check(byte) {
        True -> count(rest, check, total + 1)
        False -> total
      }
    _ -> total
  }
}

/// The first bytes, as text.
fn slice(bytes: BitArray, size: Int) -> Result(String, SyntaxError) {
  bit_array.slice(bytes, 0, size)
  |> result.try(bit_array.to_string)
  |> result.replace_error(Malformed)
}

/// What is left after some bytes. Every caller has counted them first.
fn drop(bytes: BitArray, size: Int) -> BitArray {
  case bytes {
    <<_:bytes-size(size), rest:bytes>> -> rest
    _ -> <<>>
  }
}

/// Skips commas, spaces and tabs. They can make empty items in a list.
fn skip_separators(bytes: BitArray) -> BitArray {
  drop(
    bytes,
    count(bytes, fn(byte) { byte == 0x2c || byte == 0x20 || byte == 0x09 }, 0),
  )
}

/// Skips spaces and tabs.
fn skip_spaces(bytes: BitArray) -> BitArray {
  drop(bytes, count(bytes, fn(byte) { byte == 0x20 || byte == 0x09 }, 0))
}

/// Skips only spaces, as after a scheme.
fn skip_scheme_spaces(bytes: BitArray) -> BitArray {
  drop(bytes, count(bytes, fn(byte) { byte == 0x20 }, 0))
}

/// Whether a byte can be in an RFC 9110 token.
fn is_token_byte(byte: Int) -> Bool {
  case byte {
    // ! # $ % & ' * + - . ^ _ ` | ~
    0x21 | 0x23 | 0x24 | 0x25 | 0x26 | 0x27 | 0x2a | 0x2b | 0x2d -> True
    0x2e | 0x5e | 0x5f | 0x60 | 0x7c | 0x7e -> True
    _ -> is_alphanumeric(byte)
  }
}

/// Whether a byte can be in a token68, before its `=` characters.
fn is_token68_byte(byte: Int) -> Bool {
  case byte {
    // - . _ ~ + /
    0x2d | 0x2e | 0x5f | 0x7e | 0x2b | 0x2f -> True
    _ -> is_alphanumeric(byte)
  }
}

fn is_alphanumeric(byte: Int) -> Bool {
  text.is_digit(byte) || text.is_lower(byte) || byte >= 0x41 && byte <= 0x5a
}

/// Whether a byte can be in a quoted string: a tab, or anything that is not
/// a control character. Other bytes can be part of UTF-8 text.
fn is_text(byte: Int) -> Bool {
  byte == 0x09 || byte >= 0x20 && byte != 0x7f
}
