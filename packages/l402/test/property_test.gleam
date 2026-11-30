//// Properties of the parsers and of the credential as a whole.
////
//// The parsers get text made from the characters that matter to them, in
//// any order, as well as any text at all. They must always give a result.
//// Where a value is accepted, writing it again must give the same bytes.

import bolt11
import bolt11/payment_hash
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import l402
import l402/access
import l402/caveat
import l402/challenge
import l402/channel
import l402/credential
import l402/identifier
import l402/internal/auth_params
import l402/internal/record
import l402/issue
import l402/redeem
import l402_support as support
import macaroon
import qcheck
import stoa_crypto
import stoa_secret

/// The seeds of the property tests here, one for each.
const grammar_seed = 4301

const values_seed = 4302

const credential_seed = 4303

const caveat_seed = 4304

const identifier_seed = 4305

const record_seed = 4306

const storage_seed = 4307

const minted_seed = 4308

fn check(
  generator: qcheck.Generator(a),
  count: Int,
  seed: Int,
  property: fn(a) -> Nil,
) -> Nil {
  qcheck.default_config()
  |> qcheck.with_test_count(count)
  |> qcheck.with_seed(qcheck.seed(seed))
  |> qcheck.run(generator, property)
}

/// Text made of pieces from a list, in any order.
fn pieces(from: List(String), most: Int) -> qcheck.Generator(String) {
  let piece =
    qcheck.bounded_int(0, list.length(from) - 1)
    |> qcheck.map(fn(index) {
      let assert [piece, ..] = list.drop(from, index)
      piece
    })
  qcheck.generic_list(piece, qcheck.bounded_int(0, most))
  |> qcheck.map(string.concat)
}

// --- challenges ----------------------------------------------------------------

/// A challenge to write, and its form. A model reads it back without the
/// parser.
type Written {
  Written(scheme: String, parameters: List(#(String, String)))
}

fn word() -> qcheck.Generator(String) {
  qcheck.map2(
    qcheck.bounded_int(0, 5),
    qcheck.bounded_int(0, 99),
    fn(kind, number) {
      let name = case kind {
        0 -> "realm"
        1 -> "X"
        2 -> "a-b"
        3 -> "L402"
        4 -> "~!"
        _ -> "token"
      }
      name <> int.to_string(number)
    },
  )
}

fn written() -> qcheck.Generator(Written) {
  let value =
    pieces(["a", "B", " ", ",", "=", "\t", "L402 ", "'", "é", "/+"], 6)
  qcheck.map2(
    word(),
    qcheck.generic_list(qcheck.tuple2(word(), value), qcheck.bounded_int(0, 5)),
    fn(scheme, parameters) {
      // Names must be unique, so a repeated one is left out.
      let parameters =
        list.fold(parameters, [], fn(seen, parameter) {
          let name = string.lowercase(parameter.0)
          case list.key_find(seen, name) {
            Ok(_) -> seen
            Error(Nil) -> [#(name, parameter.1), ..seen]
          }
        })
      Written(scheme:, parameters:)
    },
  )
}

fn write(challenge: Written, style: Int) -> String {
  let separator = case style % 3 {
    0 -> ", "
    1 -> ","
    _ -> " ,\t, "
  }
  let equals = case style % 2 {
    0 -> "="
    _ -> " = "
  }
  case challenge.parameters {
    [] -> challenge.scheme
    parameters ->
      challenge.scheme
      <> " "
      <> string.join(
        list.map(parameters, fn(parameter) {
          parameter.0 <> equals <> "\"" <> parameter.1 <> "\""
        }),
        separator,
      )
  }
}

/// Any list of challenges is read back exactly, in values of its own and
/// also in one value. The text of a quoted string is never a challenge.
pub fn every_written_challenge_is_read_back_test() {
  let generator =
    qcheck.tuple2(
      qcheck.generic_list(written(), qcheck.bounded_int(0, 5)),
      qcheck.bounded_int(0, 5),
    )
  check(generator, 3000, grammar_seed, fn(input) {
    let #(challenges, style) = input
    let expected =
      list.map(challenges, fn(challenge) {
        let contents = case challenge.parameters {
          [] -> auth_params.NoContents
          parameters ->
            auth_params.Parameters(
              list.reverse(
                list.map(parameters, fn(parameter) {
                  #(parameter.0, auth_params.Plain(parameter.1))
                }),
              ),
            )
        }
        auth_params.Challenge(string.lowercase(challenge.scheme), contents)
      })
    let values = list.map(challenges, write(_, style))
    assert auth_params.parse(values) == Ok(expected)
    assert auth_params.parse([string.join(values, ", ")]) == Ok(expected)
  })
}

/// The parser gives a result for any text. Whatever it accepts is within
/// every limit, and no challenge has the same parameter twice.
pub fn any_challenge_values_give_a_bounded_result_test() {
  let values =
    qcheck.generic_list(
      pieces(
        [
          "L402 ", "LSAT", " ", "\t", ",", "=", "==", "\"", "\\", "a", "token",
          "token=\"", "\n", "\r", "é", "\u{0}", "/", "~",
        ],
        24,
      ),
      qcheck.bounded_int(0, 3),
    )
  check(values, 20_000, values_seed, fn(values) {
    case auth_params.parse(values) {
      Error(_) -> Nil
      Ok(challenges) -> {
        assert list.length(challenges) <= 16
        list.each(challenges, fn(found) {
          assert found.scheme != ""
            && found.scheme == string.lowercase(found.scheme)
          case found.contents {
            auth_params.Parameters(parameters) -> {
              let names = list.map(parameters, fn(entry) { entry.0 })
              assert list.length(names) <= 16 && list.unique(names) == names
            }
            auth_params.NoContents | auth_params.Token68 -> Nil
          }
        })
      }
    }
  })
}

// --- credentials ---------------------------------------------------------------

/// `redeem.parse` gives a result for any value and any field name. If it
/// accepts one, then it is exactly one scheme, spaces, token, colon and
/// preimage.
pub fn any_header_fields_give_a_result_test() {
  let good = support.paid_header(support.sell("any", issue.SingleUse))
  let assert Ok(#(_, rest)) = string.split_once(good, " ")
  let assert Ok(#(token, digits)) = string.split_once(rest, ":")
  let value =
    pieces(
      [
        "L402", "lsat", " ", token, ":", digits, ",", "=", "\t", "é", "A",
        "Basic ", "\n",
      ],
      8,
    )
  let field =
    qcheck.map2(qcheck.bounded_int(0, 5), value, fn(kind, value) {
      let name = case kind {
        0 | 1 -> "authorization"
        2 -> "AUTHORIZATION"
        3 -> "X-Other"
        4 -> "Macaroon"
        _ -> string.repeat("authorization", 4)
      }
      #(name, value)
    })
  let fields = qcheck.generic_list(field, qcheck.bounded_int(0, 3))
  check(fields, 10_000, credential_seed, fn(fields) {
    let result =
      redeem.parse(
        fields,
        channel: support.from_client(),
        legacy: l402.AcceptLsat,
      )
    case result {
      Error(_) -> Nil
      Ok(_) -> {
        let assert [#(_, value)] =
          list.filter(fields, fn(field) {
            string.lowercase(field.0) == "authorization"
          })
        let assert Ok(#(scheme, rest)) = string.split_once(value, " ")
        assert list.contains(["l402", "lsat"], string.lowercase(scheme))
        assert string.trim_start(rest) == token <> ":" <> digits
      }
    }
  })
}

/// No change to a byte of a token that Stoa minted is verified. This
/// changes every bit of each byte. The token has no location, which is the
/// only part that is not signed.
pub fn no_changed_bit_of_a_token_is_verified_test() {
  let sale = support.sell("changed", issue.SingleUse)
  let assert Ok(#(_, rest)) = string.split_once(support.paid_header(sale), " ")
  let assert Ok(#(token, digits)) = string.split_once(rest, ":")
  let assert Ok(bytes) = bit_array.base64_decode(token)
  let verify = fn(bytes) {
    let value = "L402 " <> bit_array.base64_encode(bytes, True) <> ":" <> digits
    use presented <- result.try(
      support.present(value) |> result.map_error(string.inspect),
    )
    support.verify(
      presented,
      redeem.Found(sale.request.record),
      support.search_target(),
    )
    |> result.map_error(string.inspect)
  }
  assert result.is_ok(verify(bytes))

  let results =
    list.repeat(Nil, bit_array.bit_size(bytes))
    |> list.index_map(fn(_, index) {
      let assert <<before:bits-size(index), bit:size(1), after:bits>> = bytes
      verify(<<before:bits, { 1 - bit }:size(1), after:bits>>)
    })
  assert !list.any(results, result.is_ok)

  // Many changes must get as far as the signature. The others are refused
  // earlier, so they say nothing about it.
  let by_signature =
    list.filter(results, fn(result) { result == Error("WrongSignature") })
  assert list.length(by_signature) > 500
}

/// The same, for every digit of the preimage.
pub fn no_changed_preimage_is_verified_test() {
  let sale = support.sell("changed preimage", issue.SingleUse)
  let value = support.paid_header(sale)
  let size = string.length(value)
  list.repeat(Nil, 64)
  |> list.index_map(fn(_, index) {
    let at = size - 64 + index
    let digit = string.slice(value, at, 1)
    let other = case digit {
      "0" -> "1"
      _ -> "0"
    }
    let changed =
      string.slice(value, 0, at) <> other <> string.drop_start(value, at + 1)
    assert support.verify_value(changed, sale, support.search_target())
      |> result.replace(Nil)
      == Error(redeem.PreimageMismatch)
  })
}

/// Each of six sales has its own credential. On both sides, each one works
/// only for its own sale.
pub fn a_credential_works_only_for_its_own_challenge_test() {
  let sales =
    list.map(["a", "b", "c", "d", "e", "f"], fn(label) {
      support.sell("cross " <> label, issue.SingleUse)
    })
  list.each(sales, fn(one) {
    list.each(sales, fn(other) {
      let is_same = one == other
      let assert Ok(presented) = support.present(support.paid_header(one))

      // The database must find no record for another token. If it gives the
      // wrong one, that is refused too.
      let assert Ok(key) = support.lookup_key(presented)
      assert { key == other.request.lookup_key } == is_same
      let found =
        support.verify(
          presented,
          redeem.Found(other.request.record),
          support.search_target(),
        )
      assert case found {
        Ok(_) -> is_same
        Error(error) -> !is_same && error == redeem.WrongRecord
      }

      // The client cannot make a credential from another one's preimage.
      let assert Ok(checked) =
        support.check_challenge(
          support.challenge_of(one, issue.Legacy),
          "api.example.com",
        )
      assert result.is_ok(support.credential_for(checked, other.preimage))
        == is_same
    })
  })
}

// --- caveats, identifiers and stored values --------------------------------------

fn words() -> access.Vocabulary {
  let made = fn(name, kind) {
    let assert Ok(constraint) =
      access.constraint(
        support.service("s"),
        support.capability("c"),
        name,
        kind,
      )
    constraint
  }
  let assert Ok(vocabulary) =
    access.vocabulary([
      made("c_most", access.UpperBound),
      made("c_is", access.ExactValue),
    ])
  vocabulary
}

/// Any bytes give a result. A caveat that can be read has only one form, so
/// writing it again gives the same bytes.
pub fn every_caveat_that_is_read_has_one_form_test() {
  let text =
    pieces(
      [
        "services",
        "=",
        "s",
        ":",
        "0",
        "1",
        ",",
        "s_capabilities",
        "s_valid_until",
        "preimage",
        "c_most",
        "c_is",
        "00",
        "-1",
        "+",
        " ",
        "255",
        "256",
        "é",
        "x=y",
        string.repeat("ab", 32),
      ],
      7,
    )
  check(text, 30_000, caveat_seed, fn(text) {
    let bytes = <<text:utf8>>
    case caveat.read(bytes, words()) {
      Error(Nil) -> Nil
      Ok(found) -> {
        assert caveat.write(found) == bytes
      }
    }
  })

  // Text alone is valid UTF-8, and a caveat can have other bytes.
  assert caveat.read(<<"services=s:0":utf8, 255>>, words()) == Error(Nil)
  assert caveat.read(<<"services=s:0":utf8, 1:size(3)>>, words()) == Error(Nil)
  let read = fn(text: String) { caveat.read(<<text:utf8>>, words()) }
  assert result.is_ok(read("services=s:0"))
  assert result.is_ok(read("c_is=x=y,z"))
  assert result.is_ok(read("c_most=0"))
}

/// Only 66 bytes with version 0 are an identifier. Any other version is
/// unknown, whatever its size.
pub fn an_identifier_has_one_form_test() {
  check(qcheck.byte_aligned_bit_array(), 3000, identifier_seed, fn(bytes) {
    let sized = fn(size) {
      let padded = <<bytes:bits, 0:size(1024)>>
      let assert Ok(part) = bit_array.slice(padded, 0, size)
      part
    }
    list.each([0, 1, 2, 34, 65, 66, 67], fn(size) {
      let input = <<0:size(16), { sized(size) }:bits>>
      case identifier.decode(input), size {
        Ok(found), 64 -> {
          assert identifier.encode(found) == input
        }
        Ok(_), _ -> panic as "another size is an identifier"
        Error(error), _ -> {
          assert error == identifier.Malformed
        }
      }
    })
    case bytes {
      <<0:size(16), _:bits>> -> Nil
      <<_:size(16), _:bits>> -> {
        assert identifier.decode(bytes) == Error(identifier.UnknownVersion)
      }
      _ -> {
        assert identifier.decode(bytes) == Error(identifier.Malformed)
      }
    }
    let assert Ok(found) = identifier.decode(<<0:size(16), { sized(64) }:bits>>)
    assert identifier.encode(found) == <<0:size(16), { sized(64) }:bits>>
    let hash = payment_hash.to_bytes(identifier.payment_hash(found))
    assert bit_array.byte_size(hash) == 32
  })
}

/// A record is read back exactly. No shorter, longer or changed form is
/// read as another record with the same bytes.
pub fn a_record_is_read_back_exactly_test() {
  let generator =
    qcheck.tuple4(
      qcheck.bounded_int(1, 1_000_000),
      qcheck.bounded_int(0, 3),
      qcheck.bounded_int(1, 16),
      qcheck.bounded_int(0, 4000),
    )
  check(generator, 2000, record_seed, fn(input) {
    let #(price, kind, count, flipped) = input
    let uses = case kind {
      0 -> record.Once
      1 -> record.Times(2)
      2 -> record.Times(1_000_000)
      _ -> record.Unlimited
    }
    let grants =
      list.repeat(Nil, count)
      |> list.index_map(fn(_, index) {
        let name = int.to_string(index)
        record.Grant(
          support.service("s" <> name),
          support.tier(index),
          support.resource("GET:/" <> string.repeat(name, index + 1)),
        )
      })
    let key = support.seed("record " <> int.to_string(price))
    let assert Ok(id) =
      identifier.decode(<<
        0:size(16),
        key:bits,
        { support.seed("token") }:bits,
      >>)
    let written =
      record.write(
        id,
        stoa_secret.new(key),
        support.money(price),
        support.expires_at,
        uses,
        grants,
      )
    let again = fn(found: record.Record) {
      record.write(
        found.identifier,
        stoa_secret.new(key),
        found.price,
        found.expires_at,
        found.uses,
        found.grants,
      )
      |> stoa_secret.expose
    }

    let bytes = stoa_secret.expose(written)
    let assert Ok(found) = record.read(written)
    assert again(found) == bytes
    assert found.uses == uses && found.grants == grants
    assert record.read(stoa_secret.new(<<bytes:bits, 0>>)) == Error(Nil)
    let assert Ok(shorter) =
      bit_array.slice(bytes, 0, bit_array.byte_size(bytes) - 1)
    assert record.read(stoa_secret.new(shorter)) == Error(Nil)

    // A changed bit is an error, or another record that is written exactly
    // as it was read. The key cannot be read, so its 32 bytes are skipped.
    let index = flipped % bit_array.bit_size(bytes)
    let assert <<before:bits-size(index), bit:size(1), after:bits>> = bytes
    let changed = <<before:bits, { 1 - bit }:size(1), after:bits>>
    let in_key = index >= 67 * 8 && index < 99 * 8
    case record.read(stoa_secret.new(changed)), in_key {
      Ok(found), False -> {
        assert again(found) == changed
      }
      Ok(_), True | Error(Nil), _ -> Nil
    }
  })
}

/// A checked challenge, stored and read back, is the same one. Its
/// fingerprint does not change, and its credential works. If any bit of the
/// stored value is changed, it is refused, or its fingerprint changes.
pub fn a_stored_challenge_is_the_same_challenge_test() {
  let sale = support.sell("stored", issue.SingleUse)
  let assert Ok(checked) =
    support.check_challenge(
      support.challenge_of(sale, issue.Blip26),
      "api.example.com",
    )
  let assert Ok(fingerprint) =
    challenge.fingerprint(checked, sha256: stoa_crypto.sha256)
  let restore = fn(bytes) {
    use found <- result.try(
      challenge.from_storage(stoa_secret.new(bytes))
      |> result.replace_error(Nil),
    )
    support.check_parsed(found, challenge.RefuseUnreadable)
    |> result.replace_error(Nil)
  }
  let bytes = stoa_secret.expose(challenge.to_storage(checked))
  let assert Ok(restored) = restore(bytes)
  assert challenge.fingerprint(restored, sha256: stoa_crypto.sha256)
    == Ok(fingerprint)
  assert challenge.origin(restored) == support.origin("api.example.com")
  let assert Ok(made) = support.credential_for(restored, sale.preimage)
  let assert Ok(header) = credential.header(made, support.to("api.example.com"))
  let assert Ok(_) =
    support.verify_value(
      stoa_secret.expose(header),
      sale,
      support.search_target(),
    )

  assert restore(<<bytes:bits, 0>>) == Error(Nil)
  let last = bit_array.bit_size(bytes) - 1
  check(qcheck.bounded_int(0, last), 1000, storage_seed, fn(index) {
    let assert <<before:bits-size(index), bit:size(1), after:bits>> = bytes
    case restore(<<before:bits, { 1 - bit }:size(1), after:bits>>) {
      Error(Nil) -> Nil
      Ok(changed) -> {
        assert challenge.fingerprint(changed, sha256: stoa_crypto.sha256)
          != Ok(fingerprint)
      }
    }
  })
}

/// Two copies of an invoice with the same token, from different origins,
/// have different fingerprints. So do two tokens for one invoice.
pub fn every_part_of_a_challenge_changes_its_fingerprint_test() {
  let fingerprint = fn(values, host) {
    let assert Ok(checked) = support.check_challenge(values, host)
    let assert Ok(found) =
      challenge.fingerprint(checked, sha256: stoa_crypto.sha256)
    found
  }
  let sale = support.sell("fingerprint", issue.SingleUse)
  let values = support.challenge_of(sale, issue.Legacy)
  let assert [value] = values
  let lsat = "LSAT" <> string.drop_start(value, 4)

  // The same invoice, with a token of its own.
  let assert Ok(draft) =
    support.mint(
      support.terms(issue.SingleUse, [support.search_grant()]),
      support.invoice_for("fingerprint"),
      "another token",
    )
  let request = issue.store_request(draft)
  let assert Ok(issued) = issue.confirm(draft, issue.Stored(request.lookup_key))
  let other = support.challenge_of(support.Sale(..sale, issued:), issue.Legacy)

  let all = [
    fingerprint(values, "api.example.com"),
    fingerprint(values, "www.example.com"),
    fingerprint([lsat], "api.example.com"),
    fingerprint(other, "api.example.com"),
  ]
  assert list.unique(all) == all
}

/// Every set of grants that `issue.terms` allows makes a token that
/// `redeem.verify` accepts for each capability it sells. A customer can
/// never pay for a token that is always refused.
pub fn every_token_that_is_sold_can_be_used_test() {
  let names = ["a", "b", "a_b", "b_a"]
  let pick = fn(index) {
    let assert [name, ..] = list.drop(names, index)
    name
  }
  let grant =
    qcheck.tuple3(
      qcheck.bounded_int(0, 3),
      qcheck.bounded_int(0, 3),
      qcheck.bounded_int(0, 3),
    )
  let generator = qcheck.generic_list(grant, qcheck.bounded_int(1, 3))
  let counts =
    qcheck.generate(generator, 600, qcheck.seed(minted_seed)).0
    |> list.map(fn(input) {
      let grants =
        list.map(input, fn(entry) {
          let service = support.service(pick(entry.0))
          let first = support.capability(pick(entry.1))
          let second = support.capability(pick(entry.2))
          let capabilities = list.unique([first, second])
          let name = access.capability_name(second) <> "_max"
          let assert Ok(limit) =
            access.constraint(service, second, name, access.UpperBound)
          let assert Ok(grant) =
            issue.grant(
              service:,
              tier: support.tier(0),
              resource: support.resource("r"),
              capabilities: issue.OnlyCapabilities(capabilities),
              constraints: [#(limit, caveat.AtMost(5))],
            )
          #(grant, service, capabilities, limit)
        })
      let terms =
        issue.terms(
          network: bolt11.Mainnet,
          price: support.money(21_000),
          invoice_lifetime: support.lifetime,
          expires_at: support.expires_at,
          uses: issue.UntilExpiry,
          grants: list.map(grants, fn(entry) { entry.0 }),
        )
      case terms {
        Error(_) -> 0
        Ok(terms) -> {
          use_every_capability(terms, grants)
          1
        }
      }
    })
  let accepted = int.sum(counts)
  assert accepted > 100 && accepted < 550
}

fn use_every_capability(
  terms: issue.Terms,
  grants: List(
    #(issue.Grant, access.Service, List(access.Capability), access.Constraint),
  ),
) -> Nil {
  let sale = support.sell_terms("usable", terms)
  let assert Ok(presented) = support.present(support.paid_header(sale))
  let limits = list.map(grants, fn(entry) { entry.3 })
  let assert Ok(vocabulary) = access.vocabulary(limits)
  list.each(grants, fn(entry) {
    list.each(entry.2, fn(capability) {
      let assert Ok(target) =
        access.target(
          service: entry.1,
          tier: support.tier(0),
          capability:,
          resource: support.resource("r"),
          minimum_price: support.money(21_000),
          observations: list.map(limits, access.Measured(_, 5)),
        )
      let assert Ok(_) =
        support.verify_at(
          presented,
          redeem.Found(sale.request.record),
          target,
          vocabulary,
          support.now,
        )
    })
  })
}

/// Every origin that is accepted has one form, and can be stored.
pub fn an_origin_is_read_back_from_storage_test() {
  let round_trip = fn(host, port) {
    let assert Ok(origin) = channel.origin(host, port)
    assert channel.from_text(channel.to_text(origin)) == Ok(origin)
    assert #(channel.host(origin), channel.port(origin)) == #(host, port)
  }
  round_trip("example.com", 443)
  round_trip("192.0.2.1", 1)
  round_trip("xn--bcher-kva.example", 65_535)
  assert channel.from_text("example.com:0443") == Error(Nil)
  assert channel.from_text("example.com") == Error(Nil)
}

/// The largest token fits in the limits of both a challenge and a
/// credential.
pub fn the_limits_fit_the_largest_token_test() {
  let assert Ok(id) =
    identifier.decode(<<
      0:size(16),
      { support.hash_of("largest") }:bits,
      { support.seed("largest") }:bits,
    >>)
  let key_bytes = stoa_secret.new(support.seed("largest key"))
  let assert Ok(key) = macaroon.root_key(key_bytes)
  let hmac = stoa_crypto.hmac_sha256
  let assert Ok(token) =
    macaroon.mint(key, identifier.encode(id), location: "", hmac:)
  let add = fn(token, size) {
    macaroon.add_caveat(token, <<0:size({ size * 8 })>>, hmac:)
  }

  // Each caveat has four more bytes: its type, two for its length, and the
  // end of its section.
  let assert Ok(token) = list.try_fold([1024, 1024, 1024], token, add)
  let size = fn(token) {
    bit_array.byte_size(stoa_secret.expose(macaroon.encode(token)))
  }
  let assert Ok(token) = add(token, 4096 - size(token) - 4)
  assert size(token) == 4096
  let text =
    stoa_secret.expose(macaroon.encode_base64(token, macaroon.Standard))
  let digits = string.repeat("0", 64)
  let value = "L402 " <> text <> ":" <> digits
  assert string.byte_size(value) == 5534
  let assert Ok(_) = support.present(value)
  assert support.present("L402  " <> text <> ":" <> digits)
    |> result.replace(Nil)
    == Error(redeem.CredentialTooLarge)

  let invoice = support.invoice_text("lnbc", support.hash_of("largest"), 1, 1)
  let challenge = "L402 macaroon=\"" <> text <> "\", invoice=\"" <> invoice
  let assert Ok(_) =
    support.check_challenge([challenge <> "\""], "api.example.com")
  Nil
}
