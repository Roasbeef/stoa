//// The caveat rules, compared with Aperture and with a separate model.
////
//// The vector file has Aperture's result for every sequence of up to three
//// caveats, after each of five lists. That is 435,825 sequences. For every
//// one, Stoa must agree with the model here, and must never accept what
//// Aperture refuses. ADR-002 proves that for all tokens, and allows no
//// exception. Each reason for a difference is counted. The test fails if
//// one in ADR-002's table has no case, or a new one appears. The rows for
//// the limits and for unusual characters are in `refusal_test`.
////
//// The model has no loop over a state. It checks rules about single
//// caveats, and pairs of caveats about the same thing. Its caveats are
//// written by hand beside their text, so it does not use Stoa's reader.

import gleam/bit_array
import gleam/bool
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import l402/access
import l402/caveat
import l402/identifier
import l402/internal/record
import l402/preimage
import l402/redeem
import l402_support as support
import macaroon
import qcheck
import stoa_crypto
import stoa_secret

/// The seed of the property at the end.
const attenuation_seed = 4101

// --- the model ---------------------------------------------------------------

/// What each text in the vector file means.
type Meaning {
  Listed(List(#(String, Int)))
  Allows(service: String, names: List(String))
  Until(service: String, time: Int)
  Limited(service: String, capability: String, name: String, most: Int)
  Fixed(service: String, capability: String, name: String, value: String)
  RightPreimage
  WrongPreimage

  /// Stoa cannot read this. The text is the row of ADR-002's table.
  Unreadable(row: String)
}

/// Every text in the file, in order. A changed file fails the first test.
fn atoms(preimage: String, other: String) -> List(#(String, Meaning)) {
  [
    #("services=search:0", Listed([#("search", 0)])),
    #("services=search:0,other:1", Listed([#("search", 0), #("other", 1)])),
    #("services=other:1,search:0", Listed([#("other", 1), #("search", 0)])),
    #("services=other:1", Listed([#("other", 1)])),
    #("services=search:1", Listed([#("search", 1)])),
    #("services=search:0,other:2", Listed([#("search", 0), #("other", 2)])),
    #("services=search:0,third:0", Listed([#("search", 0), #("third", 0)])),
    #(
      "services=search:0,query_extra:0",
      Listed([#("search", 0), #("query_extra", 0)]),
    ),
    #("services=search:0,search:1", Unreadable("service twice")),
    #("services=search:256", Unreadable("number")),
    #("services=search:00", Unreadable("number")),
    #("services=", Unreadable("no services")),
    #("search_capabilities=query", Allows("search", ["query"])),
    #("search_capabilities=query,list", Allows("search", ["query", "list"])),
    #("search_capabilities=list", Allows("search", ["list"])),
    #("search_capabilities=", Unreadable("empty capabilities")),
    #("other_capabilities=query", Allows("other", ["query"])),
    #("other_capabilities=query,list", Allows("other", ["query", "list"])),
    #("other_capabilities=", Unreadable("empty capabilities")),
    #("third_capabilities=query", Allows("third", ["query"])),
    #("search_valid_until=1700002000", Until("search", 1_700_002_000)),
    #("search_valid_until=1700001000", Until("search", 1_700_001_000)),
    #("search_valid_until=1700000001", Until("search", 1_700_000_001)),
    #("search_valid_until=1700000000", Until("search", 1_700_000_000)),
    #("search_valid_until=+1700001000", Unreadable("number")),
    #("other_valid_until=1600000000", Until("other", 1_600_000_000)),
    #("other_valid_until=1700001000", Until("other", 1_700_001_000)),
    #("third_valid_until=1700001000", Until("third", 1_700_001_000)),
    #("query_extra_valid_until=1700001000", Until("query_extra", 1_700_001_000)),
    #(
      "query_daily_limit=10",
      Limited("search", "query", "query_daily_limit", 10),
    ),
    #("query_daily_limit=5", Limited("search", "query", "query_daily_limit", 5)),
    #("query_daily_limit=4", Limited("search", "query", "query_daily_limit", 4)),
    #("list_daily_limit=1", Limited("search", "list", "list_daily_limit", 1)),
    #("list_daily_limit=2", Limited("search", "list", "list_daily_limit", 2)),
    #(
      "export_daily_limit=1",
      Limited("other", "export", "export_daily_limit", 1),
    ),
    #(
      "export_daily_limit=2",
      Limited("other", "export", "export_daily_limit", 2),
    ),
    #("query_region=eu", Fixed("search", "query", "query_region", "eu")),
    #("query_region=us", Fixed("search", "query", "query_region", "us")),
    #("query_unobserved=1", Limited("search", "query", "query_unobserved", 1)),
    #("unknown=1", Unreadable("unknown name")),
    #("no condition", Unreadable("no condition")),
    #("preimage=" <> preimage, RightPreimage),
    #("preimage=" <> other, WrongPreimage),
    #("preimage=" <> string.uppercase(preimage), Unreadable("preimage form")),
  ]
}

/// Whether the model accepts a request for `search` at tier 0 and `query`,
/// with 5 uses today, in the region `eu`. Nothing is known about
/// `query_unobserved`.
fn model_accepts(meanings: List(Meaning)) -> Bool {
  case meanings {
    [Listed(signed), ..] ->
      list.all(meanings, model_allows(_, signed))
      && list.all(list.combination_pairs(meanings), fn(pair) {
        model_narrows(pair.0, pair.1)
      })
    _ -> False
  }
}

/// The rules about one caveat.
fn model_allows(meaning: Meaning, signed: List(#(String, Int))) -> Bool {
  let listed = fn(service) { list.key_find(signed, service) != Error(Nil) }
  case meaning {
    Listed(services) -> list.contains(services, #("search", 0))
    Allows("search", names) -> list.contains(names, "query")
    Allows(service, _) -> listed(service)
    Until("search", time) -> time > support.now
    Until("query_extra", _) -> False
    Until(service, _) -> listed(service)
    Limited("search", "query", name, most) ->
      name == "query_daily_limit" && most >= 5
    Limited(service, _, _, _) -> listed(service)
    Fixed(_, _, _, value) -> value == "eu"
    RightPreimage -> True
    WrongPreimage | Unreadable(_) -> False
  }
}

/// The rule about two caveats, in order.
fn model_narrows(earlier: Meaning, later: Meaning) -> Bool {
  case earlier, later {
    Listed(old), Listed(new) -> list.all(new, list.contains(old, _))
    Allows(a, old), Allows(b, new) if a == b ->
      list.all(new, list.contains(old, _))
    Until(a, old), Until(b, new) if a == b -> new <= old
    Limited(_, _, a, old), Limited(_, _, b, new) if a == b -> new <= old
    Fixed(_, _, a, old), Fixed(_, _, b, new) if a == b -> new == old
    _, _ -> True
  }
}

// --- Stoa --------------------------------------------------------------------

fn constraint(
  service: String,
  capability: String,
  name: String,
  kind: access.Kind,
) -> access.Constraint {
  let assert Ok(made) =
    access.constraint(
      support.service(service),
      support.capability(capability),
      name,
      kind,
    )
  made
}

fn vocabulary() -> access.Vocabulary {
  let assert Ok(made) =
    access.vocabulary([
      constraint("search", "query", "query_daily_limit", access.UpperBound),
      constraint("search", "list", "list_daily_limit", access.UpperBound),
      constraint("other", "export", "export_daily_limit", access.UpperBound),
      constraint("search", "query", "query_region", access.ExactValue),
      constraint("search", "query", "query_unobserved", access.UpperBound),
    ])
  made
}

fn target() -> access.Target {
  let limit =
    constraint("search", "query", "query_daily_limit", access.UpperBound)
  let region = constraint("search", "query", "query_region", access.ExactValue)
  let assert Ok(made) =
    access.target(
      service: support.service("search"),
      tier: support.tier(0),
      capability: support.capability("query"),
      resource: support.resource("POST:/reports"),
      minimum_price: support.money(21_000),
      observations: [
        access.Measured(limit, 5),
        access.Observed(region, "eu"),
      ],
    )
  made
}

/// One text in the file, with Stoa's reading and the model's meaning.
type Atom {
  Atom(text: String, meaning: Meaning, read: Result(caveat.Caveat, Nil))
}

/// Stoa's refusal of a sequence, or nothing if it accepts it. Every caveat
/// is read before any is used, as `redeem.verify` does.
fn stoa_refuses(
  sequence: List(Atom),
  target: access.Target,
  presented: preimage.Preimage,
) -> Result(Nil, Result(caveat.Refusal, Meaning)) {
  let unread = list.find(sequence, fn(atom) { result.is_error(atom.read) })
  case unread {
    Ok(atom) -> Error(Error(atom.meaning))
    Error(Nil) ->
      caveat.evaluate(
        list.filter_map(sequence, fn(atom) { atom.read }),
        target,
        presented,
        support.now,
        stoa_crypto.constant_time_equal,
      )
      |> result.replace(Nil)
      |> result.map_error(Ok)
  }
}

/// The row of ADR-002's table for a refusal.
fn row_of(
  refusal: Result(caveat.Refusal, Meaning),
  sequence: List(Atom),
) -> String {
  case refusal {
    Error(Unreadable(row)) -> row
    Error(_) -> "a readable caveat was refused"
    Ok(caveat.WidensEarlierCaveat(position)) -> {
      let assert [atom, ..] = list.drop(sequence, position)
      case atom.meaning {
        Listed(_) -> "services widened"
        _ -> "another caveat widened"
      }
    }
    Ok(reason) -> {
      let assert [name, ..] = string.split(string.inspect(reason), "(")
      name
    }
  }
}

// --- every sequence ----------------------------------------------------------

type Decisions {
  Decisions(
    preimage: String,
    other: String,
    texts: List(String),
    prefixes: List(List(String)),
    accepted: List(BitArray),
  )
}

fn decisions() -> Decisions {
  support.vectors("caveat_decisions.json", {
    use now <- decode.field("now", decode.int)
    use preimage <- decode.field("preimage", decode.string)
    use other <- decode.field("other_preimage", decode.string)
    use texts <- decode.field("atoms", decode.list(decode.string))
    use prefixes <- decode.field(
      "prefixes",
      decode.list(decode.list(decode.string)),
    )
    use accepted <- decode.field("accepted", decode.list(support.hex()))
    assert now == support.now
    decode.success(Decisions(preimage:, other:, texts:, prefixes:, accepted:))
  })
}

/// Counts for every sequence that a test checked.
type Totals {
  Totals(
    both_accept: Int,
    both_refuse: Int,
    /// How many Stoa refused and Aperture accepted, for each reason.
    stricter: Dict(String, Int),
  )
}

/// Every sequence of up to three items. `bits` has one bit for each, in the
/// order that the generator used. The last item changes fastest.
fn each_sequence(
  atoms: List(Atom),
  bits: BitArray,
  state: a,
  check: fn(a, List(Atom), Bool) -> a,
) -> a {
  let sequences =
    list.flatten([
      [[]],
      list.map(atoms, fn(a) { [a] }),
      list.flat_map(atoms, fn(a) { list.map(atoms, fn(b) { [a, b] }) }),
    ])
  let #(state, bits) =
    list.fold(sequences, #(state, bits), fn(seen, sequence) {
      next(seen, sequence, check)
    })

  // The triples are made one at a time, so they are never all in memory.
  let #(state, bits) =
    list.fold(atoms, #(state, bits), fn(seen, a) {
      list.fold(atoms, seen, fn(seen, b) {
        list.fold(atoms, seen, fn(seen, c) { next(seen, [a, b, c], check) })
      })
    })

  // Only zeros are left, and fewer than eight.
  let size = bit_array.bit_size(bits)
  assert size < 8 && bits == <<0:size(size)>>
  state
}

fn next(
  seen: #(a, BitArray),
  sequence: List(Atom),
  check: fn(a, List(Atom), Bool) -> a,
) -> #(a, BitArray) {
  let assert <<bit:size(1), rest:bits>> = seen.1
  #(check(seen.0, sequence, bit == 1), rest)
}

fn read_atoms(data: Decisions) -> List(Atom) {
  let known = atoms(data.preimage, data.other)
  assert list.map(known, fn(entry) { entry.0 }) == data.texts
  let words = vocabulary()
  list.map(known, fn(entry) {
    let #(text, meaning) = entry
    Atom(text:, meaning:, read: caveat.read(<<text:utf8>>, words))
  })
}

/// The rows of ADR-002's table that this set of caveats can reach.
const expected_rows = [
  "AmbiguousCaveat", "ConstraintNotObserved", "ConstraintNotSatisfied",
  "NoServiceList", "PreimageConflict", "ServiceNotAllowed", "ServiceNotListed",
  "another caveat widened", "empty capabilities", "no condition", "number",
  "preimage form", "service twice", "services widened", "unknown name",
]

/// Stoa, the model and Aperture on all 435,825 sequences.
pub fn every_sequence_agrees_with_the_model_and_is_no_looser_test() {
  let data = decisions()
  let atoms = read_atoms(data)
  let presented = preimage_from(data.preimage)
  let target = target()
  let with_text = fn(text) {
    let assert Ok(atom) = list.find(atoms, fn(atom) { atom.text == text })
    atom
  }

  let totals =
    list.zip(data.prefixes, data.accepted)
    |> list.fold(Totals(0, 0, dict.new()), fn(totals, entry) {
      let prefix = list.map(entry.0, with_text)
      each_sequence(atoms, entry.1, totals, fn(totals, sequence, aperture) {
        let sequence = list.append(prefix, sequence)
        let stoa = stoa_refuses(sequence, target, presented)
        let meanings = list.map(sequence, fn(atom) { atom.meaning })
        assert model_accepts(meanings) == result.is_ok(stoa)
          as string.inspect(list.map(sequence, fn(atom) { atom.text }))

        case stoa, aperture {
          Ok(Nil), True -> Totals(..totals, both_accept: totals.both_accept + 1)
          Error(_), False ->
            Totals(..totals, both_refuse: totals.both_refuse + 1)
          Error(refusal), True -> {
            let row = row_of(refusal, sequence)
            Totals(
              ..totals,
              stricter: dict.upsert(totals.stricter, row, fn(count) {
                option.unwrap(count, 0) + 1
              }),
            )
          }

          // ADR-002 proves that this cannot happen, and has no exceptions.
          Ok(Nil), False ->
            panic as string.inspect(list.map(sequence, fn(atom) { atom.text }))
        }
      })
    })

  assert list.sort(dict.keys(totals.stricter), string.compare) == expected_rows

  // These are the exact totals. A change to the rules that moves a single
  // sequence from one class to another changes them.
  let stricter = int.sum(dict.values(totals.stricter))
  assert #(totals.both_accept, totals.both_refuse, stricter)
    == #(21_105, 197_098, 217_622)
    as string.inspect(totals)
}

fn preimage_from(digits: String) -> preimage.Preimage {
  let assert Ok(bytes) = bit_array.base16_decode(digits)
  let assert Ok(made) = preimage.from_bytes(stoa_secret.new(bytes))
  made
}

/// Some of the same sequences, through the whole of `redeem.verify` with a
/// real token and record. The result must be the same as above.
pub fn a_sample_of_sequences_through_verify_test() {
  let data = decisions()
  let atoms = read_atoms(data)
  let presented = preimage_from(data.preimage)
  let target = target()
  let assert Ok(preimage_bytes) = bit_array.base16_decode(data.preimage)
  let assert Ok(hash) = stoa_crypto.sha256(preimage_bytes)
  let assert Ok(id) =
    identifier.decode(<<0:size(16), hash:bits, { support.seed("id") }:bits>>)
  let key_bytes = stoa_secret.new(support.seed("caveat key"))
  let assert Ok(key) = macaroon.root_key(key_bytes)
  let stored =
    record.write(
      id,
      key_bytes,
      support.money(21_000),
      support.expires_at,
      record.Unlimited,
      [
        record.Grant(
          support.service("search"),
          support.tier(0),
          support.resource("POST:/reports"),
        ),
      ],
    )

  let assert [_, _, accepted, ..] = data.accepted
  let assert [_, _, prefix, ..] = data.prefixes
  let prefix = list.filter(atoms, fn(atom) { list.contains(prefix, atom.text) })
  let #(_, checked, accepted_count) =
    each_sequence(atoms, accepted, #(0, 0, 0), fn(seen, sequence, _) {
      let #(index, checked, accepted_count) = seen

      // 89 is a prime, so this reaches every caveat in each position. The
      // last one changes fastest, so a smaller list would miss some.
      use <- bool.lazy_guard(index % 89 != 0, fn() {
        #(index + 1, checked, accepted_count)
      })
      let sequence = list.append(prefix, sequence)
      let expected = stoa_refuses(sequence, target, presented)
      let assert Ok(token) =
        macaroon.mint(
          key,
          identifier.encode(id),
          location: "",
          hmac: stoa_crypto.hmac_sha256,
        )
      let text =
        stoa_secret.expose(macaroon.encode_base64(token, macaroon.Standard))
      let value =
        { "L402 " <> text <> ":" <> data.preimage }
        |> support.attenuate(list.map(sequence, fn(atom) { atom.text }))
      let assert Ok(parsed) = support.present(value)
      let result =
        support.verify_at(
          parsed,
          redeem.Found(stored),
          target,
          vocabulary(),
          support.now,
        )

      case expected, result {
        Ok(Nil), Ok(_) -> #(index + 1, checked + 1, accepted_count + 1)
        Error(Ok(reason)), Error(redeem.CaveatRefused(actual)) -> {
          assert reason == actual
          #(index + 1, checked + 1, accepted_count)
        }
        Error(Error(_)), Error(redeem.UnknownCaveat(_)) -> #(
          index + 1,
          checked + 1,
          accepted_count,
        )
        _, _ ->
          panic as string.inspect(list.map(sequence, fn(atom) { atom.text }))
      }
    })
  assert checked > 900
  assert accepted_count > 5
}

// --- adding a caveat -----------------------------------------------------------

/// Adding a caveat to a token that has a service list never turns a refusal
/// into a success. A token with no caveats can be given its first one,
/// which is why a server must mint the service list itself. This uses
/// longer sequences than the exhaustive test.
pub fn adding_a_caveat_never_grants_access_test() {
  let data = decisions()
  let atoms = read_atoms(data)
  let presented = preimage_from(data.preimage)
  let target = target()

  // The atoms that a sequence can have and still be accepted come first, so
  // that many longer sequences are accepted and then refused.
  let useful =
    list.filter(atoms, fn(atom) {
      case atom.meaning {
        Listed(services) -> list.contains(services, #("search", 0))
        Allows(..) | Until(..) | Limited(..) | Fixed(..) | RightPreimage -> True
        WrongPreimage | Unreadable(_) -> False
      }
    })
  let pick = fn(from) {
    qcheck.bounded_int(0, list.length(from) - 1)
    |> qcheck.map(fn(index) {
      let assert [atom, ..] = list.drop(from, index)
      atom
    })
  }
  let first = fn(atom: Atom) {
    case atom.meaning {
      Listed(_) -> True
      _ -> False
    }
  }
  let generator =
    qcheck.tuple3(
      pick(list.filter(atoms, first)),
      qcheck.generic_list(pick(useful), qcheck.bounded_int(0, 8)),
      pick(atoms),
    )

  qcheck.default_config()
  |> qcheck.with_test_count(20_000)
  |> qcheck.with_seed(qcheck.seed(attenuation_seed))
  |> qcheck.run(generator, fn(input) {
    let #(list_atom, middle, added) = input
    let before = [list_atom, ..middle]
    let after = list.append(before, [added])
    case
      stoa_refuses(before, target, presented),
      stoa_refuses(after, target, presented)
    {
      Error(_), Ok(Nil) -> panic as "adding a caveat granted access"
      Error(_), Error(_) | Ok(Nil), _ -> Nil
    }
  })
}

/// The exception above, exactly. It is the reason that a server must mint
/// the first caveat.
pub fn only_a_token_with_no_caveats_can_be_given_a_service_list_test() {
  let data = decisions()
  let atoms = read_atoms(data)
  let presented = preimage_from(data.preimage)
  let assert [list_atom, ..] = atoms
  assert stoa_refuses([], target(), presented)
    == Error(Ok(caveat.NoServiceList))
  assert stoa_refuses([list_atom], target(), presented) == Ok(Nil)

  // With any other first caveat, no list can be added.
  list.each(atoms, fn(atom) {
    case atom.meaning {
      Listed(_) -> Nil
      _ -> {
        assert result.is_error(stoa_refuses(
          [atom, list_atom],
          target(),
          presented,
        ))
      }
    }
  })
}

/// `evaluate` gives the earliest expiry that applies to the target, and
/// ignores the ones for other services.
pub fn the_earliest_expiry_is_kept_test() {
  let words = vocabulary()
  let evaluate = fn(texts) {
    let assert Ok(caveats) =
      list.try_map(texts, fn(text: String) { caveat.read(<<text:utf8>>, words) })
    caveat.evaluate(
      caveats,
      target(),
      support.preimage_of("expiry"),
      support.now,
      stoa_crypto.constant_time_equal,
    )
  }
  let services = "services=search:0,other:1"
  assert evaluate([services]) == Ok(None)
  assert evaluate([services, "other_valid_until=1700000001"]) == Ok(None)
  assert evaluate([
      services,
      "search_valid_until=1700002000",
      "search_valid_until=1700001000",
      "other_valid_until=1700000001",
    ])
    == Ok(Some(1_700_001_000))
}
