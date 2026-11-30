//// Uses: sequences of commands against a fake database and a separate
//// model.
////
//// The database follows the contract on `redeem.RecordUse`. A command can
//// lose its answer before or after the write, deliver an answer for another
//// use, remove the record, or restart the server. A restart forgets every
//// pending use, and then `resume` must take the place of `begin`.
////
//// After every command, the model checks that:
////
//// - no more uses are recorded than the policy allows;
//// - each attempt releases the resource at most once, even across
////   restarts;
//// - every release has a recorded attempt; and
//// - Stoa's result is exactly the one that the model expects.
////
//// The model does not keep Stoa's pending values. For each attempt, it
//// keeps only whether it was recorded, whether a process could have
//// released it, and whether an answer was lost.

import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/option
import gleam/string
import l402/access
import l402/issue
import l402/redeem
import l402_support as support
import qcheck

const sequence_seed = 4201

// --- the database ------------------------------------------------------------

type Database {
  Database(present: Bool, attempts: Dict(BitArray, BitArray))
}

/// One transaction, in the order that the contract requires.
fn record_use(
  database: Database,
  request: redeem.RecordUse,
) -> #(Database, redeem.UseOutcome) {
  case database.present, dict.get(database.attempts, request.attempt) {
    False, _ -> #(database, redeem.TokenRemoved)
    True, Ok(target) if target == request.target_hash -> #(
      database,
      redeem.RecordedEarlier,
    )
    True, Ok(_) -> #(database, redeem.AttemptConflict)
    True, Error(Nil) ->
      case dict.size(database.attempts) >= request.max_uses {
        True -> #(database, redeem.AllUsesTaken)
        False -> {
          let attempts =
            dict.insert(database.attempts, request.attempt, request.target_hash)
          #(Database(..database, attempts:), redeem.RecordedNow)
        }
      }
  }
}

fn answer(
  request: redeem.RecordUse,
  outcome: redeem.UseOutcome,
) -> redeem.UseAnswer {
  redeem.UseAnswer(request.lookup_key, request.attempt, outcome)
}

// --- the sequences -----------------------------------------------------------

/// A command names an attempt by its number.
type Command {
  Begin(Int)
  Send(Int)
  LoseAnswer(Int)
  LoseRequest(Int)
  WrongAnswer(Int)
  Remove
  Restart
}

type Run {
  Run(
    verified: redeem.Verified,
    limit: Int,
    database: Database,
    pending: Dict(Int, redeem.PendingUse),
    /// Attempts that were begun at any time. `resume` is used for these.
    known: List(Int),
    // The rest is the model.
    model_present: Bool,
    recorded: List(Int),
    lost: List(Int),
    resumed: List(Int),
    released: List(Int),
    reached: Dict(String, Int),
  )
}

fn verified(uses: issue.UsePolicy) -> redeem.Verified {
  let sale = support.sell("sequence", uses)
  let assert Ok(verified) =
    support.verify_value(
      support.paid_header(sale),
      sale,
      support.search_target(),
    )
  verified
}

fn start(verified: redeem.Verified, limit: Int) -> Run {
  Run(
    verified:,
    limit:,
    database: Database(present: True, attempts: dict.new()),
    pending: dict.new(),
    known: [],
    model_present: True,
    recorded: [],
    lost: [],
    resumed: [],
    released: [],
    reached: dict.new(),
  )
}

fn reach(run: Run, name: String) -> Run {
  let reached =
    dict.upsert(run.reached, name, fn(count) { option.unwrap(count, 0) + 1 })
  Run(..run, reached:)
}

fn step(run: Run, command: Command) -> Run {
  let run = case command {
    Begin(number) -> begin(run, number)
    Remove ->
      reach(
        Run(
          ..run,
          database: Database(..run.database, present: False),
          model_present: False,
        ),
        "removed",
      )
    Restart ->
      reach(Run(..run, pending: dict.new(), lost: [], resumed: []), "restart")
    Send(number) ->
      with_pending(run, number, fn(run, pending) {
        let request = redeem.use_request(pending)
        let #(database, outcome) = record_use(run.database, request)
        Run(..run, database:)
        |> resolve(number, pending, answer(request, outcome))
      })
    LoseAnswer(number) ->
      with_pending(run, number, fn(run, pending) {
        let request = redeem.use_request(pending)
        let #(database, _) = record_use(run.database, request)
        Run(..run, database:, recorded: model_record(run, number))
        |> lose(number, pending)
      })
    LoseRequest(number) ->
      with_pending(run, number, fn(run, pending) { lose(run, number, pending) })
    WrongAnswer(number) ->
      with_pending(run, number, fn(run, pending) {
        let request = redeem.use_request(pending)
        let other = support.seed("another")
        let wrong = fn(answer) {
          assert redeem.resolve(pending, answer) == Error(redeem.DifferentUse)
        }
        wrong(redeem.UseAnswer(other, request.attempt, redeem.RecordedNow))
        wrong(redeem.UseAnswer(request.lookup_key, other, redeem.RecordedNow))
        reach(run, "wrong answer")
      })
  }

  check(run)
  run
}

/// Begins an attempt, or resumes one that was begun before. While it is
/// pending, it is not begun again, because a server never shares an ID
/// between two requests.
fn begin(run: Run, number: Int) -> Run {
  case dict.has_key(run.pending, number), list.contains(run.known, number) {
    True, _ -> run
    False, known -> {
      let attempt = support.attempt(int.to_string(number))
      let begun = case known {
        False -> redeem.begin(run.verified, attempt, now: support.now)
        True -> redeem.resume(run.verified, attempt, now: support.now)
      }
      let assert Ok(redeem.MustRecord(pending)) = begun
      let pending = dict.insert(run.pending, number, pending)
      case known {
        False -> Run(..run, pending:, known: [number, ..run.known])
        True ->
          Run(..run, pending:, resumed: [number, ..run.resumed])
          |> reach("resumed")
      }
    }
  }
}

fn with_pending(
  run: Run,
  number: Int,
  next: fn(Run, redeem.PendingUse) -> Run,
) -> Run {
  case dict.get(run.pending, number) {
    Ok(pending) -> next(run, pending)
    Error(Nil) -> run
  }
}

fn lose(run: Run, number: Int, pending: redeem.PendingUse) -> Run {
  let request = redeem.use_request(pending)
  let assert Ok(redeem.StillPending(next)) =
    redeem.resolve(pending, answer(request, redeem.OutcomeUnknown))

  // The request that follows an unknown answer must be the same.
  assert redeem.use_request(next) == request
  Run(..run, pending: dict.insert(run.pending, number, next), lost: [
    number,
    ..run.lost
  ])
  |> reach("unknown")
}

/// What the model has recorded after a request is applied.
fn model_record(run: Run, number: Int) -> List(Int) {
  case
    run.model_present
    && !list.contains(run.recorded, number)
    && list.length(run.recorded) < run.limit
  {
    True -> [number, ..run.recorded]
    False -> run.recorded
  }
}

/// Compares Stoa's result with the one that the model works out only from
/// its own lists.
fn resolve(
  run: Run,
  number: Int,
  pending: redeem.PendingUse,
  answer: redeem.UseAnswer,
) -> Run {
  let before = run.recorded
  let recorded = model_record(run, number)
  let expected = case
    run.model_present,
    list.contains(before, number),
    list.contains(recorded, number)
  {
    False, _, _ -> "removed"
    True, False, True -> "accepted"
    True, False, False -> "no uses left"
    True, True, _ ->
      case
        list.contains(run.lost, number) && !list.contains(run.resumed, number)
      {
        True -> "accepted after unknown"
        False -> "repeated"
      }
  }

  let assert Ok(resolution) = redeem.resolve(pending, answer)
  let #(actual, released) = case resolution {
    redeem.UseAccepted(accepted) -> {
      assert redeem.target(accepted) == support.search_target()
      #("accepted", [number, ..run.released])
    }
    redeem.UseRepeated(repeated) -> {
      assert redeem.repeated_target(repeated) == support.search_target()
      #("repeated", run.released)
    }
    redeem.UseRefused(redeem.NoUsesLeft) -> #("no uses left", run.released)
    redeem.UseRefused(redeem.Removed) -> #("removed", run.released)
    redeem.UseRefused(redeem.ConflictingAttempt) -> #("conflict", [])
    redeem.StillPending(_) -> #("pending", [])
  }
  assert actual == string.replace(expected, " after unknown", "")

  Run(..run, recorded:, released:, pending: dict.delete(run.pending, number))
  |> reach("result: " <> expected)
}

fn check(run: Run) -> Nil {
  assert dict.size(run.database.attempts) <= run.limit
  assert dict.size(run.database.attempts) == list.length(run.recorded)
  assert list.unique(run.released) == run.released
  assert list.all(run.released, list.contains(run.recorded, _))
}

fn command() -> qcheck.Generator(Command) {
  // Choices that keep things simple come first, for smaller examples.
  qcheck.map2(
    qcheck.bounded_int(0, 59),
    qcheck.bounded_int(0, 5),
    fn(kind, number) {
      case kind {
        _ if kind < 20 -> Begin(number)
        _ if kind < 37 -> Send(number)
        _ if kind < 46 -> LoseAnswer(number)
        _ if kind < 50 -> LoseRequest(number)
        _ if kind < 54 -> WrongAnswer(number)
        _ if kind < 59 -> Restart

        // This is rare, because nothing can be recorded after it.
        _ -> Remove
      }
    },
  )
}

/// Every command, and every kind of result, that the sequences must reach.
const must_reach = [
  "removed", "restart", "resumed", "unknown", "wrong answer", "result: accepted",
  "result: accepted after unknown", "result: no uses left", "result: removed",
  "result: repeated",
]

/// The fewest times that each one must be reached in this many sequences.
const least = 50

fn run_sequences(uses: issue.UsePolicy, limit: Int, seed: Int) -> Nil {
  let verified = verified(uses)
  let config =
    qcheck.default_config()
    |> qcheck.with_test_count(2000)
    |> qcheck.with_seed(qcheck.seed(seed))
  let generator = qcheck.generic_list(command(), qcheck.bounded_int(0, 60))
  qcheck.run(config, generator, fn(commands) {
    let _ = list.fold(commands, start(verified, limit), step)
    Nil
  })

  // qcheck keeps no state between its tests. This makes the same sequences
  // again from the same seed, and counts what they reached.
  let #(sequences, _) = qcheck.generate(generator, 2000, qcheck.seed(seed))
  let totals =
    list.fold(sequences, dict.new(), fn(totals, commands) {
      let run = list.fold(commands, start(verified, limit), step)
      dict.combine(totals, run.reached, int.add)
    })
  list.each(must_reach, fn(name) {
    let count = dict.get(totals, name)
    assert case count {
      Ok(count) -> count >= least
      Error(Nil) -> False
    }
      as { name <> " " <> string.inspect(dict.to_list(totals)) }
  })
}

pub fn a_single_use_is_never_released_twice_test() {
  run_sequences(issue.SingleUse, 1, sequence_seed)
}

pub fn fixed_uses_never_exceed_their_limit_test() {
  run_sequences(issue.FixedUses(3), 3, sequence_seed + 1)
}

// --- small cases -------------------------------------------------------------

fn pending(uses: issue.UsePolicy, label: String) -> redeem.PendingUse {
  let assert Ok(redeem.MustRecord(pending)) =
    redeem.begin(verified(uses), support.attempt(label), now: support.now)
  pending
}

fn resolve_with(
  pending: redeem.PendingUse,
  outcome: redeem.UseOutcome,
) -> redeem.Resolution {
  let assert Ok(resolution) =
    redeem.resolve(pending, answer(redeem.use_request(pending), outcome))
  resolution
}

/// Another process can release the resource before a restart. If the first
/// answer after the restart is lost, then `RecordedEarlier` must still not
/// release it again.
pub fn a_resumed_use_is_never_released_after_a_lost_answer_test() {
  let assert Ok(redeem.MustRecord(pending)) =
    redeem.resume(
      verified(issue.SingleUse),
      support.attempt("resumed"),
      now: support.now,
    )
  let assert redeem.StillPending(pending) =
    resolve_with(pending, redeem.OutcomeUnknown)
  let assert redeem.UseRepeated(_) =
    resolve_with(pending, redeem.RecordedEarlier)

  // If the database had no record of it, nobody can have released it.
  let assert redeem.UseAccepted(_) = resolve_with(pending, redeem.RecordedNow)
  Nil
}

/// Two requests with one attempt ID. The target shows that they are not the
/// same request.
pub fn an_attempt_for_another_target_is_a_conflict_test() {
  let pending = pending(issue.FixedUses(2), "conflict")
  assert resolve_with(pending, redeem.AttemptConflict)
    == redeem.UseRefused(redeem.ConflictingAttempt)

  let assert Ok(grant) =
    issue.grant(
      service: support.service("search"),
      tier: support.tier(0),
      resource: support.resource("POST:/reports"),
      capabilities: issue.AnyCapability,
      constraints: [],
    )
  let sale =
    support.sell_terms(
      "two targets",
      support.terms(issue.FixedUses(2), [grant]),
    )
  let hash = fn(capability, price) {
    let target =
      support.target_with("search", 0, capability, "POST:/reports", price)
    let assert Ok(verified) =
      support.verify_value(support.paid_header(sale), sale, target)
    let assert Ok(redeem.MustRecord(pending)) =
      redeem.begin(verified, support.attempt("x"), now: support.now)
    redeem.use_request(pending).target_hash
  }
  assert hash("query", 21_000) != hash("list", 21_000)

  // A changed price does not make another target.
  assert hash("query", 21_000) == hash("query", 20_000)
}

/// `UntilExpiry` needs no write. Nothing can be begun at or after the
/// token's expiry, even if it was verified in time.
pub fn reuse_stops_at_the_expiry_test() {
  let verified = verified(issue.UntilExpiry)
  let begin = fn(time) {
    redeem.begin(verified, support.attempt("reuse"), now: time)
  }
  let assert Ok(redeem.Ready(first)) = begin(support.now)
  let assert Ok(redeem.Ready(second)) = begin(support.expires_at - 1)
  assert first == second
  assert begin(support.expires_at) == Error(redeem.ExpiredBeforeUse)
  assert redeem.resume(
      verified,
      support.attempt("reuse"),
      now: support.expires_at,
    )
    == Error(redeem.ExpiredBeforeUse)
}

/// The holder's own expiry also stops a use that has not begun.
pub fn an_added_expiry_also_stops_a_use_test() {
  let sale = support.sell("added expiry", issue.UntilExpiry)
  let value =
    support.attenuate(support.paid_header(sale), [
      "search_valid_until=1700000010",
    ])
  let assert Ok(verified) =
    support.verify_value(value, sale, support.search_target())
  let begin = fn(time) {
    redeem.begin(verified, support.attempt("a"), now: time)
  }
  let assert Ok(redeem.Ready(_)) = begin(1_700_000_009)
  assert begin(1_700_000_010) == Error(redeem.ExpiredBeforeUse)
}

/// What an accepted use says is what was checked.
pub fn an_accepted_use_has_the_checked_facts_test() {
  let assert Ok(redeem.Ready(accepted)) =
    redeem.begin(
      verified(issue.UntilExpiry),
      support.attempt("facts"),
      now: support.now,
    )
  assert redeem.price(accepted) == support.money(21_000)
  assert access.resource_name(access.target_resource(redeem.target(accepted)))
    == "POST:/reports"
}
