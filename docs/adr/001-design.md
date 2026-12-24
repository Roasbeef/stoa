# ADR-001: Stoa's design, protocol revisions and payment rules

**Status**: accepted (nothing implemented) · **Date**: 2026-11-30

## Context

Programs that buy from each other need a request to say what it costs
and a reply to prove that it was paid. L402 and the Machine Payments
Protocol (MPP) both do this with HTTP 402, and both can use Lightning.
They differ in their headers, tokens and rules for reuse. An application
should be able to support both without mixing up their values, and
should not have to take on a network stack, a wallet or a database.

Pondline is the first user. Its intro queue needs an optional paid
admission (Pondline's ADR-017). Its messages travel over onion services
in its own encoding, so the protocols must also be usable without HTTP
headers. Whether a protocol may be used that way is for each one to say
(see "Transport").

## Decision

### Sans-I/O, in small packages

Each package has its own `gleam.toml`, so a project can depend on just
the ones it needs. Gleam 1.19.2 can fetch a package from a folder of a
Git repository (`{ git = ..., ref = ..., path = "packages/l402" }`); this
was tested with a local repository.

| Package | What it holds |
| --- | --- |
| `bolt11` | Reading a BOLT11 invoice: network, amount, payment hash, expiry and signature. |
| `macaroon` | The macaroon encodings L402 uses, caveats, and the HMAC chain. |
| `l402` | The L402 challenge, credential, identifier, minting and checking. |
| `mpp` | The `Payment` scheme: challenges, credentials, receipts and problems, with the Lightning methods in their own modules. |
| `stoa` | Choosing between the two protocols, the spending policy, and the client and server state machines. |
| `stoa_crypto` | The cryptographic functions that the others take as arguments, built on OTP's `crypto`. It is the only package that may contain foreign code. |
| `lint` | The project's linter. It is not a library. |

The protocol packages have no foreign code and do not depend on
`gleam_erlang` or `gleam_otp`. They make no network or database call,
read no clock and draw no randomness. A lint rule enforces the parts
of this that can be checked. A state machine takes an event and returns
its next state and the actions to carry out. Every result comes back as
an event, including a timeout, a lost answer, and the wallet's and the
database's answers. `bolt11` and `macaroon` know nothing of either
protocol, and `l402` and `mpp` know nothing of each other. Only `stoa`
uses both.

### What the types must rule out

- **Money is never a bare integer.** `Msat` is an opaque type, is never
  negative and is bounded. Satoshis convert to it exactly, and an amount
  that is not a whole number of satoshis does not convert back. There
  are no floats.
- **An invoice must be checked before it can be paid.** The only
  function that asks for a payment takes a `Payable`. A `Payable` is
  built from an invoice that passed every rule under "Before paying",
  under one spending policy. A parsed invoice is a different type.
- **Only a matching preimage makes a proof.** A `Paid` value is built
  from a `Payable` and a preimage whose SHA-256 is its payment hash. A
  wallet that only reports success cannot produce one.
- **A credential belongs to its challenge.** It is built from the
  challenge it answers and that challenge's `Paid` value. L402 and MPP
  have separate types, and nothing converts one to the other.
- **Parsed is not verified.** A credential that was read from a message,
  one that passed the cryptographic checks, and one that a database has
  accepted have three different types. Only the last can release the
  resource.
- **Each choice is a closed type.** Protocols, methods, intents,
  networks and outcomes are variants, so the compiler finds every place
  that must change. A value that Stoa does not know becomes an
  unsupported offer, which can be skipped but not paid or accepted.
- **No naked `Bool`, and no optional fields that only make sense
  together.** Use a variant for each case instead.

### Which specifications

All of these are drafts. Stoa names each revision in its code and tests,
and a new revision needs an addendum here before the code follows it.

| Protocol | Source | Read on |
| --- | --- | --- |
| MPP core | `draft-httpauth-payment-01` (9 September 2026) | 2026-11-30 |
| MPP Lightning charge | `draft-lightning-charge-00` (24 November 2026) | 2026-11-30 |
| MPP Lightning session | `draft-lightning-session-00` (24 November 2026) | 2026-11-30 |
| L402 | bLIP-26, commit `697ae35` of lightning/blips pull request 26, which is open and not merged; compared with Aperture at `1f2e5a1` | 2026-11-30 |

The MPP drafts were read through a summary that an assistant made. Before
code relies on a detail, it must be checked in the draft itself. The
draft is the source, and this record is not.

**MPP `-01` and `-00`.** `-01` adds an optional `header` parameter. Its
one legal value moves the credential from `Authorization` to
`Payment-Authorization`, and it adds an eighth value to the recommended
input of the challenge identifier. Without that parameter the input is
the same in both revisions. Stoa follows `-01`. Aperture's MPP code
names `-00`, so its vectors test only what the two revisions share.

**L402 has two spellings of its challenge.** The bLIP-26 pull request
sends `version`, `token` and `invoice`. The older documentation sends
`macaroon` and `invoice`. A client accepts either spelling. If both are
present, they must be equal. What a server sends is an explicit choice,
and so is support for the older `LSAT` scheme name. Which of these the
deployed servers and clients need must be tested, not assumed.

### Before paying

A client may pay an invoice only if all of these hold. The Lightning
charge draft only recommends the amount check, and L402 has no amount in
its challenge. Stoa requires all of them.

1. The invoice's checksum and signature are valid, and it has exactly
   one payment hash. It has no required feature that the wallet does not
   support.
2. It is for the network the policy names.
3. It has an amount. In MPP the amount equals the challenge's amount
   exactly, so an invoice for a fraction of a satoshi never matches.
   Nothing is rounded.
4. The amount is within the policy's limit for one payment and what is
   left of its total, and a separate limit covers routing fees. The
   amount and the largest fee are reserved together, durably, before the
   wallet is asked to pay, so concurrent payments cannot overspend.
5. Any payment hash, network or amount repeated in the challenge equals
   the invoice's.
6. Neither the challenge nor the invoice has expired, judged by the
   earlier expiry. The policy's margin must remain.
7. The token or challenge commits to the same payment hash as the
   invoice, wherever the client can check it. An L402 macaroon with a
   known identifier carries the hash. A token that the client cannot
   read is refused unless the policy allows one.
8. The caller says which origin sent the challenge, and the policy
   allows that origin. A challenge's `realm` and description are text
   from the server and never count as this check.

A payment whose result is unknown keeps its reservation and is looked up
again by its payment hash. It is never sent again under another invoice
until the wallet says that the first has failed for good. A credential
that the server refuses does not by itself cause another payment,
because the first may have settled. The caller must decide, and the
state says what was already spent. After a payment settles, the proof is
stored before it is first sent, so a crash cannot lose it.

### Before accepting

- A server checks every binding in the credential against a challenge
  that it made, in constant time, and treats the proof as unverified
  until the preimage matches. It checks an MPP identifier against every
  field it covers, and the `request` exactly as it was received. It
  never parses and encodes it again for this.
- MPP values in the identifier's input are joined with `|`. `realm` is
  free text, so a `|` in it could make two challenges have the same
  input. Stoa refuses `|` in every value it joins. A server that must
  use such a realm can use another kind of identifier.
- **An MPP charge is accepted once, and so is its payment hash.** The
  state machine asks for one atomic database operation. It records the
  challenge and payment hash as used, and it either records the result
  to return or leaves the work for a durable worker to finish. A lost
  answer is not a failure. The server repeats the operation, and the
  database must say whether the first attempt applied. Checking a
  stateless identifier never takes the place of this step.
- **An L402 credential may be used again if the service allows it.** The
  service must choose, with a type, between a single use, a fixed number
  of uses, and reuse until an expiry. There is no default. The first
  two need the atomic database operation.
- A credential is tied to the resource only as far as its protocol
  allows. MPP's `digest` covers a request body but not the method or
  path. The server's policy must name what the payment is for, and that
  binding must be in signed or stored data. Otherwise a cheap payment
  could be used on an expensive resource in the same realm. L402 uses
  caveats for this. A server refuses a caveat it does not understand,
  and an added caveat can only narrow what the token allows.

### Sessions

The Lightning session draft contradicts itself. Stoa's rules are:

- **A top-up challenge is marked as used in the same database operation
  that adds its amount.** The draft's list of steps uses it up before it
  checks the session and the preimage, so one bad request could waste a
  paid top-up. Stoa checks both first.
- **A refund invoice has no amount at all.** One part of the draft also
  allows an explicit zero, and Stoa refuses it.
- **A close moves from `Open` to `Closing` to `Closed`.** The first
  move fixes the refund, stores it and ends all other spending. The
  refund is sent under the refund invoice's payment hash, so after an
  unknown result the server looks that payment up instead of sending
  another. The session becomes `Closed` only when the refund has
  succeeded, failed for good, or was not needed. The draft has one state
  for both. If a client asks while the refund is unresolved, what it is
  told must be settled before this is built.
- **A bearer request is not proof of one use.** The preimage that opens
  the session also authorises later requests, so anyone who has it can
  spend the balance. Each unit is reserved atomically before it is
  delivered. The balance never falls below zero, and retried work needs
  its own idempotency key.
- **Sessions come after charges.** They are built when charges are
  complete and tested. Until then a session is an unsupported offer. An
  addendum must first settle the draft's other gaps: when bearer and
  close challenges are issued, how their echoes are checked, and what
  fee a refund may cost.

### Transport

Both protocols send bearer secrets, and whoever reads one can use it.
MPP requires TLS. The HTTP code takes a typed statement that the channel
is protected, and refuses challenges and credentials without one.

An onion service encrypts and authenticates its connection but is not
TLS. Stoa does not call Pondline's use of these values MPP, because the
draft does not define it. Pondline must either use a protected HTTP
endpoint or define its own binding and say that it is not the HTTP
protocol. That choice belongs in Pondline's ADR for paid admission.

### Text and secrets

- Decoders bound the size, the number and the nesting of everything
  before they allocate for it. They refuse duplicate parameters and JSON
  keys, ambiguous lists of challenges, trailing bytes, and base64 or hex
  that breaks the rules of its field. MPP says to ignore unknown
  parameters and JSON fields, so Stoa ignores them, but it still applies
  the limits and refuses duplicates.
- Stoa makes canonical JSON (RFC 8785) where MPP requires it, and checks
  its output against independent vectors.
- A preimage, token, macaroon key or challenge secret is opaque, can be
  read only through a named function, and never appears in a log, an
  error, a receipt or a printed value. A refused header is never
  repeated in its error.
- Text from a challenge is untrusted. Stoa never shows it to a model or
  a person as an instruction, and never makes a payment decision from it.

### How it is tested

Each package has property tests for its codecs and state machines,
tests for every refusal, and mutation tests for every security rule.
Independent vectors come from the specifications, Aperture, `lnget` and
at least one implementation not written by the same authors. The state
machines run against a model that inserts crashes, lost answers, repeats
and concurrent requests at every step. In every run, no payment exceeds
its limits, no payment is made twice for one challenge, no proof is
accepted more often than its policy allows, and a paid proof is never
lost. Tests never use real money. A test against a real wallet is opt-in
and uses regtest.

## Alternatives considered

- **One package with everything in it.** This would be simpler to
  release, but every user would take all of it, and the linter could not
  keep the two protocols apart.
- **A record of callbacks for the wallet and database.** The protocol
  code would perform I/O through it, and a crash between two calls would
  be a hidden state. As actions and events, every such state can be
  tested.
- **One credential type for both protocols.** An L402 token can be
  reusable and an MPP charge is used once, so a shared type would need
  flags that only make sense together, which are the invalid states this
  design rules out.
- **Using Aperture or `lnget` behind a port.** Both are Go programs that
  perform their own I/O, and the types would stop at the port. They are
  the references that Stoa is tested against.
- **Leaving the amount check to the wallet.** The wallet knows what an
  invoice costs. It does not know what the challenge said it would cost.

## Consequences

- The caller must provide a wallet, durable storage, an HTTP client and
  a clock. Safety depends on the atomic database operations that the
  state machines ask for, so each one must have a precise contract and a
  shared test suite that any storage code can run.
- Stoa may refuse a challenge that a looser client would pay, such as
  one with a duplicate parameter, or an invoice that has no amount.
- The drafts will change. Each revision needs a review, an addendum and
  new vectors.
- Checking a BOLT11 signature needs secp256k1 ECDSA, and recovering the
  payee needs public key recovery. OTP's `crypto` may support only the
  first. This must be settled, with evidence, before `Payable` is built.
  If it cannot be done safely with OTP, an ADR must choose how to do it.
- No outside reader has reviewed any of this.

## Open questions

- How to recover a payee's key from a BOLT11 signature (above).
- Which challenge and credential formats deployed L402 clients use.
- What a client is told while a session's refund is unresolved.
- How L402 and MPP should be offered together. Neither the L402 text nor
  the MPP drafts say how a client should choose. Stoa's policy will list
  the protocols in order of preference, and a client never pays more
  than one challenge for one request.

## Addendum: 2026-11-30, effects, the Weft runtime and simulation

The decision above is unchanged. It left open what carries out the
actions that the state machines return, and how simulation tests the
whole system. From here on those actions are called **effects**.

**Each protocol state machine is a pure step.** It has the shape
`step(model, event) -> #(model, List(Effect))`, or returns a typed
refusal that leaves the model unchanged. An effect is a value that
describes work, such as storing a reservation, paying a `Payable`,
looking up a payment, setting a timer or sending a credential. Running
it is never part of the step. These rules apply to every machine:

- Each effect that can have a result carries an identifier, and its
  result comes back as an event with the same identifier. An event that
  is late, repeated, or for an effect the machine is no longer waiting
  for must be safe, and tests must show that it is.
- An effect that depends on a durable write is returned only after an
  event confirms the write. A payment therefore cannot be requested
  before its reservation is stored, and a resource cannot be released
  before its proof is accepted. The order of the list never takes the
  place of that event.
- A result that is unknown has its own event. It is not a failure. A
  crash is tested by rebuilding the machine from its stored state and
  repeating whatever it may have already done.
- The model holds only what later steps need. Use types, not checks at
  run time, to rule out states that cannot happen. A different state
  machine for each phase is fine when it removes invalid states.

**Weft runs the machines only where a process is needed.** A new
package, `stoa_runtime`, carries out effects on the BEAM. It depends on
the `stoa` package and Weft, and the only other package it may use is
`stoa_crypto`. No other production package may depend on Weft,
`gleam_otp` or `gleam_erlang`, and no protocol package may depend on
`stoa_runtime`. A caller with a runtime of its own can use the protocol
packages without it.

- Use Weft's `state_machine` where a process has real phases or named
  timeouts, such as paying and then looking up an unknown result. Use
  Weft's runs for work that needs a deadline or a limit on how much
  happens at once. Use an actor for plain state with no phases. If an
  ordinary function call is enough, start no process.
- The process passes events to the pure step and carries out the effects
  it returns. It makes no payment or acceptance decision of its own. It
  never holds the only copy of something that a crash must not lose.
- The caller passes in the wallet, the database, the HTTP client, the
  clock and the timers, each through a small typed interface. Those
  interfaces belong to the runtime. The protocol packages never see
  them, so this is not the rejected design in which the protocol code
  performs I/O through callbacks.

**Testing has three layers.**

1. **Property tests** cover the codecs, the money arithmetic and each
   pure step. They generate long sequences of events, including late,
   repeated and unexpected ones. Each machine is compared with a simpler
   model, where one can be written independently, and its invariants are
   checked after every event.
2. **Simulation of the pure machines** runs a client and a server
   together, with fake wallets, databases and networks driven by one
   seed. It is fast enough to run many seeds in CI. It covers every
   crash point and every lost, repeated or reordered answer within a
   stated size.
3. **Deterministic simulation (DST) of the real runtime** lives in
   `stoa_sim`, a package that is never released. It runs the production
   `stoa_runtime`, including its Weft processes, with injected clocks,
   timers, randomness and message order. Faults are added only where the
   caller's interfaces are: the wallet, the database, the network and
   process restarts. They include a commit or payment that succeeds but
   whose answer is lost, hostile challenges and credentials, and many
   requests at once.

Both simulations check the invariants after every event, and then run a
heal phase. The heal phase stops adding faults, and every operation must
then finish or reach a typed result that an operator can act on. It must
not hide a stall by restarting the system or giving it more time.
`stoa_sim` runs each seed twice and fails if the two traces differ. It
also reports what each campaign reached, such as payments, unknown
results, retries, refunds and crashes at each step, and fails if a
campaign misses one it promises to cover. Running many seeds proves
nothing if none of them makes a payment.

The invariants are the ones in "How it is tested", and these:

- What has been spent or reserved, including routing fees, never exceeds
  the policy's limits, even across a crash or concurrent payments.
- Each resource is released only for an accepted payment that covers it,
  and no more times than its policy allows. A retry that only repeats a
  stored result does not count as another release.
- A session's balance is never negative. What was added equals what was
  spent, held, refunded and left. Refund routing fees are counted
  separately. At most one refund payment settles.
- Secrets never appear in logs, traces, errors or the simulator's own
  output. The simulation's keys and preimages are fake, so a failing
  seed can be shared.

A simulation is trusted only after it has been tested itself. A known
bug is put back to see whether the normal campaign finds it, and
mutations are made to the machines and the runtime. Every failing seed
is kept and recorded as a bug in the product, a fault in the simulation,
or a question about policy. A seed is never dropped or loosened to make
CI pass.

## Addendum: 2026-11-30, what building the foundation established

`bolt11`, `macaroon`, `stoa_crypto` and the new `stoa_secret` now exist.
Building them showed that some rules above were wrong or incomplete.
Where this addendum differs from them, it replaces them. Nothing that
pays or accepts a payment exists yet.

### Verifying an invoice

- **A valid signature does not prove who sent an invoice.** Key recovery
  finds a key for almost any signed data. If someone changes an invoice
  and recomputes its checksum, it usually still verifies, but with
  another payee key. An `n` field does not prevent this, because changing
  one bit of its tag can turn it into a field that is ignored. Rule 1 of
  "Before paying" is still required, but it does not identify the sender.
  If the caller expects a payee, a `Payable` can be built only when the
  invoice's payee equals it. If not, the policy must say that only the
  channel (rule 8) identifies the sender. There is no default.
- **Keys are recovered in Gleam, and OpenSSL checks the result.** OTP 29
  verifies secp256k1 signatures, and no recovery function was found in
  its `crypto` or `public_key` exports. `bolt11` recovers the key with
  integer arithmetic and accepts the invoice only if OTP then verifies
  the signature with that key. All the inputs are public, so timing
  reveals no secret. The code must never be given one. This settles the
  open question about recovery without adding a dependency. If OpenSSL
  lacks the curve, every invoice is refused.
- **Stoa follows BOLT11 as of commit `1914628`** (19 October 2026), with
  the BOLT 1 and BOLT 9 rules that it uses. An invoice has exactly one
  payment hash and one payment secret. A wrong length in `p`, `s`, `h` or
  `n` is refused. Two readers could pick different values from repeated
  fields, so only `f` and `r` may repeat. The package lists every place
  where it is stricter than the specification.

### Before paying

These add to the rules above.

- **The wallet gets the exact text that was verified,** and pays the
  amount that was checked. It may not parse the invoice again and choose
  other fields, round the amount, or pay an on-chain fallback address,
  because an on-chain payment reveals no preimage. A wallet that cannot
  promise this cannot be used.
- **The policy limits the final CLTV delta and the total delay.** An
  invoice can ask for a huge delta, and a payment that fails slowly can
  lock up funds for that long.
- **Time is checked both ways.** The policy limits how far in the future
  an invoice's timestamp may be and how long the invoice may last. An
  invoice's expiry never releases a reservation, because its payment may
  still be in flight.
- **The spending total has a scope.** A policy has a limit for each
  origin and one across all origins. Each covers a period that the policy
  states, and a reservation counts towards both limits before anything is
  paid. An L402 challenge has no amount, so a server can always ask for
  the limit on one payment.
- **The wallet confirms its own network.** Invoice prefixes do not tell
  testnet3 from testnet4, or one custom signet from another.
- **A reservation covers the whole verified invoice.** Two invoices can
  share a payment hash but have different payees or amounts, so the
  reservation stores the exact text and its hash. Once a payment hash is
  reserved, a different invoice with that hash is refused.
- **A missing payment has not necessarily failed.** A crash can come
  before, during or after a send. The wallet contract must make `pay`
  idempotent for the payment hash and the exact invoice. A lookup returns
  one of four results: settled with its preimage, still in flight, failed
  for good, or unknown. "Failed for good" means that no part of any
  attempt can still settle. "Not found" is unknown, unless the wallet can
  prove that it never started the payment and never will.

### What a proof shows

- **A preimage is exactly 32 bytes.** A `Paid` value requires that, as
  well as the matching hash.
- **A preimage shows that the invoice was paid, not who paid it.** Anyone
  who learns the preimage can present it, including nodes on the payment's
  route. With single use, the first one to present it wins. Stoa never
  treats a proof as the payer's identity. A service that needs identity
  must check it separately.

### Macaroons

- **Every caveat must be recognised and satisfied.** Verification takes a
  function that reads each caveat into the caller's own type, so it
  refuses one that it cannot read. It also takes a function that judges
  each caveat. It looks at no caveat until the signature has been
  checked. A caller that reads every caveat into a permissive type can
  still weaken its own checks, and no type prevents that.
- **All the caveats must hold.** An added one can then only narrow what
  the token allows. Aperture checks each known caveat against the one
  before it, and then checks only the last.
- **One token can cover several services.** Aperture adds caveats for
  each of them. Before `l402` is built, its record must define a type for
  a caveat about another service. It may be skipped only when the token's
  own signed service list shows that it does not apply to this one. Any
  other unknown caveat is refused. That record must also define how the
  `preimage=` caveat is read.

### Refunds

A refund invoice has no amount, so it cannot become a `Payable`. Refunds
get a type of their own. It can be built only from a verified refund
invoice with no amount and the refund amount fixed when the session moved
to `Closing`. It has its own limits on fees and CLTV, and the same
reservation and lookup rules as a payment. It cannot be used for any
other payment.

### Packages and tools

| Package | What it holds |
| --- | --- |
| `stoa_secret` | The opaque `Secret(value)` type that the other packages share. It depends only on the standard library. |

- **Released protocol packages may use only `gleam_stdlib` and the Stoa
  packages that this record allows.** Any other dependency must be added
  to the linter's table, with a reason. Their tests may use `stoa_crypto`
  as a development dependency, so that they test the production
  functions. Lint R23 checks these rules in source and in `gleam.toml`,
  and refuses unknown package names.
- **`stoa_runtime` may also use `bolt11` and `stoa_secret`,** for the
  types that its interfaces need. The linter still enforces the first
  addendum's narrower rule. The change that creates `stoa_runtime`
  updates it.
- **A macaroon's root key has at least 32 bytes.** This refuses weak
  keys, and an unset setting that becomes an empty one.
- **The tests for the pure machines live with `stoa`.** They are the
  second layer of testing, and they stay in that package's `test/`
  directory. `stoa_sim` is only for the real runtime.
- **A confirmed write is a typed value.** An effect that depends on a
  durable write takes a value that only the event confirming that write
  can make. A step without that event then cannot build the effect. The
  types cannot check what a database actually stored, so the interface
  contract and the fault tests must still cover that.
- **Weft must work with injected time before the runtime is built.** The
  runtime's named timeouts, deadlines and clocks must all come from the
  caller. Running a seed twice must give the same order of messages. A
  short test with Weft must show this first. If it cannot, the runtime's
  design changes before any of it is built.

## Addendum: 2026-12-24, blinded invoices

`bolt11` now reads blinded paths, which bLIP-39 adds to BOLT11 as the `b`
field. The bLIP is a draft, and this follows it at commit `ca04f37` of
lightning/blips. lnd makes these invoices, and a service that sells
something over an anonymous network needs them: an ordinary invoice gives
the public key of the node that is paid.

This replaces one rule above. An invoice has exactly one payment hash, and
**either one payment secret or at least one blinded path.** It never has
both, and an invoice with neither is still refused.

- **The two kinds are one type with two variants.** The payment secret, the
  final CLTV delta and the routes are in one, and the blinded paths are in
  the other. A caller cannot read a value that means nothing for the
  invoice it has, such as the default final delta of a blinded one.
- **A payment secret or a route beside a blinded path is refused.** The
  bLIP forbids both. lnd accepts the first. A wallet that used either one
  would go around the path.
- **A final CLTV delta beside a path is dropped, not refused.** The bLIP
  says that it means nothing, and lnd still writes one.
- **The feature bit is not required.** The bLIP does not give its number,
  and its own example does not set it. lnd uses 262 and 263. If the bit is
  there and even, `features.unsupported` reports it like any other.

### Before paying

- **The payee of a blinded invoice does not identify anyone.** It is
  usually a key made for that invoice. A caller that expects a payee cannot
  build a `Payable` from a blinded invoice. The policy must say that only
  the channel identifies the sender. A blinded path gives no more
  assurance about the sender than any other invoice does.
- **The limits on fees and delay cover the path's own.** A path gives the
  fee and the delay for all of its hops. The policy adds them to those of
  the route to the introduction node before it checks its limits.
- **The wallet must pay into a path.** One that does not support blinded
  paths must refuse the invoice. It may never fall back to paying the
  payee's key.
- **The path's features are checked too,** with the same list of what the
  wallet supports.

### Before accepting

- **A service that wants to hide its node must check its own invoices.** A
  wallet can return an ordinary invoice, or a path that starts at the
  service's own node. The service must check that the destination is
  blinded, that neither the payee nor any introduction node is its own
  node, and that each path has as many hops as it needs. `bolt11` gives it
  those values and makes no such decision itself.
